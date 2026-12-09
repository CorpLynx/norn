"""The effective inventory: the declared inventory plus what discovery learned (docs/autodiscovery-spec.md sections 4, 9, 16.5).

Pure: `effective_inventory(declared, estate)` returns a new `Inventory`; neither argument is changed. The engine and the
drivers keep reading one `Inventory` and never know which entries were learned, except through `Inventory.learned`.

Rules: a declared entry wins field by field; a learned value that disagrees with a declared one is kept out and recorded
in `Inventory.disagreements` (`run_discovery` puts those in the drift record's `review` list); only active and stale
entities are used; a learned device gets a unique safe name (spec section 4); an ambiguous address or network is never
resolved by guessing.
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import replace
from typing import Any

from norn.discovery.estate import Entity, Estate, state_now, usable
from norn.inventory import (DEFAULT_ENV, PLATFORMS, AwsAccount, AwsDeviceInfo, Device, Inventory, Network, PrismaConfig,
                            PrismaRemoteNetwork, PrismaServiceConnection, _ssh_strict, _verify_tls)

SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
ACCOUNT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SERIAL = re.compile(r"[A-Za-z0-9]{1,32}")
KEY_PREFIX = {"panos": "panos", "cisco_iosxe": "cisco"}
STATE_RANK = {"active": 0, "stale": 1}


def effective_inventory(declared: Inventory, estate: Estate | None, now: float | None = None) -> Inventory:
    """Declared plus learned. With no estate the declared inventory itself is returned. States are taken as of `now`
    (default: the current time), not as of the run that saved the estate (estate.state_now)."""
    if estate is None:
        return declared
    ctx = _Build(declared, estate, time.time() if now is None else now)
    ctx.accounts()
    ctx.devices()
    ctx.appliances()
    ctx.addresses()
    ctx.networks()
    ctx.prisma()
    if declared.discovery is not None and declared.discovery.cisco.host_keys == "pin_on_first_use":
        from norn.discovery.hostkeys import pinned_path

        keys = str(pinned_path())  # traces check Cisco devices against what discovery pinned (read-only)
        ctx.devs = {n: replace(d, pinned_keys=keys) if d.platform == "cisco_iosxe" else d for n, d in ctx.devs.items()}
    return replace(declared, devices=ctx.devs, networks=ctx.nets, aws_accounts=ctx.accts, prisma=ctx.prisma_cfg,
                   discovered=ctx.discovered, ambiguous=ctx.ambiguous, unresolved_networks=ctx.unresolved,
                   learned=ctx.learned, disagreements=ctx.disagree)


def _ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip())) if value else None
    except ValueError:
        return None


def device_names(inv: Inventory, estate: Estate, now: float | None = None) -> dict[str, str]:
    """Device key (`panos:<serial>`, `cisco:<serial>`) -> the name the effective inventory gives that device, for pages
    that list estate entries. `inv` may be declared or already effective: a device it holds keeps its name."""
    ctx = _Build(inv, estate, time.time() if now is None else now)
    ctx.accounts()
    ctx.devices()
    return dict(ctx.keymap)


def common_name(hostnames: list[str]) -> str | None:
    """HA pair name: the longest common prefix of the two lower-case hostnames, trailing `-`, `_`, `.` removed, when
    that is at least 3 characters (`fw-dc1-a`, `fw-dc1-b` give `fw-dc1`)."""
    if len(hostnames) < 2:
        return None
    a, b = hostnames[0], hostnames[1]
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    prefix = a[:n].rstrip("-_.")
    return prefix if len(prefix) >= 3 else None


class _Build:
    def __init__(self, declared: Inventory, estate: Estate, now: float) -> None:
        self.inv, self.estate, self.now = declared, estate, now
        self.policy = declared.discovery
        self.devs: dict[str, Device] = dict(declared.devices)
        self.nets: list[Network] = list(declared.networks)
        self.accts: list[AwsAccount] = list(declared.aws_accounts)
        self.prisma_cfg = declared.prisma
        self.discovered = {ip: dict(v) for ip, v in declared.discovered.items()}
        self.ambiguous = {ip: [dict(c) for c in v] for ip, v in declared.ambiguous.items()}
        self.unresolved: dict[str, list[str]] = {}
        self.learned: dict[str, dict] = {}
        self.disagree: list[dict] = []
        self.keymap: dict[str, str] = {}  # device key (panos:<serial>) -> inventory name
        self.acct_names: dict[str, str] = {a.account_id: a.name for a in self.accts}

    def usable(self, kind: str) -> list[Entity]:
        return usable(self.estate, kind, self.policy, self.now)

    def note(self, kind: str, key: str, why: str) -> None:
        self.disagree.append({"kind": kind, "key": key, "why": why})

    # ---- accounts ---------------------------------------------------------------------------------------------
    def accounts(self) -> None:
        taken = {a.name for a in self.accts} | {a.account_id for a in self.accts}
        for ent in self.usable("account"):
            d = ent.fact.data
            acct_id = str(d.get("account_id") or ent.fact.key)
            if not re.fullmatch(r"\d{12}", acct_id) or d.get("access") == "no_access":
                continue
            existing = next((a for a in self.accts if a.account_id == acct_id), None)
            role = d.get("role_arn") or None
            if existing is not None:
                if role and existing.role_arn and role != existing.role_arn:
                    self.note("account", acct_id, f"account {existing.name}: declared role_arn differs from the learned one")
                continue
            regions = [r for r in (d.get("regions") or ()) if isinstance(r, str)]
            if not regions and self.policy and isinstance(self.policy.aws.regions, tuple):
                regions = list(self.policy.aws.regions)
            if not regions:
                continue  # an account with no known region cannot be walked; never guess one
            name = str(d.get("name") or "")
            if not ACCOUNT_NAME.fullmatch(name) or name in taken:
                name = acct_id
            taken.update({name, acct_id})
            ext = self.policy.aws.external_id_env if self.policy and role else None
            acct = AwsAccount(name=name, account_id=acct_id, regions=regions, role_arn=role, external_id_env=ext)
            self.accts.append(acct)
            self.acct_names[acct_id] = name

    # ---- devices ----------------------------------------------------------------------------------------------
    def devices(self) -> None:
        groups: dict[tuple[str, str], list[Entity]] = {}
        for ent in self.usable("device"):
            d = ent.fact.data
            platform = d.get("platform")
            serial = str(d.get("serial") or ent.fact.key.split(":", 1)[-1])
            if platform not in PLATFORMS or not SERIAL.fullmatch(serial):
                continue
            peer = d.get("ha_peer")
            gid = min(serial, str(peer)) if peer and SERIAL.fullmatch(str(peer)) else serial
            groups.setdefault((platform, gid), []).append(ent)
        taken = set(self.devs)
        by_mgmt: dict[str, set[tuple[str, str]]] = {}   # management address -> the learned groups that answered there
        for gkey, members in groups.items():
            for e in members:
                m = _ip(e.fact.data.get("mgmt"))
                if m:
                    by_mgmt.setdefault(m, set()).add(gkey)
        for gkey in sorted(groups, key=lambda g: f"{KEY_PREFIX[g[0]]}:{g[1]}"):
            members = sorted(groups[gkey], key=lambda e: str(e.fact.data.get("serial") or e.fact.key))
            platform = gkey[0]
            serials = {str(e.fact.data.get("serial") or e.fact.key.split(":", 1)[-1]) for e in members}
            serials |= {str(e.fact.data["ha_peer"]) for e in members if e.fact.data.get("ha_peer")}
            declared = next((self.inv.device_by_serial(s) for s in sorted(serials) if self.inv.device_by_serial(s)), None)
            if declared is None:
                declared = self._declared_by_host(gkey, members, by_mgmt)
            if declared is not None:
                name = declared.name
                self._absorb(declared, members)
            else:
                name = self._learned_device(platform, gkey[1], members, taken)
                if name is None:
                    continue
                taken.add(name)
            for s in serials:
                self.keymap[f"{KEY_PREFIX[platform]}:{s}"] = name
            for e in members:
                self.keymap[e.fact.key] = name

    def _declared_by_host(self, gkey: tuple[str, str], members: list[Entity],
                          by_mgmt: dict[str, set[tuple[str, str]]]) -> Device | None:
        """A declared device without a serial whose `host` is the address discovery logged in at and read this serial
        from: the same connection target, so the same box (an inventory written by hand before discovery was turned on
        names its routers by address). Only when exactly one declared device of the platform has that host and only this
        learned device answered there; anything else is recorded for review, never guessed."""
        platform = gkey[0]
        for m in sorted({_ip(e.fact.data.get("mgmt")) for e in members} - {None}):
            hits = [d for d in self.inv.devices.values() if d.platform == platform and not d.serial and _ip(d.host) == m]
            if len(hits) == 1 and by_mgmt.get(m) == {gkey}:
                return hits[0]
            if hits:
                self.note("device", members[0].fact.key,
                          f"{len(hits)} declared and {len(by_mgmt.get(m, ()))} learned devices at {m}: not matched")
        return None

    def _name(self, platform: str, minserial: str, members: list[Entity], taken: set[str]) -> str:
        hosts = [str(e.fact.data["hostname"]).lower() for e in members if e.fact.data.get("hostname")]
        cand = common_name(hosts) or (hosts[0] if hosts else "")
        if SAFE_NAME.fullmatch(cand) and cand not in taken:
            return cand
        base = f"{KEY_PREFIX[platform]}-{minserial}"
        name, n = base, 2
        while name in taken:
            name, n = f"{base}-{n}", n + 1
        return name

    def _learned_device(self, platform: str, minserial: str, members: list[Entity], taken: set[str]) -> str | None:
        primary = members[0].fact.data
        mgmt = primary.get("mgmt") or next((e.fact.data.get("mgmt") for e in members if e.fact.data.get("mgmt")), None)
        via = "panorama" if (platform == "panos" and primary.get("via") == "panorama" and self.inv.panorama) else "direct"
        if via == "direct" and not mgmt:
            return None  # nothing to connect to, and Norn does not guess an address
        name = self._name(platform, minserial, members, taken)
        merged = {**DEFAULT_ENV[platform], **(self.inv.defaults.get(platform) or {})}
        # an HA pair: the member the firewall itself answered for (routing engine set), not just the lower serial
        routed = next((e.fact.data for e in members if e.fact.data.get("routing_engine")), primary)
        engine = routed.get("routing_engine")
        vrs = [v for v in (routed.get("virtual_routers") or ()) if isinstance(v, str) and v]
        dev = Device(
            name=name, platform=platform, host=str(mgmt) if mgmt else None,
            serial=str(primary.get("serial") or members[0].fact.key.split(":", 1)[-1]),
            via=via, virtual_router=vrs[0] if vrs else "default",
            routing_engine=engine if engine in ("legacy", "advanced") else "legacy",
            verify_tls=_verify_tls(merged.get("verify_tls", True), f"defaults.{platform}.verify_tls", fleet=True),
            ssh_strict=_ssh_strict(merged.get("ssh_strict", True), f"defaults.{platform}.ssh_strict", name, fleet=True),
            username_env=merged.get("username_env"), password_env=merged.get("password_env"),
            secret_env=merged.get("secret_env"), api_key_env=merged.get("api_key_env"))
        self.devs[name] = dev
        state = min((state_now(e, self.policy, self.now) for e in members), key=lambda s: STATE_RANK.get(s, 9))
        self.learned[name] = {"state": state, "last_confirmed": max(e.last_confirmed for e in members),
                              "sources": sorted({s for e in members for s in e.support})}
        return name

    def _absorb(self, dev: Device, members: list[Entity]) -> None:
        """A declared device with the same serial keeps every value it sets; learned values it does not set fill in."""
        for e in members:
            engine = e.fact.data.get("routing_engine")
            if engine in ("legacy", "advanced") and engine != dev.routing_engine:
                self.note("device", e.fact.key, f"device {dev.name}: declared routing_engine {dev.routing_engine}, "
                          f"learned {engine}")

    # ---- appliances (device aws: blocks) ----------------------------------------------------------------------------
    def appliances(self) -> None:
        for ent in self.usable("appliance"):
            d = ent.fact.data
            name = self.keymap.get(str(d.get("device") or ent.fact.key))
            if name is None:
                continue
            acct_id = str(d.get("account_id") or "")
            learned = AwsDeviceInfo(account=self.acct_names.get(acct_id, acct_id) or None, region=d.get("region"),
                                    instance_id=d.get("instance_id"),
                                    gwlb_endpoints=[str(x) for x in (d.get("gwlb_endpoints") or ())],
                                    gwlb_zone=d.get("gwlb_zone"))
            dev = self.devs[name]
            if dev.aws is None:
                self.devs[name] = replace(dev, aws=learned)
                continue
            cur = replace(dev.aws, gwlb_endpoints=list(dev.aws.gwlb_endpoints), gwlb_zone_map=dict(dev.aws.gwlb_zone_map))
            for field_name in ("account", "region", "instance_id"):
                mine, theirs = getattr(cur, field_name), getattr(learned, field_name)
                if mine is None:
                    setattr(cur, field_name, theirs)
                elif theirs is not None and self._same_account(mine, theirs, field_name) is False:
                    self.note("appliance", ent.fact.key, f"device {name}: declared aws.{field_name} {mine}, learned {theirs}")
            if not cur.gwlb_endpoints:
                cur.gwlb_endpoints = learned.gwlb_endpoints
            if cur.gwlb_zone is None:
                cur.gwlb_zone = learned.gwlb_zone
            self.devs[name] = replace(dev, aws=cur)

    def _same_account(self, a: Any, b: Any, field_name: str) -> bool:
        if field_name != "account":
            return a == b

        def ident(x: Any) -> Any:
            acct = self.inv.account(str(x)) or next((c for c in self.accts if str(x) in (c.name, c.account_id)), None)
            return acct.account_id if acct else x
        return ident(a) == ident(b)

    # ---- addresses -------------------------------------------------------------------------------------------------
    def addresses(self) -> None:
        static = {ip: d.name for d in self.devs.values() for ip in d.addresses}
        claims: dict[str, dict[str, str]] = {}
        for ip, v in self.discovered.items():
            claims.setdefault(ip, {})[v["device"]] = v.get("interface", "")
        for ip, lst in self.ambiguous.items():
            for c in lst:
                claims.setdefault(ip, {})[c["device"]] = c.get("interface", "")
        for ent in self.usable("address"):
            d = ent.fact.data
            try:
                ip = str(ipaddress.ip_address(str(d.get("ip"))))
            except ValueError:
                continue
            name = self.keymap.get(str(d.get("device") or ""))
            if name is None:
                continue
            if ip in static:
                if static[ip] != name:
                    self.note("address", ip, f"{ip}: declared on {static[ip]}, learned on {name}")
                continue
            claims.setdefault(ip, {}).setdefault(name, str(d.get("interface") or ""))
        self.discovered, self.ambiguous = {}, {}
        for ip, by_dev in claims.items():
            if len(by_dev) == 1:
                dev, intf = next(iter(by_dev.items()))
                self.discovered[ip] = {"device": dev, "interface": intf}
            else:
                self.ambiguous[ip] = [{"device": dev, "interface": by_dev[dev]} for dev in sorted(by_dev)]

    # ---- networks --------------------------------------------------------------------------------------------------
    def networks(self) -> None:
        declared = {}
        for n in self.inv.networks:
            declared[ipaddress.ip_network(n.prefix, strict=False)] = n
        found: list[Network] = []
        for ent in self.usable("network"):
            d = ent.fact.data
            try:
                net = ipaddress.ip_network(str(d.get("prefix")), strict=False)
            except ValueError:
                continue
            inside = next((dn for dn in declared if dn.version == net.version and net.subnet_of(dn)), None)
            gw = self.keymap.get(str(d["gateway"])) if d.get("gateway") else None
            if inside is not None:
                if inside == net and gw and gw != declared[inside].gateway:
                    self.note("network", ent.fact.key, f"network {net}: declared gateway {declared[inside].gateway}, "
                              f"learned {gw}")
                continue
            if d.get("gateway"):
                if gw:
                    found.append(Network(prefix=str(net), gateway=gw, vrf=d.get("vrf") or None))
                continue
            cands = sorted({self.keymap[k] for k in (d.get("connected_on") or ()) if k in self.keymap})
            if cands:
                self.unresolved[str(net)] = sorted(set(self.unresolved.get(str(net), [])) | set(cands))
        found.sort(key=lambda n: (ipaddress.ip_network(n.prefix, strict=False).version,
                                  ipaddress.ip_network(n.prefix, strict=False), n.vrf or ""))
        self.nets = list(self.inv.networks) + found

    # ---- Prisma Access ----------------------------------------------------------------------------------------------
    def prisma(self) -> None:
        facts = self.usable("prisma")
        if not facts:
            return
        base = self.inv.prisma or PrismaConfig()
        cfg = replace(base, remote_networks=[PrismaRemoteNetwork(r.name, list(r.prefixes)) for r in base.remote_networks],
                      service_connections=[PrismaServiceConnection(s.name, list(s.routes)) for s in base.service_connections],
                      mobile_user_pools=list(base.mobile_user_pools))
        for ent in facts:
            d = ent.fact.data
            kind = str(d.get("kind") or ent.fact.key.split(":", 1)[0])
            name = str(d.get("name") or ent.fact.key.split(":", 1)[-1])
            prefixes = []
            for p in d.get("prefixes") or ():
                try:
                    prefixes.append(str(ipaddress.ip_network(str(p), strict=False)))
                except ValueError:
                    continue
            if kind == "remote_network":
                have = next((r for r in cfg.remote_networks if r.name == name), None)
                if have is None:
                    cfg.remote_networks.append(PrismaRemoteNetwork(name, prefixes))
                elif set(have.prefixes) != set(prefixes):
                    self.note("prisma", ent.fact.key, f"remote network {name}: declared prefixes differ from the learned ones")
            elif kind == "service_connection":
                have_sc = next((s for s in cfg.service_connections if s.name == name), None)
                if have_sc is None:
                    cfg.service_connections.append(PrismaServiceConnection(name, prefixes))
                elif set(have_sc.routes) != set(prefixes):
                    self.note("prisma", ent.fact.key, f"service connection {name}: declared routes differ from the learned ones")
        self.prisma_cfg = cfg


# ---- export ----------------------------------------------------------------------------------------------------------
def export_document(inv: Inventory) -> dict[str, Any]:
    """The devices, networks, aws and prisma_access of an inventory as plain data in the inventory file's own format
    (for `norn discover export`, which prints it and never writes a file)."""
    doc: dict[str, Any] = {}
    devices = []
    for d in inv.devices.values():
        item: dict[str, Any] = {"name": d.name, "platform": d.platform}
        if d.host:
            item["host"] = d.host
        if d.serial:
            item["serial"] = d.serial
        if d.site:
            item["site"] = d.site
        if d.platform == "panos" and d.via == "direct":
            item["via"] = "direct"
        if d.routing_engine != "legacy":
            item["routing_engine"] = d.routing_engine
        if d.virtual_router != "default":
            item["virtual_router"] = d.virtual_router
        if d.vrf:
            item["vrf"] = d.vrf
        if d.aws:
            aws = {k: v for k, v in (("account", d.aws.account), ("region", d.aws.region),
                                     ("instance_id", d.aws.instance_id), ("gwlb_endpoints", d.aws.gwlb_endpoints or None),
                                     ("gwlb_zone", d.aws.gwlb_zone)) if v}
            if aws:
                item["aws"] = aws
        devices.append(item)
    if devices:
        doc["devices"] = devices
    if inv.networks:
        doc["networks"] = [{"prefix": n.prefix, "gateway": n.gateway, **({"vrf": n.vrf} if n.vrf else {})}
                           for n in inv.networks]
    if inv.aws_accounts:
        doc["aws"] = {"accounts": [{k: v for k, v in (("name", a.name), ("account_id", a.account_id),
                                                      ("regions", a.regions), ("role_arn", a.role_arn),
                                                      ("external_id_env", a.external_id_env)) if v}
                                   for a in inv.aws_accounts]}
    p = inv.prisma
    if p:
        pa: dict[str, Any] = {"mobile_users": {"folder": p.mobile_users_folder, "ip_pools": list(p.mobile_user_pools)}}
        if p.remote_networks:
            pa["remote_networks"] = {"folder": p.remote_networks_folder,
                                     "networks": [{"name": r.name, "prefixes": list(r.prefixes)} for r in p.remote_networks]}
        if p.service_connections:
            pa["service_connections"] = [{"name": s.name, "routes": list(s.routes)} for s in p.service_connections]
        doc["prisma_access"] = pa
    return doc
