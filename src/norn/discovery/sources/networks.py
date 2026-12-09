"""Source: networks from connected routes (AD3; docs/autodiscovery-spec.md 6.5, 16.1, 17).

Connected prefixes per device:

* PAN-OS: this run's `address` facts (ip and prefix_len); nothing new is sent.
* Cisco IOS-XE: the address facts carry no mask (`show ip interface brief`), so each router answers `show ip route` and
  `show ip route vrf <name>` for each VRF its device fact lists, through a normal `CiscoClient` for the device in
  `run_inventory(ctx)` (the trace allowlist already allows both), parsed by the `norn routes` parser. Only connected
  routes (`C`) are kept. One subject per router, `routes:<device key>`, covering nothing: it only feeds the join.

Then, in this order: host routes, link-local and loopback interfaces are dropped; a prefix on a device that is an AWS
appliance (this run or the previous estate) or inside a VPC CIDR is dropped; a prefix inside or equal to a declared
network is dropped (declared wins). Per (prefix, vrf): connected on one device means that device is the gateway
(`via: connected`); on several, the one device whose address on that subnet is the HSRP Active or VRRP Master router is
the gateway (`via: fhrp`); otherwise the gateway is None, which `effective.py` turns into `unresolved_networks` and
`locate_source` into a request for `--start-at`. Norn never picks one. /30, /31 and /127 are marked `transit`.

One subject `networks:join` covers ("network",). It is answered only when every input answered this run: every
`routes:` subject, and every device the declared inventory or the previous estate knows must have reported this run (a
panos or cisco subject that failed leaves its device without facts, so the join is unanswered and no network goes
missing). `run_discovery` does not hand later sources the earlier subjects' results, so a failure is recognised by what
is missing from `ctx.found`.
"""

from __future__ import annotations

import contextvars
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from norn.discovery.estate import Fact, Observed, SubjectResult, usable
from norn.discovery.model import clean_text, digest
from norn.discovery.sources import RunContext
from norn.discovery.sources.run_inventory import run_inventory
from norn.drivers.cisco_iosxe import CiscoClient
from norn.drivers.ntc import ntc_parse
from norn.errors import DeviceError
from norn.inventory import Device

JOIN = "networks:join"
ROUTE = "show ip route"
LINK_LOCAL = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"))
ACTIVE_STATE = {"hsrp": "active", "vrrp": "master"}

Net = ipaddress.IPv4Network | ipaddress.IPv6Network
Conn = tuple[Net, str | None]  # prefix, vrf


@dataclass
class _Routes:
    """What one router answered: connected (prefix, vrf) pairs, or why it did not."""
    key: str
    subject: str
    connected: list[Conn] = field(default_factory=list)
    error: str | None = None


def _is_loopback(name: str) -> bool:
    return name.strip().lower().startswith(("loopback", "lo"))


def _net(text: Any) -> Net | None:
    try:
        return ipaddress.ip_network(str(text), strict=False)
    except ValueError:
        return None


def _inside(net: Net, others: list[Net]) -> bool:
    return any(net.version == o.version and net.subnet_of(o) for o in others)


def parse_connected(text: str, command: str, vrf: str | None) -> list[Conn]:
    """The connected routes (code C) of one `show ip route [vrf X]` answer, parsed with the same ntc-templates parser
    traces use (not the `norn routes` capture parser: captures never feed a trace or the inventory, D25). Local routes (L) are not
    connected routes. Output the parser cannot read is an error, never "no routes"."""
    if not text.strip() or ("Codes:" not in text and "Gateway of last resort" not in text and " is directly connected" not in text):
        raise DeviceError(f"{command}: no routing table in the answer")
    out: list[Conn] = []
    for row in ntc_parse("show ip route", text):
        if str(row.get("PROTOCOL", "")).strip() != "C":
            continue
        net = _net(f"{row.get('NETWORK', '')}/{row.get('PREFIX_LENGTH', '')}")
        if net is None or _is_loopback(str(row.get("NEXTHOP_IF") or "")):
            continue
        out.append((net, vrf))
    return out


def _cisco_devices(ctx: RunContext) -> dict[str, dict[str, Any]]:
    """Cisco device facts reported this run (device key -> data)."""
    return {f.key: dict(f.data) for f in ctx.found.get("device", []) if f.data.get("platform") == "cisco_iosxe"}


def _inventory_device(ctx: RunContext, key: str, data: dict[str, Any]) -> Device | None:
    serial = str(data.get("serial") or key.split(":", 1)[-1])
    mgmt = data.get("mgmt")
    devices = [d for d in run_inventory(ctx).devices.values() if d.platform == "cisco_iosxe"]
    return (next((d for d in devices if d.serial == serial), None)
            or next((d for d in devices if mgmt and d.host == mgmt), None))


def _commands(data: dict[str, Any]) -> list[tuple[str, str | None]]:
    out: list[tuple[str, str | None]] = [(ROUTE, None)]
    out += [(f"{ROUTE} vrf {v}", v) for v in sorted({str(v) for v in data.get("vrfs") or ()})]
    return out


class NetworksSource:
    name = "networks"

    # ---- plan ----------------------------------------------------------------------------------------------------
    def plan(self, ctx: RunContext) -> list[str]:
        out: list[str] = []
        known = _cisco_devices(ctx)
        if ctx.previous is not None:
            for ent in usable(ctx.previous, "device", ctx.policy, ctx.now):
                if ent.fact.data.get("platform") == "cisco_iosxe":
                    known.setdefault(ent.fact.key, dict(ent.fact.data))
        hosts = set()
        for key, data in sorted(known.items()):
            hosts.add(data.get("mgmt"))
            out += [f"routes:{key}: ssh `{cmd}`" for cmd, _vrf in _commands(data)]
        for dev in sorted(run_inventory(ctx).devices.values(), key=lambda d: d.name):
            if dev.platform == "cisco_iosxe" and dev.host and dev.host not in hosts:
                out.append(f"routes:{dev.name}: ssh `{ROUTE}` (and `{ROUTE} vrf <name>` for each VRF it lists)")
        out.append("routes: PAN-OS connected prefixes come from this run's address facts; nothing is sent to them")
        out.append(f"{JOIN}: no request; joins the connected prefixes into networks (an AWS appliance's, a VPC CIDR's "
                   "and a declared network's are left out; HSRP Active or VRRP Master picks the gateway of a shared subnet)")
        return out

    # ---- run -----------------------------------------------------------------------------------------------------
    def run(self, ctx: RunContext) -> list[SubjectResult]:
        known = _cisco_devices(ctx)
        reads = self._read_all(ctx, known)
        results = [SubjectResult(r.subject, r.error is None, error=r.error) for r in reads]
        problems = [f"{r.subject}: {r.error}" for r in reads if r.error] + self._missing_inputs(ctx, known)
        if problems:
            results.append(SubjectResult(JOIN, False, covers=("network",), error=clean_text("; ".join(problems), 300)))
            return results
        connected: dict[str, list[Conn]] = {r.key: r.connected for r in reads}
        connected.update(self._panos_connected(ctx))
        results.append(SubjectResult(JOIN, True, tuple(self._join(ctx, connected)), covers=("network",)))
        return results

    # ---- Cisco route tables --------------------------------------------------------------------------------------
    def _read_all(self, ctx: RunContext, known: dict[str, dict[str, Any]]) -> list[_Routes]:
        if not known:
            return []
        workers = max(1, min(ctx.policy.limits.device_sessions, len(known)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            # audit mode "discover" is a context variable: it must cross into the pool threads
            futures = [pool.submit(contextvars.copy_context().run, self._read_one, ctx, key, data)
                       for key, data in sorted(known.items())]
            return [f.result() for f in futures]

    @staticmethod
    def _read_one(ctx: RunContext, key: str, data: dict[str, Any]) -> _Routes:
        res = _Routes(key, f"routes:{key}")
        client = None
        try:
            ctx.deadline.check()
            dev = _inventory_device(ctx, key, data)
            if dev is None or not dev.host:
                raise DeviceError("no device with a management address for it in the run's inventory")
            client = CiscoClient(dev)  # holds the per-device ssh slot (norn.limits) from its first command to close()
            client.deadline = ctx.deadline
            for cmd, vrf in _commands(data):
                ctx.deadline.check()
                res.connected += parse_connected(client.show(cmd), cmd, vrf)
        except Exception as exc:  # noqa: BLE001 - every failure is an unanswered subject, never "no routes"
            res.error = clean_text(f"{type(exc).__name__}: {exc}", 300)
            res.connected = []
        finally:
            if client is not None:
                client.close()
        return res

    # ---- PAN-OS connected prefixes (address facts) -----------------------------------------------------------------
    @staticmethod
    def _panos_connected(ctx: RunContext) -> dict[str, list[Conn]]:
        out: dict[str, list[Conn]] = {}
        for f in ctx.found.get("address", []):
            d = f.data
            dev = str(d.get("device") or "")
            if not dev.startswith("panos:") or d.get("prefix_len") is None or _is_loopback(str(d.get("interface") or "")):
                continue
            try:
                net = ipaddress.ip_interface(f"{d['ip']}/{int(d['prefix_len'])}").network
            except (ValueError, KeyError, TypeError):
                continue
            vrf = str(d["vrf"]) if d.get("vrf") and d["vrf"] != "default" else None  # PAN-OS "default": the unnamed domain
            out.setdefault(dev, []).append((net, vrf))
        return out

    # ---- every device that should have reported did -----------------------------------------------------------------
    @staticmethod
    def _missing_inputs(ctx: RunContext, cisco: dict[str, dict[str, Any]]) -> list[str]:
        """Devices the previous estate or the declared inventory knows that gave nothing this run: their source failed (or
        did not run), so what they would have said is unknown and the join must not be answered from the rest."""
        found = {f.key: dict(f.data) for f in ctx.found.get("device", [])}
        addr_devs = {str(f.data.get("device")) for f in ctx.found.get("address", [])}

        def panos_ok(serial: str, peer: Any) -> bool:
            """The firewall, or its HA peer (the pair is asked once, through whichever member is active), reported."""
            serials = {serial, str(peer) if peer else ""}
            serials |= {str(d.get("serial")) for d in found.values() if d.get("ha_peer") == serial}
            serials |= {str(found.get(f"panos:{s}", {}).get("ha_peer") or "") for s in list(serials)}
            return any(f"panos:{s}" in addr_devs or found.get(f"panos:{s}", {}).get("routing_engine") for s in serials if s)

        def cisco_ok(serial: Any, host: Any) -> bool:
            return any((serial and d.get("serial") == serial) or (host and d.get("mgmt") == host) for d in cisco.values())

        missing: list[str] = []
        if ctx.previous is not None:
            for ent in usable(ctx.previous, "device", ctx.policy, ctx.now):
                d = ent.fact.data
                if d.get("platform") == "cisco_iosxe" and not cisco_ok(d.get("serial"), d.get("mgmt")):
                    missing.append(f"{ent.fact.key}: no answer from it this run")
                elif d.get("platform") == "panos" and not panos_ok(str(d.get("serial") or ""), d.get("ha_peer")):
                    missing.append(f"{ent.fact.key}: no addresses from it this run")
        for dev in ctx.inv.devices.values():
            if dev.platform == "cisco_iosxe" and dev.host and not cisco_ok(dev.serial, dev.host):
                missing.append(f"{dev.name}: no answer from it this run")
            elif dev.platform == "panos" and dev.serial and not panos_ok(dev.serial, None):
                missing.append(f"{dev.name}: no addresses from it this run")
        return sorted(set(missing))

    # ---- the join ---------------------------------------------------------------------------------------------------
    def _join(self, ctx: RunContext, connected: dict[str, list[Conn]]) -> list[Observed]:
        appliances = {f.key for f in ctx.found.get("appliance", [])}
        vpcs: list[Net] = []
        for f in ctx.found.get("vpc", []):
            vpcs += [n for n in map(_net, f.data.get("cidrs") or ()) if n is not None]
        if ctx.previous is not None:
            appliances |= {e.fact.key for e in usable(ctx.previous, "appliance", ctx.policy, ctx.now)}
            for e in usable(ctx.previous, "vpc", ctx.policy, ctx.now):
                vpcs += [n for n in map(_net, e.fact.data.get("cidrs") or ()) if n is not None]
        declared = [n for n in (_net(x.prefix) for x in ctx.inv.networks) if n is not None]

        on: dict[tuple[Net, str | None], set[str]] = {}
        for dev, pairs in connected.items():
            for net, vrf in pairs:
                if net.prefixlen == net.max_prefixlen or _inside(net, list(LINK_LOCAL)):  # host route, link-local
                    continue
                on.setdefault((net, vrf), set()).add(dev)

        out: list[Observed] = []
        for (net, vrf), devs in sorted(on.items(), key=lambda kv: (kv[0][0].version, kv[0][0], kv[0][1] or "")):
            if devs & appliances or _inside(net, vpcs) or _inside(net, declared):
                continue
            gateway, via, claimants = None, "connected", []
            if len(devs) == 1:
                gateway = next(iter(devs))
            else:
                claimants = sorted(d for d in devs if self._is_active(ctx, d, net, vrf))
                if len(claimants) == 1:
                    gateway, via = claimants[0], "fhrp"
            data = {"prefix": str(net), "vrf": vrf, "connected_on": sorted(devs), "gateway": gateway,
                    "transit": net.prefixlen >= (127 if net.version == 6 else 30), "via": via}
            out.append(Observed(Fact("network", f"{net}|{vrf or ''}", data), digest({**data, "active": claimants})))
        return out

    @staticmethod
    def _is_active(ctx: RunContext, dev: str, net: Net, vrf: str | None) -> bool:
        """This device's address on the subnet has an HSRP Active or VRRP Master entry."""
        for f in ctx.found.get("address", []):
            d = f.data
            if d.get("device") != dev or (None if d.get("vrf") in (None, "", "default") else d.get("vrf")) != vrf:
                continue
            try:
                ip = ipaddress.ip_address(str(d.get("ip")))
            except ValueError:
                continue
            if ip.version != net.version or ip not in net:
                continue
            for e in d.get("fhrp") or ():
                if str(e.get("state") or "").lower() == ACTIVE_STATE.get(str(e.get("protocol") or "").lower()):
                    return True
        return False


SOURCE = NetworksSource()
