"""Observations -> candidate links (docs/discovery-spec.md section 9). Pure: no I/O, no clock.

A link is `learned` only when two observations from different sources agree on both ends. Anything weaker is
`inferred`. One end that matches two different far ends makes every such link inferred, with `conflicts`.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from norn.discovery.links import end_key, make_id, node_of
from norn.discovery.model import (AwsDxAttachment, AwsDxVif, AwsVpn, Candidate, InterfaceAddr, Observation, PrismaTunnel,
                                      Provenance, RouterDx, TunnelEnd, join_ip, normalise_interface)
from norn.inventory import Inventory, Link, LinkEnd


@dataclass
class JoinResult:
    """Candidate links (not yet merged with the declared ones or the store) and the neighbour addresses seen but not in
    the inventory."""

    links: list[Link] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)


def _oper(*states: str) -> str:
    if "down" in states:
        return "down"
    if states and all(s == "up" for s in states):
        return "up"
    return "unknown"


def _owner(inv: Inventory, ip: str | None, crawled: dict[str, set[str]] | None = None) -> str | None:
    """The one device owning `ip`: the inventory (static address or unambiguous discovery cache entry) first, else the
    one device that reported it on its own interface this crawl. An address the inventory marks ambiguous, or that
    two devices reported, has no owner."""
    if not ip:
        return None
    hit = inv.device_by_address(ip)
    if hit:
        return hit[0].name
    if ip in inv.ambiguous:
        return None
    devs = (crawled or {}).get(ip, set())
    return next(iter(devs)) if len(devs) == 1 else None


class _Builder:
    """Collects links by id. The same link found from both of its ends is one link with the stronger origin."""

    def __init__(self, inv: Inventory) -> None:
        self.inv = inv
        self.links: dict[str, Link] = {}

    def add(self, kind: str, origin: str, a: LinkEnd, b: LinkEnd, oper: str, provs: Iterable[Provenance]) -> None:
        lid = make_id(kind, a, b, self.inv)
        provs = tuple(provs)
        seen = min((p.observed_at for p in provs), default=0.0)
        old = self.links.get(lid)
        if old:  # the same link found again (e.g. from both tunnel ends): keep the stronger origin, merge provenance
            merged = tuple(dict.fromkeys(old.provenance + provs))
            origin = "learned" if "learned" in (old.origin, origin) else origin
            self.links[lid] = replace(old, origin=origin, provenance=merged, oper=_oper(old.oper, oper),
                                      last_confirmed=min(old.last_confirmed, seen))
            return
        self.links[lid] = Link(name=f"{a.label()} <-> {b.label()}", a=a, b=b, origin=origin, kind=kind, oper=oper,
                               id=lid, provenance=provs, first_seen=seen, last_confirmed=seen)


def _device_end(inv: Inventory, t: TunnelEnd) -> LinkEnd:
    dev = inv.devices.get(t.device)
    return LinkEnd(device=t.device, interface=normalise_interface(t.interface, dev.platform if dev else None))


def join(observations: Iterable[Observation], inv: Inventory) -> JoinResult:
    """Pair observations into candidate links. Three joins, tried in this order, each tunnel used once:

    1. a device tunnel's peer IP is an AWS VPN tunnel's outside IP; `learned` only if the tunnel's local IP is also
       the customer gateway's IP (else the device is behind NAT: `inferred`);
    2. a device tunnel's local IP is a Prisma service connection's customer-side IP;
    3. two devices' tunnels see each other (each one's peer is the other's local), or one device's peer is another
       inventory device's address (`inferred`: only one side was asked).

    An address that is not an inventory device becomes a Candidate (recorded, never contacted). Pure: no I/O."""
    obs = list(observations)
    tunnels = [o for o in obs if isinstance(o, TunnelEnd) and o.device in inv.devices]
    vpns = [o for o in obs if isinstance(o, AwsVpn)]
    prisma = [o for o in obs if isinstance(o, PrismaTunnel) and o.kind == "service_connection"]
    crawled: dict[str, set[str]] = defaultdict(set)
    for o in obs:
        if isinstance(o, InterfaceAddr) and o.device in inv.devices and (k := join_ip(o.ip)):
            crawled[k].add(o.device)
    b = _Builder(inv)
    candidates: dict[tuple[str, str], Candidate] = {}
    # `used` keeps a tunnel that already joined AWS or Prisma from also being joined to a device in step 3.
    used: set[int] = set()  # tunnels (by index) that took part in some link

    # 1. device tunnel <-> AWS VPN tunnel: peer = AWS outside IP; local = customer gateway IP (else NAT: inferred)
    by_outside: dict[str, list[AwsVpn]] = defaultdict(list)
    for v in vpns:
        if (k := join_ip(v.outside_ip)):
            by_outside[k].append(v)
    for i, t in enumerate(tunnels):
        peer = join_ip(t.peer_ip)
        for v in by_outside.get(peer or "", []):
            used.add(i)
            if v.tgw_attachment:
                far = LinkEnd(aws_tgw_attachment=v.tgw_attachment, aws_account=v.account, aws_region=v.region)
            elif v.vgw_id and not v.tgw_id:
                far = LinkEnd(aws_vgw=v.vgw_id, aws_account=v.account, aws_region=v.region)
            else:  # TGW VPN without a known attachment id: the engine could not use the far end
                candidates[(t.device, peer or "")] = Candidate(
                    t.device, peer or "", f"AWS VPN {v.vpn_id} tunnel; TGW attachment id not known")
                continue
            local = join_ip(t.local_ip)
            origin = "learned" if local and local == join_ip(v.cgw_ip) else "inferred"
            b.add("aws-vpn", origin, _device_end(inv, t), far, _oper(t.oper, v.oper), (t.prov, v.prov))

    # 2. device tunnel <-> Prisma service connection: SC's customer-side IP = tunnel local IP, owned by that device only
    by_local: dict[str, list[tuple[int, TunnelEnd]]] = defaultdict(list)
    for i, t in enumerate(tunnels):
        if (k := join_ip(t.local_ip)):
            by_local[k].append((i, t))
    for p in prisma:
        peer = join_ip(p.peer_ip)
        if not peer:
            continue
        far = LinkEnd(prisma_service_connection=p.name)
        owner = _owner(inv, peer, crawled)
        matched = by_local.get(peer, [])
        for i, t in matched:
            used.add(i)
            origin = "learned" if t.oper == "up" and owner == t.device else "inferred"
            b.add("prisma", origin, _device_end(inv, t), far, t.oper, (t.prov, p.prov))
        if not matched:
            if owner:  # SCM alone
                b.add("prisma", "inferred", LinkEnd(device=owner), far, "unknown", (p.prov,))
            else:
                candidates[("scm", peer)] = Candidate("scm", peer, f"service connection {p.name} peer, not in inventory")

    # 3. device tunnel <-> device tunnel: each one's peer is the other's local
    by_pair: dict[tuple[str, str], list[tuple[int, TunnelEnd]]] = defaultdict(list)
    for i, t in enumerate(tunnels):
        lo, pe = join_ip(t.local_ip), join_ip(t.peer_ip)
        if lo and pe:
            by_pair[(lo, pe)].append((i, t))
    for i, t in enumerate(tunnels):
        if i in used:
            continue
        lo, pe = join_ip(t.local_ip), join_ip(t.peer_ip)
        if not pe:
            continue
        mates = [(j, m) for j, m in by_pair.get((pe, lo or ""), []) if m.device != t.device] if lo else []
        for j, m in mates:
            used.update((i, j))
            kind = t.kind if t.kind == m.kind and t.kind in ("ipsec", "gre") else "unknown"
            b.add(kind, "learned", _device_end(inv, t), _device_end(inv, m), _oper(t.oper, m.oper), (t.prov, m.prov))
        if mates:
            continue
        owner = _owner(inv, pe, crawled)
        if owner and owner != t.device:
            used.add(i)
            kind = t.kind if t.kind in ("ipsec", "gre") else "unknown"
            b.add(kind, "inferred", _device_end(inv, t), LinkEnd(device=owner), t.oper, (t.prov,))
        elif not owner:
            candidates[(t.device, pe)] = Candidate(t.device, pe, f"tunnel peer of {t.interface}, not in inventory")

    _unmatched_vpns(vpns, tunnels, inv, crawled, candidates)
    _direct_connect(obs, inv, b)

    links = _mark_conflicts(list(b.links.values()), inv)
    return JoinResult(links=sorted(links, key=lambda lk: lk.id),
                      candidates=sorted(candidates.values(), key=lambda c: (c.seen_by, c.address)))


def _unmatched_vpns(vpns: list[AwsVpn], tunnels: list[TunnelEnd], inv: Inventory,
                    crawled: dict[str, set[str]], candidates: dict[tuple[str, str], Candidate]) -> None:
    """An AWS VPN connection none of whose tunnels a device tunnel matched, whose customer gateway address is no known
    device's: AWS has a VPN to an address Norn knows no device at. Recorded as a candidate, never contacted."""
    matched = {join_ip(t.peer_ip) for t in tunnels} - {None}
    groups: dict[tuple[str, str, str], list[AwsVpn]] = defaultdict(list)
    for v in vpns:
        groups[(v.account, v.region, v.vpn_id)].append(v)
    for (account, region, vpn_id), tuns in sorted(groups.items()):
        if any(join_ip(v.outside_ip) in matched for v in tuns):
            continue
        cgw = join_ip(tuns[0].cgw_ip) or next((k for v in tuns if (k := join_ip(v.cgw_ip))), None)
        if not cgw or _owner(inv, cgw, crawled):
            continue
        first = tuns[0]
        where = f"TGW {first.tgw_id}" if first.tgw_id else f"VGW {first.vgw_id}"
        up = sum(1 for v in tuns if v.oper == "up")
        seen_by = f"aws:{account}/{region}"
        candidates.setdefault((seen_by, cgw), Candidate(
            seen_by, cgw, f"customer gateway of AWS VPN {vpn_id} ({where}), {up}/{len(tuns)} tunnels up; "
                          "no known device has this address"))


def _dx_far_end(vif: AwsDxVif, gateways: list[AwsDxAttachment]) -> LinkEnd | None:
    """The far end of a virtual interface: the Transit Gateway attachment of its Direct Connect gateway (exactly one,
    else none: never pick), or the virtual private gateway of a private interface."""
    if vif.dxgw_id:
        found = {g.tgw_attachment: g for g in gateways if g.dxgw_id == vif.dxgw_id}
        if len(found) != 1:
            return None
        g = next(iter(found.values()))
        return LinkEnd(aws_tgw_attachment=g.tgw_attachment, aws_account=g.account, aws_region=g.region)
    if vif.vgw_id:
        return LinkEnd(aws_vgw=vif.vgw_id, aws_account=vif.account, aws_region=vif.region)
    return None


def _direct_connect(obs: list[Observation], inv: Inventory, b: _Builder) -> None:
    """Direct Connect (docs/autodiscovery-spec.md 6.6). A virtual interface's customer address on a router's interface
    AND a BGP neighbour at the virtual interface's Amazon address on that router: `learned`. Only one of the two (or a
    platform whose neighbours were not read): `inferred`, which never forwards a trace. A virtual interface with no
    single far end, or with no router that matches either way, gives no link (a link-local address cannot be a candidate)."""
    vifs = [o for o in obs if isinstance(o, AwsDxVif)]
    gateways = [o for o in obs if isinstance(o, AwsDxAttachment)]
    routers = [o for o in obs if isinstance(o, RouterDx) and o.device in inv.devices]
    for vif in sorted(vifs, key=lambda v: (v.account, v.region, v.vif_id)):
        far = _dx_far_end(vif, gateways)
        if far is None:
            continue
        addr: dict[str, tuple[RouterDx, str]] = {}
        bgp: dict[str, tuple[RouterDx, str]] = {}
        for r in routers:
            hit = next((i for i, ip in r.interfaces if ip == vif.customer_ip), None)
            if hit is not None:
                addr[r.device] = (r, hit)
            state = dict(r.bgp or ()).get(vif.amazon_ip)
            if state is not None:
                bgp[r.device] = (r, state)
        for device in sorted(set(addr) | set(bgp)):
            both = device in addr and device in bgp
            router = (addr.get(device) or bgp[device])[0]
            interface = addr[device][1] if device in addr else None
            dev = inv.devices.get(device)
            near = LinkEnd(device=device, interface=normalise_interface(interface, dev.platform if dev else None)
                           if interface else None)
            oper = _oper(vif.oper, bgp[device][1]) if device in bgp else vif.oper
            b.add("directconnect", "learned" if both else "inferred", near, far, oper, (router.prov, vif.prov))


def _platform(inv: Inventory, end: LinkEnd) -> str | None:
    dev = inv.devices.get(end.device or "")
    return dev.platform if dev else None


def _mark_conflicts(links: list[Link], inv: Inventory) -> list[Link]:
    """An end that leads to two different nodes is ambiguous: every link through it becomes inferred and names the
    others. A device end is keyed by (device, interface); an AWS/Prisma end by its id, so two tunnels from one device
    to the same VPN connection are not a conflict."""
    by_end: dict[tuple[str, ...], list[Link]] = defaultdict(list)
    for lk in links:
        for here in (lk.a, lk.b):
            by_end[end_key(here, _platform(inv, here))].append(lk)
    conflicts: dict[str, set[str]] = defaultdict(set)
    for key, group in by_end.items():
        far_nodes = set()
        for lk in group:
            here_is_a = end_key(lk.a, _platform(inv, lk.a)) == key
            far_nodes.add(node_of(lk.b if here_is_a else lk.a))
        if len(far_nodes) > 1:
            for lk in group:
                conflicts[lk.id].update(o.id for o in group if o.id != lk.id)
    return [replace(lk, origin="inferred", conflicts=tuple(sorted(conflicts[lk.id]))) if conflicts.get(lk.id) else lk
            for lk in links]
