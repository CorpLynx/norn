"""Join the sources: resolve next hops to graph nodes, and draw the edges between them.

A next hop resolves, in order, to:

1. another VRF / virtual router on the same device, for a leaked route or a next-vr;
2. the table that owns that IP on some interface (any device, any source);
3. an anchor a parser registered for that IP (an AWS VPC router, the AWS side of a VPN tunnel);
4. otherwise a "neighbor" node: a next hop outside what was collected.

Gateways with ``match_ips`` (AWS VPNs, ENIs) gain the tables of devices whose interfaces hold one of
those addresses, so a trace can cross from a transit gateway into the firewall at the far end.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from .model import Edge, Gateway, Snapshot, address, interface

DEVICE_TABLE_KINDS = ("vrf", "virtual-router", "logical-router")
LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")


def ip_owners(snap: Snapshot) -> dict[str, list[tuple[str, str, str]]]:
    """ip -> [(table id, interface name, device id)]."""
    owners: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for i in snap.interfaces:
        for a in i.addresses:
            iface = interface(a)
            if iface is not None:
                owners[str(iface.ip)].append((i.table, i.name, i.device))
    return owners


def resolve(snap: Snapshot) -> Snapshot:
    """Fill in `NextHop.to` for every route, add "neighbor" gateways for next hops outside the captures, and build the
    graph edges. Changes `snap` in place and returns it. Connected and local routes are skipped: they have no next
    hop to join. Runs once, after all captures are merged, because a next hop in one file can be an interface in another."""
    tables = {t.id: t for t in snap.tables}
    gateways: dict[str, Gateway] = {g.id: g for g in snap.gateways}
    owners = ip_owners(snap)
    anchors = {a.ip: a.to for a in snap.anchors}
    by_name = {(t.device, t.name.lower()): t.id for t in snap.tables}
    device_of = {t.id: t.device for t in snap.tables}

    # Far ends of VPNs and appliance ENIs.
    for g in snap.gateways:
        for ip in g.match_ips:
            for table_id, if_name, device in owners.get(ip, []):
                if table_id not in g.next:
                    g.next.append(table_id)
                    g.meta.setdefault("joined", []).append(f"{device.split(':', 1)[-1]} {if_name} ({ip})")

    # A device joined to exactly one AWS VPN (by its public address) sends its link-local tunnel next hops
    # into that VPN. Needed when the capture has no tunnel inside CIDRs: Norn's AWS keep-list drops them.
    vpn_of: dict[str, set[str]] = defaultdict(set)
    for g in snap.gateways:
        if g.kind in ("vpn", "vgw"):
            for n in g.next:
                if n in tables and tables[n].kind in DEVICE_TABLE_KINDS:
                    vpn_of[device_of[n]].add(g.id)

    # Only when a device is joined to exactly one VPN is the match unambiguous. A 169.254.x.x next hop, or a tunnel
    # interface with no next hop, is then the tunnel into that VPN. With two VPNs it is left unresolved.
    def tunnel_vpn(t_device: str, ip_text: str, if_name: str) -> str:
        vpns = vpn_of.get(t_device, set())
        if len(vpns) != 1:
            return ""
        ip = address(ip_text) if ip_text else None
        if ip is not None and ip in LINK_LOCAL_V4:
            return next(iter(vpns))
        if ip is None and if_name.lower().startswith("tunnel"):
            return next(iter(vpns))
        return ""

    for t in snap.tables:
        for r in t.routes:
            if r.protocol in ("connected", "local"):
                continue
            for h in r.next_hops:
                if h.to or h.discard:
                    continue
                if h.vrf:
                    other = by_name.get((t.device, h.vrf.lower()))
                    if other and other != t.id:
                        h.to = other
                        continue
                if not h.ip:
                    vpn = tunnel_vpn(t.device, "", h.interface)
                    if vpn:
                        h.to = vpn
                        r.note = (
                            r.note + "; " if r.note else ""
                        ) + "tunnel matched to the only AWS VPN joined to this device"
                    continue
                ip = address(h.ip)
                if ip is None:
                    continue
                key = str(ip)
                found = owners.get(key, [])
                if any(o[0] == t.id for o in found):
                    continue  # its own address: nothing to resolve
                if found:
                    # An address on several interfaces is ambiguous: take one deterministically and warn.
                    # Prefer another device: two VRFs of one box sharing an address is the odd case.
                    found = sorted(found, key=lambda o: o[2] == t.device)
                    h.to = found[0][0]
                    if len({o[0] for o in found}) > 1:
                        snap.warnings.append(
                            f"{t.id}: next hop {key} is configured on {len(found)} interfaces; using {found[0][0]}"
                        )
                    continue
                if key in anchors:
                    h.to = anchors[key]
                    continue
                vpn = tunnel_vpn(t.device, key, h.interface)
                if vpn:
                    h.to = vpn
                    r.note = (
                        r.note + "; " if r.note else ""
                    ) + "tunnel matched to the only AWS VPN joined to this device"
                    continue
                # fe80:: next hops repeat on every link, so a neighbor is per device, not shared across the network.
                link_local = isinstance(ip, ipaddress.IPv6Address) and ip.is_link_local
                gid = f"nbr:{key}%{t.device}" if link_local else f"nbr:{key}"
                if gid not in gateways:
                    label = f"{key} ({h.interface})" if link_local and h.interface else key
                    gateways[gid] = Gateway(
                        id=gid,
                        name=label,
                        kind="neighbor",
                        parent=t.device if link_local else "",
                        meta={"note": "next hop outside the collected network"},
                    )
                    snap.gateways.append(gateways[gid])
                h.to = gid

    snap.edges = _edges(snap, tables, gateways, device_of)
    return snap


# Three kinds of edge: `route` (a table's routes point at a node, prefixes merged into one edge), `pass` (a gateway
# continues into a table) and `link` (two devices have interfaces in one subnet, so the graph shows them side by side).
def _edges(snap: Snapshot, tables: dict, gateways: dict, device_of: dict) -> list[Edge]:  # type: ignore[type-arg]
    nodes = set(tables) | set(gateways) | {d.id for d in snap.devices}
    agg: dict[tuple[str, str], list[str]] = defaultdict(list)
    for t in snap.tables:
        for r in t.routes:
            for h in r.next_hops:
                if h.to and h.to in nodes and h.to != t.id:
                    if r.prefix not in agg[(t.id, h.to)]:
                        agg[(t.id, h.to)].append(r.prefix)
    edges: list[Edge] = []
    for (src, dst), prefixes in agg.items():
        edges.append(
            Edge(
                id=f"route:{src}>{dst}",
                source=src,
                target=dst,
                kind="route",
                prefixes=prefixes[:50],
                count=len(prefixes),
                label=_label(prefixes),
            )
        )
    for g in snap.gateways:
        for n in g.next:
            if n in tables:
                edges.append(Edge(id=f"pass:{g.id}>{n}", source=g.id, target=n, kind="pass"))
    # Links: two devices with interfaces in the same subnet.
    subnets: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for i in snap.interfaces:
        for a in i.addresses:
            iface = interface(a)
            if iface is None or iface.network.prefixlen >= iface.max_prefixlen:
                continue
            if iface.ip.is_loopback or (isinstance(iface.ip, ipaddress.IPv6Address) and iface.ip.is_link_local):
                continue
            subnets[str(iface.network)].add((i.table, i.device))
    seen: set[tuple[str, str]] = set()
    for net, members in subnets.items():
        ms = sorted(members)
        for a in range(len(ms)):
            for b in range(a + 1, len(ms)):
                if ms[a][1] == ms[b][1]:
                    continue
                key = (ms[a][0], ms[b][0])
                if key in seen:
                    continue
                seen.add(key)
                edges.append(
                    Edge(
                        id=f"link:{key[0]}={key[1]}",
                        source=key[0],
                        target=key[1],
                        kind="link",
                        prefixes=[net],
                        count=1,
                        label=net,
                    )
                )
    return edges


def _label(prefixes: list[str]) -> str:
    if len(prefixes) == 1:
        return prefixes[0]
    if "0.0.0.0/0" in prefixes or "::/0" in prefixes:
        return f"default + {len(prefixes) - 1}"
    return f"{len(prefixes)} prefixes"
