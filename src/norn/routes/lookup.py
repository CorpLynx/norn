"""Longest-prefix match and hop-by-hop traces over a snapshot.

The page does the same in JavaScript (static/routing.js); tests check that both give the same answers.
This is a reading of collected routing tables, not a live query: it knows nothing about policy, NAT,
ACLs, security groups or anything else that can drop a packet the routing tables would forward. So a walk's
outcomes have their own words (OUTCOMES), never a trace's verdicts (PASS, BLOCK, REACHABLE, EXITED...).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .model import Gateway, Host, NextHop, Route, Snapshot, Table, address, network
from .topology import ip_owners

#: What a walk can end in. Not verdicts: a walk never asks a device anything.
OUTCOMES = {
    "local": "ends at a connected or VPC-local route",
    "leaves": "goes out through a gateway to something that was not collected",
    "blackhole": "a blackhole, Null0 or discard route",
    "no-route": "no route matches",
    "loop": "comes back to a table it already passed",
    "unresolved": "the next hop is not in the captures",
    "limit": "stopped after MAX_HOPS tables",
}

MAX_HOPS = 32
MAX_PATHS = 8

# Same prefix length, several active routes: AWS prefers local, then static, then propagated;
# devices only mark the one(s) they installed as active, and the distance breaks what is left.
_RANK = {"local": 0, "connected": 0, "static": 1, "propagated": 2}


def _rank(r: Route) -> tuple[int, int]:
    return (_RANK.get(r.protocol, 1), r.distance if r.distance is not None else 0)


HOST_KINDS = {
    "instance": "EC2 instance",
    "nlb": "network load balancer",
    "alb": "application load balancer",
    "gwlb": "gateway load balancer",
    "elb": "classic load balancer",
    "gwlb-endpoint": "gateway load balancer endpoint",
    "vpce": "interface endpoint",
    "nat": "NAT gateway",
    "lambda": "Lambda function",
    "rds": "RDS database",
    "tgw-attachment": "transit gateway attachment",
    "resolver": "Route 53 Resolver endpoint",
    "eni": "network interface",
}


def hosts_at(snap: Snapshot, ip: str) -> list[Host]:
    """The hosts that own this address (more than one only where networks overlap)."""
    addr = address(ip)
    if addr is None:
        return []
    return [h for h in snap.hosts if any(address(x) == addr for x in h.ips)]


def host_text(h: Host) -> str:
    label = HOST_KINDS.get(h.kind, h.kind)
    return h.name if h.name == label else f"{h.name}, {label}"


def best_routes(table: Table, ip: str) -> list[Route]:
    """The routes the table would use for `ip` (several when equal-cost)."""
    addr = address(ip)
    if addr is None:
        return []
    best_len = -1
    hits: list[Route] = []
    for r in table.routes:
        if not r.active:
            continue
        net = network(r.prefix)
        if net is None or net.version != addr.version or addr not in net:
            continue
        if net.prefixlen > best_len:
            best_len, hits = net.prefixlen, [r]
        elif net.prefixlen == best_len:
            hits.append(r)
    if len(hits) > 1:
        top = min(_rank(r) for r in hits)
        hits = [r for r in hits if _rank(r) == top]
    return hits


def lookup_all(snap: Snapshot, ip: str) -> list[dict[str, Any]]:
    """Every table's answer for `ip`, most specific first."""
    out = []
    for t in snap.tables:
        routes = best_routes(t, ip)
        if routes:
            out.append({"table": t.id, "routes": routes, "prefixlen": network(routes[0].prefix).prefixlen})  # type: ignore[union-attr]
    out.sort(key=lambda x: (-x["prefixlen"], x["table"]))
    return out


def prefix_search(snap: Snapshot, prefix: str, limit: int = 400) -> dict[str, Any]:
    """Routes equal to, inside, or covering `prefix` (as routing.js prefixSearch)."""
    p = network(prefix)
    if p is None:
        raise ValueError(f"not a prefix: {prefix!r}")
    out: dict[str, Any] = {"exact": [], "within": [], "covering": [], "total": 0}
    for t in snap.tables:
        for r in t.routes:
            q = network(r.prefix)
            if q is None or q.version != p.version:
                continue
            if q == p:
                rel = "exact"
            elif q.prefixlen > p.prefixlen and q.subnet_of(p):  # type: ignore[arg-type]
                rel = "within"
            elif q.prefixlen < p.prefixlen and p.subnet_of(q):  # type: ignore[arg-type]
                rel = "covering"
            else:
                continue
            out["total"] += 1
            if len(out[rel]) < limit:
                out[rel].append({"table": t.id, "route": r})
    out["covering"].sort(key=lambda x: -network(x["route"].prefix).prefixlen)  # type: ignore[union-attr]
    out["within"].sort(key=lambda x: network(x["route"].prefix).prefixlen)  # type: ignore[union-attr]
    return out


@dataclass
class Step:
    node: str
    kind: str  # table | gateway
    route: str = ""
    protocol: str = ""
    via: str = ""
    note: str = ""


@dataclass
class Path:
    steps: list[Step] = field(default_factory=list)
    result: str = ""  # one of OUTCOMES
    detail: str = ""


def describe_hop(h: NextHop) -> str:
    parts = []
    if h.ip:
        parts.append(f"via {h.ip}")
    if h.vrf:
        parts.append(f"vrf {h.vrf}")
    if h.target and h.target != "local":
        parts.append(h.target)
    if h.interface:
        parts.append(h.interface)
    if h.discard:
        parts.append("discard")
    return " ".join(parts) or "-"


def trace(snap: Snapshot, ip: str, start: str) -> list[Path]:
    tables = {t.id: t for t in snap.tables}
    gateways: dict[str, Gateway] = {g.id: g for g in snap.gateways}
    devices = {d.id: d for d in snap.devices}
    owners = ip_owners(snap)
    hosts = hosts_at(snap, ip)
    if start not in tables:
        raise KeyError(f"no table {start!r}")
    addr = address(ip)
    if addr is None:
        raise ValueError(f"not an IP address: {ip!r}")
    paths: list[Path] = []

    def owner_text(target: str) -> str:
        found = owners.get(target, [])
        if not found:
            return ""
        table_id, if_name, dev = found[0]
        return f"{devices[dev].name if dev in devices else dev} {if_name}"

    def walk(table_id: str, steps: list[Step], visited: set[str]) -> None:
        if len(paths) >= MAX_PATHS:
            return
        t = tables[table_id]
        if table_id in visited:
            paths.append(
                Path(steps + [Step(table_id, "table", note="loop")], "loop", f"back at {t.name}: a routing loop")
            )
            return
        if len(steps) >= MAX_HOPS:
            paths.append(Path(steps, "limit", f"stopped after {MAX_HOPS} hops"))
            return
        visited = visited | {table_id}
        routes = best_routes(t, ip)
        if not routes:
            paths.append(
                Path(steps + [Step(table_id, "table", note="no route")], "no-route", f"{t.name} has no route to {ip}")
            )
            return
        for r in routes:
            for h in r.next_hops or [NextHop()]:
                step = Step(table_id, "table", route=r.prefix, protocol=r.protocol, via=describe_hop(h))
                here = steps + [step]
                if h.discard:
                    paths.append(
                        Path(
                            here,
                            "blackhole",
                            f"{r.prefix} is a {'blackhole' if r.state == 'blackhole' else 'discard'} route in {t.name}",
                        )
                    )
                elif r.protocol in ("connected", "local") or h.target == "local":
                    who = owner_text(str(addr))
                    who = f"on {who}" if who else ""
                    host = next((x for x in hosts if x.device == t.device), None)
                    if not who and host:
                        who = host_text(host)
                    where = (
                        f"on {h.interface}"
                        if h.interface
                        else f"in {devices[t.device].name if t.device in devices else t.device}"
                    )
                    paths.append(
                        Path(
                            here,
                            "local",
                            f"{ip} is {who or 'directly connected'} ({r.prefix} {where})",
                        )
                    )
                elif not h.to:
                    paths.append(Path(here, "unresolved", f"next hop {describe_hop(h)} is not in the collected data"))
                elif h.to in tables:
                    walk(h.to, here, visited)
                elif h.to in gateways:
                    g = gateways[h.to]
                    gstep = Step(g.id, "gateway", note=g.kind)
                    nxt = list(g.next)
                    if g.pass_through:
                        nxt = [n for n in nxt if n in tables and tables[n].device != t.device]
                    nxt = [n for n in nxt if n in tables]
                    if not nxt:
                        result = "leaves" if g.kind != "tgw-attachment" else "unresolved"
                        paths.append(Path(here + [gstep], result, _exit_text(g)))
                    for n in nxt:
                        walk(n, here + [gstep], visited)
                else:
                    paths.append(Path(here, "unresolved", f"{h.to} has no routing table in the collected data"))
                if len(paths) >= MAX_PATHS:
                    return

    walk(start, [], set())
    return paths


def _exit_text(g: Gateway) -> str:
    return {
        "igw": f"leaves AWS through internet gateway {g.name}",
        "eigw": f"leaves AWS through egress-only internet gateway {g.name}",
        "neighbor": f"leaves the collected network via next hop {g.name}",
        "vpn": f"enters VPN {g.name}; the device at the far end was not collected",
        "vgw": f"enters virtual private gateway {g.name}; the far end was not collected",
        "nat": f"NAT gateway {g.name}; its subnet's route table was not collected",
        "vpce": f"sent to VPC endpoint {g.name}",
        "gwlb-endpoint": f"sent to gateway load balancer endpoint {g.name}; its subnet's route table was not collected",
        "eni": f"sent to network interface {g.name}",
        "dxgw": f"leaves through Direct Connect gateway {g.name}",
        "pcx": f"crosses peering {g.name} into a VPC that was not collected",
        "tgw-attachment": f"enters transit gateway via {g.name}",
    }.get(g.kind, f"reaches {g.kind} {g.name}")
