"""The normalized snapshot every parser produces and the page reads.

One vocabulary for all three platforms:

* a **Group** is an outer box on the graph (an AWS account and region);
* a **Device** is a box that owns routing tables (a VPC, a transit gateway, a router, a firewall);
* a **Table** is one routing domain with its routes (a VPC route table, a TGW route table,
  a VRF, a PAN-OS virtual or logical router);
* a **Gateway** is something routes point at that is not itself a table (an internet gateway,
  a VPN connection, an off-inventory neighbor). Some gateways pass traffic on to other tables
  (``next``), which is what lets a trace cross from AWS to a firewall and back;
* an **Anchor** says "a next hop of this IP address lands on that node", for addresses that
  belong to no collected interface, such as the VPC router at .1 of every subnet.

Parsers fill in what they can resolve on their own (AWS knows its own attachments); the
topology step resolves the rest across sources by IP address.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from typing import Any

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPInterface = ipaddress.IPv4Interface | ipaddress.IPv6Interface
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass
class NextHop:
    """Where one route sends traffic. A platform fills in what it shows; `to` is set later by topology.resolve()."""

    ip: str = ""  # next-hop address, as shown by the platform
    interface: str = ""  # egress interface
    target: str = ""  # platform object id (igw-..., tgw-attach-..., eni-...)
    vrf: str = ""  # route leaked into / pointing at another VRF or virtual router on the same device
    discard: bool = False  # Null0, blackhole, discard
    to: str = ""  # resolved node id on the graph (a table or a gateway)


@dataclass
class Route:
    """One route of one table. Several next hops on one Route are equal-cost (ECMP) paths; a table can also hold
    several Routes with the same prefix (different protocols), which lookup.best_routes() ranks."""

    prefix: str  # normalized CIDR, e.g. 10.0.0.0/16 or 2001:db8::/32
    protocol: str  # normalized: connected, local, static, bgp, ospf, eigrp, isis, rip, propagated, ...
    next_hops: list[NextHop] = field(default_factory=list)
    code: str = ""  # the platform's own code or flags ("O IA", "A S", "propagated")
    distance: int | None = None
    metric: int | None = None
    active: bool = True  # in the forwarding table (inactive routes are listed but never match a lookup)
    state: str = ""  # AWS: active / blackhole
    age: str = ""
    origin: str = ""  # AWS: CreateRoute / EnableVgwRoutePropagation / static / propagated
    prefix_list: str = ""  # AWS: the managed prefix list this route was expanded from
    note: str = ""


@dataclass
class Interface:
    device: str  # device id
    table: str  # table id the interface routes in
    name: str
    addresses: list[str] = field(default_factory=list)  # interface form: 10.0.0.1/30
    description: str = ""
    state: str = ""
    zone: str = ""


@dataclass
class Table:
    """One routing domain. `id` is stable across captures ("aws:rtb:rtb-0abc", "dev:fw-dc1:vr:default"), which is what
    diff.py and the page's deep links key on."""

    id: str
    device: str
    name: str
    kind: str  # vpc-route-table, tgw-route-table, vrf, virtual-router, logical-router
    routes: list[Route] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Device:
    id: str
    name: str
    platform: str  # aws, panos, iosxe
    kind: str  # vpc, tgw, router, firewall
    group: str = ""
    meta: dict[str, Any] = field(default_factory=dict)
    source: str = ""


@dataclass
class Gateway:
    id: str
    name: str
    kind: str  # igw, eigw, nat, vgw, vpn, pcx, eni, vpce, tgw-peering, dxgw, neighbor, ...
    parent: str = ""  # device or group id it is drawn inside
    next: list[str] = field(default_factory=list)  # tables traffic continues into
    pass_through: bool = False  # continue into a table of a *different* device than the one we came from
    match_ips: list[str] = field(default_factory=list)  # a device interface with one of these IPs joins `next`
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Host:
    """Something that owns addresses inside a network: an instance, load balancer, NAT gateway, endpoint...

    Not part of routing. A lookup or a walk that ends at one of its addresses says what it is. Its security
    groups are named only: `norn trace run` evaluates them, a route walk never does.
    """

    id: str
    name: str
    kind: str  # instance, nlb, alb, gwlb, gwlb-endpoint, vpce, nat, lambda, rds, tgw-attachment, resolver, eni
    ips: list[str] = field(default_factory=list)
    device: str = ""  # the VPC
    table: str = ""  # the route table of its subnet: where its traffic starts
    subnets: list[str] = field(default_factory=list)  # "subnet-id cidr name"
    security_groups: list[str] = field(default_factory=list)  # names: "prod-web (sg-0abc...)", never rules
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Group:
    id: str
    name: str
    kind: str  # aws-region, site
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Anchor:
    ip: str
    to: str
    note: str = ""


@dataclass
class Edge:
    id: str
    source: str
    target: str
    kind: str  # route, pass, link
    prefixes: list[str] = field(default_factory=list)
    count: int = 0
    label: str = ""


@dataclass
class Snapshot:
    """Everything the page and the CLI read: the parsed captures after topology.resolve(). Round-trips through
    to_dict()/from_dict(); the page embeds to_dict() as JSON and routing.js works on that same shape."""

    title: str = "Routes"
    generated: str = ""
    groups: list[Group] = field(default_factory=list)
    devices: list[Device] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    interfaces: list[Interface] = field(default_factory=list)
    gateways: list[Gateway] = field(default_factory=list)
    anchors: list[Anchor] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    hosts: list[Host] = field(default_factory=list)
    sources: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def merge(self, other: Snapshot) -> None:
        """Add another parser's results; later sources never replace earlier objects with the same id."""
        for name in ("groups", "devices", "tables", "gateways", "hosts"):
            mine = getattr(self, name)
            seen = {item.id for item in mine}
            for item in getattr(other, name):
                if item.id in seen:
                    if name == "tables":
                        self.warnings.append(f"duplicate table {item.id} ignored (already loaded from another file)")
                    continue
                mine.append(item)
                seen.add(item.id)
        self.interfaces.extend(other.interfaces)
        self.anchors.extend(other.anchors)
        self.sources.extend(other.sources)
        self.warnings.extend(other.warnings)

    def to_dict(self) -> dict[str, Any]:
        """Plain JSON-able dict with default and empty values dropped (see _prune)."""
        return _prune(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        snap = cls(title=data.get("title", "Routes"), generated=data.get("generated", ""))
        snap.groups = [Group(**g) for g in data.get("groups", [])]
        snap.devices = [Device(**d) for d in data.get("devices", [])]
        snap.tables = []
        for t in data.get("tables", []):
            routes = []
            for r in t.get("routes", []):
                hops = [NextHop(**h) for h in r.get("next_hops", [])]
                routes.append(Route(**{**r, "next_hops": hops}))
            snap.tables.append(Table(**{**t, "routes": routes}))
        snap.interfaces = [Interface(**i) for i in data.get("interfaces", [])]
        snap.gateways = [Gateway(**g) for g in data.get("gateways", [])]
        snap.anchors = [Anchor(**a) for a in data.get("anchors", [])]
        snap.edges = [Edge(**e) for e in data.get("edges", [])]
        snap.hosts = [Host(**x) for x in data.get("hosts", [])]
        snap.sources = list(data.get("sources", []))
        snap.warnings = list(data.get("warnings", []))
        return snap


# Defaults are dropped from the JSON: a large table is mostly empty strings and default flags.
_DEFAULTS: dict[str, Any] = {"active": True, "discard": False, "pass_through": False}


def _prune(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if v in ("", None, [], {}) or (k in _DEFAULTS and v == _DEFAULTS[k]):
                continue
            out[k] = _prune(v)
        return out
    if isinstance(value, list):
        return [_prune(v) for v in value]
    return value


# ---- addresses -------------------------------------------------------------------------------


def network(text: str) -> IPNetwork | None:
    """A CIDR prefix, host bits tolerated (10.1.1.1/24 -> 10.1.1.0/24). None when unparsable."""
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


def address(text: str) -> IPAddress | None:
    """An IP address, or None. An IPv6 zone (fe80::1%Gi1) is cut off."""
    try:
        return ipaddress.ip_address(text.strip().split("%")[0])
    except ValueError:
        return None


def interface(text: str) -> IPInterface | None:
    """An address with its prefix length (10.0.0.1/30), or None."""
    try:
        return ipaddress.ip_interface(text.strip())
    except ValueError:
        return None


def normalize_prefix(text: str) -> str:
    net = network(text)
    return str(net) if net else text.strip()


def slug(text: str) -> str:
    """Make a readable id fragment (spaces and slashes are fine in cytoscape ids, but not in URLs)."""
    out = []
    for ch in text.strip():
        out.append(ch if ch.isalnum() or ch in "-_.@" else "_")
    return "".join(out) or "_"
