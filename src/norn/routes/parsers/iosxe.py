"""Cisco IOS-XE: parse CLI captures.

A capture is plain text holding the output of one or more of:

    show ip route            show ip route vrf *         show ip route vrf NAME
    show ipv6 route          show ipv6 route vrf NAME
    show ip interface        show ipv6 interface
    show running-config | include ^hostname

Outputs are told apart by the command line before each one: either the device prompt as a
terminal log shows it (``core1#show ip route``) or the marker the collector writes
(``!! command: show ip route``). A file with no command lines is recognised by its content.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..model import Device, Interface, NextHop, Route, Snapshot, Table, address, interface, network, slug

PROMPT = re.compile(r"^(?P<host>[A-Za-z0-9][\w.\-]*)(?:\([\w\-]+\))?[#>]\s*(?P<cmd>\S.*)?$")
MARKER = re.compile(r"^!!\s*command:\s*(?P<cmd>.+?)\s*$")
DEVICE_MARKER = re.compile(r"^!!\s*device:\s*(?P<name>\S+)\s*$")
COLLECTED_MARKER = re.compile(r"^!!\s*collected:\s*(?P<time>\S+)\s*$", re.M)
HOSTNAME_LINE = re.compile(r"^hostname\s+(\S+)\s*$")

V4 = r"\d{1,3}(?:\.\d{1,3}){3}"
V4_ROUTE = re.compile(rf"^(?P<code>\S.*?)\s+(?P<net>{V4})(?P<len>/\d{{1,2}})?(?P<rest>(?:\s.*)?)$")
V4_CODE = re.compile(r"^[A-Za-z*+%&]{1,3}(?:[ *]{1,3}[A-Za-z0-9*+%&]{1,3})?$")
V4_SUBNETTED = re.compile(rf"^\s+(?P<net>{V4})/(?P<len>\d+) is (?P<var>variably )?subnetted")
V4_CLASSFUL_SUBNETTED = re.compile(rf"^\s+(?P<net>{V4}) is subnetted")
DISTANCE_VIA = re.compile(r"^\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<via>.*)$")
TABLE_HEADER = re.compile(r"^Routing Table:\s*(?P<vrf>\S+)")
V6_TABLE_HEADER = re.compile(r"^IPv6 Routing Table\s*-\s*(?P<vrf>\S+)\s*-")
V6_ROUTE = re.compile(r"^(?P<code>[A-Za-z]{1,3}\*?)\s+(?P<net>[0-9A-Fa-f:]+(?:\.[\d.]+)?/\d{1,3})\s*(?P<rest>.*)$")
V6_VIA = re.compile(r"^\s+via\s+(?P<via>.+?)\s*$")
AGE = re.compile(r"^(?:\d+:\d+:\d+|\d+[wdhms][\dwdhms]*|never)$")

IF_HEADER = re.compile(r"^(?P<name>[A-Za-z][\w\-./:]*) is (?P<admin>administratively down|up|down|deleted)")
IF_PRIMARY = re.compile(r"^\s+Internet address is (?P<addr>\S+)")
IF_SECONDARY = re.compile(r"^\s+Secondary address (?P<addr>\S+)")
IF_VRF = re.compile(r'^\s+VPN Routing/Forwarding "(?P<vrf>[^"]+)"')
IF_DESC = re.compile(r"^\s+Description:\s*(?P<desc>.*)$")
V6_IF_GLOBAL = re.compile(r"^\s+(?P<addr>[0-9A-Fa-f:]+), subnet is (?P<net>[0-9A-Fa-f:]+/\d+)")

V4_PROTOCOL = {
    "L": "local",
    "C": "connected",
    "S": "static",
    "U": "static",
    "P": "static",
    "R": "rip",
    "M": "mobile",
    "B": "bgp",
    "D": "eigrp",
    "O": "ospf",
    "i": "isis",
    "o": "odr",
    "H": "nhrp",
    "G": "nhrp",
    "l": "lisp",
    "m": "omp",
    "a": "application",
    "n": "nat",
}
V6_PROTOCOL = {
    "C": "connected",
    "L": "local",
    "S": "static",
    "U": "static",
    "B": "bgp",
    "R": "rip",
    "H": "nhrp",
    "I": "isis",
    "D": "eigrp",
    "E": "eigrp",
    "N": "nd",
    "O": "ospf",
    "l": "lisp",
    "a": "application",
    "m": "omp",
}
DISCARD_INTERFACES = ("null0", "null 0")


@dataclass
class _Section:
    command: str
    lines: list[str] = field(default_factory=list)


def looks_like(text: str) -> bool:
    head = text[:20000]
    return (
        "Codes: L - local, C - connected" in head
        or "IPv6 Routing Table" in head
        or "Internet address is" in head
        or bool(re.search(r"^\S+[#>]\s*sh(ow)?\s+ip", head, re.M))
        or "!! command:" in head
    )


def parse(text: str, source: str = "", name_hint: str = "") -> Snapshot:
    """One router capture -> a Snapshot with one device and one table per VRF. Host name: a `!! device:` marker, else
    the prompt, else `hostname`/uptime text, else `name_hint` (the file name)."""
    sections, host = _split(text)
    host = host or _hostname(text) or name_hint or "router"
    dev_id = f"dev:{slug(host)}"
    snap = Snapshot()
    snap.devices.append(Device(id=dev_id, name=host, platform="iosxe", kind="router", source=source))
    snap.sources.append({"file": source, "platform": "iosxe", "device": host})

    tables: dict[str, Table] = {}

    def table(vrf: str) -> Table:
        vrf = vrf or "default"
        if vrf not in tables:
            tables[vrf] = Table(id=f"{dev_id}:vrf:{slug(vrf)}", device=dev_id, name=vrf, kind="vrf")
        return tables[vrf]

    interfaces: list[tuple[str, str, list[str], str, str]] = []
    v6_addrs: dict[str, list[str]] = {}
    for sec in sections:
        kind = _classify(sec)
        vrf = _vrf_of(sec.command)
        if kind == "v4-routes":
            _parse_v4(sec.lines, vrf, table, snap)
        elif kind == "v6-routes":
            _parse_v6(sec.lines, vrf, table, snap)
        elif kind == "v4-interfaces":
            interfaces.extend(_parse_v4_interfaces(sec.lines))
        elif kind == "v6-interfaces":
            for name, addrs in _parse_v6_interfaces(sec.lines):
                v6_addrs.setdefault(name, []).extend(addrs)
        elif kind == "brief":
            snap.warnings.append(
                f"{source}: 'show ip interface brief' has no masks or VRFs; capture 'show ip interface' instead"
            )

    seen_if: set[str] = set()
    for name, vrf, addrs, state, desc in interfaces:
        seen_if.add(name)
        t = table(vrf)
        snap.interfaces.append(
            Interface(
                device=dev_id,
                table=t.id,
                name=name,
                addresses=addrs + v6_addrs.get(name, []),
                state=state,
                description=desc,
            )
        )
    for name, addrs in v6_addrs.items():
        if name not in seen_if:
            snap.interfaces.append(Interface(device=dev_id, table=table("default").id, name=name, addresses=addrs))

    if not tables:
        snap.warnings.append(f"{source}: no routing tables found in the IOS-XE capture")
    for t in tables.values():
        t.meta["interfaces"] = sorted(i.name for i in snap.interfaces if i.table == t.id)
    snap.tables.extend(tables.values())
    return snap


# ---- sections ----------------------------------------------------------------------------------


def _split(text: str) -> tuple[list[_Section], str]:
    """Cut a capture into (command, output lines) sections, and find the host name. A section starts at a `!! command:`
    marker or at a prompt followed by show/sh; a bare prompt or any other command line ends it. Text before any command
    line is kept as one section with no command, which _classify recognises by its content."""
    sections: list[_Section] = []
    host = ""
    current: _Section | None = None
    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        m = DEVICE_MARKER.match(line)
        if m:
            host = m.group("name")
            continue
        if COLLECTED_MARKER.match(line):
            continue
        m = MARKER.match(line)
        if m:
            current = _Section(m.group("cmd"))
            sections.append(current)
            continue
        m = PROMPT.match(line)
        if m and m.group("cmd") and re.match(r"(sh(ow)?|do\s+sh(ow)?)\s", m.group("cmd").strip(), re.I):
            host = host or m.group("host")  # an earlier "!! device:" line wins
            current = _Section(m.group("cmd").strip())
            sections.append(current)
            continue
        if m and current is not None and (not m.group("cmd") or ("#" in line and len(line) < 200)):
            current = None  # a bare prompt, or another command, ends the output
            continue
        if current is None:
            if not sections:
                current = _Section("")  # no command lines (yet): recognise by content
                sections.append(current)
            else:
                continue
        current.lines.append(line)
    return sections, host


def _hostname(text: str) -> str:
    for line in text.splitlines():
        m = HOSTNAME_LINE.match(line.strip()) or re.match(r"^(\S+) uptime is ", line)
        if m:
            return m.group(1)
    return ""


def _classify(sec: _Section) -> str:
    cmd = re.sub(r"^do\s+", "", sec.command.strip().lower())
    if cmd:
        if re.match(r"sh(ow)?\s+ipv6\s+route", cmd):
            return "v6-routes"
        if re.match(r"sh(ow)?\s+ip\s+route", cmd):
            return "v4-routes"
        if re.match(r"sh(ow)?\s+ip\s+int\S*\s+br", cmd):
            return "brief"
        if re.match(r"sh(ow)?\s+ipv6\s+int", cmd):
            return "v6-interfaces"
        if re.match(r"sh(ow)?\s+ip\s+int", cmd):
            return "v4-interfaces"
        return "other"
    body = "\n".join(sec.lines[:400])
    if "IPv6 Routing Table" in body:
        return "v6-routes"
    if "Codes:" in body or "Gateway of last resort" in body or "Routing Table:" in body:
        return "v4-routes"
    if "Internet address is" in body or "Internet protocol processing disabled" in body:
        return "v4-interfaces"
    if "IPv6 is enabled" in body:
        return "v6-interfaces"
    return "other"


def _vrf_of(command: str) -> str:
    m = re.search(r"\bvrf\s+(\S+)", command, re.I)
    if not m or m.group(1) == "*":
        return "default"
    return m.group(1)


# ---- IPv4 routes ---------------------------------------------------------------------------------


def _protocol(code: str, table_map: dict[str, str]) -> str:
    first = code.replace("*", " ").split()
    if not first:
        return "unknown"
    token = first[0]
    return table_map.get(token, table_map.get(token[:1], token.lower()))


def _classful_len(net: str) -> int:
    first = int(net.split(".")[0])
    if first < 128:
        return 8
    if first < 192:
        return 16
    return 24


# Next-hop text comes in several shapes: `10.0.0.1, 00:12:11, Gi2`, `10.0.0.1 (VRF-B), 00:12:11, Gi2` (a route leaked
# from VRF-B), `10.0.0.1%VRF-B` (the same, IPv6 style) and a bare interface for a point-to-point link. Null0 is a discard.
def _parse_via(text: str) -> tuple[NextHop, str]:
    """`10.0.0.1 (VRF-B), 00:12:11, GigabitEthernet2` -> next hop and age."""
    parts = [p.strip() for p in text.split(",") if p.strip()]
    nh = NextHop()
    age = ""
    if parts:
        head = parts.pop(0)
        m = re.match(r"^(?P<ip>[0-9A-Fa-f.:]+)(?:%(?P<pct>\S+))?(?:\s+\((?P<vrf>[^)]+)\))?$", head)
        if m and address(m.group("ip")):
            nh.ip = m.group("ip")
            nh.vrf = m.group("vrf") or m.group("pct") or ""  # route leaking: the next hop lives in that VRF
        else:
            nh.interface = head
    for p in parts:
        if AGE.match(p):
            age = p
        elif not nh.interface:
            nh.interface = p
    if nh.interface.lower() in DISCARD_INTERFACES:
        nh.discard = True
    return nh, age


def _parse_v4(lines: list[str], vrf: str, table, snap: Snapshot) -> None:  # type: ignore[no-untyped-def]
    """`show ip route` text into the table(s) of `vrf` (a `Routing Table: NAME` line switches table).

    Quirks handled below: IOS prints a classful parent line ("10.0.0.0/8 is variably subnetted") and the children
    carry no mask when the parent said "is subnetted"; a route can wrap its details onto the next line (`pending`);
    ECMP routes put the extra next hops on following `[ad/metric] via` lines (appended to `last`); and the code
    column ("O IA", "B*") is the platform's own code, kept in Route.code while Route.protocol is normalised."""
    current_vrf = vrf
    subnet_len: tuple[str, int] | None = None  # (major net, mask) from "x/len is subnetted"
    last: Route | None = None
    pending: tuple[str, str] | None = None  # (code, prefix) whose details are on the next line

    def add(code: str, prefix: str, rest: str) -> Route | None:
        rest = rest.strip()
        route = Route(prefix=prefix, protocol=_protocol(code, V4_PROTOCOL), code=code.strip())
        m = DISTANCE_VIA.match(rest)
        if rest.startswith("is directly connected"):
            iface = rest.split(",", 1)[1].strip() if "," in rest else ""
            route.next_hops.append(NextHop(interface=iface, discard=iface.lower() in DISCARD_INTERFACES))
            if route.protocol in ("connected", "local"):
                route.distance, route.metric = 0, 0
        elif rest.startswith("is a summary"):
            parts = [p.strip() for p in rest.split(",")]
            iface = parts[-1] if len(parts) > 1 else ""
            route.age = parts[1] if len(parts) > 2 else ""
            route.next_hops.append(NextHop(interface=iface, discard=iface.lower() in DISCARD_INTERFACES))
            route.note = "summary"
        elif m:
            route.distance, route.metric = int(m.group("ad")), int(m.group("metric"))
            nh, age = _parse_via(m.group("via"))
            route.next_hops.append(nh)
            route.age = age
        elif rest:
            route.note = rest
        table(current_vrf).routes.append(route)
        return route

    for line in lines:
        if not line.strip():
            continue
        m = TABLE_HEADER.match(line)
        if m:
            current_vrf = m.group("vrf")
            subnet_len, last, pending = None, None, None
            continue
        if line.startswith(("Codes:", "Gateway of last resort", "%")):
            continue
        if line.startswith(" ") or line.startswith("\t"):
            stripped = line.strip()
            m = V4_SUBNETTED.match(line)
            if m:
                subnet_len = (m.group("net"), int(m.group("len"))) if not m.group("var") else None
                continue
            if V4_CLASSFUL_SUBNETTED.match(line):
                continue
            m = DISTANCE_VIA.match(stripped)
            if m:
                if pending:
                    last = add(pending[0], pending[1], stripped)
                    pending = None
                elif last is not None:
                    nh, _ = _parse_via(m.group("via"))
                    last.next_hops.append(nh)
                continue
            if stripped.startswith("is directly connected") and pending:
                last = add(pending[0], pending[1], stripped)
                pending = None
            continue  # code legend continuation and the like
        m = V4_ROUTE.match(line)
        if not m or not V4_CODE.match(m.group("code").strip()):
            continue
        # Mask: written on the line, else the parent's mask for a fixed-length subnetted block, else classful.
        net = m.group("net")
        if m.group("len"):
            length = int(m.group("len")[1:])
        elif subnet_len and _same_major(net, subnet_len[0]):
            length = subnet_len[1]
        else:
            length = _classful_len(net)
        prefix = str(network(f"{net}/{length}"))
        rest = m.group("rest")
        if rest.strip():
            last = add(m.group("code"), prefix, rest)
            pending = None
        else:
            pending = (m.group("code"), prefix)


def _same_major(net: str, major: str) -> bool:
    length = _classful_len(major)
    a, b = network(f"{net}/{length}"), network(f"{major}/{length}")
    return a is not None and a == b


# ---- IPv6 routes ---------------------------------------------------------------------------------


def _parse_v6(lines: list[str], vrf: str, table, snap: Snapshot) -> None:  # type: ignore[no-untyped-def]
    """`show ipv6 route` text. A route line is the prefix; its `via` next hops follow on indented lines. The code legend
    is skipped (`in_codes`) because its lines can look like routes. The collector does not ask for IPv6 on IOS-XE
    (Norn's allowlist has no such command), so this reads hand-made or older captures."""
    current_vrf = vrf
    last: Route | None = None
    in_codes = False
    for line in lines:
        if not line.strip():
            continue
        m = V6_TABLE_HEADER.match(line)
        if m:
            current_vrf = m.group("vrf")
            last = None
            continue
        if line.startswith("Codes:"):
            in_codes = True
            continue
        m = V6_ROUTE.match(line)
        if m and network(m.group("net")):
            in_codes = False
            code = m.group("code")
            route = Route(prefix=str(network(m.group("net"))), protocol=_protocol(code, V6_PROTOCOL), code=code)
            dm = re.match(r"\[(\d+)/(\d+)\]", m.group("rest"))
            if dm:
                route.distance, route.metric = int(dm.group(1)), int(dm.group(2))
            table(current_vrf).routes.append(route)
            last = route
            continue
        if in_codes:
            continue
        m = V6_VIA.match(line)
        if m and last is not None:
            via = m.group("via")
            parts = [p.strip() for p in via.split(",")]
            nh = NextHop()
            head = parts[0]
            vrf_m = re.match(r"^(?P<ip>\S+?)%(?P<vrf>\S+)$", head)
            if vrf_m and address(vrf_m.group("ip")):
                nh.ip, nh.vrf = vrf_m.group("ip"), vrf_m.group("vrf")
            elif address(head):
                nh.ip = head
            else:
                nh.interface = head
            for p in parts[1:]:
                if p in ("directly connected", "receive"):
                    continue
                if not nh.interface and not AGE.match(p):
                    nh.interface = p
            if nh.interface.lower() in DISCARD_INTERFACES:
                nh.discard = True
            last.next_hops.append(nh)


# ---- interfaces ------------------------------------------------------------------------------------


def _parse_v4_interfaces(lines: list[str]) -> list[tuple[str, str, list[str], str, str]]:
    out: list[tuple[str, str, list[str], str, str]] = []
    cur: list = []  # type: ignore[type-arg]
    for line in lines:
        m = IF_HEADER.match(line)
        if m:
            if cur:
                out.append(tuple(cur))  # type: ignore[arg-type]
            state = "up" if m.group("admin") == "up" and "line protocol is up" in line else "down"
            cur = [m.group("name"), "default", [], state, ""]
            continue
        if not cur:
            continue
        m = IF_PRIMARY.match(line) or IF_SECONDARY.match(line)
        if m and interface(m.group("addr")):
            cur[2].append(str(interface(m.group("addr"))))
            continue
        m = IF_VRF.match(line)
        if m:
            cur[1] = m.group("vrf")
            continue
        m = IF_DESC.match(line)
        if m:
            cur[4] = m.group("desc").strip()
    if cur:
        out.append(tuple(cur))  # type: ignore[arg-type]
    return [i for i in out if i[2]]


def _parse_v6_interfaces(lines: list[str]) -> list[tuple[str, list[str]]]:
    out: list[tuple[str, list[str]]] = []
    name = ""
    addrs: list[str] = []
    for line in lines:
        m = IF_HEADER.match(line)
        if m:
            if name and addrs:
                out.append((name, addrs))
            name, addrs = m.group("name"), []
            continue
        m = V6_IF_GLOBAL.match(line)
        if m and name:
            length = m.group("net").split("/")[1]
            iface = interface(f"{m.group('addr')}/{length}")
            if iface:
                addrs.append(str(iface))
    if name and addrs:
        out.append((name, addrs))
    return out


def parse_file(path: Path) -> Snapshot:
    text = path.read_text(errors="replace")
    hint = path.name.split(".")[0]
    return parse(text, source=path.name, name_hint=hint)
