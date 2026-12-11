"""Palo Alto Networks PAN-OS: parse XML API answers.

Understood answers (each a ``<response status="success">`` document):

* ``<show><routing><route/></routing></show>``: the legacy routing engine, one table per virtual router;
* ``<show><advanced-routing><route/></advanced-routing></show>``: the Advanced Routing Engine
  (PAN-OS 10.2+), one table per logical router. The answer is JSON inside the XML;
* ``<show><interface>all</interface></show>``: interface addresses, zones and their router;
* ``<show><system><info/></system></show>``: hostname, model and version.

A capture file is either one of these answers on its own, or the bundle the collector writes:
``<routeviewer-panos device=".."><command cmd="..."><response .../></command>...</routeviewer-panos>``.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET  # types only; parsing goes through defusedxml
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as SafeET

from ..model import Device, Interface, NextHop, Route, Snapshot, Table, address, interface, network, slug

# Legacy flags: A active, ? loose, C connect, H host, S static, ~ internal, R rip, O ospf, B bgp,
# Oi/Oo/O1/O2 ospf kinds, E ecmp, M multicast.
FLAG_PROTOCOL = [
    ("C", "connected"),
    ("H", "local"),
    ("S", "static"),
    ("B", "bgp"),
    ("O", "ospf"),
    ("R", "rip"),
]


def looks_like(text: str) -> bool:
    head = text[:4000]
    return "<response" in head or "<routeviewer-panos" in head


def parse(text: str, source: str = "", name_hint: str = "") -> Snapshot:
    """One firewall capture (a collector bundle or a single answer) -> a Snapshot with one device. Legacy routing gives
    one table per virtual router, Advanced Routing one per logical router. `show interface all` says which router each
    interface forwards in (`fwd`); without it the connected routes still name the firewall's own addresses."""
    root = SafeET.fromstring(text)
    answers: list[tuple[str, ET.Element]] = []
    device_name = ""
    if root.tag == "routeviewer-panos":
        device_name = root.get("device", "")
        for cmd in root.findall("command"):
            resp = cmd.find("response")
            if resp is not None:
                answers.append((cmd.get("cmd", ""), resp))
    elif root.tag == "response":
        answers.append(("", root))
    else:
        raise ValueError(f"{source}: not a PAN-OS XML API answer (root <{root.tag}>)")

    snap = Snapshot()
    info: dict[str, str] = {}
    ifaces: list[dict[str, Any]] = []
    legacy: list[ET.Element] = []
    advanced: list[Any] = []
    errors: list[str] = []
    for cmd, resp in answers:
        if resp.get("status") != "success":
            msg = " ".join(t.strip() for t in resp.itertext() if t.strip())
            # The collector asks both routing engines; the one not in use answers with an error.
            if "advanced-routing" not in cmd and "routing" not in cmd:
                errors.append(f"{cmd or 'request'}: {msg[:200]}")
            continue
        result = resp.find("result")
        if result is None:
            continue
        if result.find("system") is not None:
            info = {c.tag: (c.text or "").strip() for c in result.find("system")}  # type: ignore[union-attr]
        if result.find("ifnet") is not None:
            ifaces.extend(_interfaces(result))
        if result.find("entry/virtual-router") is not None or "<routing><route" in cmd.replace(" ", ""):
            legacy.extend(result.findall("entry"))
        if result.find("json") is not None:
            raw = result.findtext("json") or ""
            try:
                advanced.append(json.loads(raw))
            except json.JSONDecodeError:
                errors.append("advanced-routing answer holds JSON that does not parse")

    host = device_name or info.get("hostname") or name_hint or "firewall"
    dev_id = f"dev:{slug(host)}"
    meta = {k: info[k] for k in ("model", "sw-version", "serial", "ip-address") if info.get(k)}
    snap.devices.append(Device(id=dev_id, name=host, platform="panos", kind="firewall", meta=meta, source=source))
    snap.sources.append({"file": source, "platform": "panos", "device": host})
    for e in errors:
        snap.warnings.append(f"{source}: {e}")

    tables: dict[str, Table] = {}

    def table(name: str, kind: str) -> Table:
        key = f"{kind}:{name}"
        if key not in tables:
            short = "vr" if kind == "virtual-router" else "lr"
            tables[key] = Table(id=f"{dev_id}:{short}:{slug(name)}", device=dev_id, name=name, kind=kind)
        return tables[key]

    router_names: set[str] = {e.findtext("virtual-router") or "default" for e in legacy}
    own: list[tuple[Table, str, str]] = []  # (table, interface, address/len) from connected routes
    for entry in legacy:
        vr = entry.findtext("virtual-router") or "default"
        t = table(vr, "virtual-router")
        route = _legacy_route(entry, router_names)
        if route is not None:
            t.routes.append(route)
            # A legacy connected route's "next hop" is the firewall's own address on that interface.
            nh = (entry.findtext("nexthop") or "").strip()
            iface_name = (entry.findtext("interface") or "").strip()
            net = network(route.prefix)
            ip = address(nh)
            if route.protocol == "connected" and iface_name and net is not None and ip is not None and ip in net:
                own.append((t, iface_name, f"{ip}/{net.prefixlen}"))
    for doc in advanced:
        for lr, routes in _advanced_routes(doc):
            t = table(lr, "logical-router")
            t.routes.extend(routes)

    # Interfaces: `fwd` says which router an interface forwards in ("vr:default", "lr:default").
    kind_by_short = {"vr": "virtual-router", "lr": "logical-router"}
    default_kind = "logical-router" if advanced and not legacy else "virtual-router"
    for i in ifaces:
        fwd = i["fwd"]
        if ":" in fwd and fwd.split(":", 1)[0] in kind_by_short:
            short, name = fwd.split(":", 1)
            t = table(name, kind_by_short[short])
        elif fwd in ("", "N/A") or not i["addresses"]:
            continue  # layer 2, virtual wire, HA or unassigned: does not route
        else:
            t = table(fwd, default_kind)
        snap.interfaces.append(
            Interface(device=dev_id, table=t.id, name=i["name"], addresses=i["addresses"], zone=i["zone"])
        )

    # Without `show interface all`, the connected routes still say which addresses are the firewall's.
    named = {i.name for i in snap.interfaces}
    for t, iface_name, addr in own:
        if iface_name not in named:
            named.add(iface_name)
            snap.interfaces.append(Interface(device=dev_id, table=t.id, name=iface_name, addresses=[addr]))

    if not tables:
        snap.warnings.append(f"{source}: no routing table found in the PAN-OS capture")
    for t in tables.values():
        t.meta["interfaces"] = sorted(i.name for i in snap.interfaces if i.table == t.id)
    snap.tables.extend(tables.values())
    return snap


def _interfaces(result: ET.Element) -> list[dict[str, Any]]:
    out = []
    for entry in result.findall("ifnet/entry"):
        name = entry.findtext("name") or ""
        addrs: list[str] = []
        for text in [entry.findtext("ip") or ""] + [m.text or "" for m in entry.findall("addr/member")]:
            iface = interface(text) if "/" in text else None
            if iface and str(iface) not in addrs:
                addrs.append(str(iface))
        for m in entry.findall("addr6/member"):
            iface = interface(m.text or "") if "/" in (m.text or "") else None
            if iface and not iface.ip.is_link_local:
                addrs.append(str(iface))
        out.append(
            {"name": name, "zone": entry.findtext("zone") or "", "fwd": entry.findtext("fwd") or "", "addresses": addrs}
        )
    return out


def _legacy_route(entry: ET.Element, routers: set[str]) -> Route | None:
    """One `<entry>` of the legacy table. Flags give the protocol (first matching letter) and whether it is active (A);
    only active routes match a lookup. An ECMP route is one entry per path, each flagged E, so they surface together
    as equal-cost in best_routes(). A next hop that is a virtual router name is a route into another router."""
    dest = (entry.findtext("destination") or "").strip()
    net = network(dest)
    if net is None:
        return None
    flags = (entry.findtext("flags") or "").strip()
    tokens = flags.split()
    protocol = "unknown"
    for token in tokens:
        if token in ("A", "E", "M", "?", "~"):
            continue
        for letter, name in FLAG_PROTOCOL:
            if token.startswith(letter):
                protocol = name
                break
        if protocol != "unknown":
            break
    nh_text = (entry.findtext("nexthop") or "").strip()
    iface = (entry.findtext("interface") or "").strip()
    hop = NextHop(interface=iface)
    if protocol in ("connected", "local"):
        pass  # the "next hop" PAN-OS shows is the firewall's own address
    elif nh_text.lower() in ("discard", "drop"):
        hop.discard = True
    elif address(nh_text) and nh_text not in ("0.0.0.0", "::"):  # nosec B104 - "no next hop", not a bind address
        hop.ip = nh_text
    elif nh_text in routers or nh_text.startswith(("vr ", "next-vr")):
        hop.vrf = re.sub(r"^(vr|next-vr)\s+", "", nh_text)
    metric = entry.findtext("metric") or ""
    return Route(
        prefix=str(net),
        protocol=protocol,
        code=flags,
        next_hops=[hop],
        metric=int(metric) if metric.isdigit() else None,
        active="A" in tokens,
        age=(entry.findtext("age") or "").strip(),
        note="ecmp" if "E" in tokens else "",
    )


# The Advanced Routing Engine answers with FRR-style JSON inside the XML; `selected`/`installed` mark the route in use.
def _advanced_routes(doc: Any) -> list[tuple[str, list[Route]]]:
    """FRR-style JSON: {logical-router: {prefix: [route, ...]}} or just {prefix: [route, ...]}."""
    if not isinstance(doc, dict):
        return []
    if doc and all(isinstance(v, list) and network(k) for k, v in doc.items()):
        doc = {"default": doc}
    out = []
    for lr, prefixes in doc.items():
        if not isinstance(prefixes, dict):
            continue
        routes = []
        for prefix, entries in prefixes.items():
            if not isinstance(entries, list):
                continue
            known = any(isinstance(e, dict) and ("selected" in e or "installed" in e) for e in entries)
            for e in entries:
                if isinstance(e, dict):
                    r = _advanced_route(prefix, e, known)
                    if r:
                        routes.append(r)
        out.append((str(lr), routes))
    return out


ARE_PROTOCOL = {
    "kernel": "local",
    "connected": "connected",
    "local": "local",
    "static": "static",
    "bgp": "bgp",
    "ospf": "ospf",
    "ospf6": "ospf",
    "rip": "rip",
    "ripng": "rip",
}


def _advanced_route(prefix: str, e: dict[str, Any], selection_known: bool = True) -> Route | None:
    net = network(str(e.get("prefix", prefix)))
    if net is None:
        return None
    proto = str(e.get("protocol", "unknown")).lower()
    route = Route(
        prefix=str(net),
        protocol=ARE_PROTOCOL.get(proto, proto),
        code=proto,
        distance=e.get("distance") if isinstance(e.get("distance"), int) else None,
        metric=e.get("metric") if isinstance(e.get("metric"), int) else None,
        # FRR-style JSON marks the route in use with "selected" (and "installed" once in the FIB); a route
        # that lost has neither key. Answers that carry neither for any route are taken as all in use.
        active=bool(e.get("selected") or e.get("installed")) if selection_known else True,
        age=str(e.get("uptime", "")),
    )
    for h in e.get("nexthops", []) or []:
        if not isinstance(h, dict):
            continue
        hop = NextHop(interface=str(h.get("interfaceName", "")))
        ip = str(h.get("ip", ""))
        if h.get("blackhole") or h.get("unreachable"):
            hop.discard = True
        elif ip and address(ip) and not h.get("directlyConnected"):
            hop.ip = ip
        if h.get("vrf") and h.get("vrf") != h.get("vrfName"):
            hop.vrf = str(h["vrf"])
        route.next_hops.append(hop)
    if route.protocol in ("connected", "local"):
        for hop in route.next_hops:
            hop.ip = ""
    return route


def parse_file(path: Path) -> Snapshot:
    return parse(path.read_text(errors="replace"), source=path.name, name_hint=path.name.split(".")[0])
