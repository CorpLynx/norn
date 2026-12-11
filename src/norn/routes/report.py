"""What `norn routes lookup` prints: plain data for -o json, plus header and footer lines for the table view."""

from __future__ import annotations

from typing import Any

from .lookup import HOST_KINDS, describe_hop, hosts_at, lookup_all, prefix_search, trace
from .model import Snapshot, address


def _labels(snap: Snapshot) -> dict[str, str]:
    """id -> readable name for devices, gateways and tables ("fw-dc1/default"); diff.py uses it too."""
    devices = {d.id: d.name for d in snap.devices}
    return {
        **devices,
        **{g.id: g.name for g in snap.gateways},
        **{t.id: f"{devices.get(t.device, t.device)}/{t.name}" for t in snap.tables},
    }


def _hop_text(snap: Snapshot, labels: dict[str, str], route: Any) -> str:
    return "; ".join(describe_hop(h) + (f" -> {labels.get(h.to, h.to)}" if h.to else "") for h in route.next_hops) or "-"


def owners(snap: Snapshot, ip: str) -> list[dict[str, Any]]:
    """Who owns the address. Security groups are named, never evaluated: `norn trace run` does that."""
    devices = {d.id: d.name for d in snap.devices}
    return [{"Name": h.name, "Kind": HOST_KINDS.get(h.kind, h.kind), "Vpc": devices.get(h.device, h.device),
             "Subnet": h.subnets[0] if h.subnets else "", "Addresses": h.ips, "SecurityGroups": h.security_groups}
            for h in hosts_at(snap, ip)]


def lookup(snap: Snapshot, ip: str) -> dict[str, Any]:
    """Longest-prefix match of one address in every table. `NoRoute` lists the tables with no match, which is the
    answer to "which tables cannot reach this"."""
    labels = _labels(snap)
    tables = {t.id: t for t in snap.tables}
    rows = [{"Table": labels[h["table"]], "Prefix": r.prefix, "Protocol": r.protocol,
             "NextHop": _hop_text(snap, labels, r), "Account": tables[h["table"]].meta.get("account", "")}
            for h in lookup_all(snap, ip) for r in h["routes"]]
    for row in rows:
        if not row["Account"]:
            del row["Account"]
    hit = {h["table"] for h in lookup_all(snap, ip)}
    return {"Kind": "lookup", "Query": ip, "Owners": owners(snap, ip), "Rows": rows,
            "NoRoute": [labels[t.id] for t in snap.tables if t.id not in hit]}


def prefixes(snap: Snapshot, prefix: str) -> dict[str, Any]:
    labels = _labels(snap)
    found = prefix_search(snap, prefix)
    rows = [{"Relation": rel, "Table": labels[x["table"]], "Prefix": x["route"].prefix,
             "Protocol": x["route"].protocol, "NextHop": _hop_text(snap, labels, x["route"])}
            for rel in ("exact", "within", "covering") for x in found[rel]]
    return {"Kind": "prefix", "Query": prefix, "Rows": rows, "Total": found["total"]}


def ask_command(ip: str, start_ips: list[str]) -> str:
    """The command that asks the devices whether the flow is allowed (a walk cannot say)."""
    dst = address(ip)
    src = next((a for a in start_ips if (x := address(a)) is not None and dst is not None and x.version == dst.version),
               "SOURCE")
    return f"norn trace run -s {src} -d {ip} -p PORT"


def walk(snap: Snapshot, ip: str, table: str, start_ips: list[str]) -> dict[str, Any]:
    """A route walk as data. `Ask` is the `norn trace run` command that asks the devices; the walk itself is never a
    verdict (D25), so it always carries that command and a note that only routing tables were read."""
    labels = _labels(snap)
    paths = []
    for p in trace(snap, ip, table):
        steps = []
        for s in p.steps:
            step = {"Node": labels.get(s.node, s.node), "Kind": s.kind}
            if s.route:
                step.update({"Route": s.route, "Protocol": s.protocol, "Via": s.via})
            elif s.note:
                step["Note"] = s.note
            steps.append(step)
        paths.append({"Outcome": p.result, "Detail": p.detail, "Steps": steps})
    v6 = (a := address(ip)) is not None and a.version == 6
    return {"Kind": "walk", "Query": ip, "From": labels.get(table, table), "Paths": paths, "Rows": [],
            "Ask": ask_command(ip, start_ips),
            "Note": "A route walk reads routing tables only. It does not evaluate ACLs, firewall policy, NAT, "
                    "security groups or NACLs." + (" norn trace run does not evaluate IPv6 either." if v6 else "")}


def header_lines(data: dict[str, Any], *, text: bool = False) -> list[str]:
    out: list[str] = []
    if data["Kind"] == "lookup":
        for o in data["Owners"]:
            sgs = ", ".join(o["SecurityGroups"])
            if text:
                out.append("\t".join(["OWNER", data["Query"], o["Name"], o["Kind"], o["Vpc"], o["Subnet"], sgs]))
                continue
            name = o["Name"] if o["Name"] == o["Kind"] else f"{o['Name']}, {o['Kind']}"
            out.append(f"{data['Query']} is {name} in {o['Vpc']}" + (f" ({o['Subnet']})" if o["Subnet"] else ""))
            if sgs:
                out.append(f"   security groups: {sgs} (not evaluated)")
    elif data["Kind"] == "walk":
        for i, p in enumerate(data["Paths"], 1):
            if text:
                out.append("\t".join(["PATH", str(i), p["Outcome"], p["Detail"]]))
                for s in p["Steps"]:
                    out.append("\t".join(["STEP", str(i), s["Node"], s.get("Route", ""), s.get("Protocol", ""),
                                          s.get("Via", s.get("Note", ""))]))
                continue
            out.append(f"path {i}: {p['Outcome'].upper()}  {p['Detail']}")
            for s in p["Steps"]:
                if s["Kind"] == "gateway":
                    out.append(f"   -> {s['Node']} [{s.get('Note', '')}]")
                else:
                    line = f"{s['Route']} {s['Protocol']} {s['Via']}" if s.get("Route") else s.get("Note", "")
                    out.append(f"   {s['Node']}: {line}")
    return out


def footer_lines(data: dict[str, Any], *, text: bool = False) -> list[str]:
    if data["Kind"] == "lookup":
        if not data["Rows"]:
            return [f"NOROUTE\t{data['Query']}\tall"] if text else [f"no table has a route to {data['Query']}"]
        n = len(data["NoRoute"])
        if not n:
            return []
        return [f"NOROUTE\t{data['Query']}\t{n}"] if text else [f"({n} tables have no route to {data['Query']})"]
    if data["Kind"] == "prefix":
        if not data["Rows"]:
            return [] if text else [f"no route is equal to, inside or covering {data['Query']}"]
        shown = len(data["Rows"])
        return [] if text or shown == data["Total"] else [f"({data['Total'] - shown} more not shown)"]
    if text:
        return [f"ASK\t{data['Ask']}"]
    return ["", data["Note"], f"To ask the devices whether the flow is allowed: {data['Ask']}"]
