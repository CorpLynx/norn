"""What changed in the routing between two sets of captures: `norn routes diff BEFORE AFTER`.

Only what both sides collected is compared. A place (an AWS account and region, or a device) that one side
did not collect is reported once as not collected, never as every one of its tables added or removed. A table
the collector said it could not read is not collected either. The diff never says why something changed: the
captures do not record that.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from .lookup import describe_hop
from .model import Route, Snapshot, Table, network
from .report import _labels

CHANGES = ("not-collected", "newly-collected", "table-added", "table-removed", "association", "added", "removed",
           "changed")


def _place(src: dict[str, str]) -> str:
    """The unit a collector reads: an AWS account and region, or one device. Sides are compared place by place."""
    if src.get("platform") == "aws" and src.get("account"):
        return f"aws {src['account']} {src.get('region', '')}"
    return f"{src.get('platform', '')} {src.get('device', '')}"


def _places(snap: Snapshot) -> dict[str, str]:
    """Each place this side collected -> its label (`prod us-east-1`, `fw-dc1`)."""
    return {_place(s): s.get("device", "") for s in snap.sources}


def _table_places(snap: Snapshot) -> dict[str, str]:
    """Table id -> the place whose capture it came from (via its device's source file, else its AWS account/region)."""
    by_file = {s.get("file", ""): _place(s) for s in snap.sources}
    devices = {d.id: d for d in snap.devices}
    out = {}
    for t in snap.tables:
        d = devices.get(t.device)
        place = by_file.get(d.source, "") if d else ""
        if not place and t.meta.get("account"):
            place = f"aws {t.meta['account']} {t.meta.get('region', '')}"
        out[t.id] = place
    return out


def route_text(r: Route) -> str:
    """One route as the diff compares it: what it does, not when it was learned (its age is left out)."""
    out = f"{r.protocol} " + ("; ".join(describe_hop(h) for h in r.next_hops) or "-")
    if r.state and r.state != "active" and not (r.state == "blackhole" and any(h.discard for h in r.next_hops)):
        out += f" {r.state}"
    if not r.active:
        out += " inactive"
    if r.distance is not None or r.metric is not None:
        out += f" [{'-' if r.distance is None else r.distance}/{'-' if r.metric is None else r.metric}]"
    if r.prefix_list:
        out += f" from {r.prefix_list}"
    return out


def _by_prefix(t: Table) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for r in t.routes:
        out.setdefault(r.prefix, []).append(route_text(r))
    return {p: sorted(v) for p, v in out.items()}


def _prefix_key(prefix: str) -> tuple[int, int, int, str]:
    n = network(prefix)
    return (n.version, int(n.network_address), n.prefixlen, "") if n else (9, 0, 0, prefix)


def _associations(snap: Snapshot) -> dict[str, tuple[str, str]]:
    """What is associated with which table: subnets and gateways (VPC route tables), attachments (TGW route
    tables). Key -> (what, table id)."""
    out: dict[str, tuple[str, str]] = {}
    for t in snap.tables:
        for s in t.meta.get("subnets", []) or []:
            out[f"subnet {s['id']}"] = (" ".join(x for x in (s["id"], s.get("cidr", ""), s.get("name", "")) if x), t.id)
        for g in t.meta.get("edge_associations", []) or []:
            out[f"edge {g}"] = (f"{g} (edge association)", t.id)
        for a in t.meta.get("associations", []) or []:
            out[f"attachment {a.split()[0]}"] = (a, t.id)
    return out


def _unread(t: Table, device: str, warnings: list[str]) -> str:
    """The collector's own warning about this table or its device, if it gave one."""
    raw = t.meta.get("route_table_id") or ""
    for w in warnings:
        if (raw and raw in w) or (not raw and device and device in w):
            return w
    return ""


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _when(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def diff(before: Snapshot, after: Snapshot, before_path: Path | str = "", after_path: Path | str = "") -> dict[str, Any]:
    """Compare two snapshots. Rows carry one of CHANGES:

    * not-collected / newly-collected: a place only one side has (one row, not a row per table); also a table the
      other side's collector warned it could not read;
    * table-added / table-removed: a table in a place both collected;
    * association: a subnet, edge gateway or attachment added, removed or moved to another table;
    * added / removed / changed: one prefix in a table both have (compared by route_text, so age never counts).

    Anything outside the places both sides collected is never reported as a change."""
    rows: list[dict[str, str]] = []
    places_b, places_a = _places(before), _places(after)
    for place in sorted(places_b.keys() - places_a.keys()):
        n = sum(1 for p in _table_places(before).values() if p == place)
        rows.append({"Change": "not-collected", "Table": places_b[place], "Item": "", "Before": _count(n, "table"),
                     "After": "not in these captures"})
    for place in sorted(places_a.keys() - places_b.keys()):
        n = sum(1 for p in _table_places(after).values() if p == place)
        rows.append({"Change": "newly-collected", "Table": places_a[place], "Item": "",
                     "Before": "not in these captures", "After": _count(n, "table")})
    both = places_b.keys() & places_a.keys()

    lb, la = _labels(before), _labels(after)
    tb, ta = {t.id: t for t in before.tables}, {t.id: t for t in after.tables}
    pb, pa = _table_places(before), _table_places(after)
    names_b = {d.id: d.name for d in before.devices}
    names_a = {d.id: d.name for d in after.devices}
    per_table: dict[str, list[dict[str, str]]] = {}
    unread: set[str] = set()  # tables one side has and the other side's collector said it could not read

    # A table missing on one side is a real removal/addition only if its place was collected on both sides and the
    # other side's collector did not warn about it; otherwise it was just not read.
    for tid in tb.keys() - ta.keys():
        t = tb[tid]
        if pb[tid] not in both:
            continue
        why = _unread(t, names_b.get(t.device, ""), after.warnings)
        if why:
            unread.add(tid)
        per_table.setdefault(lb[tid], []).append(
            {"Change": "not-collected", "Table": lb[tid], "Item": "", "Before": _count(len(t.routes), "route"),
             "After": "the collector could not read it (see warnings)"} if why else
            {"Change": "table-removed", "Table": lb[tid], "Item": "", "Before": _count(len(t.routes), "route"),
             "After": "-"})
    for tid in ta.keys() - tb.keys():
        t = ta[tid]
        if pa[tid] not in both:
            continue
        why = _unread(t, names_a.get(t.device, ""), before.warnings)
        if why:
            unread.add(tid)
        per_table.setdefault(la[tid], []).append(
            {"Change": "not-collected", "Table": la[tid], "Item": "",
             "Before": "the collector could not read it (see warnings)", "After": _count(len(t.routes), "route")} if why
            else {"Change": "table-added", "Table": la[tid], "Item": "", "Before": "-",
                  "After": _count(len(t.routes), "route")})

    ab, aa = _associations(before), _associations(after)
    for key in sorted(ab.keys() | aa.keys()):
        old, new = ab.get(key), aa.get(key)
        if old and new and old[1] == new[1]:
            continue
        if (old and pb[old[1]] not in both) or (new and pa[new[1]] not in both):
            continue  # one side did not collect that place: nothing to compare
        if (old and not new and old[1] in unread) or (new and not old and new[1] in unread):
            continue  # gone only because its table was not read
        what = new[0] if new else old[0]  # type: ignore[index]
        table = la[new[1]] if new else lb[old[1]]  # type: ignore[index]
        per_table.setdefault(table, []).append({"Change": "association", "Table": table, "Item": what,
                                                "Before": lb[old[1]] if old else "-",
                                                "After": la[new[1]] if new else "-"})

    for tid in sorted(tb.keys() & ta.keys(), key=lambda i: la[i]):
        rb, ra = _by_prefix(tb[tid]), _by_prefix(ta[tid])
        for prefix in sorted(rb.keys() | ra.keys(), key=_prefix_key):
            old, new = rb.get(prefix), ra.get(prefix)
            if old == new:
                continue
            change = "added" if old is None else "removed" if new is None else "changed"
            per_table.setdefault(la[tid], []).append({"Change": change, "Table": la[tid], "Item": prefix,
                                                      "Before": "; ".join(old or ["-"]),
                                                      "After": "; ".join(new or ["-"])})

    order = {c: i for i, c in enumerate(CHANGES)}
    for table in sorted(per_table):
        group = per_table[table]
        head = sorted((r for r in group if r["Change"] not in ("added", "removed", "changed")),
                      key=lambda r: (order[r["Change"]], r["Item"]))
        rows += head + [r for r in group if r["Change"] in ("added", "removed", "changed")]

    def side(snap: Snapshot, path: Path | str) -> dict[str, Any]:
        return {"Path": str(path), "Collected": snap.generated, "Places": len(snap.sources),
                "Tables": len(snap.tables), "Routes": sum(len(t.routes) for t in snap.tables)}

    summary = {c: sum(1 for r in rows if r["Change"] == c) for c in CHANGES}
    notes = []
    when_b, when_a = _when(before.generated), _when(after.generated)
    if when_b and when_a and when_b.tzinfo and when_a.tzinfo and when_b > when_a:
        notes.append("The BEFORE captures are newer than the AFTER captures: was the order swapped?")
    if any(t.meta.get("truncated") for t in [*before.tables, *after.tables]):
        notes.append("Some TGW route tables were cut at 1000 routes by AWS; changes past that are not seen.")
    return {"Kind": "diff", "Before": side(before, before_path), "After": side(after, after_path), "Rows": rows,
            "Summary": {k: v for k, v in summary.items() if v}, "Notes": notes,
            "Warnings": [f"before: {w}" for w in before.warnings] + [f"after: {w}" for w in after.warnings]}


def header_lines(data: dict[str, Any], *, text: bool = False) -> list[str]:
    out = []
    for name in ("Before", "After"):
        s = data[name]
        if text:
            out.append("\t".join([name.upper(), s["Path"], s["Collected"], str(s["Tables"]), str(s["Routes"])]))
        else:
            when = f"collected {s['Collected']}" if s["Collected"] else "collection time not recorded"
            out.append(f"{name.lower()}: {s['Path']} ({when}; {s['Tables']} tables, {s['Routes']} routes)")
    return out


_WORDS = {"not-collected": ("place or table not collected", "places or tables not collected"),
          "newly-collected": ("place newly collected", "places newly collected"),
          "table-added": ("table added", "tables added"), "table-removed": ("table removed", "tables removed"),
          "association": ("association changed", "associations changed"),
          "added": ("route added", "routes added"), "removed": ("route removed", "routes removed"),
          "changed": ("route changed", "routes changed")}


def footer_lines(data: dict[str, Any], *, text: bool = False) -> list[str]:
    if text:
        return [f"NOTE\t{n}" for n in data["Notes"]] + [f"WARNING\t{w}" for w in data["Warnings"]]
    out = []
    if not data["Rows"]:
        out.append("No routing changes in what both sides collected.")
    else:
        out.append("; ".join(f"{n} {_WORDS[c][n != 1]}" for c, n in data["Summary"].items()))
    out += data["Notes"]
    out += [f"warning: {w}" for w in data["Warnings"]]
    return out
