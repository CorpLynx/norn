"""Capture files -> a resolved snapshot, and the name lookups the CLI needs."""

from __future__ import annotations

from pathlib import Path

from .lookup import hosts_at
from .model import Snapshot, address
from .parsers import load
from .topology import resolve


def build_snapshot(paths: list[Path], title: str = "") -> Snapshot:
    """parsers.load() (every capture file into one snapshot), then topology.resolve() (next hops joined across
    sources). The result is what lookup, diff, report and render all read."""
    snap = load(paths)
    snap.title = title or _default_title(paths)
    return resolve(snap)


def _default_title(paths: list[Path]) -> str:
    if len(paths) == 1:
        p = paths[0].resolve()
        return p.name if p.is_dir() else p.stem.split(".")[0]
    return "Routes"


def find_start(snap: Snapshot, text: str) -> tuple[str, list[str]]:
    """The table to walk from, and the start host's addresses when `text` names a host.

    A host (by address or name) starts in its subnet's route table. Raises ValueError when nothing,
    or more than one table, matches."""
    hosts = hosts_at(snap, text) if address(text) else [h for h in snap.hosts if h.name.lower() == text.lower()]
    hosts = [h for h in hosts if h.table]
    if len({h.table for h in hosts}) == 1:
        return hosts[0].table, list(hosts[0].ips)
    return find_table(snap, text), []


def find_table(snap: Snapshot, text: str) -> str:
    """A table id, or a unique substring of an id, a "device/table" name or a table name. Raises ValueError when it
    matches none or several, listing the first ten, so `--from` never silently picks one."""
    ids = [t.id for t in snap.tables]
    if text in ids:
        return text
    low = text.lower()
    names = {t.id: f"{t.device.split(':', 1)[-1]}/{t.name}".lower() for t in snap.tables}
    plain = {t.id: t.name.lower() for t in snap.tables}
    hits = [i for i in ids if low in i.lower() or low in names[i] or low == plain[i]]
    if len(hits) == 1:
        return hits[0]
    exact = [i for i in hits if names[i].endswith("/" + low) or i.lower().endswith(low)]
    if len(exact) == 1:
        return exact[0]
    if not hits:
        raise ValueError(f"no table or host matches {text!r}")
    raise ValueError(f"{text!r} matches {len(hits)} tables: " + ", ".join(hits[:10]))
