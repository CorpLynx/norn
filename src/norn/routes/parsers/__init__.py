"""Read capture files: detect each file's platform, parse it, and merge everything into one snapshot."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path

from ..model import Interface, Snapshot, interface, network
from . import aws, iosxe, panos

SKIP_SUFFIXES = {".html", ".zip", ".gz", ".png", ".svg", ".md", ".yaml", ".yml", ".tmp"}
MANIFESTS = {"manifest.routes.json", "manifest.routeviewer.json"}


def detect(path: Path, text: str) -> str:
    """aws | panos | iosxe | "" (unknown). File name hints first (x.aws.json), then content."""
    parts = [p.lower() for p in path.name.split(".")[1:]]
    for platform in ("aws", "panos", "iosxe"):
        if platform in parts:
            return platform
    if "ios" in parts or "cisco" in parts:
        return "iosxe"
    if aws.looks_like(text):
        return "aws"
    if panos.looks_like(text):
        return "panos"
    if iosxe.looks_like(text):
        return "iosxe"
    return ""


def capture_files(paths: Iterable[Path]) -> list[Path]:
    """Files to read: files as given, plus every file under a directory that is not hidden or an obvious non-capture."""
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            out.extend(
                sorted(
                    f
                    for f in p.rglob("*")
                    if f.is_file() and not f.name.startswith(".") and f.suffix.lower() not in SKIP_SUFFIXES
                )
            )
        elif p.is_file():
            out.append(p)
        else:
            raise FileNotFoundError(f"{p}: no such file or directory")
    return out


def load(paths: Iterable[Path]) -> Snapshot:
    """Every capture under `paths` into one Snapshot. A file that cannot be read or parsed becomes a warning, never an
    error, so one bad file does not hide the rest. AWS files are collected first and built together at the end (a VPC
    route in one account points at a transit gateway only another account's file describes); then interfaces are
    derived and collection times stamped. Run topology.resolve() on the result (build.build_snapshot does both)."""
    snap = Snapshot()
    regions: list[aws.RegionData] = []
    times: dict[str, str] = {}  # capture file -> when it was collected, as the file says
    run_times: dict[str, str] = {}  # capture file -> when its collection run ended (the manifest), as a fallback
    for path in capture_files(paths):
        try:
            text = path.read_text(errors="replace")
        except OSError as exc:
            snap.warnings.append(f"{path.name}: cannot read ({exc})")
            continue
        if path.name in MANIFESTS:
            _manifest(text, snap, run_times)
            continue
        platform = detect(path, text)
        try:
            if platform == "aws":
                rd = aws.load(text, source=path.name)
                regions.append(rd)
                if rd.collected:
                    times[path.name] = rd.collected
                snap.warnings += [f"{path.name}: {n}" for n in rd.notes]
            elif platform == "panos":
                if m := re.search(r'<[\w-]+-panos\b[^>]*\scollected="([^"]+)"', text[:4096]):
                    times[path.name] = m.group(1)
                snap.merge(panos.parse(text, source=path.name, name_hint=path.name.split(".")[0]))
            elif platform == "iosxe":
                if m := iosxe.COLLECTED_MARKER.search(text):
                    times[path.name] = m.group("time")
                snap.merge(iosxe.parse(text, source=path.name, name_hint=path.name.split(".")[0]))
            else:
                snap.warnings.append(f"{path.name}: not recognised as an AWS, PAN-OS or IOS-XE capture; skipped")
        except Exception as exc:  # one bad file must not hide the rest
            snap.warnings.append(f"{path.name}: could not be parsed as {platform}: {exc}")
    if regions:
        snap.merge(aws.build(regions))
    derive_interfaces(snap)
    _stamp(snap, {**run_times, **times})
    return snap


def _stamp(snap: Snapshot, times: dict[str, str]) -> None:
    """Each source and device gets its collection time; the snapshot's is the oldest (a page is as old as its
    oldest table). Files that do not say when they were collected are left without a time, never given one."""
    for s in snap.sources:
        if times.get(s.get("file", "")):
            s["collected"] = times[s["file"]]
    for d in snap.devices:
        if times.get(d.source):
            d.meta.setdefault("collected", times[d.source])
    known = sorted(s["collected"] for s in snap.sources if s.get("collected"))
    snap.generated = known[0] if known else ""


def _manifest(text: str, snap: Snapshot, run_times: dict[str, str]) -> None:
    """The collector's record: when it ran, and which devices or accounts failed."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return
    for r in doc.get("results", []):
        if doc.get("collected") and r.get("file"):
            run_times[r["file"]] = doc["collected"]
        if r.get("error"):
            snap.warnings.append(f"collect {r.get('platform')} {r.get('target')}: {r['error']}")
        for n in r.get("notes", []):
            snap.warnings.append(f"collect {r.get('platform')} {r.get('target')}: {n}")


def derive_interfaces(snap: Snapshot) -> None:
    """Fill in interface addresses from connected + local routes where no interface capture gave them.

    A local route (10.0.0.1/32 on Gi1) inside a connected route (10.0.0.0/30 on Gi1) of the same table is
    the interface address 10.0.0.1/30. That is all a next-hop match needs, so captures of the routing table
    alone are enough to connect devices to each other.
    """
    known = {(i.device, i.name) for i in snap.interfaces}
    by_key: dict[tuple[str, str], Interface] = {}
    for t in snap.tables:
        if t.kind not in ("vrf", "virtual-router", "logical-router"):
            continue
        connected: dict[str, list] = {}  # type: ignore[type-arg]
        for r in t.routes:
            if r.protocol == "connected":
                for h in r.next_hops:
                    net = network(r.prefix)
                    if h.interface and net is not None:
                        connected.setdefault(h.interface, []).append(net)
        for r in t.routes:
            if r.protocol != "local":
                continue
            net = network(r.prefix)
            if net is None or net.prefixlen != net.max_prefixlen:
                continue
            for h in r.next_hops:
                if not h.interface or (t.device, h.interface) in known:
                    continue
                subnet = next((c for c in connected.get(h.interface, []) if net.network_address in c), None)
                if subnet is None:
                    continue
                addr = interface(f"{net.network_address}/{subnet.prefixlen}")
                key = (t.device, h.interface)
                if key not in by_key:
                    by_key[key] = Interface(device=t.device, table=t.id, name=h.interface)
                    snap.interfaces.append(by_key[key])
                if addr is not None and str(addr) not in by_key[key].addresses:
                    by_key[key].addresses.append(str(addr))
    for t in snap.tables:
        if "interfaces" in t.meta or t.kind in ("vrf", "virtual-router", "logical-router"):
            t.meta["interfaces"] = sorted({i.name for i in snap.interfaces if i.table == t.id})
