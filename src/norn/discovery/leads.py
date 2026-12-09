"""Leads: addresses a trace found that no known device owns (docs/autodiscovery-spec.md sections 8 and 16.1).

A trace never discovers anything (spec 3). When it ends at a next hop that is in the owner's login scope (or inside a
learned VPC CIDR) and that no device owns, it appends the address to `leads.json` next to the estate, and the next
discovery run visits it. This module only touches that one local file: it never sends a request.

The file is untrusted on load (schema, size and entry checks; an unusable file is ignored with a warning, never an
error), written atomically at 0600 and never through a symlink. It holds at most MAX_LEADS entries, one per address.
"""

from __future__ import annotations

import contextlib
import errno
import ipaddress
import json
import os
import secrets
import stat
import threading
import time
import warnings
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from norn.discovery.estate import Fact
from norn.discovery.estate_store import estate_path

MAX_LEADS = 500
MAX_BYTES = 1024 * 1024
SCHEMA = 1
ORIGINS = ("trace", "neighbor")
_LOCK = threading.Lock()


def leads_path() -> Path:
    """leads.json in the estate's directory."""
    return estate_path().parent / "leads.json"


def _clean_entry(raw: Any) -> dict[str, Any] | None:
    """One validated entry, or None."""
    if not isinstance(raw, dict) or set(raw) - {"address", "from", "origin", "at"}:
        return None
    try:
        address = str(ipaddress.ip_address(raw["address"]))
    except (KeyError, ValueError, TypeError):
        return None
    src = raw.get("from")
    if src is not None and (not isinstance(src, str) or not src or len(src) > 256 or any(ord(c) < 32 for c in src)):
        return None
    at = raw.get("at")
    if isinstance(at, bool) or not isinstance(at, (int, float)) or at != at or at in (float("inf"), float("-inf")):
        return None
    origin = raw.get("origin", "trace")
    if origin not in ORIGINS:
        return None
    return {"address": address, "from": src, "origin": origin, "at": float(at)}


def _load(path: Path) -> list[dict[str, Any]]:
    """The valid entries of the file; anything unusable reads as no leads (with a warning), never raises."""

    def ignore(why: str) -> list[dict[str, Any]]:
        warnings.warn(f"leads {path}: {why}; ignoring it", stacklevel=3)
        return []

    try:
        if path.parent.is_symlink():
            return ignore("its directory is a symlink")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return []
        except OSError as exc:
            return ignore("it is a symlink" if exc.errno == errno.ELOOP else f"unreadable ({exc.strerror})")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
                return ignore("not a regular file, or too large")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = json.loads(fh.read(MAX_BYTES + 1))
        finally:
            if fd >= 0:
                os.close(fd)
        if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("leads"), list):
            return ignore("bad schema")
        out: dict[str, dict[str, Any]] = {}
        for raw in data["leads"][: MAX_LEADS * 2]:
            entry = _clean_entry(raw)
            if entry is not None:
                out.setdefault(entry["address"], entry)
        return list(out.values())[:MAX_LEADS]
    except (ValueError, TypeError, RecursionError, OSError) as exc:
        return ignore(f"invalid ({str(exc)[:200]})")


def _save(path: Path, entries: list[dict[str, Any]]) -> None:
    if path.parent.is_symlink():
        raise OSError(f"{path.parent} is a symlink; refusing to follow it")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    body = json.dumps({"schema": SCHEMA, "leads": entries}, sort_keys=True, separators=(",", ":"))
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)  # replaces a symlink itself, never writes through it
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Threads in this process and other processes (traces, a discovery run) take turns on the file."""
    with _LOCK:
        try:
            import fcntl
        except ImportError:  # pragma: no cover
            yield
            return
        if path.parent.is_symlink():
            raise OSError(f"{path.parent} is a symlink; refusing to follow it")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path.with_name(path.name + ".lock"), os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def record(address: str, from_device: str | None, origin: str = "trace", *, now: float | None = None) -> bool:
    """Add a lead. False when the address is not an IP, is already a lead, or the file cannot be written; never raises.
    At the cap the oldest lead makes room."""
    try:
        entry = _clean_entry({"address": str(address).strip(), "from": from_device or None, "origin": origin,
                              "at": time.time() if now is None else now})
        if entry is None:
            return False
        path = leads_path()
        with _locked(path):
            entries = _load(path)
            if any(e["address"] == entry["address"] for e in entries):
                return False
            entries.append(entry)
            entries = sorted(entries, key=lambda e: e["at"])[-MAX_LEADS:]
            _save(path, entries)
        return True
    except Exception as exc:  # noqa: BLE001 - a lead is a convenience; the caller (a trace) must never fail for it
        warnings.warn(f"could not record a lead for {address}: {type(exc).__name__}", stacklevel=2)
        return False


def open_leads() -> list[Fact]:
    """The open leads as `lead` facts (key = address), oldest first. Never raises."""
    try:
        entries = _load(leads_path())
    except Exception:  # noqa: BLE001
        return []
    return [Fact("lead", e["address"], {"address": e["address"], "from": e["from"], "origin": e["origin"],
                                        "at": e["at"]}) for e in sorted(entries, key=lambda e: e["at"])]


def resolve_owned(addresses: Iterable[str]) -> int:
    """Drop the leads whose address is now owned by a known device; returns how many were dropped. Never raises."""
    try:
        owned = {str(ipaddress.ip_address(str(a).strip())) for a in addresses if _is_ip(a)}
        if not owned:
            return 0
        path = leads_path()
        if not path.exists():
            return 0
        with _locked(path):
            entries = _load(path)
            keep = [e for e in entries if e["address"] not in owned]
            if len(keep) != len(entries):
                _save(path, keep)
            return len(entries) - len(keep)
    except Exception as exc:  # noqa: BLE001
        warnings.warn(f"could not resolve leads: {type(exc).__name__}", stacklevel=2)
        return 0


def _is_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _in_vpc(address: str) -> bool:
    """True when the address is inside a CIDR of a VPC the saved estate learned (an AWS address space we know)."""
    from norn.discovery.estate import usable
    from norn.discovery.estate_store import load_estate

    estate = load_estate()
    if estate is None:
        return False
    ip = ipaddress.ip_address(address)
    for ent in usable(estate, "vpc"):
        for cidr in ent.fact.data.get("cidrs") or ():
            try:
                net = ipaddress.ip_network(str(cidr), strict=False)
            except ValueError:
                continue
            if net.version == ip.version and ip in net:
                return True
    return False


def maybe_record_from_trace(inv: Any, address: str | None, from_device: str | None) -> bool:
    """The engine's hook: record a lead for `address` when the inventory has a `discovery:` section, no known device
    owns the address, and it lies inside the login scope or a learned VPC CIDR. True when the address is (now or
    already) a lead of this kind, so the trace can say so. Local file only; any error is swallowed with a warning."""
    try:
        policy = getattr(inv, "discovery", None)
        if policy is None or not address or not _is_ip(address):
            return False
        address = str(ipaddress.ip_address(str(address).strip()))
        if inv.device_by_address(address) or inv.ambiguous_owners(address):
            return False
        if policy.ignored(address):  # the owner said never: not even a lead (inside a VPC CIDR too)
            return False
        if not (policy.may_login(address) or _in_vpc(address)):
            return False
        record(address, from_device, "trace")
        return True
    except Exception as exc:  # noqa: BLE001
        warnings.warn(f"lead hook failed: {type(exc).__name__}", stacklevel=2)
        return False
