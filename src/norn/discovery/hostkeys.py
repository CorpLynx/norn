"""Pinned SSH host keys for discovery (docs/autodiscovery-spec.md 6.3 step 4, 12, 13.B, 17 "Host keys (AD4)").

`discovery.cisco.host_keys: pin_on_first_use` lets Norn learn a router's host key the first time it meets it inside the
login scope. The key is kept in `<estate dir>/known_hosts` (OpenSSH format, 0600, written atomically, never through a
symlink). The login then runs with `ssh_strict: True` against that file (Netmiko `alt_host_keys` + `alt_key_file`),
so the credentials go only to the key that was pinned. A key that differs from the pinned one is refused before any
credential is sent; the pin is cleared only by `norn discover hostkeys forget <address>`.

The probe is a paramiko `Transport` that does the key exchange and reads the server key. It never authenticates, so no
credential can reach a host through it. `probe_override` is the simulation seam (the demo lab and tests set it).

Never `ssh_strict: false`, never `AutoAddPolicy`.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import ipaddress
import os
import re
import secrets
import socket
import stat
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from norn import audit
from norn.discovery.estate_store import estate_path
from norn.discovery.model import clean_text
from norn.errors import DeviceError

KNOWN_HOSTS = "known_hosts"
MAX_BYTES = 1024 * 1024
MAX_ENTRIES = 20000
PROBE_TIMEOUT = 10.0
_KEY_TYPE = re.compile(r"[a-z0-9][a-z0-9@.\-]{1,63}")

# Simulation seam: (address, port) -> (key_type, base64 key, "SHA256:..."). The lab and tests set it.
probe_override: Callable[[str, int], tuple[str, str, str]] | None = None

_lock = threading.Lock()


@dataclass(frozen=True)
class PinnedKey:
    address: str
    key_type: str
    key: str          # base64
    fingerprint: str  # SHA256:...


@dataclass(frozen=True)
class HostKeyCheck:
    """What `check` found. state: `new` (pinned just now), `match` (the device's key is the pinned one) or `changed`
    (it is not: refuse the login). `key_type`, `key` and `fingerprint` are the DEVICE's (the new key when changed);
    `pinned` is the key that was pinned before, if any."""
    state: str
    address: str
    key_type: str
    key: str
    fingerprint: str
    pinned: PinnedKey | None = None


def pinned_path() -> Path:
    return estate_path().parent / KNOWN_HOSTS


def host_name(address: str, port: int = 22) -> str:
    """The name a known_hosts line uses: the bare address, or `[address]:port` for another port."""
    ip = str(ipaddress.ip_address(str(address).strip()))
    return ip if port == 22 else f"[{ip}]:{int(port)}"


def fingerprint(key_b64: str) -> str:
    """OpenSSH's SHA256 fingerprint of a base64 key blob."""
    try:
        blob = base64.b64decode(key_b64, validate=True)
    except (binascii.Error, ValueError):
        raise DeviceError("host key is not valid base64") from None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _check_key(key_type: str, key_b64: str) -> str:
    if not _KEY_TYPE.fullmatch(key_type or ""):
        raise DeviceError(f"unusable host key type {clean_text(key_type, 40)!r}")
    return fingerprint(key_b64)


# ---- the probe ----------------------------------------------------------------------------------

def probe(address: str, port: int = 22, timeout: float = PROBE_TIMEOUT) -> tuple[str, str, str]:
    """The SSH host key an address presents: (key_type, base64 key, SHA256 fingerprint). Key exchange only: a paramiko
    Transport is started, the server key read and the connection closed. No authentication of any kind is attempted,
    so no credential can be sent."""
    ip = str(ipaddress.ip_address(str(address).strip()))
    if probe_override is not None:
        key_type, key, fp = probe_override(ip, port)
        _check_key(key_type, key)
        return key_type, key, fp
    import paramiko

    sock = None
    transport = None
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)  # key exchange only; no auth_* call follows
        server_key = transport.get_remote_server_key()
        key_type, key = server_key.get_name(), server_key.get_base64()
        return key_type, key, _check_key(key_type, key)
    except (OSError, paramiko.SSHException, EOFError) as exc:
        raise DeviceError(f"{ip}: could not read the SSH host key: {clean_text(exc, 160)}") from None
    finally:
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()
        if sock is not None:
            with contextlib.suppress(Exception):
                sock.close()


# ---- the file -----------------------------------------------------------------------------------

def _read_lines(path: Path) -> list[str]:
    """The file's lines. A missing file is empty; a symlink, a non-regular file or an oversized one is a DeviceError
    (never read as "nothing pinned", which would let a first-use pin replace it)."""
    if path.parent.is_symlink():
        raise DeviceError(f"{path.parent} is a symlink; refusing to follow it")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise DeviceError(f"cannot read {path}: {exc.strerror} (a symlink is never followed)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            raise DeviceError(f"{path} is not a regular file under {MAX_BYTES} bytes")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(MAX_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    return data.decode("utf-8", "replace").splitlines()


def write_private(path: Path, body: str) -> None:
    """Atomically write a 0600 file next to `path` (temp file, fsync, os.replace). Refuses a symlinked directory and
    never writes through a symlink."""
    if path.parent.is_symlink():
        raise DeviceError(f"{path.parent} is a symlink; refusing to follow it")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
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


def _entries(lines: list[str]) -> Iterator[tuple[int, str, str, str]]:
    """(line index, host names, key type, key) of every usable line; comments and malformed lines are skipped."""
    for i, line in enumerate(lines):
        parts = line.split()
        if len(parts) < 3 or parts[0].startswith("#"):
            continue
        yield i, parts[0], parts[1], parts[2]


def list_pinned(path: Path | None = None) -> list[PinnedKey]:
    """Every pinned key, in file order. Only plain (unhashed) host names are listed."""
    out = []
    for _i, names, key_type, key in _entries(_read_lines(path or pinned_path())):
        if names.startswith("|") or not _KEY_TYPE.fullmatch(key_type):
            continue
        try:
            fp = fingerprint(key)
        except DeviceError:
            continue
        out.append(PinnedKey(names.split(",")[0], key_type, key, fp))
    return out


def get(address: str, port: int = 22, path: Path | None = None) -> PinnedKey | None:
    """The key pinned for this address, or None. (One key type per address: a second pin replaces the first.)"""
    name = host_name(address, port)
    return next((k for k in list_pinned(path) if k.address == name), None)


def pin(address: str, key_type: str, key: str, port: int = 22, path: Path | None = None) -> PinnedKey:
    """Pin a key for an address (replacing any key already pinned for it) and audit `hostkey.pin`. The fingerprint is
    recomputed from the key, never taken from the caller."""
    fp = _check_key(key_type, key)
    name = host_name(address, port)
    path = path or pinned_path()
    with _file_lock(path):
        lines = _read_lines(path)
        drop = {i for i, names, _t, _k in _entries(lines) if name in names.split(",")}
        kept = [ln for i, ln in enumerate(lines) if i not in drop]
        if len([1 for _ in _entries(kept)]) >= MAX_ENTRIES:
            raise DeviceError(f"{path} already holds {MAX_ENTRIES} keys; not pinning more")
        kept.append(f"{name} {key_type} {key}")
        write_private(path, "\n".join(kept) + "\n")
    audit.log("hostkey", name, f"hostkey.pin {key_type} {fp}", "ok")
    return PinnedKey(name, key_type, key, fp)


def forget(address: str, port: int = 22, path: Path | None = None) -> bool:
    """Remove the pin for an address. True if there was one. Audited as `hostkey.forget`."""
    name = host_name(address, port)
    path = path or pinned_path()
    with _file_lock(path):
        lines = _read_lines(path)
        drop = {i for i, names, _t, _k in _entries(lines) if name in names.split(",")}
        if not drop:
            return False
        kept = [ln for i, ln in enumerate(lines) if i not in drop]
        write_private(path, "\n".join(kept) + ("\n" if kept else ""))
    audit.log("hostkey", name, "hostkey.forget", "ok")
    return True


@contextlib.contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    """One writer at a time: a thread lock, and (where there is fcntl) a flock on a lock file beside the known_hosts."""
    with _lock:
        try:
            import fcntl
        except ImportError:  # pragma: no cover
            yield
            return
        if path.parent.is_symlink():
            raise DeviceError(f"{path.parent} is a symlink; refusing to follow it")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path.with_name(path.name + ".lock"), os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


# ---- the policy step ----------------------------------------------------------------------------

def check(address: str, port: int = 22, path: Path | None = None) -> HostKeyCheck:
    """`pin_on_first_use` for one address inside the login scope (the caller has checked `policy.may_login`). Probes the
    device's key (no authentication), then: no pinned key -> pin it, audit `hostkey.pin`, state `new`; the pinned key ->
    `match`; a different key -> audit `hostkey.changed` (refused) and state `changed`, nothing pinned or replaced.
    Raises DeviceError when the key cannot be read."""
    path = path or pinned_path()
    key_type, key, fp = probe(address, port)
    name = host_name(address, port)
    existing = get(address, port, path)
    if existing is None:
        pin(address, key_type, key, port, path)
        return HostKeyCheck("new", name, key_type, key, fp)
    if existing.key_type == key_type and existing.key == key:
        return HostKeyCheck("match", name, key_type, key, fp, existing)
    audit.log("hostkey", name, f"hostkey.changed pinned={existing.fingerprint} seen={fp}", "refused")
    return HostKeyCheck("changed", name, key_type, key, fp, existing)


def client_params(path: Path | None = None) -> dict[str, object]:
    """The Netmiko options that make the login verify against the pinned file as well as the system known_hosts:
    `alt_host_keys` and `alt_key_file`, with `ssh_strict` kept True by the caller. A key that does not match is rejected
    by paramiko's RejectPolicy before authentication; an unknown host is rejected too."""
    return {"alt_host_keys": True, "alt_key_file": str(path or pinned_path()), "system_host_keys": True,
            "ssh_strict": True}
