"""Per-device session slots shared by threads and processes (Norn Central).

IOS has few vty lines and a firewall a small API pool, so several traces asking one device at once must queue.
Active only when NORN_DEVICE_LOCK_DIR is set; otherwise device_slot() does nothing and Norn behaves as before.
A slot is one flock'd lock file held open for the duration; flock locks are per open file, so this works across
threads as well as processes, and the kernel frees them if a process dies.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import stat
import time
from collections.abc import Iterator
from typing import Any

from norn.errors import DeviceError

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

log = logging.getLogger(__name__)
DEFAULT_SLOTS = {"ssh": 2, "panos": 4}
POLL = 0.2  # seconds between attempts
GIVE_UP = 60.0  # seconds to wait when no deadline was given
_warned = False


def slot_counts() -> dict[str, int]:
    """NORN_DEVICE_SLOTS ("ssh=2,panos=4"); anything invalid means the defaults."""
    raw = os.environ.get("NORN_DEVICE_SLOTS", "").strip()
    counts = dict(DEFAULT_SLOTS)
    if not raw:
        return counts
    parsed: dict[str, int] = {}
    for part in raw.split(","):
        m = re.fullmatch(r"\s*([a-z]+)\s*=\s*(\d+)\s*", part)
        if not m or int(m.group(2)) < 1:
            return counts
        parsed[m.group(1)] = int(m.group(2))
    counts.update(parsed)
    return counts


def _lock_dir(path: str) -> str:
    path = os.path.expanduser(path)
    if os.path.islink(path):
        raise OSError(f"device lock directory {path} is a symlink; refusing to follow it")
    existed = os.path.isdir(path)
    os.makedirs(path, mode=0o700, exist_ok=True)
    if not existed:
        os.chmod(path, 0o700)
    if not stat.S_ISDIR(os.lstat(path).st_mode):
        raise OSError(f"device lock directory {path} is not a directory")
    return path


def _try_slot(folder: str, kind: str, digest: str, count: int) -> int | None:
    for n in range(count):
        name = os.path.join(folder, f"{kind}-{digest}-{n}.lock")
        fd = os.open(name, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            continue
        return fd
    return None


@contextlib.contextmanager
def device_slot(kind: str, key: str, deadline: Any = None) -> Iterator[None]:
    """Hold one of the N slots for (kind, key). While waiting, deadline.check() ends the wait (trace deadline or
    cancel); without a deadline the wait gives up after 60 s with DeviceError."""
    global _warned
    lock_dir = os.environ.get("NORN_DEVICE_LOCK_DIR")
    if not lock_dir:
        yield
        return
    if fcntl is None:
        if not _warned:
            _warned = True
            log.warning("device slots need fcntl, which this platform lacks; no per-device limit is applied")
        yield
        return
    folder = _lock_dir(lock_dir)
    count = slot_counts().get(kind, DEFAULT_SLOTS.get(kind, 2))
    digest = hashlib.sha256(key.encode()).hexdigest()[:16]
    start = time.monotonic()
    while True:
        fd = _try_slot(folder, kind, digest, count)
        if fd is not None:
            break
        if deadline is not None:
            deadline.check()
        elif time.monotonic() - start >= GIVE_UP:
            raise DeviceError(f"{key}: busy: all {count} sessions in use")
        time.sleep(POLL)
    try:
        yield
    finally:
        os.close(fd)  # closing the descriptor drops the flock
