"""estate.json: the saved estate, and the run lock (docs/autodiscovery-spec.md 16.2).

Same discipline as store.py (topology.json): the file is untrusted on load and an unusable one is ignored whole with a
warning; writes are atomic (0600 temp file, os.replace) and never follow a symlink; there is a size cap.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import secrets
import stat
import warnings
from collections.abc import Iterator
from pathlib import Path

from norn.discovery.estate import Estate, estate_from_dict, estate_to_dict
from norn.errors import DeviceError
from norn.inventory import cache_dir

MAX_BYTES = 32 * 1024 * 1024


def estate_path() -> Path:
    """$NORN_ESTATE, else estate.json in the cache directory (the same one topology.json and addresses.json use)."""
    env = os.environ.get("NORN_ESTATE")
    return Path(env).expanduser() if env else cache_dir() / "estate.json"


def load_estate(path: Path | None = None) -> Estate | None:
    """The saved estate, or None. Never raises: a missing file is silent, anything unusable (symlink, not a regular
    file, over the size cap, bad JSON, bad schema) warns and reads as no estate."""
    path = Path(path) if path else estate_path()

    def ignore(why: str) -> None:
        warnings.warn(f"estate {path}: {why}; ignoring it", stacklevel=3)
        return None

    try:
        if path.parent.is_symlink():
            return ignore("its directory is a symlink")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return None
        except OSError as exc:
            return ignore("it is a symlink" if exc.errno == errno.ELOOP else f"unreadable ({exc.strerror})")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return ignore("not a regular file")
            if st.st_size > MAX_BYTES:
                return ignore(f"larger than {MAX_BYTES} bytes")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = fh.read(MAX_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(data) > MAX_BYTES:
            return ignore(f"larger than {MAX_BYTES} bytes")
        return estate_from_dict(json.loads(data))
    except (ValueError, TypeError, RecursionError, OSError) as exc:
        return ignore(f"invalid ({str(exc)[:200]})")


def save_estate(estate: Estate, path: Path | None = None) -> None:
    """Write the estate atomically: a 0600 temp file in the same directory, then os.replace. Refuses a symlinked
    directory and a document over the size cap (the old file is then left as it was)."""
    path = Path(path) if path else estate_path()
    if path.parent.is_symlink():
        raise DeviceError(f"estate directory {path.parent} is a symlink; refusing to follow it")
    body = json.dumps(estate_to_dict(estate), sort_keys=True, separators=(",", ":"))
    if len(body.encode()) > MAX_BYTES:
        raise DeviceError(f"the estate is larger than {MAX_BYTES} bytes; not saved")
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


@contextlib.contextmanager
def run_lock(path: Path | None = None) -> Iterator[None]:
    """One discovery run at a time per estate: an exclusive, non-blocking lock on `<estate>.lock` next to it.
    DeviceError if another run holds it. The lock is released when the block ends, or the process dies."""
    path = Path(path) if path else estate_path()
    if path.parent.is_symlink():
        raise DeviceError(f"estate directory {path.parent} is a symlink; refusing to follow it")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        import fcntl
    except ImportError:  # pragma: no cover - no fcntl where there is no POSIX
        yield
        return
    lock = path.with_name(path.name + ".lock")
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise DeviceError(f"another discovery run holds {lock}; wait for it to finish") from None
        yield
    finally:
        os.close(fd)  # closing releases the lock
