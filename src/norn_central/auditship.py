"""Ship a job's audit file into Norn Central's own audit log (spec 8.2, N2).

A job's `norn` writes `<job dir>/audit.jsonl`; after the job ends its records are re-written through the server's
handler, so one log holds every device request and the cluster's agent ships it.
"""
from __future__ import annotations

import json
import logging
import os
import stat
from pathlib import Path

import norn.audit

log = logging.getLogger("norn_central.auditship")


def merge(path: Path) -> int:
    """Write each record of `path` with `norn.audit.write_record`, delete the file, return how many were merged.

    A line that is not a JSON object, or that `write_record` refuses, is skipped and counted in the warning. A
    symlink or anything that is not a regular file is never read."""
    path = Path(path)
    merged = skipped = 0
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return 0
    except OSError:  # a symlink (ELOOP) or unreadable: leave nothing behind, read nothing
        _remove(path)
        return 0
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return 0
        with os.fdopen(fd, "rb", closefd=False) as fh:
            for raw in fh:
                if not raw.strip():
                    continue
                try:
                    record = json.loads(raw)
                    if not isinstance(record, dict):
                        raise ValueError("not an object")
                    norn.audit.write_record(record)
                    merged += 1
                except (ValueError, RecursionError):  # JSONDecodeError and UnicodeDecodeError are ValueErrors
                    skipped += 1
    finally:
        os.close(fd)
        _remove(path)
    if skipped:
        log.warning("audit merge: skipped %d unusable line(s) of %s", skipped, path.name)
    return merged


def _remove(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass
