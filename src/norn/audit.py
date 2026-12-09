"""Append-only audit log of every request norn sends (or refuses to send).

One JSON object per line in ~/.local/state/norn/audit.log (override: NORN_AUDIT_LOG).
Records the request only: never responses, credentials or tokens. Writing is best effort; a
logging failure must never break a trace.
"""

from __future__ import annotations

import contextlib
import contextvars
import getpass
import json
import logging
import os
import sys
import time
from collections.abc import Iterator
from logging.handlers import RotatingFileHandler
from typing import Any

DEFAULT_PATH = "~/.local/state/norn/audit.log"
MAX_REQUEST = 1000  # characters kept per request
_mode: contextvars.ContextVar[str] = contextvars.ContextVar("norn_audit_mode", default="trace")
_direction: contextvars.ContextVar[str | None] = contextvars.ContextVar("norn_audit_direction", default=None)
_actor: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar("norn_audit_actor", default=None)
_ENV_ACTOR = (("actor", "NORN_AUDIT_ACTOR"), ("actor_id", "NORN_AUDIT_ACTOR_ID"), ("role", "NORN_AUDIT_ROLE"),
              ("job", "NORN_AUDIT_JOB"))
_handlers: dict[str, RotatingFileHandler] = {}
_demo = False  # set by the demo lab: records then carry demo=true so they are not read as real device activity


def mark_demo() -> None:
    global _demo
    _demo = True


class _PrivateRotatingHandler(RotatingFileHandler):
    """Files (including ones created by rotation) are 0600; errors are swallowed."""

    def _open(self) -> Any:
        # O_NOFOLLOW: a symlinked audit.log is refused (OSError, swallowed by log()) instead of appended through.
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)  # an older, wider file is tightened
        return os.fdopen(fd, self.mode, encoding=self.encoding)

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802
        pass


@contextlib.contextmanager
def mode(name: str) -> Iterator[None]:
    """Label records written inside the block (`trace` is the default, the web console uses `console`)."""
    token = _mode.set(name)
    try:
        yield
    finally:
        _mode.reset(token)


@contextlib.contextmanager
def direction(name: str) -> Iterator[None]:
    """Label records written inside the block `forward` or `return`. Only set when a return trace was asked for,
    so ordinary (forward-only) records are unchanged."""
    token = _direction.set(name)
    try:
        yield
    finally:
        _direction.reset(token)


@contextlib.contextmanager
def actor(id: str, name: str, role: str, job: str | None = None) -> Iterator[None]:  # noqa: A002
    """Label records written inside the block with who asked (Norn Central). A worker thread sets this itself."""
    values = {"actor": name, "actor_id": id, "role": role}
    if job:
        values["job"] = job
    token = _actor.set(values)
    try:
        yield
    finally:
        _actor.reset(token)


def current_actor() -> dict[str, str] | None:
    """The actor fields in effect: the context if set, else NORN_AUDIT_* variables, else None."""
    ctx = _actor.get()
    if ctx is not None:
        return dict(ctx)
    env = {key: os.environ[var] for key, var in _ENV_ACTOR if os.environ.get(var)}
    return env or None


def _handler() -> RotatingFileHandler:
    """The rotating file handler for the current NORN_AUDIT_LOG path (one per path; tests change the variable)."""
    path = os.path.expanduser(os.environ.get("NORN_AUDIT_LOG") or DEFAULT_PATH)
    if path not in _handlers:
        folder = os.path.dirname(path) or "."
        if os.path.islink(folder):
            raise OSError(f"audit log directory {folder} is a symlink; refusing to follow it")
        existed = os.path.isdir(folder)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        if not existed:
            os.chmod(folder, 0o700)  # makedirs applies the mode to parents only through the umask
        h = _PrivateRotatingHandler(path, maxBytes=5_000_000, backupCount=5, encoding="utf-8", delay=True)
        h.setFormatter(logging.Formatter("%(message)s"))
        _handlers[path] = h
    return _handlers[path]


def log(kind: str, device: str, request: str, status: str) -> None:
    """kind: ssh|panos|scm|aws (web server: trace). status: ok|refused|error (web trace cancel: cancelled)."""
    try:
        try:
            user = getpass.getuser()
        except Exception:
            user = "?"
        record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "pid": os.getpid(), "user": user, "mode": _mode.get(),
                  "device": device, "kind": kind, "request": str(request)[:MAX_REQUEST], "status": status}
        if _direction.get():
            record["direction"] = _direction.get()
        if _demo:
            record["demo"] = True
        who = current_actor()
        if who:
            record.update(who)
        _emit(record)
    except Exception:  # noqa: S110  audit failure must never break a trace
        pass


def _emit(record: dict[str, Any]) -> None:
    line = json.dumps(record)
    _handler().handle(logging.makeLogRecord({"msg": line, "levelno": logging.INFO}))
    if os.environ.get("NORN_AUDIT_STDOUT") == "1":
        with contextlib.suppress(Exception):
            sys.stdout.write(line + "\n")
            sys.stdout.flush()


def write_record(record: dict[str, Any]) -> None:
    """Write an already-formed record (merging job audit files). Needs string ts, kind, request and status."""
    if not isinstance(record, dict) or not all(isinstance(record.get(k), str) for k in ("ts", "kind", "request", "status")):
        raise ValueError("audit record needs string ts, kind, request and status")
    try:
        _emit(dict(record))
    except Exception:  # noqa: S110  audit failure must never break the caller
        pass


def event(name: str, /, **fields: Any) -> None:
    """A Norn Central event record (kind "central"). Fields must be JSON scalars; never tokens or credentials."""
    status = fields.pop("status", "ok")
    for key, value in fields.items():
        if value is not None and not isinstance(value, (str, int, float, bool)):
            raise ValueError(f"audit event field {key!r} must be a string, number, boolean or None")
    record: dict[str, Any] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "pid": os.getpid(), **fields,
                              "kind": "central", "request": str(name)[:MAX_REQUEST], "status": str(status)}
    who = current_actor()
    if who:
        record.update(who)
    try:
        _emit(record)
    except Exception:  # noqa: S110
        pass


def refused(exc: Exception, kind: str, device: str, request: str) -> None:
    """Log a ReadOnlyViolation once; callers further up the stack see `exc.audited` and skip it."""
    if not getattr(exc, "audited", False):
        exc.audited = True  # type: ignore[attr-defined]
        log(kind, device, request, "refused")
