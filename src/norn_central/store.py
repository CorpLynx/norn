"""SQLite store for Norn Central: traces, jobs, route snapshots and schedule state (spec 6.3, 13).

One connection behind one lock keeps every method thread-safe. The file is created 0600 before SQLite opens it
(rule C9), and never through a symlink.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

JOB_STATES = ("queued", "running", "done", "failed", "cancelled", "timeout")
ACTIVE_STATES = ("queued", "running")


@dataclass
class JobRecord:
    """What `GET /api/jobs/<id>` answers (spec 7)."""

    id: str
    kind: str
    owner: str
    owner_name: str
    params: dict
    state: str = "queued"
    created: float = 0.0
    started: float | None = None
    finished: float | None = None
    exit_code: int | None = None
    result: Any = None
    text: str | None = None
    stderr_tail: str = ""
    error: str | None = None
    shared: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


_JOB_FIELDS = tuple(f.name for f in fields(JobRecord))
_JSON_FIELDS = ("params", "result")
_SUMMARY_COLUMNS = ", ".join(f for f in _JOB_FIELDS if f not in ("result", "text"))

_SCHEMA = """
CREATE TABLE IF NOT EXISTS traces (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, owner_name TEXT NOT NULL, created REAL NOT NULL,
    shared INTEGER NOT NULL DEFAULT 0, entry TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS traces_owner ON traces (owner);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, owner TEXT NOT NULL, owner_name TEXT NOT NULL, params TEXT NOT NULL,
    state TEXT NOT NULL, created REAL NOT NULL, started REAL, finished REAL, exit_code INTEGER, result TEXT,
    text TEXT, stderr_tail TEXT NOT NULL DEFAULT '', error TEXT, shared INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS jobs_owner ON jobs (owner);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs (state);
CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY, created REAL NOT NULL, pinned INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS schedules (name TEXT PRIMARY KEY, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user TEXT NOT NULL, created REAL NOT NULL, last_seen REAL NOT NULL, ip TEXT, agent TEXT,
    source TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user);
"""


def _is_admin(identity: Any) -> bool:
    return getattr(identity, "role", None) == "admin"


def _row_to_job(row: sqlite3.Row) -> JobRecord:
    data = {k: row[k] for k in row.keys()}
    for key in _JSON_FIELDS:
        if key in data:
            data[key] = json.loads(data[key]) if data[key] is not None else None
    data["shared"] = bool(data["shared"])
    return JobRecord(**data)


class Store:
    """All persistent state in one SQLite file: traces, jobs, route snapshots, schedule state and sessions.

    Ownership filtering (who may see what) is done here in SQL for list calls; single-item checks are in authz and
    CentralApp. Per-trace and per-job files live in the data directory, not in this database."""

    def __init__(self, path: Path):
        self.path = Path(path)
        if self.path.is_symlink():
            raise OSError(f"{self.path} is a symlink; refusing to follow it")
        # Create the file 0600 before SQLite opens it, or SQLite would make it with the process umask (C9).
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _run(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # ---- traces --------------------------------------------------------------------------------
    def put_trace(self, entry: dict, owner: Any) -> None:
        self._run("INSERT OR REPLACE INTO traces (id, owner, owner_name, created, shared, entry) VALUES (?,?,?,?,0,?)",
                  (entry["id"], owner.id, owner.name, time.time(), json.dumps(entry)))

    def get_trace(self, tid: str) -> dict | None:
        rows = self._run("SELECT owner, owner_name, shared, entry FROM traces WHERE id = ?", (tid,))
        if not rows:
            return None
        row = rows[0]
        out = json.loads(row["entry"])
        out.update(owner=row["owner"], owner_name=row["owner_name"], shared=bool(row["shared"]))
        return out

    def list_traces(self, viewer: Any, *, limit: int = 200) -> list[dict]:
        """Summaries of the traces `viewer` may see (own, shared, all for admin), newest first."""
        where, args = ("", ()) if _is_admin(viewer) else ("WHERE owner = ? OR shared = 1", (viewer.id,))
        rows = self._run(f"SELECT owner, owner_name, shared, entry FROM traces {where} "
                         "ORDER BY created DESC, rowid DESC LIMIT ?", (*args, int(limit)))
        out = []
        for row in rows:
            entry = json.loads(row["entry"])
            out.append({"id": entry.get("id"), "created": entry.get("created"),
                        "outcome": (entry.get("trace") or {}).get("Outcome"), "title": entry.get("title"),
                        "preset": entry.get("preset"), "owner": row["owner"], "owner_name": row["owner_name"],
                        "shared": bool(row["shared"])})
        return out

    def set_trace_shared(self, tid: str, shared: bool) -> None:
        self._run("UPDATE traces SET shared = ? WHERE id = ?", (int(bool(shared)), tid))

    # ---- jobs ----------------------------------------------------------------------------------
    def add_job(self, job: JobRecord) -> None:
        values = []
        for name in _JOB_FIELDS:
            value = getattr(job, name)
            if name in _JSON_FIELDS:
                value = json.dumps(value) if value is not None else None
            elif name == "shared":
                value = int(bool(value))
            values.append(value)
        marks = ",".join("?" * len(_JOB_FIELDS))
        self._run(f"INSERT INTO jobs ({', '.join(_JOB_FIELDS)}) VALUES ({marks})", tuple(values))

    def update_job(self, job_id: str, **changes: Any) -> None:
        if not changes:
            return
        bad = (set(changes) - set(_JOB_FIELDS)) | (set(changes) & {"id"})
        if bad:
            raise ValueError(f"cannot update job fields: {sorted(bad)}")
        values = []
        for name, value in changes.items():
            if name in _JSON_FIELDS:
                value = json.dumps(value) if value is not None else None
            elif name == "shared":
                value = int(bool(value))
            values.append(value)
        sets = ", ".join(f"{name} = ?" for name in changes)
        self._run(f"UPDATE jobs SET {sets} WHERE id = ?", (*values, job_id))

    def get_job(self, job_id: str) -> JobRecord | None:
        rows = self._run("SELECT * FROM jobs WHERE id = ?", (job_id,))
        return _row_to_job(rows[0]) if rows else None

    def list_jobs(self, viewer: Any, scope: str = "mine", limit: int = 200) -> list[JobRecord]:
        """Job summaries (no `result` or `text`), newest first. Scope `all` is for admins; for anyone else it
        means what they may see."""
        if scope == "shared":
            where, args = "WHERE shared = 1", ()
        elif scope == "all" and _is_admin(viewer):
            where, args = "", ()
        elif scope == "all":
            where, args = "WHERE owner = ? OR shared = 1", (viewer.id,)
        else:
            where, args = "WHERE owner = ?", (viewer.id,)
        rows = self._run(f"SELECT {_SUMMARY_COLUMNS} FROM jobs {where} ORDER BY created DESC, rowid DESC LIMIT ?",
                         (*args, int(limit)))
        return [_row_to_job(r) for r in rows]

    def jobs_in_states(self, states: tuple[str, ...]) -> list[JobRecord]:
        marks = ",".join("?" * len(states))
        return [_row_to_job(r) for r in self._run(f"SELECT {_SUMMARY_COLUMNS} FROM jobs WHERE state IN ({marks}) "
                                                  "ORDER BY created, rowid", tuple(states))]

    def count_jobs(self, states: tuple[str, ...], owner: str | None = None) -> int:
        marks = ",".join("?" * len(states))
        sql, args = f"SELECT COUNT(*) AS n FROM jobs WHERE state IN ({marks})", tuple(states)
        if owner is not None:
            sql, args = sql + " AND owner = ?", (*args, owner)
        return self._run(sql, args)[0]["n"]

    # ---- route snapshots -----------------------------------------------------------------------
    def add_snapshot(self, snap: dict) -> None:
        created = snap.get("created")
        created = float(created) if isinstance(created, (int, float)) else time.time()
        self._run("INSERT OR REPLACE INTO snapshots (id, created, pinned, data) VALUES (?,?,?,?)",
                  (snap["id"], created, int(bool(snap.get("pinned"))), json.dumps(snap)))

    @staticmethod
    def _snapshot(row: sqlite3.Row) -> dict:
        out = json.loads(row["data"])
        out["pinned"] = bool(row["pinned"])
        return out

    def list_snapshots(self) -> list[dict]:
        return [self._snapshot(r) for r in self._run("SELECT pinned, data FROM snapshots "
                                                     "ORDER BY created DESC, rowid DESC")]

    def get_snapshot(self, sid: str) -> dict | None:
        rows = self._run("SELECT pinned, data FROM snapshots WHERE id = ?", (sid,))
        return self._snapshot(rows[0]) if rows else None

    def set_snapshot_pinned(self, sid: str, pinned: bool) -> None:
        self._run("UPDATE snapshots SET pinned = ? WHERE id = ?", (int(bool(pinned)), sid))

    def delete_snapshot(self, sid: str) -> None:
        self._run("DELETE FROM snapshots WHERE id = ?", (sid,))

    # ---- schedules -----------------------------------------------------------------------------
    def schedule_state(self, name: str) -> dict:
        rows = self._run("SELECT state FROM schedules WHERE name = ?", (name,))
        return json.loads(rows[0]["state"]) if rows else {}

    def set_schedule_state(self, name: str, **changes: Any) -> None:
        with self._lock:
            state = self.schedule_state(name)
            state.update(changes)
            self._run("INSERT OR REPLACE INTO schedules (name, state) VALUES (?, ?)", (name, json.dumps(state)))

    # ---- sessions (id is the sha256 of the cookie token, never the token) ------------------------
    def add_session(self, sid: str, user: str, now: float, ip: str, agent: str, source: str) -> None:
        self._run("INSERT INTO sessions (id, user, created, last_seen, ip, agent, source) VALUES (?,?,?,?,?,?,?)",
                  (sid, user, now, now, ip, agent, source))

    def get_session(self, sid: str) -> dict | None:
        rows = self._run("SELECT user, created, last_seen, ip, source FROM sessions WHERE id = ?", (sid,))
        return dict(rows[0]) if rows else None

    def touch_session(self, sid: str, now: float) -> None:
        self._run("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, sid))

    def delete_session(self, sid: str) -> int:
        with self._lock:
            return self._db.execute("DELETE FROM sessions WHERE id = ?", (sid,)).rowcount

    def delete_user_sessions(self, user: str) -> list[dict]:
        """End every session of `user`; returns what was deleted (user, source) for the audit trail."""
        with self._lock:
            rows = [dict(r) for r in self._db.execute("SELECT user, source FROM sessions WHERE user = ?", (user,))]
            self._db.execute("DELETE FROM sessions WHERE user = ?", (user,))
        return rows

    def list_sessions(self) -> list[dict]:
        return [dict(r) for r in self._run("SELECT user, created, last_seen, ip, source FROM sessions "
                                           "ORDER BY created DESC, rowid DESC")]

    def purge_sessions(self, created_before: float) -> int:
        with self._lock:
            return self._db.execute("DELETE FROM sessions WHERE created < ?", (created_before,)).rowcount

    # ---- retention -----------------------------------------------------------------------------
    def purge(self, older_than: float) -> int:
        """Delete traces and finished jobs created before `older_than` (epoch seconds), shared ones too."""
        with self._lock:
            n = self._db.execute("DELETE FROM traces WHERE created < ?", (older_than,)).rowcount
            n += self._db.execute("DELETE FROM jobs WHERE created < ? AND state NOT IN ('queued', 'running')",
                                  (older_than,)).rowcount
        return n
