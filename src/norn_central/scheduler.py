"""Scheduled jobs: route collection, the AWS map, the topology crawl (spec 8.5).

`every: <n>m|h|d` runs that often, `at: HH:MM` runs daily (UTC). One that is due when Norn Central starts runs once.
A schedule never overlaps itself: if its last job is still queued or running the turn is skipped, and the skip is
written to its state. Scheduled jobs are shared with the whole team.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .jobs import JobRunner, LimitError
from .store import Store

log = logging.getLogger("norn_central.scheduler")

WAKE = 30.0
_UNITS = {"m": 60, "h": 3600, "d": 86400}


@dataclass(frozen=True)
class SystemIdentity:
    id: str = "system:scheduler"
    name: str = "scheduler"
    role: str = "admin"


def _get(obj: Any, name: str, default: Any = None) -> Any:
    return obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)


def parse_every(text: str) -> float:
    m = re.fullmatch(r"(\d+)([mhd])", str(text).strip())
    if not m or int(m.group(1)) < 1:
        raise ValueError(f"bad schedule interval {text!r}; use <n>m, <n>h or <n>d")
    return int(m.group(1)) * _UNITS[m.group(2)]


def _last_at(hhmm: str, now: float) -> float:
    """The most recent occurrence of HH:MM UTC at or before `now`."""
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", str(hhmm).strip())
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise ValueError(f"bad schedule time {hhmm!r}; use HH:MM")
    day = datetime.fromtimestamp(now, timezone.utc).replace(hour=int(m.group(1)), minute=int(m.group(2)),
                                                            second=0, microsecond=0)
    slot = day.timestamp()
    return slot if slot <= now else slot - 86400


class Scheduler:
    """A thread that wakes every `wake` seconds and submits due schedules as the system identity (spec 8.5).

    State per schedule (last run, last job, status) is kept in the store, so a restart does not forget when a
    schedule last ran. `tick` is one pass and is what the tests call."""

    def __init__(self, schedules: Iterable[Any], runner: JobRunner, store: Store, *,
                 enabled: Callable[[Any], bool] = lambda s: True, clock: Callable[[], float] = time.time,
                 identity: Any = None, wake: float = WAKE):
        self.schedules = list(schedules)
        self.runner = runner
        self.store = store
        self.enabled = enabled
        self.clock = clock
        self.identity = identity or SystemIdentity()
        self.wake = wake
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _due(self, sched: Any, last_run: float | None, now: float) -> bool:
        every, at = _get(sched, "every"), _get(sched, "at")
        if every:
            interval = parse_every(every)
            return last_run is None or now - last_run >= interval
        if at:
            slot = _last_at(at, now)
            return last_run is None or last_run < slot
        return False

    def _note(self, name: str, status: str) -> None:
        if self.store.schedule_state(name).get("status") != status:
            self.store.set_schedule_state(name, status=status)

    def tick(self) -> list[str]:
        """One pass over the schedules; returns the ids of the jobs it started."""
        started = []
        for sched in self.schedules:
            try:
                job_id = self._tick_one(sched)
            except Exception as exc:  # noqa: BLE001  one bad schedule must not stop the others
                log.exception("schedule %s failed", _get(sched, "name"))
                self._note(_get(sched, "name"), f"error: {exc}"[:200])
                continue
            if job_id:
                started.append(job_id)
        return started

    def _tick_one(self, sched: Any) -> str | None:
        name = _get(sched, "name")
        if _get(sched, "enabled", True) is False or not self.enabled(sched):
            self._note(name, "skipped: disabled")
            return None
        # Never overlap: while the last job is queued or running, a due turn is skipped (and the skip is recorded).
        now = self.clock()
        state = self.store.schedule_state(name)
        last_job = self.store.get_job(state["last_job"]) if state.get("last_job") else None
        if last_job is not None and last_job.state in ("queued", "running"):
            if self._due(sched, state.get("last_run"), now):
                self._note(name, "skipped: still running")
            return None
        if last_job is not None and state.get("status") in ("started", "running"):
            self.store.set_schedule_state(name, status=last_job.state)
        if not self._due(sched, state.get("last_run"), now):
            return None
        try:
            job = self.runner.submit(self.identity, _get(sched, "kind"), {}, shared=True)
        except LimitError:
            self._note(name, "skipped: server busy")
            return None
        self.store.set_schedule_state(name, last_run=now, last_job=job.id, status="started")
        return job.id

    def run_now(self, name: str) -> Any:
        """Start a schedule's job right away (the admin's "run now"); the job record, or None if unknown."""
        for sched in self.schedules:
            if _get(sched, "name") == name:
                job = self.runner.submit(self.identity, _get(sched, "kind"), {}, shared=True)
                self.store.set_schedule_state(name, last_run=self.clock(), last_job=job.id, status="started")
                return job
        return None

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="norn-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(5)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                log.exception("scheduler pass failed")
            self._stop.wait(self.wake)
