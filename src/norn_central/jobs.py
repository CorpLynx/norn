"""Run `norn` jobs for Norn Central (spec 8.1, 8.2; rule C7).

A job is one `norn` subprocess with argv built from a fixed template, never a shell, in its own session so a
timeout or a cancel ends the whole process group. The environment is an allowlist: the server's own secrets
(OIDC settings, `NORN_CENTRAL_*`) never reach a job.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import secrets
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import norn.audit

from . import auditship
from .store import JobRecord, Store

log = logging.getLogger("norn_central.jobs")

STDOUT_CAP = 16 * 1024 * 1024
STDERR_TAIL = 8 * 1024
RETRY_AFTER = 5
_PLAIN_ENV = ("PATH", "LANG", "TZ")
_DROPPED_ENV = ("NORN_AUDIT_STDOUT",)


@dataclass(frozen=True)
class JobContext:
    job_id: str
    job_dir: Path
    data_dir: Path


class LimitError(Exception):
    """A limit of spec 8.1 is full: the API answers 429 with `Retry-After: retry_after`."""

    def __init__(self, message: str, retry_after: int = RETRY_AFTER):
        super().__init__(message)
        self.retry_after = retry_after


def _private_dir(path: Path) -> None:
    if path.is_symlink():
        raise OSError(f"{path} is a symlink; refusing to follow it")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _limit(limits: Any, name: str) -> int:
    return int(limits[name] if isinstance(limits, Mapping) else getattr(limits, name))


def _event(name: str, **fields: Any) -> None:
    fn = getattr(norn.audit, "event", None)
    if fn is not None:
        try:
            fn(name, **fields)
        except Exception:  # noqa: BLE001  audit trouble must not stop a job
            log.warning("audit event %s failed", name)


class JobRunner:
    """Queue and run `norn` subprocess jobs (spec 8). `submit` validates and queues; worker threads run each job.

    One job is one `[python -m norn, -o, json, <kind's fixed argv>]` process in its own directory and process group,
    with an allowlisted environment. When it ends its audit file is merged, the kind's `on_done` hook runs,
    then the final state is stored.
    A restart fails whatever was queued or running (`start`): run state is not recovered (one replica, spec 14)."""

    def __init__(self, store: Store, kinds: Mapping[str, Any], *, data_dir: Path, base_argv: list[str],
                 inventory_env: Iterable[str] = (), limits: Any, validate: Callable[[Any, dict], dict] | None = None,
                 on_done: Callable[[JobRecord, Any, JobContext], None] | None = None,
                 env: Mapping[str, str] | None = None, clock: Callable[[], float] = time.time,
                 max_workers: int = 4, kill_grace: float = 5.0, device_slots: str = "ssh=2,panos=4"):
        self.store = store
        self.kinds = kinds
        self.data_dir = Path(data_dir)
        self.base_argv = list(base_argv)
        self.inventory_env = tuple(inventory_env)
        self.limits = limits
        self.validate = validate
        self.on_done = on_done
        self.env = env
        self.clock = clock
        self.kill_grace = kill_grace
        self.device_slots = device_slots
        self.workers = max(1, min(max_workers, _limit(limits, "jobs_running")))
        self._queue: queue.Queue = queue.Queue()
        self._lock = threading.Lock()
        self._cancels: dict[str, threading.Event] = {}
        self._threads: list[threading.Thread] = []
        self._stopping = threading.Event()

    # ---- API -----------------------------------------------------------------------------------
    def submit(self, identity: Any, kind_name: str, params: dict, *, shared: bool = False) -> JobRecord:
        """Validate, check the limits, queue. Raises KeyError (unknown kind), the validator's error, LimitError."""
        kind = self.kinds[kind_name]
        clean = self.validate(kind, params) if self.validate else dict(params)
        with self._lock:
            if self.store.count_jobs(("queued", "running"), identity.id) >= _limit(self.limits, "jobs_per_user"):
                raise LimitError("too many jobs of yours are running or queued")
            if self.store.count_jobs(("queued",)) >= _limit(self.limits, "queue_max"):
                raise LimitError("the job queue is full")
            job = JobRecord(id=secrets.token_hex(8), kind=kind_name, owner=identity.id, owner_name=identity.name,
                            params=clean, state="queued", created=self.clock(), shared=shared)
            self.store.add_job(job)
            self._cancels[job.id] = threading.Event()
        self._queue.put((job.id, identity.role))
        return job

    def cancel(self, job_id: str, identity: Any) -> JobRecord | None:
        """Cancel a queued or running job. None when it does not exist or is not the caller's (owner or admin)."""
        with self._lock:
            job = self.store.get_job(job_id)
            if job is None or not (job.owner == identity.id or identity.role == "admin"):
                return None
            if job.state == "queued":
                self.store.update_job(job_id, state="cancelled", finished=self.clock(), error="cancelled")
                self._cancels.pop(job_id, None)
            elif job.state == "running" and job_id in self._cancels:
                self._cancels[job_id].set()
            return self.store.get_job(job_id)

    def start(self) -> None:
        """Fail what a restart interrupted, then start the workers."""
        for job in self.store.jobs_in_states(("queued", "running")):
            self.store.update_job(job.id, state="failed", finished=self.clock(),
                                  error="interrupted (server restarted)")
        _private_dir(self.data_dir / "jobs")
        for sub in ("locks", "cache"):
            _private_dir(self.data_dir / sub)
        self._stopping.clear()
        for i in range(self.workers):
            t = threading.Thread(target=self._worker, name=f"norn-job-{i}", daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self, timeout: float = 10) -> None:
        self._stopping.set()
        with self._lock:
            for ev in self._cancels.values():
                ev.set()
        for _ in self._threads:
            self._queue.put(None)
        deadline = time.monotonic() + timeout
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))
        self._threads = []

    # ---- workers -------------------------------------------------------------------------------
    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None or self._stopping.is_set():
                return
            try:
                self._run(*item)
            except Exception:  # noqa: BLE001  a bug must not kill the worker
                log.exception("job %s crashed the runner", item[0])
                self._finish(item[0], "failed", error="internal error")

    def _env(self, job: JobRecord, role: str, job_dir: Path) -> dict[str, str]:
        # Allowlist, not blocklist (C7): the server's own variables (OIDC settings, NORN_CENTRAL_*) must never reach a
        # job. What passes: PATH/LANG/TZ, AWS_*, NORN_* config, and the variables the inventory names as credentials.
        src = self.env if self.env is not None else os.environ
        out: dict[str, str] = {}
        for name, value in src.items():
            if (name in _PLAIN_ENV or name.startswith("AWS_") or name in self.inventory_env
                    or (name.startswith("NORN_") and name not in _DROPPED_ENV and not name.startswith("NORN_CENTRAL_"))):
                out[name] = value
        # Set last so nothing inherited can override them: the audit file and actor fields, the shared device slots.
        out.update({
            "HOME": str(job_dir),
            "NORN_AUDIT_LOG": str(job_dir / "audit.jsonl"), "NORN_AUDIT_ACTOR": job.owner_name,
            "NORN_AUDIT_ACTOR_ID": job.owner, "NORN_AUDIT_ROLE": role, "NORN_AUDIT_JOB": job.id,
            "NORN_DEVICE_LOCK_DIR": str(self.data_dir / "locks"), "NORN_DEVICE_SLOTS": self.device_slots,
            "NORN_CACHE_DIR": str(self.data_dir / "cache"),
        })
        return out

    def _finish(self, job_id: str, state: str, **fields: Any) -> None:
        self.store.update_job(job_id, state=state, finished=self.clock(), **fields)

    def _run(self, job_id: str, role: str) -> None:
        with self._lock:
            job = self.store.get_job(job_id)
            if job is None or job.state != "queued":  # cancelled while it waited
                return
            self.store.update_job(job_id, state="running", started=self.clock())
        cancel = self._cancels[job_id]
        kind = self.kinds[job.kind]
        job_dir = self.data_dir / "jobs" / job_id
        ctx = JobContext(job_id, job_dir, self.data_dir)
        _event("job_started", job=job_id, kind=job.kind, owner=job.owner)
        try:
            _private_dir(job_dir)
            output = kind.output_for(job.params)
            argv = [*self.base_argv, "-o", output, *kind.argv(job.params, ctx)]
            # A list with shell=False (C7); start_new_session so a timeout or cancel can kill the whole group.
            proc = subprocess.Popen(argv, cwd=job_dir, env=self._env(job, role, job_dir), shell=False,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    start_new_session=True)
        except Exception as exc:  # noqa: BLE001  a bad kind or an unrunnable argv is a failed job
            self._end(job_id, ctx, kind, "failed", error=f"could not start: {exc}"[:500])
            return
        state, fields = self._supervise(proc, kind, output, cancel)
        self._end(job_id, ctx, kind, state, **fields)

    def _supervise(self, proc: subprocess.Popen, kind: Any, output: str,
                   cancel: threading.Event) -> tuple[str, dict[str, Any]]:
        """Run until the process exits, is cancelled, times out or prints too much. Returns (state, job fields).

        Two reader threads drain the pipes so a chatty job cannot block; stdout is capped at STDOUT_CAP and only the
        last STDERR_TAIL bytes of stderr are kept."""
        out = bytearray()
        err = bytearray()
        overflow = threading.Event()

        def pump_out() -> None:
            while chunk := proc.stdout.read1(65536):
                if len(out) + len(chunk) > STDOUT_CAP:
                    overflow.set()
                elif not overflow.is_set():
                    out.extend(chunk)

        def pump_err() -> None:
            while chunk := proc.stderr.read1(65536):
                err.extend(chunk)
                if len(err) > 2 * STDERR_TAIL:
                    del err[:-STDERR_TAIL]

        readers = [threading.Thread(target=pump_out, daemon=True), threading.Thread(target=pump_err, daemon=True)]
        for t in readers:
            t.start()
        deadline = time.monotonic() + float(kind.timeout)
        why = None
        while why is None:
            try:
                proc.wait(timeout=0.05)
                break
            except subprocess.TimeoutExpired:
                pass
            if cancel.is_set():
                why = "cancelled"
            elif overflow.is_set():
                why = "overflow"
            elif time.monotonic() >= deadline:
                why = "timeout"
        if why:
            self._kill_group(proc)
        self._sweep_group(proc)
        for t in readers:
            t.join(5)
        proc.stdout.close()
        proc.stderr.close()
        tail = bytes(err[-STDERR_TAIL:]).decode("utf-8", "replace")
        lines = [ln for ln in tail.splitlines() if ln.strip()]
        base: dict[str, Any] = {"exit_code": proc.returncode, "stderr_tail": tail}
        if cancel.is_set() or why == "cancelled":
            return "cancelled", {**base, "error": "cancelled"}
        if why == "timeout":
            return "timeout", {**base, "error": f"timed out after {kind.timeout:g} s"}
        if overflow.is_set():
            return "failed", {**base, "error": "output too large"}
        if proc.returncode != 0:
            return "failed", {**base, "error": (lines[-1][:500] if lines else f"exit code {proc.returncode}")}
        text = bytes(out).decode("utf-8", "replace")
        if output == "json":
            try:
                return "done", {**base, "result": json.loads(text)}
            except ValueError:
                return "failed", {**base, "error": "output is not valid JSON"}
        return "done", {**base, "text": text}

    def _kill_group(self, proc: subprocess.Popen) -> None:
        """SIGTERM the process group, SIGKILL after the grace period."""
        self._signal_group(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=self.kill_grace)
        except subprocess.TimeoutExpired:
            self._signal_group(proc, signal.SIGKILL)
            proc.wait()

    def _sweep_group(self, proc: subprocess.Popen) -> None:
        """Whatever the job left behind in its group dies with it (and closes the pipes the readers wait on)."""
        self._signal_group(proc, signal.SIGKILL)

    @staticmethod
    def _signal_group(proc: subprocess.Popen, sig: int) -> None:
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass

    def _end(self, job_id: str, ctx: JobContext, kind: Any, state: str, **fields: Any) -> None:
        try:
            auditship.merge(ctx.job_dir / "audit.jsonl")
        except Exception:  # noqa: BLE001
            log.exception("audit merge failed for job %s", job_id)
        job = replace(self.store.get_job(job_id), state=state, finished=self.clock(), **fields)
        if state == "done" and self.on_done is not None:
            # Before the job is stored as done: whoever sees "done" must also find the snapshot or map it made.
            try:
                self.on_done(job, kind, ctx)
            except Exception as exc:  # noqa: BLE001  the result was not stored as intended
                log.exception("on_done failed for job %s", job_id)
                state, fields = "failed", {**fields, "error": f"post-processing failed: {exc}"[:500]}
        self.store.update_job(job_id, state=state, finished=job.finished, **fields)
        _event("job_finished", job=job_id, kind=job.kind, owner=job.owner, status=state)
        with self._lock:
            self._cancels.pop(job_id, None)
