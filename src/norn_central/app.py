"""CentralApp: Norn's own App plus everything a team server adds (docs/central-spec.md 3, 8.4, 9).

Why a wrapper: devices are reached only through Norn (rule C1), so traces and the console run in-process through
`norn.web.server.App`, and every other command runs as a `norn` subprocess job. This class owns who started which
run, the trace limits, the topology swap, route snapshots and retention. HTTP lives in server.py.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import os
import re
import secrets
import shutil
import sys
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from norn import audit
from norn.web.server import RUN_ID_RE, App, BadRequest

from . import authz, kinds
from .authn import SYSTEM
from .config import MIN_EVERY_SECONDS, CentralConfig, ConfigError, Schedule, check_schedule_kinds
from .jobs import JobRunner, LimitError
from .scheduler import Scheduler
from .sessions import RELOAD_EVERY, SessionService, UserStore
from .store import Store

log = logging.getLogger("norn_central.app")

SUBDIRS = ("jobs", "routes", "topology", "cache", "locks", "audit")
MAINTAIN_EVERY = 3600.0
REFRESH_EVERY = 60.0  # how soon a finished discovery run reaches traces when none starts meanwhile
AUDIT_TAIL = 8 * 1024 * 1024
RECENT_RUNS = 100
ENTITY_CAP = 2000       # entities per kind sent to the Estate page
DRIFT_SHOWN = 50
ITEM_CAP = 200          # items per change list of one run
SNAPSHOT_CACHE = 4
NAV = (("Trace", "/"), ("Jobs", "/central/jobs"), ("Tools", "/central/tools"), ("Routes", "/central/routes"),
       ("Estate", "/central/estate"))
_CSP_META = re.compile(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"')


class ApiError(Exception):
    """An answer with a status the HTTP layer sends as {error, ...extra}."""

    def __init__(self, status: int, message: str, **extra: Any):
        super().__init__(message)
        self.status = status
        self.extra = extra


class Owner(NamedTuple):
    id: str
    name: str


def private_dir(path: Path) -> None:
    if path.is_symlink():
        raise OSError(f"{path} is a symlink; refusing to follow it")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _env_names(node: Any, out: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and key.endswith("_env") and isinstance(value, str) and value:
                out.add(value)
            _env_names(value, out)
    elif isinstance(node, list):
        for item in node:
            _env_names(item, out)


def inventory_env(path: Path | None) -> list[str]:
    """Names of the variables the inventory reads credentials from: the only extra variables a job may inherit."""
    if path is None:
        return []
    found: set[str] = set()
    _env_names(yaml.safe_load(Path(path).read_text()) or {}, found)
    return sorted(found)


def audit_path() -> Path:
    return Path(os.path.expanduser(os.environ.get("NORN_AUDIT_LOG") or audit.DEFAULT_PATH))


def _epoch(text: str) -> float:
    try:
        return float(text)
    except ValueError:
        pass
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        try:
            when = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S%z")
        except ValueError:
            raise ApiError(400, "since: a time like 2026-12-09T10:00:00+00:00, or epoch seconds") from None
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


def _entity_name(kind: str, key: str, data: dict[str, Any], names: dict[str, str]) -> str:
    """A readable name for an estate row: the name traces use for a device, the prefix and VRF for a network."""
    if kind in ("device", "appliance"):
        return names.get(key) or str(data.get("hostname") or key).lower()
    if kind == "address":
        dev = str(data.get("device") or "")
        return f"{data.get('ip') or key} on {names.get(dev, dev) or '?'}"
    if kind == "network":
        vrf = data.get("vrf")
        return f"{data.get('prefix') or key.split('|')[0]}" + (f" vrf {vrf}" if vrf else "")
    if kind == "vpc":
        return str(data.get("vpc_id") or key)
    return str(data.get("name") or data.get("hostname") or key)


def _review_row(item: dict[str, Any], hostkeys: list[dict[str, Any]], names: dict[str, str]) -> dict[str, Any]:
    """A drift review item for the page, with what a person needs to act on it: for a host key, the router and the
    fingerprint to compare against the device's own (the key itself is never sent)."""
    row = dict(item)
    key = str(item.get("key") or "")
    if item.get("kind") == "hostkey":
        hk = next((h for h in hostkeys if h["address"] == key), None)
        if hk is not None:
            row["name"] = hk.get("device")
            row["detail"] = (f"{hk.get('key_type') or 'key'} {hk.get('fingerprint') or '?'}: compare it with the "
                             f"device's own key; if it is wrong, run: norn discover hostkeys forget {key}")
    elif key in names:
        row["name"] = names[key]
    return row


class CentralApp:
    """Everything behind the HTTP layer: Norn's `App`, the store, the job runner, the scheduler and (local mode)
    sessions. `server.py` calls these methods after authentication and the role check; the methods here do the
    per-item checks (ownership, sharing) and raise ApiError, LimitError or ParamError for the server to turn into a
    status. Created once per process; `start` begins the threads and `close` stops them."""

    def __init__(self, cfg: CentralConfig, *, demo: bool, verifier: Any = None, run_scheduler: bool = True,
                 session_opts: dict | None = None):
        problems = check_schedule_kinds(cfg, set(kinds.REGISTRY))
        if problems:
            raise ConfigError(problems)
        self.cfg, self.demo, self.verifier, self.run_scheduler = cfg, demo, verifier, run_scheduler
        data = cfg.data_dir
        private_dir(data)
        for sub in SUBDIRS:
            private_dir(data / sub)
        # In-process traces and the console use the same device-slot directory as the job subprocesses (N1).
        os.environ["NORN_DEVICE_LOCK_DIR"] = str(data / "locks")
        slots = ",".join(f"{k}={v}" for k, v in cfg.device_slots.items())
        os.environ["NORN_DEVICE_SLOTS"] = slots
        os.environ["NORN_CACHE_DIR"] = str(data / "cache")
        self._inv_lock = threading.Lock()
        self._estate_sig = self._estate_signature()
        if demo:
            from norn.demo import lab

            self.inv = lab.install()
        else:
            from norn.inventory import load_inventory

            self.inv = load_inventory(cfg.inventory)
        self.kinds = self._kinds_for_inventory()
        self.schedule_list = self._schedules_for_inventory()
        self.store = Store(data / "central.db")
        self.sessions = None
        if cfg.auth_mode == "local":                   # session_opts: clock, reload interval, slots (tests)
            opts = dict(session_opts or {})
            users = UserStore(cfg.users_file, clock=opts.get("clock", time.time),
                              interval=opts.pop("reload_every", RELOAD_EVERY))
            self.sessions = SessionService(self.store, users, session_hours=cfg.session_hours,
                                           idle_minutes=cfg.idle_minutes, trusted=cfg.trusted_proxies, **opts)
        self._topo_lock = threading.Lock()
        self.app = App(self.inv, demo=demo, on_trace=self._on_trace)
        self.app.trace_slots = threading.BoundedSemaphore(cfg.limits.traces_total)  # the limit is ours, not Norn's 2
        self._load_saved_map()
        base = [sys.executable, "-m", "norn"] + (["--demo"] if demo else ["-i", str(cfg.inventory)])
        self.runner = JobRunner(self.store, self.kinds, data_dir=data, base_argv=base,
                                inventory_env=inventory_env(None if demo else cfg.inventory), limits=cfg.limits,
                                validate=kinds.validate, on_done=self.on_job_done, device_slots=slots)
        self.scheduler = Scheduler(self.schedule_list, self.runner, self.store, enabled=self._schedule_enabled,
                                   identity=SYSTEM)
        # Run ownership: Norn's App keys runs by id only, so we record who started each running trace, and keep the last
        # RECENT_RUNS so the owner can still poll a trace that has just finished.
        self._runs_lock = threading.Lock()
        self._run_owner: dict[str, str] = {}
        self._recent_owner: OrderedDict[str, str] = OrderedDict()
        self._seen: set[str] = set()
        self._seen_lock = threading.Lock()
        self._snap_lock = threading.Lock()
        self._snap_cache: OrderedDict[str, Any] = OrderedDict()
        self._stop = threading.Event()
        self._maintainer: threading.Thread | None = None

    # ---- lifecycle -----------------------------------------------------------------------------
    def start(self) -> None:
        self.runner.start()
        if self.run_scheduler:
            self.scheduler.start()
        self._maintainer = threading.Thread(target=self._maintain_loop, name="norn-maintain", daemon=True)
        self._maintainer.start()

    def close(self) -> None:
        self._stop.set()
        self.scheduler.stop()
        self.runner.stop()
        if self._maintainer:
            self._maintainer.join(5)
        self.app.close()
        self.store.close()

    def _maintain_loop(self) -> None:
        next_maintain = 0.0
        while not self._stop.is_set():
            if time.monotonic() >= next_maintain:
                try:
                    self.maintain()
                except Exception:  # noqa: BLE001  retention trouble must not stop the server
                    log.exception("retention pass failed")
                next_maintain = time.monotonic() + MAINTAIN_EVERY
            try:
                self.refresh_inventory()
            except Exception:  # noqa: BLE001
                log.exception("inventory refresh failed")
            self._stop.wait(REFRESH_EVERY)

    def maintain(self, now: float | None = None) -> None:
        """Retention (spec 5): delete old traces and jobs with their directories, and surplus route snapshots."""
        cutoff = (time.time() if now is None else now) - self.cfg.retention_days * 86400
        self.store.purge(cutoff)
        if self.sessions:
            self.sessions.purge()
        jobs_dir = self.cfg.data_dir / "jobs"
        for d in jobs_dir.iterdir():
            if d.is_dir() and not d.is_symlink() and d.stat().st_mtime < cutoff and self.store.get_job(d.name) is None:
                shutil.rmtree(d, ignore_errors=True)
        self.prune_snapshots()

    def _schedule_enabled(self, sched: Any) -> bool:
        if sched.kind == "discover.run":
            return self.inv.discovery is not None
        return not (sched.kind == "aws.map" and not self.inv.aws_accounts)

    def _kinds_for_inventory(self) -> dict[str, Any]:
        """The job kinds, with `discover.run` given the inventory's own deadline (`discovery.limits.timeout`, default
        1800) plus a minute, so the run's own deadline ends it cleanly before the job is killed."""
        table = dict(kinds.REGISTRY)
        policy = getattr(self.inv, "discovery", None)
        if policy is not None and "discover.run" in table:
            table["discover.run"] = dataclasses.replace(table["discover.run"],
                                                        timeout=float(policy.limits.timeout) + 60.0)
        return table

    def _schedules_for_inventory(self) -> list[Any]:
        """The configured schedules, plus `discover` (every `discovery.schedule`, default 6h) when the inventory has a
        `discovery:` section and the config has no discover.run schedule of its own. Without the section it is not
        offered; one the config names anyway stays listed but disabled (`_schedule_enabled`)."""
        out = list(self.cfg.schedules)
        policy = getattr(self.inv, "discovery", None)
        if policy is not None and not any(s.kind == "discover.run" for s in out):
            every = f"{max(policy.schedule_seconds, MIN_EVERY_SECONDS) // 60}m"
            out.append(Schedule("discover", "discover.run", every=every))
        return out

    def _discover_busy(self) -> bool:
        return any(j.kind == "discover.run" and not (j.params or {}).get("dry_run")
                   for j in self.store.jobs_in_states(("queued", "running")))

    # ---- who may see what ----------------------------------------------------------------------
    def first_seen(self, identity: Any) -> bool:
        with self._seen_lock:
            if identity.id in self._seen:
                return False
            self._seen.add(identity.id)
            return True

    def central(self, identity: Any) -> dict[str, Any]:
        dev, local = self.cfg.auth_mode == "dev", self.cfg.auth_mode == "local"
        nav = [{"label": label, "href": href} for label, href in NAV]
        if authz.allowed(identity, "admin.audit", self.cfg):
            nav.append({"label": "Admin", "href": "/central/admin"})
        out: dict[str, Any] = {"user": {"id": identity.id, "name": identity.name, "role": identity.role},
                               "permissions": authz.permissions(identity, self.cfg), "nav": nav,
                               "sign_out": None if dev else "/logout" if local else "/oauth2/sign_out", "demo": dev}
        if local:
            out["auth"] = "local"
        if dev:
            out["dev_users"] = [{"name": u.name, "role": u.role} for u in self.cfg.dev_users]
        return out

    def me(self, identity: Any) -> dict[str, Any]:
        c = self.central(identity)
        out = {"id": identity.id, "name": identity.name, "role": identity.role, "permissions": c["permissions"],
               "nav": c["nav"], "sign_out": c["sign_out"], "demo": c["demo"]}
        if "auth" in c:
            out["auth"] = c["auth"]
        if "dev_users" in c:
            out["dev_users"] = c["dev_users"]
        return out

    def bootstrap(self, identity: Any) -> dict[str, Any]:
        data = self.app.bootstrap()
        data["history"] = self.store.list_traces(identity)
        data["central"] = self.central(identity)
        return data

    def visible_trace(self, identity: Any, tid: str) -> dict[str, Any]:
        entry = self.store.get_trace(tid)
        if entry is None or not authz.can_see(identity, entry["owner"], entry["shared"]):
            raise ApiError(404, "unknown trace")
        if identity.role == "admin" and entry["owner"] != identity.id and not entry["shared"]:
            audit.event("admin_read", item="trace", id=tid, owner=entry["owner"])
        return entry

    def share_trace(self, identity: Any, tid: str, body: dict) -> dict[str, Any]:
        entry = self.visible_trace(identity, tid)
        shared = body.get("shared")
        if not isinstance(shared, bool):
            raise ApiError(400, "shared: true or false", field="shared")
        if not authz.can_change(identity, entry["owner"]):
            raise ApiError(403, "only the owner or an admin can change sharing")
        self.store.set_trace_shared(tid, shared)
        audit.event("share_changed", item="trace", id=tid, shared=shared)
        entry["shared"] = shared
        return entry

    def path_map(self, identity: Any, tid: str, evidence: bool) -> str:
        from norn.cli import strip_evidence
        from norn.viz import render_html

        entry = self.visible_trace(identity, tid)
        if evidence and not authz.allowed(identity, "map.evidence", self.cfg):
            raise ApiError(403, "not allowed")
        traces = [entry["trace"]]
        return render_html(traces if evidence else strip_evidence(traces))

    # ---- traces and the console ----------------------------------------------------------------
    def _on_trace(self, entry: dict[str, Any]) -> None:
        """Called by Norn's App in the request thread, where the actor is set: store the entry for its owner."""
        # The actor is set by server.py around the whole request, so it names the person who started the trace.
        who = audit.current_actor() or {}
        owner = Owner(who.get("actor_id", "?"), who.get("actor", "?"))
        while self.store.get_trace(entry["id"]) is not None:  # App's ids restart with the process
            entry["id"] = secrets.token_hex(4)
        self.store.put_trace(entry, owner)
        entry.update(owner=owner.id, owner_name=owner.name, shared=False)

    def run_trace(self, identity: Any, body: dict[str, Any]) -> dict[str, Any]:
        body = dict(body)
        run_id = body.get("id")
        if run_id is None:
            run_id = secrets.token_hex(8)
        elif not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            raise BadRequest("id: 8-64 characters from A-Z a-z 0-9 _ -")
        body["id"] = run_id
        try:
            self.refresh_inventory()  # one stat; reloads only after a discovery run
        except Exception:  # noqa: BLE001
            log.exception("inventory refresh failed")
        limits = self.cfg.limits
        with self._runs_lock:
            if run_id in self._run_owner:
                raise ApiError(409, "id: a trace with this id is already running")
            if (sum(1 for o in self._run_owner.values() if o == identity.id) >= limits.traces_per_user
                    or len(self._run_owner) >= limits.traces_total):
                raise LimitError("too many traces are running")
            self._run_owner[run_id] = identity.id
        try:
            return self.app.run_trace(body)
        finally:
            with self._runs_lock:
                self._recent_owner[run_id] = self._run_owner.pop(run_id)
                while len(self._recent_owner) > RECENT_RUNS:
                    self._recent_owner.popitem(last=False)

    def _own_run(self, identity: Any, body: dict[str, Any]) -> bool:
        run_id = body.get("id")
        if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            return True  # Norn answers the malformed id itself (400)
        with self._runs_lock:
            owner = self._run_owner.get(run_id) or self._recent_owner.get(run_id)
        return owner is not None and (owner == identity.id or identity.role == "admin")

    def trace_progress(self, identity: Any, body: dict[str, Any]) -> tuple[dict, int]:
        if not self._own_run(identity, body):
            return {"error": "no running trace with this id (unknown, or it already finished)"}, 404
        return self.app.trace_progress(body)

    def cancel_trace(self, identity: Any, body: dict[str, Any]) -> tuple[dict, int]:
        if not self._own_run(identity, body):
            return {"error": "no running trace with this id (unknown, or it already finished)"}, 404
        return self.app.cancel_trace(body)

    def console(self, body: dict[str, Any]) -> dict[str, Any]:
        return self.app.console(body)

    # ---- jobs ----------------------------------------------------------------------------------
    def submit_job(self, identity: Any, body: dict[str, Any]) -> Any:
        name, params = body.get("kind"), body.get("params", {})
        kind = self.kinds.get(name) if isinstance(name, str) else None
        if kind is None:
            raise ApiError(400, "unknown kind", field="kind")
        if not isinstance(params, dict):
            raise ApiError(400, "params must be an object", field="params")
        if not authz.may_run(identity, kind.role):
            raise ApiError(403, "not allowed")
        if name == "discover.run" and params.get("dry_run") is not True and self._discover_busy():
            raise ApiError(409, "a discovery run is already queued or running; one at a time")
        return self.runner.submit(identity, name, params)

    def visible_job(self, identity: Any, job_id: str) -> Any:
        job = self.store.get_job(job_id)
        if job is None or not authz.can_see(identity, job.owner, job.shared):
            raise ApiError(404, "unknown job")
        if identity.role == "admin" and job.owner != identity.id and not job.shared:
            audit.event("admin_read", item="job", id=job_id, owner=job.owner)
        return job

    def share_job(self, identity: Any, job_id: str, body: dict) -> Any:
        job = self.visible_job(identity, job_id)
        shared = body.get("shared")
        if not isinstance(shared, bool):
            raise ApiError(400, "shared: true or false", field="shared")
        if not authz.can_change(identity, job.owner):
            raise ApiError(403, "only the owner or an admin can change sharing")
        self.store.update_job(job_id, shared=shared)
        audit.event("share_changed", item="job", id=job_id, shared=shared)
        return self.store.get_job(job_id)

    def cancel_job(self, identity: Any, job_id: str) -> Any:
        job = self.visible_job(identity, job_id)
        if not authz.can_change(identity, job.owner):
            raise ApiError(403, "only the owner or an admin can cancel")
        return self.runner.cancel(job_id, identity)

    def kinds_for(self, identity: Any) -> list[dict[str, Any]]:
        return [{"name": k.name, "title": k.title, "group": k.group, "role": k.role,
                 "params": [{"name": p.name, "type": p.type, "required": p.required, "choices": list(p.choices),
                             "help": p.help} for p in k.params]}
                for k in self.kinds.values() if authz.may_run(identity, k.role)]

    # ---- job hooks (spec 8.4) ------------------------------------------------------------------
    def on_job_done(self, job: Any, kind: Any, ctx: Any) -> None:
        if kind.on_done == "routes_snapshot":
            self._routes_snapshot(job, ctx)
        elif kind.on_done == "aws_map":
            self._aws_map(job)

    def _routes_snapshot(self, job: Any, ctx: Any) -> None:
        from norn.routes import write_private
        from norn.routes.build import build_snapshot
        from norn.routes.render import render

        # The job wrote its captures under its own job directory; move them to the snapshot directory, build the page
        # from them in-process, and register the snapshot. Raising here turns the job into "failed" (see JobRunner._end).
        src = Path(ctx.job_dir) / "captures"
        if src.is_symlink() or not src.is_dir():
            raise ValueError("the job left no captures")
        dest = self.cfg.data_dir / "routes" / job.id
        private_dir(dest)
        shutil.move(str(src), str(dest / "captures"))
        os.chmod(dest / "captures", 0o700)
        finished = job.finished or time.time()
        title = "Routes " + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(finished))
        snap = build_snapshot([dest / "captures"], title)
        if not snap.tables:
            raise ValueError("no routing tables in the captures")
        write_private(dest / "page.html", render(snap))
        self.store.add_snapshot({"id": job.id, "created": finished, "collected": snap.generated or finished,
                                 "tables": len(snap.tables), "routes": sum(len(t.routes) for t in snap.tables),
                                 "pinned": False, "job": job.id})
        self.prune_snapshots()

    def prune_snapshots(self) -> None:
        """Keep the newest `routes_keep` snapshots and every pinned one."""
        for i, snap in enumerate(self.store.list_snapshots()):
            if i >= self.cfg.routes_keep and not snap.get("pinned"):
                self.store.delete_snapshot(snap["id"])
                shutil.rmtree(self.cfg.data_dir / "routes" / snap["id"], ignore_errors=True)
                with self._snap_lock:
                    self._snap_cache.pop(snap["id"], None)

    def _aws_map(self, job: Any) -> None:
        topo = job.result
        if not isinstance(topo, dict) or "nodes" not in topo:
            raise ValueError("the job's result is not a topology")
        # Write to a temp name at 0600 and rename, so a reader never sees a half-written map and the mode is never wider.
        path = self.cfg.data_dir / "topology" / "aws-map.json"
        tmp = path.with_name(f".{path.name}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            json.dump(topo, fh)
        os.replace(tmp, path)
        self.swap_topology(topo)

    def swap_topology(self, topo: dict[str, Any]) -> None:
        from norn.web.aws_map import merge_with_inventory
        from norn.web.topology import annotate_addresses, auto_topology

        try:
            merged = merge_with_inventory(json.loads(json.dumps(topo)), auto_topology(self.inv))
        except Exception:  # noqa: BLE001  the plain AWS map is still a map
            merged = topo
        with self._topo_lock:
            self.app.topology = annotate_addresses(merged, self.inv)

    def _load_saved_map(self) -> bool:
        path = self.cfg.data_dir / "topology" / "aws-map.json"
        if path.is_symlink() or not path.is_file():
            return False
        try:
            self.swap_topology(json.loads(path.read_text(encoding="utf-8")))
        except Exception:  # noqa: BLE001  a damaged saved map means the default view, not a failed start
            log.warning("could not load the saved AWS map; using the default view")
            return False
        return True

    # ---- routes (in-process, spec 3) -----------------------------------------------------------
    def snapshots(self) -> list[dict[str, Any]]:
        return self.store.list_snapshots()

    def _snapshot(self, sid: Any, field: str) -> Any:
        from norn.routes.build import build_snapshot

        if not isinstance(sid, str) or self.store.get_snapshot(sid) is None:
            raise ApiError(404 if isinstance(sid, str) else 400, "unknown snapshot", field=field)
        with self._snap_lock:
            if sid in self._snap_cache:
                self._snap_cache.move_to_end(sid)
                return self._snap_cache[sid]
        snap = build_snapshot([self.cfg.data_dir / "routes" / sid / "captures"])
        with self._snap_lock:
            self._snap_cache[sid] = snap
            while len(self._snap_cache) > SNAPSHOT_CACHE:
                self._snap_cache.popitem(last=False)
        return snap

    def routes_lookup(self, body: dict[str, Any]) -> dict[str, Any]:
        from norn.routes import report
        from norn.routes.build import find_start
        from norn.routes.model import address, network

        query, start = body.get("query"), body.get("from")
        if not isinstance(query, str) or not query:
            raise ApiError(400, "query: an IP address or a CIDR", field="query")
        if start is not None and not isinstance(start, str):
            raise ApiError(400, "from: a table or host name", field="from")
        ip = address(query)
        if ip is None and ("/" not in query or network(query) is None):
            raise ApiError(400, f"{query!r} is not an IP address or a CIDR", field="query")
        if start and ip is None:
            raise ApiError(400, "from walks to an address, not a range", field="from")
        snap = self._snapshot(body.get("snapshot"), "snapshot")
        if ip is None:
            return report.prefixes(snap, query)
        if start:
            try:
                table, start_ips = find_start(snap, start)
            except ValueError as exc:
                raise ApiError(400, str(exc), field="from") from None
            return report.walk(snap, str(ip), table, start_ips)
        return report.lookup(snap, str(ip))

    def routes_diff(self, body: dict[str, Any]) -> dict[str, Any]:
        from norn.routes import diff

        before = self._snapshot(body.get("before"), "before")
        after = self._snapshot(body.get("after"), "after")
        return diff.diff(before, after, body["before"], body["after"])

    def snapshot_page(self, sid: str) -> tuple[str, str]:
        """The stored page and the CSP its own meta tag declares."""
        import html

        if self.store.get_snapshot(sid) is None:
            raise ApiError(404, "unknown snapshot")
        path = self.cfg.data_dir / "routes" / sid / "page.html"
        if path.is_symlink() or not path.is_file():
            raise ApiError(404, "unknown snapshot")
        text = path.read_text(encoding="utf-8")
        m = _CSP_META.search(text)
        csp = html.unescape(m.group(1)) if m else "default-src 'none'"
        return text, csp + "; frame-ancestors 'none'"

    def pin_snapshot(self, sid: Any, pinned: Any) -> dict[str, Any]:
        if not isinstance(sid, str) or not isinstance(pinned, bool):
            raise ApiError(400, "snapshot: an id; pinned: true or false")
        if self.store.get_snapshot(sid) is None:
            raise ApiError(404, "unknown snapshot")
        self.store.set_snapshot_pinned(sid, pinned)
        return self.store.get_snapshot(sid)

    # ---- estate (auto-discovery, spec 11) -------------------------------------------------------
    def estate_view(self, now: float | None = None) -> dict[str, Any]:
        """The saved estate for the Estate page. Read from the same file the discovery jobs write (`estate_path()`:
        NORN_ESTATE, else the cache directory this process pointed NORN_CACHE_DIR at). States are as of now. Host keys
        are listed by address and fingerprint only: the key itself never leaves the file."""
        from norn.discovery import leads as leads_store
        from norn.discovery.effective import device_names
        from norn.discovery.estate import state_now, thaw
        from norn.discovery.estate_store import estate_path, load_estate

        self.refresh_inventory()
        now = time.time() if now is None else now
        policy = getattr(self.inv, "discovery", None)
        out: dict[str, Any] = {"configured": policy is not None, "present": False,
                               "schedule": policy.schedule if policy is not None else None,
                               "now": now, "entities": {}, "counts": {}, "drift": [], "review": [],
                               "candidates": [], "leads": [], "hostkeys": []}
        estate = load_estate(estate_path())
        if estate is None:
            return out
        out.update(present=True, generation=estate.generation, run_id=estate.run_id, at=estate.at,
                   age=max(0.0, now - estate.at))
        try:
            names = device_names(self.inv, estate, now)
        except Exception:  # noqa: BLE001  names are a convenience; the keys are still shown
            log.exception("could not name estate devices")
            names = {}
        own = {"hostkey", "candidate", "lead"}
        latest_changed = {(i.get("kind"), i.get("key")) for i in (estate.drift[-1]["changed"] if estate.drift else [])}
        for (kind, key), ent in sorted(estate.entities.items()):
            state = state_now(ent, policy, now)
            data = thaw(ent.fact.data)
            age = max(0.0, now - ent.last_confirmed)
            counts = out["counts"].setdefault(kind, {})
            counts[state] = counts.get(state, 0) + 1
            if kind == "hostkey":
                dev = str(data.get("device") or "")
                out["hostkeys"].append({
                    "address": str(data.get("address") or key), "key_type": data.get("key_type"),
                    "fingerprint": data.get("fingerprint"), "pinned_at": data.get("pinned_at"),
                    "device": names.get(dev, dev) or None, "state": state,
                    "changed": bool(data.get("changed")) or ("hostkey", key) in latest_changed})
            elif kind == "candidate":
                what = str(data.get("what") or key)
                if data.get("address") and str(data["address"]) not in what:
                    what = f"{what} {data['address']}"       # the address is what a scope change would add
                seen = str(data.get("seen_by") or "")
                out["candidates"].append({"key": key, "what": what, "seen_by": names.get(seen, seen),
                                          "note": data.get("note"), "state": state, "age": age})
            elif kind == "lead":
                out["leads"].append({"address": str(data.get("address") or key), "from": data.get("from"),
                                     "origin": data.get("origin"), "at": data.get("at"), "state": state, "age": age})
            if kind in own:
                continue
            rows = out["entities"].setdefault(kind, [])
            if len(rows) < ENTITY_CAP:
                rows.append({"key": key, "name": _entity_name(kind, key, data, names),
                             "state": state, "age": age, "last_confirmed": ent.last_confirmed,
                             "sources": sorted(ent.support), "data": data})
        # leads a trace recorded since the last run: the next run visits them (inside the login scope)
        saved = {row["address"] for row in out["leads"]}
        for f in leads_store.open_leads():
            if f.key not in saved:
                d = thaw(f.data)
                out["leads"].append({"address": f.key, "from": d.get("from"), "origin": d.get("origin"),
                                     "at": d.get("at"), "state": "pending",
                                     "age": max(0.0, now - float(d.get("at") or now))})
        for rec in reversed(estate.drift[-DRIFT_SHOWN:]):
            out["drift"].append({
                "run_id": rec["run_id"], "at": rec["at"], "needs_review": bool(rec["review"]),
                "counts": {k: len(rec[k]) for k in ("added", "changed", "missing", "gone", "back", "review")},
                "review": rec["review"], "added": rec["added"][:ITEM_CAP], "changed": rec["changed"][:ITEM_CAP],
                "missing": rec["missing"][:ITEM_CAP], "gone": rec["gone"][:ITEM_CAP], "back": rec["back"][:ITEM_CAP]})
        out["review"] = [_review_row(i, out["hostkeys"], names) for i in out["drift"][0]["review"]] if out["drift"] else []
        return out

    # ---- inventory refresh (auto-discovery) ----------------------------------------------------
    def _estate_signature(self) -> tuple[int, int, int] | None:
        from norn.discovery.estate_store import estate_path

        try:
            st = os.stat(estate_path())
        except (OSError, ValueError):
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def refresh_inventory(self) -> bool:
        """Pick up a discovery run that finished since the inventory was loaded (a Central job, partial or not, or a
        run from the command line): when the saved estate changed, load the inventory again (declared + learned) and
        rebuild the map. Traces already running keep the inventory they started with. A load that fails keeps the
        current inventory and is retried only when the estate changes again. True when it reloaded."""
        if self.demo or self.inv.discovery is None:
            return False
        sig = self._estate_signature()
        with self._inv_lock:
            if sig == self._estate_sig:
                return False
            self._estate_sig = sig
            from norn.inventory import load_inventory

            try:
                inv = load_inventory(self.cfg.inventory)
            except Exception:  # noqa: BLE001  a bad edit or estate must not take traces down
                log.exception("could not reload the inventory after a discovery run; keeping the one loaded")
                return False
            self.inv = inv
            self.app.inv = inv
        if not self._load_saved_map():
            from norn.web.topology import annotate_addresses, auto_topology

            with self._topo_lock:
                self.app.topology = annotate_addresses(auto_topology(inv), inv)
        log.info("inventory reloaded after a discovery run")
        return True

    # ---- admin ---------------------------------------------------------------------------------
    def schedules(self) -> list[dict[str, Any]]:
        out = []
        for s in self.schedule_list:
            st = self.store.schedule_state(s.name)
            status = st.get("status")
            if status == "started" and st.get("last_job"):   # the scheduler writes "started"; show how its job ended
                job = self.store.get_job(st["last_job"])
                status = job.state if job is not None else status
            out.append({"name": s.name, "kind": s.kind, "at": s.at, "every": s.every,
                        "enabled": s.enabled and self._schedule_enabled(s), "last_run": st.get("last_run"),
                        "last_job": st.get("last_job"), "status": status})
        return out

    def run_schedule(self, name: str) -> Any:
        if any(s.name == name and s.kind == "discover.run" for s in self.schedule_list) and self._discover_busy():
            raise ApiError(409, "a discovery run is already queued or running; one at a time")
        job = self.scheduler.run_now(name)
        if job is None:
            raise ApiError(404, "unknown schedule")
        return job

    def config_view(self) -> dict[str, Any]:
        c = self.cfg
        out: dict[str, Any] = {
            "public_url": c.public_url, "port": c.port, "data_dir": str(c.data_dir),
            "inventory": str(c.inventory) if c.inventory else None, "auth_mode": c.auth_mode, "listen": c.listen,
            "console_operators": c.console_operators, "limits": vars(c.limits).copy(),
            "device_slots": dict(c.device_slots), "retention_days": c.retention_days, "routes_keep": c.routes_keep,
            "schedules": [{"name": s.name, "kind": s.kind, "at": s.at, "every": s.every, "enabled": s.enabled}
                          for s in self.schedule_list]}
        if c.oidc:
            out["oidc"] = {"issuer": c.oidc.issuer, "audience": c.oidc.audience, "jwks_url": c.oidc.jwks_url,
                           "tenant_id": c.oidc.tenant_id, "roles_claim": c.oidc.roles_claim,
                           "role_map": dict(c.oidc.role_map)}
        return out

    def read_audit(self, *, since: str | None, limit: int, actor: str | None, status: str | None) -> list[dict]:
        """The newest records of the main audit log that match, newest first."""
        path = audit_path()
        try:
            with open(path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - AUDIT_TAIL))
                lines = fh.read().splitlines()
        except OSError:
            return []
        floor = _epoch(since) if since else None
        out: list[dict] = []
        for raw in reversed(lines):
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            if actor and actor not in (rec.get("actor"), rec.get("actor_id")):
                continue
            if status and rec.get("status") != status:
                continue
            if floor is not None:
                try:
                    if datetime.strptime(rec["ts"], "%Y-%m-%dT%H:%M:%S%z").timestamp() < floor:
                        continue
                except (KeyError, TypeError, ValueError):
                    continue
            out.append(rec)
            if len(out) >= limit:
                break
        return out
