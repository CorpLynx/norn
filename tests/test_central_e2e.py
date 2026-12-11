"""Norn Central end to end against the demo lab: two users, ownership and sharing, jobs, routes, topology, schedules."""
import dataclasses
import json
import os
import threading
import time

import pytest
from test_central_server import CRED_VARS, ENV_VARS, start_server, stop_server

from norn.errors import CancelToken
from norn_central.config import Limits, default_schedules

FLOW = {"src": "10.1.10.25", "dst": "10.20.1.50", "port": 443, "protocol": "tcp"}


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    with pytest.MonkeyPatch.context() as mp:
        for name in CRED_VARS:
            mp.setenv(name, "demo")
        for name in ENV_VARS:
            mp.setenv(name, "x")
        server = start_server(tmp_path_factory.mktemp("central"), schedules=default_schedules())
        try:
            yield server
        finally:
            stop_server(server)


def audit_records():
    with open(os.environ["NORN_AUDIT_LOG"], encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def run_job(srv, user, kind, params=None, timeout=90):
    status, _, out = srv.post("/api/jobs", user, {"kind": kind, "params": params or {}})
    assert status == 202, out
    return wait_job(srv, user, out["id"], timeout)


def wait_job(srv, user, job_id, timeout=90):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        status, _, job = srv.get(f"/api/jobs/{job_id}", user)
        assert status == 200, job
        if job["state"] not in ("queued", "running"):
            return job
        time.sleep(0.2)
    raise AssertionError(f"job {job_id} did not finish")


def test_two_users_trace_share_and_admin(srv):
    results = {}

    def go(user):
        results[user] = srv.post("/api/trace", user, FLOW)

    threads = [threading.Thread(target=go, args=(u,)) for u in ("alice", "dave")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    for user in ("alice", "dave"):
        status, _, entry = results[user]
        assert status == 200, entry
        assert entry["owner_name"] == user and entry["shared"] is False and entry["trace"]["Outcome"]
    a, d = results["alice"][2]["id"], results["dave"][2]["id"]
    assert a != d

    def ids(user):
        return {e["id"] for e in srv.get("/api/traces", user)[2]}

    assert ids("alice") == {a} and ids("dave") == {d} and ids("bob") == set()
    assert srv.get(f"/api/traces/{d}", "alice")[0] == 404
    assert srv.get(f"/api/traces/{d}", "bob")[0] == 404

    # dave shares: everyone sees it, only the owner (or an admin) changes it
    status, _, shared = srv.post(f"/api/traces/{d}/share", "dave", {"shared": True})
    assert status == 200 and shared["shared"] is True
    assert d in ids("alice") and d in ids("bob")
    assert srv.get(f"/api/traces/{d}", "bob")[0] == 200
    assert srv.post(f"/api/traces/{d}/share", "bob", {"shared": False})[0] == 403
    assert srv.post(f"/api/traces/{a}/share", "bob", {"shared": True})[0] == 404
    boot = srv.get("/api/bootstrap", "bob")[2]
    shared_item = next(e for e in boot["history"] if e["id"] == d)
    assert shared_item["owner_name"] == "dave" and shared_item["shared"] is True
    assert boot["central"]["user"]["role"] == "viewer"

    # the admin sees everything, and opening a private trace is audited
    assert ids("root") == {a, d}
    assert srv.get(f"/api/traces/{a}", "root")[0] == 200
    reads = [r for r in audit_records() if r.get("request") == "admin_read" and r.get("actor") == "root"]
    assert reads and reads[-1]["id"] == a and reads[-1]["owner"] == "dev:alice"

    # path maps: no evidence for a viewer; evidence only for operators, with Norn's banner
    status, r, page = srv.get(f"/api/traces/{d}/map", "bob")
    assert status == 200 and "attachment" in r.getheader("Content-Disposition") and "do not share" not in page
    assert srv.get(f"/api/traces/{d}/map?evidence=1", "bob")[0] == 403
    status, _, page = srv.get(f"/api/traces/{a}/map?evidence=1", "alice")
    assert status == 200 and "do not share" in page
    assert "do not share" not in srv.get(f"/api/traces/{a}/map", "alice")[2]

    # trace records carry the actor
    mine = [r for r in audit_records() if r.get("actor") == "alice" and r.get("kind") in ("ssh", "panos", "aws")]
    assert mine and all(r["actor_id"] == "dev:alice" and r["role"] == "operator" for r in mine)


def test_progress_and_cancel_belong_to_the_run_owner(srv):
    # demo traces finish in milliseconds, so register a live run by hand
    run_id = "live-run-0001"
    srv.capp.app.runs[run_id] = CancelToken()
    srv.capp.app.progress[run_id] = []
    srv.capp._run_owner[run_id] = "dev:alice"
    try:
        assert srv.post("/api/trace/progress", "dave", {"id": run_id, "since": 0})[0] == 404
        assert srv.post("/api/trace/cancel", "dave", {"id": run_id})[0] == 404
        assert srv.post("/api/trace/progress", "alice", {"id": run_id, "since": 0})[0] == 200
        assert srv.post("/api/trace/progress", "root", {"id": run_id, "since": 0})[0] == 200
        status, _, out = srv.post("/api/trace/cancel", "alice", {"id": run_id})
        assert status == 200 and out["status"] == "cancelling"
    finally:
        srv.capp._run_owner.pop(run_id, None)
        srv.capp.app.runs.pop(run_id, None)
        srv.capp.app.progress.pop(run_id, None)


def test_trace_limits_give_429(srv):
    capp = srv.capp
    original = capp.cfg
    capp.cfg = dataclasses.replace(original, limits=Limits(traces_per_user=1, traces_total=3))
    capp._run_owner["busy-run-0001"] = "dev:alice"
    try:
        status, r, out = srv.post("/api/trace", "alice", FLOW)
        assert status == 429 and r.getheader("Retry-After")
        assert srv.post("/api/trace", "dave", FLOW)[0] == 200  # another user is not affected
        capp._run_owner["busy-run-0002"] = "dev:bob"
        capp._run_owner["busy-run-0003"] = "dev:carol"
        assert srv.post("/api/trace", "dave", FLOW)[0] == 429  # the total is full
    finally:
        capp.cfg = original
        for key in ("busy-run-0001", "busy-run-0002", "busy-run-0003"):
            capp._run_owner.pop(key, None)


def test_bad_parameters_are_400_with_the_field(srv):
    status, _, out = srv.post("/api/jobs", "alice", {"kind": "aws.find-ip", "params": {"ip": "--help"}})
    assert (status, out["field"]) == (400, "ip")
    status, _, out = srv.post("/api/jobs", "alice", {"kind": "aws.find-ip", "params": {"ip": "10.0.0.1", "x": 1}})
    assert status == 400 and out["field"] == "x"
    assert srv.post("/api/jobs", "alice", {"kind": "no.such"})[2]["field"] == "kind"


def test_job_kinds_run_and_audit_carries_the_actor(srv):
    runs = {
        "aws.find-ip": ("alice", {"ip": "10.20.1.50"}),
        "panos.test-security-policy": ("alice", {"device": "fw-dc1", "source": "10.1.10.25",
                                                 "destination": "10.20.1.50", "port": 443, "protocol": "tcp"}),
        "cisco.show-route": ("alice", {"device": "core-rtr1", "destination": "10.20.1.50"}),
        "inventory.list": ("bob", {}),
        "topology.show": ("bob", {}),
    }
    submitted = {}
    for kind, (user, params) in runs.items():
        status, _, out = srv.post("/api/jobs", user, {"kind": kind, "params": params})
        assert status == 202, (kind, out)
        submitted[kind] = (user, out["id"])
    for kind, (user, job_id) in submitted.items():
        job = wait_job(srv, user, job_id)
        assert job["state"] == "done", (kind, job["state"], job["error"], job["stderr_tail"])
        assert job["owner_name"] == user and job["result"] is not None
    records = audit_records()
    for kind in ("aws.find-ip", "panos.test-security-policy", "cisco.show-route"):
        user, job_id = submitted[kind]
        device_records = [r for r in records if r.get("job") == job_id and r.get("kind") in ("ssh", "panos", "aws")]
        assert device_records, kind
        assert all(r["actor"] == user and r["actor_id"] == f"dev:{user}" and r["role"] == "operator"
                   for r in device_records)
    finished = [r for r in records if r.get("request") == "job_finished"]
    assert {submitted["inventory.list"][1]} <= {r["job"] for r in finished}


def test_jobs_are_private_until_shared(srv):
    job = run_job(srv, "alice", "inventory.list")
    assert srv.get(f"/api/jobs/{job['id']}", "bob")[0] == 404
    assert job["id"] not in {j["id"] for j in srv.get("/api/jobs?scope=shared", "bob")[2]}
    assert srv.post(f"/api/jobs/{job['id']}/share", "bob", {"shared": True})[0] == 404
    assert srv.post(f"/api/jobs/{job['id']}/share", "alice", {"shared": True})[2]["shared"] is True
    assert srv.get(f"/api/jobs/{job['id']}", "bob")[0] == 200
    assert srv.post(f"/api/jobs/{job['id']}/cancel", "bob", {})[0] == 403
    assert job["id"] in {j["id"] for j in srv.get("/api/jobs?scope=all", "root")[2]}
    summary = srv.get("/api/jobs?scope=mine", "alice")[2][0]
    assert {"id", "kind", "owner", "owner_name", "state", "created", "started", "finished", "shared"} <= set(summary)


def test_routes_snapshot_page_lookup_and_diff(srv):
    first = run_job(srv, "alice", "routes.collect")
    assert first["state"] == "done", first
    second = run_job(srv, "alice", "routes.collect")
    snaps = srv.get("/api/routes/snapshots", "bob")[2]
    assert [s["id"] for s in snaps][:2] == [second["id"], first["id"]]
    snap = snaps[0]
    assert snap["tables"] > 0 and snap["routes"] > 0 and snap["job"] == second["id"] and snap["pinned"] is False
    routes_dir = srv.capp.cfg.data_dir / "routes" / second["id"]
    assert oct((routes_dir / "page.html").stat().st_mode & 0o777) == "0o600"
    assert oct(routes_dir.stat().st_mode & 0o777) == "0o700"
    assert not (srv.capp.cfg.data_dir / "jobs" / second["id"] / "captures").exists()

    status, r, page = srv.get(f"/routes/{second['id']}/page", "bob")
    assert status == 200 and "<html" in page.lower()
    csp = r.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "sha256-" in csp
    assert srv.get("/routes/nosuchid/page", "bob")[0] == 404

    status, _, data = srv.post("/api/routes/lookup", "bob", {"snapshot": first["id"], "query": "10.20.1.50"})
    assert status == 200 and data["Rows"]
    status, _, data = srv.post("/api/routes/lookup", "bob", {"snapshot": first["id"], "query": "10.20.0.0/16"})
    assert status == 200 and "Rows" in data
    for bad in ({"snapshot": first["id"], "query": "not-an-ip"},
                {"snapshot": first["id"], "query": "10.20.0.0/16", "from": "core-rtr1"},
                {"snapshot": first["id"], "query": "10.20.1.50", "from": "no-such-table-anywhere"}):
        assert srv.post("/api/routes/lookup", "bob", bad)[0] == 400, bad
    assert srv.post("/api/routes/lookup", "bob", {"snapshot": "nope", "query": "10.0.0.1"})[0] == 404
    status, _, diff = srv.post("/api/routes/diff", "bob", {"before": first["id"], "after": second["id"]})
    assert status == 200 and "Summary" in diff and "Rows" in diff

    assert srv.post("/api/routes/pin", "alice", {"snapshot": first["id"], "pinned": True})[2]["pinned"] is True
    assert srv.get("/api/routes/snapshots", "bob")[2][1]["pinned"] is True


def test_snapshots_beyond_routes_keep_are_pruned_but_pinned_stay(srv):
    capp = srv.capp
    original = capp.cfg
    capp.cfg = dataclasses.replace(original, routes_keep=1)
    try:
        before = srv.get("/api/routes/snapshots", "bob")[2]
        pinned = [s["id"] for s in before if s["pinned"]]
        newest = run_job(srv, "alice", "routes.collect")
        left = [s["id"] for s in srv.get("/api/routes/snapshots", "bob")[2]]
        assert left[0] == newest["id"] and set(pinned) <= set(left) and len(left) == 1 + len(pinned)
        gone = [s["id"] for s in before if s["id"] not in left]
        assert gone and not any((capp.cfg.data_dir / "routes" / g).exists() for g in gone)
    finally:
        capp.cfg = original


def test_aws_map_job_swaps_the_topology(srv):
    before = srv.get("/api/bootstrap", "bob")[2]["topology"]
    assert srv.post("/api/jobs", "alice", {"kind": "aws.map"})[0] == 403
    job = run_job(srv, "root", "aws.map")
    assert job["state"] == "done", job
    saved = srv.capp.cfg.data_dir / "topology" / "aws-map.json"
    assert oct(saved.stat().st_mode & 0o777) == "0o600" and json.loads(saved.read_text())["nodes"]
    after = srv.get("/api/bootstrap", "bob")[2]["topology"]
    assert after != before and after["nodes"]
    # a restart reads the saved map
    srv.capp.app.topology = before
    srv.capp._load_saved_map()
    assert srv.capp.app.topology != before


def test_schedules_list_and_run_now(srv):
    rows = srv.get("/api/admin/schedules", "root")[2]
    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"routes", "aws-map", "topology"}
    assert by_name["routes"]["at"] == "02:00" and by_name["aws-map"]["every"] == "6h"
    assert by_name["topology"]["enabled"] is False and by_name["aws-map"]["enabled"] is True
    assert {"name", "kind", "enabled", "last_run", "last_job", "status"} <= set(rows[0])
    status, _, job = srv.post("/api/admin/schedules/routes/run", "root", {})
    assert status == 202 and job["kind"] == "routes.collect" and job["owner"] == "system:scheduler"
    assert job["shared"] is True
    done = wait_job(srv, "bob", job["id"])  # scheduled jobs are shared with everyone
    assert done["state"] == "done"
    state = {r["name"]: r for r in srv.get("/api/admin/schedules", "root")[2]}["routes"]
    assert state["last_job"] == job["id"] and state["status"] == "done"   # how the job ended, not "started"


def test_admin_audit_and_config(srv):
    assert srv.post("/api/trace", "alice", FLOW)[0] == 200  # the audit file is per test: make some records first
    status, _, recs = srv.get("/api/admin/audit?limit=50&actor=alice", "root")
    assert status == 200 and recs and all(r["actor"] == "alice" for r in recs) and len(recs) <= 50
    assert srv.get("/api/admin/audit?limit=5000", "root")[0] == 400
    assert srv.get("/api/admin/audit?status=denied", "root")[0] == 200
    status, _, cfg = srv.get("/api/admin/config", "root")
    assert status == 200 and cfg["auth_mode"] == "dev" and cfg["limits"]["traces_per_user"] >= 1


def test_the_norn_page_loads_in_central_mode(srv):
    status, _, page = srv.get("/")
    assert status == 200 and "S.boot.central" in page
    boot = srv.get("/api/bootstrap", "alice")[2]
    central = boot["central"]
    assert central["user"] == {"id": "dev:alice", "name": "alice", "role": "operator"}
    assert "trace.run" in central["permissions"] and central["demo"] is True
    assert {"label": "Jobs", "href": "/central/jobs"} in central["nav"]
    assert boot["presets"] and boot["topology"]["nodes"] and "history" in boot


def test_data_directory_is_private(srv):
    root = srv.capp.cfg.data_dir
    for sub in ("jobs", "routes", "topology", "cache", "locks", "audit"):
        assert oct((root / sub).stat().st_mode & 0o777) == "0o700", sub
    assert oct((root / "central.db").stat().st_mode & 0o777) == "0o600"
