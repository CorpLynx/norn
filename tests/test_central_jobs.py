"""Norn Central job runner and audit shipping, against a fake `norn` program."""
from __future__ import annotations

import os
import stat
import sys
import textwrap
import time
from types import SimpleNamespace as NS

import pytest

import norn.audit
from norn_central import auditship, jobs
from norn_central.jobs import JobRunner, LimitError
from norn_central.store import Store

ALICE = NS(id="oidc:alice", name="alice", role="operator")
BOB = NS(id="oidc:bob", name="bob", role="operator")
ROOT = NS(id="oidc:root", name="root", role="admin")

FAKE = textwrap.dedent('''
    import json, os, signal, subprocess, sys, time
    a = sys.argv[1:]
    assert a[0] == "-o"
    out, mode, rest = a[1], a[2], a[3:]
    if mode == "json":
        print(json.dumps({"args": rest, "cwd": os.getcwd()}))
    elif mode == "text":
        print("hello text")
    elif mode == "badjson":
        print("not json")
    elif mode == "sleep":
        time.sleep(float(rest[0]))
        print(json.dumps({"slept": True}))
    elif mode == "stubborn":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        open("started", "w").write(str(os.getpid()))
        time.sleep(60)
    elif mode == "tree":
        child = subprocess.Popen([sys.executable, "-c",
            "import os,time,subprocess,sys\\n"
            "g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\\n"
            "open('grandchild', 'w').write(str(g.pid))\\n"
            "time.sleep(60)"])
        open("child", "w").write(str(child.pid))
        time.sleep(60)
    elif mode == "huge":
        sys.stdout.write("x" * (17 * 1024 * 1024))
        sys.stdout.flush()
        time.sleep(30)
    elif mode == "fail":
        sys.stderr.write("first line\\n" + "noise\\n" * 5000 + "boom: it broke\\n")
        sys.exit(1)
    elif mode == "audit":
        with open(os.environ["NORN_AUDIT_LOG"], "w") as f:
            f.write(json.dumps({"ts": "t1", "kind": "ssh", "request": "show ip route", "status": "ok"}) + "\\n")
            f.write("garbage\\n")
            f.write(json.dumps({"ts": "t2", "kind": "aws", "request": "DescribeVpcs", "status": "ok"}) + "\\n")
        print(json.dumps({"audited": True}))
    elif mode == "env":
        print(json.dumps(dict(os.environ)))
''')


class FakeKind:
    def __init__(self, name="fake.job", role="operator", timeout=20.0, text=False):
        self.name, self.role, self.timeout, self.on_done, self.text = name, role, timeout, None, text

    def argv(self, params, ctx):
        return [params.get("mode", "json"), *map(str, params.get("rest", []))]

    def output_for(self, params):
        return "text" if self.text or params.get("mode") == "text" else "json"


@pytest.fixture
def fake_norn(tmp_path):
    p = tmp_path / "fake_norn.py"
    p.write_text(FAKE)
    return [sys.executable, str(p)]


@pytest.fixture
def env(tmp_path, fake_norn, monkeypatch):
    monkeypatch.setattr(auditship.norn.audit, "write_record", lambda rec: written.append(rec))
    written.clear()
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    store = Store(data / "central.db")
    made = []

    def make(**kw):
        opts = dict(data_dir=data, base_argv=fake_norn, limits=NS(jobs_per_user=3, jobs_running=2, queue_max=5),
                    kill_grace=0.3, env={"PATH": os.environ["PATH"]})
        opts.update(kw)
        runner = JobRunner(store, opts.pop("kinds", {"fake.job": FakeKind()}), **opts)
        made.append(runner)
        return runner

    yield NS(make=make, store=store, data=data)
    for r in made:
        r.stop(3)
    store.close()


written: list = []


def wait_for(store, job_id, states=("done", "failed", "cancelled", "timeout"), timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        j = store.get_job(job_id)
        if j and j.state in states:
            return j
        time.sleep(0.02)
    raise AssertionError(f"job {job_id} still {store.get_job(job_id).state}")


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def gone(pid, wait=5):
    end = time.monotonic() + wait
    while time.monotonic() < end:
        if not alive(pid):
            return True
        time.sleep(0.05)
    return False


def read_pid(path, wait=10):
    end = time.monotonic() + wait
    while time.monotonic() < end:
        if path.exists() and path.read_text():
            return int(path.read_text())
        time.sleep(0.02)
    raise AssertionError(f"{path} never written")


def test_json_job_runs_in_job_dir(env):
    r = env.make()
    r.start()
    j = r.submit(ALICE, "fake.job", {"mode": "json", "rest": ["--ip", "10.0.0.1"]})
    assert j.state == "queued"
    done = wait_for(env.store, j.id)
    assert done.state == "done" and done.exit_code == 0
    assert done.result["args"] == ["--ip", "10.0.0.1"]
    assert os.path.realpath(done.result["cwd"]) == os.path.realpath(env.data / "jobs" / j.id)
    assert done.started and done.finished and done.owner == ALICE.id


def test_text_job_keeps_stdout(env):
    r = env.make(kinds={"t": FakeKind("t", text=True)})
    r.start()
    j = r.submit(ALICE, "t", {"mode": "text"})
    done = wait_for(env.store, j.id)
    assert done.state == "done" and done.text.strip() == "hello text" and done.result is None


def test_bad_json_is_failed(env):
    r = env.make()
    r.start()
    done = wait_for(env.store, r.submit(ALICE, "fake.job", {"mode": "badjson"}).id)
    assert done.state == "failed" and "JSON" in done.error


def test_exit_one_failed_with_last_stderr_line(env):
    r = env.make()
    r.start()
    done = wait_for(env.store, r.submit(ALICE, "fake.job", {"mode": "fail"}).id)
    assert done.state == "failed" and done.exit_code == 1
    assert done.error == "boom: it broke"
    assert len(done.stderr_tail.encode()) <= jobs.STDERR_TAIL
    assert done.stderr_tail.endswith("boom: it broke\n")


def test_stdout_cap(env):
    r = env.make()
    r.start()
    done = wait_for(env.store, r.submit(ALICE, "fake.job", {"mode": "huge"}).id, timeout=30)
    assert done.state == "failed" and done.error == "output too large"


def test_validate_called_and_errors_propagate(env):
    seen = []

    def validate(kind, params):
        seen.append(kind.name)
        if "bad" in params:
            raise ValueError("bad param")
        return {**params, "mode": "json"}

    r = env.make(validate=validate)
    with pytest.raises(ValueError):
        r.submit(ALICE, "fake.job", {"bad": 1})
    assert env.store.count_jobs(("queued",)) == 0
    j = r.submit(ALICE, "fake.job", {})
    assert seen == ["fake.job", "fake.job"] and j.params == {"mode": "json"}
    with pytest.raises(KeyError):
        r.submit(ALICE, "nope", {})


def test_per_user_limit(env):
    r = env.make()  # not started: everything stays queued
    for _ in range(3):
        r.submit(ALICE, "fake.job", {})
    with pytest.raises(LimitError) as e:
        r.submit(ALICE, "fake.job", {})
    assert e.value.retry_after == 5
    r.submit(BOB, "fake.job", {})  # someone else is fine


def test_queue_total_limit(env):
    r = env.make(limits=NS(jobs_per_user=10, jobs_running=2, queue_max=2))
    r.submit(ALICE, "fake.job", {})
    r.submit(BOB, "fake.job", {})
    with pytest.raises(LimitError):
        r.submit(ROOT, "fake.job", {})


def test_running_limit_bounds_concurrency(env):
    r = env.make(limits=NS(jobs_per_user=10, jobs_running=1, queue_max=10))
    r.start()
    a = r.submit(ALICE, "fake.job", {"mode": "sleep", "rest": [0.6]})
    b = r.submit(BOB, "fake.job", {"mode": "sleep", "rest": [0.1]})
    wait_for(env.store, a.id, states=("running",))
    time.sleep(0.2)
    assert env.store.get_job(b.id).state == "queued"
    assert wait_for(env.store, b.id).state == "done"


def test_timeout_kills_whole_group(env, tmp_path):
    r = env.make(kinds={"fake.job": FakeKind(timeout=1.0)})
    r.start()
    j = r.submit(ALICE, "fake.job", {"mode": "tree"})
    jd = env.data / "jobs" / j.id
    child, grandchild = read_pid(jd / "child"), read_pid(jd / "grandchild")
    done = wait_for(env.store, j.id)
    assert done.state == "timeout" and "timed out" in done.error
    assert gone(child) and gone(grandchild)


def test_sigterm_ignored_gets_sigkill(env):
    r = env.make(kinds={"fake.job": FakeKind(timeout=0.5)})
    r.start()
    t0 = time.monotonic()
    j = r.submit(ALICE, "fake.job", {"mode": "stubborn"})
    done = wait_for(env.store, j.id)
    pid = int((env.data / "jobs" / j.id / "started").read_text())
    assert done.state == "timeout" and gone(pid)
    assert time.monotonic() - t0 < 10


def test_cancel_running_kills_group(env):
    r = env.make()
    r.start()
    j = r.submit(ALICE, "fake.job", {"mode": "tree"})
    jd = env.data / "jobs" / j.id
    child, grandchild = read_pid(jd / "child"), read_pid(jd / "grandchild")
    assert r.cancel(j.id, BOB) is None  # not the owner
    assert env.store.get_job(j.id).state == "running"
    r.cancel(j.id, ALICE)
    done = wait_for(env.store, j.id)
    assert done.state == "cancelled"
    assert gone(child) and gone(grandchild)


def test_admin_cancels_queued_job_and_it_never_runs(env):
    r = env.make()
    j = r.submit(ALICE, "fake.job", {})
    assert r.cancel("nope", ROOT) is None
    assert r.cancel(j.id, ROOT).state == "cancelled"
    r.start()
    time.sleep(0.3)
    assert env.store.get_job(j.id).state == "cancelled"
    assert not (env.data / "jobs" / j.id).exists()


def test_environment_allowlist(env):
    source = {
        "PATH": os.environ["PATH"], "LANG": "C", "TZ": "UTC", "HOME": "/home/evil", "AWS_REGION": "eu-west-1",
        "NORN_INVENTORY": "/etc/inv.yaml", "NORN_AUDIT_STDOUT": "1", "NORN_CENTRAL_SECRET": "s3",
        "NORN_AUDIT_ACTOR": "spoofed", "CISCO_PW": "pw-from-inventory", "OTHER_TOKEN": "t0ken",
        "OIDC_CLIENT_SECRET": "cs", "GITHUB_TOKEN": "gh", "SSH_AUTH_SOCK": "/sock",
    }
    r = env.make(env=source, inventory_env=["CISCO_PW"])
    r.start()
    j = r.submit(ALICE, "fake.job", {"mode": "env"})
    done = wait_for(env.store, j.id)
    got = done.result
    jd = str(env.data / "jobs" / j.id)
    for absent in ("NORN_AUDIT_STDOUT", "NORN_CENTRAL_SECRET", "OTHER_TOKEN", "OIDC_CLIENT_SECRET", "GITHUB_TOKEN",
                   "SSH_AUTH_SOCK"):
        assert absent not in got
    assert got["CISCO_PW"] == "pw-from-inventory" and got["AWS_REGION"] == "eu-west-1"
    assert got["NORN_INVENTORY"] == "/etc/inv.yaml" and got["LANG"] == "C" and got["TZ"] == "UTC"
    assert got["HOME"] == jd
    assert got["NORN_AUDIT_LOG"] == jd + "/audit.jsonl"
    assert got["NORN_AUDIT_ACTOR"] == "alice" and got["NORN_AUDIT_ACTOR_ID"] == ALICE.id
    assert got["NORN_AUDIT_ROLE"] == "operator" and got["NORN_AUDIT_JOB"] == j.id
    assert got["NORN_DEVICE_LOCK_DIR"] == str(env.data / "locks")
    assert got["NORN_DEVICE_SLOTS"] == "ssh=2,panos=4"
    assert got["NORN_CACHE_DIR"] == str(env.data / "cache")


def test_modes_of_dirs_and_db(env):
    r = env.make()
    r.start()
    j = r.submit(ALICE, "fake.job", {})
    wait_for(env.store, j.id)
    mode = lambda p: stat.S_IMODE(p.stat().st_mode)  # noqa: E731
    assert mode(env.data / "jobs" / j.id) == 0o700
    for sub in ("jobs", "locks", "cache"):
        assert mode(env.data / sub) == 0o700
    assert mode(env.data / "central.db") == 0o600


def test_audit_merged_before_on_done(env):
    order = []
    r = env.make(kinds={"fake.job": FakeKind()}, on_done=lambda job, kind, ctx: order.append(
        ("on_done", job.state, len(written), ctx.job_dir.name, ctx.data_dir, kind.name)))
    r.start()
    j = r.submit(ALICE, "fake.job", {"mode": "audit"})
    done = wait_for(env.store, j.id)
    deadline = time.monotonic() + 5
    while not order and time.monotonic() < deadline:
        time.sleep(0.02)
    assert done.state == "done"
    assert order == [("on_done", "done", 2, j.id, env.data, "fake.job")]
    assert [w["request"] for w in written] == ["show ip route", "DescribeVpcs"]
    assert not (env.data / "jobs" / j.id / "audit.jsonl").exists()


def test_done_is_published_only_after_on_done(env):
    """Whoever sees "done" must also find what the hook stores (a route snapshot, the AWS map)."""
    seen = []
    r = env.make(on_done=lambda job, kind, ctx: seen.append(
        (job.state, job.finished, job.result, env.store.get_job(job.id).state)))
    r.start()
    done = wait_for(env.store, r.submit(ALICE, "fake.job", {}).id)
    assert seen == [("done", done.finished, done.result, "running")] and done.state == "done"


def test_on_done_not_called_for_failures_and_errors_fail_the_job(env):
    calls = []
    r = env.make(on_done=lambda job, kind, ctx: calls.append(job.id))
    r.start()
    wait_for(env.store, r.submit(ALICE, "fake.job", {"mode": "fail"}).id)
    assert calls == []
    r3 = env.make(on_done=lambda *a: (_ for _ in ()).throw(RuntimeError("no disk")))
    r3.start()
    j = r3.submit(BOB, "fake.job", {})
    time.sleep(0.5)
    done = wait_for(env.store, j.id, states=("failed", "done"))
    assert done.state == "failed" and "no disk" in done.error


def test_restart_recovery(env):
    from norn_central.store import JobRecord
    for jid, state in (("q", "queued"), ("r", "running"), ("d", "done")):
        env.store.add_job(JobRecord(id=jid, kind="fake.job", owner=ALICE.id, owner_name="alice", params={},
                                    state=state, created=1.0))
    r = env.make()
    r.start()
    for jid in ("q", "r"):
        got = env.store.get_job(jid)
        assert got.state == "failed" and got.error == "interrupted (server restarted)" and got.finished
    assert env.store.get_job("d").state == "done"


def test_runner_never_uses_a_shell(env, monkeypatch):
    seen = {}
    real = jobs.subprocess.Popen

    def spy(argv, **kw):
        seen.update(argv=argv, kw=kw)
        return real(argv, **kw)

    monkeypatch.setattr(jobs.subprocess, "Popen", spy)
    r = env.make()
    r.start()
    j = r.submit(ALICE, "fake.job", {"rest": ["; echo hi"]})
    wait_for(env.store, j.id)
    assert isinstance(seen["argv"], list) and not seen["kw"].get("shell")
    assert seen["kw"]["start_new_session"] is True
    assert seen["argv"][2:4] == ["-o", "json"] and seen["argv"][-1] == "; echo hi"


# ---- auditship ---------------------------------------------------------------------------------------------------

def test_merge_counts_skips_and_deletes(tmp_path, monkeypatch):
    got = []

    def write(rec):
        if "bad" in rec:
            raise ValueError("refused")
        got.append(rec)

    monkeypatch.setattr(norn.audit, "write_record", write)
    p = tmp_path / "audit.jsonl"
    p.write_text('{"ts": "1", "kind": "ssh"}\nnot json\n[1, 2]\n\n{"bad": 1}\n{"ts": "2", "kind": "aws"}\n')
    assert auditship.merge(p) == 2
    assert [g["ts"] for g in got] == ["1", "2"]
    assert not p.exists()
    assert auditship.merge(p) == 0  # missing file


def test_merge_never_follows_a_symlink(tmp_path, monkeypatch):
    got = []
    monkeypatch.setattr(norn.audit, "write_record", got.append)
    target = tmp_path / "secret.jsonl"
    target.write_text('{"ts": "1", "kind": "ssh"}\n')
    link = tmp_path / "audit.jsonl"
    link.symlink_to(target)
    assert auditship.merge(link) == 0
    assert got == [] and target.exists() and not link.is_symlink() and not link.exists()
