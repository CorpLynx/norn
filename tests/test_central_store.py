"""Norn Central store: file modes, ownership filters, jobs, snapshots, schedule state, purge."""
from __future__ import annotations

import os
import stat
import threading
from types import SimpleNamespace as NS

import pytest

from norn_central.store import JobRecord, Store

ALICE = NS(id="oidc:alice", name="alice", role="operator")
BOB = NS(id="oidc:bob", name="bob", role="viewer")
ROOT = NS(id="oidc:root", name="root", role="admin")


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "central.db")
    yield s
    s.close()


def entry(tid, title="a -> b"):
    return {"id": tid, "created": "10:00:00", "title": title, "preset": None, "trace": {"Outcome": "ok"}}


def job(jid, owner=ALICE, created=1.0, **kw):
    return JobRecord(id=jid, kind="aws.map", owner=owner.id, owner_name=owner.name, params={"x": 1},
                     created=created, **kw)


def test_db_file_is_private(tmp_path):
    p = tmp_path / "x.db"
    p.write_bytes(b"")
    os.chmod(p, 0o644)
    Store(p).close()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    q = tmp_path / "new.db"
    s = Store(q)
    s.put_trace(entry("t1"), ALICE)
    assert stat.S_IMODE(q.stat().st_mode) == 0o600
    for extra in tmp_path.glob("new.db-*"):
        assert stat.S_IMODE(extra.stat().st_mode) == 0o600
    s.close()


def test_symlinked_db_is_refused(tmp_path):
    real = tmp_path / "real.db"
    real.write_bytes(b"")
    link = tmp_path / "link.db"
    link.symlink_to(real)
    with pytest.raises(OSError):
        Store(link)


def test_trace_roundtrip_and_sharing(store):
    store.put_trace(entry("t1"), ALICE)
    got = store.get_trace("t1")
    assert got["owner"] == ALICE.id and got["owner_name"] == "alice" and got["shared"] is False
    assert got["trace"] == {"Outcome": "ok"}
    store.set_trace_shared("t1", True)
    assert store.get_trace("t1")["shared"] is True
    assert store.get_trace("nope") is None


def test_trace_visibility(store):
    store.put_trace(entry("a1"), ALICE)
    store.put_trace(entry("b1"), BOB)
    store.put_trace(entry("b2"), BOB)
    store.set_trace_shared("b2", True)
    assert [t["id"] for t in store.list_traces(ALICE)] == ["b2", "a1"]
    assert [t["id"] for t in store.list_traces(BOB)] == ["b2", "b1"]
    assert [t["id"] for t in store.list_traces(ROOT)] == ["b2", "b1", "a1"]
    top = store.list_traces(ALICE)[0]
    assert top["owner_name"] == "bob" and top["shared"] is True and top["outcome"] == "ok"
    assert len(store.list_traces(ROOT, limit=2)) == 2


def test_job_roundtrip_update(store):
    store.add_job(job("j1"))
    got = store.get_job("j1")
    assert got.state == "queued" and got.params == {"x": 1} and got.result is None and got.shared is False
    store.update_job("j1", state="done", result={"a": [1, 2]}, exit_code=0, shared=True, text=None)
    got = store.get_job("j1")
    assert got.state == "done" and got.result == {"a": [1, 2]} and got.exit_code == 0 and got.shared is True
    with pytest.raises(ValueError):
        store.update_job("j1", bogus=1)
    with pytest.raises(ValueError):
        store.update_job("j1", id="j2")
    assert store.get_job("nope") is None


def test_job_scopes(store):
    store.add_job(job("a1", ALICE, 1))
    store.add_job(job("b1", BOB, 2))
    store.add_job(job("b2", BOB, 3, shared=True))
    ids = lambda who, scope: [j.id for j in store.list_jobs(who, scope)]  # noqa: E731
    assert ids(ALICE, "mine") == ["a1"]
    assert ids(ALICE, "shared") == ["b2"]
    assert ids(ALICE, "all") == ["b2", "a1"]  # not admin: only what she may see
    assert ids(ROOT, "all") == ["b2", "b1", "a1"]
    assert ids(ROOT, "mine") == []


def test_job_summaries_leave_out_result(store):
    store.add_job(job("a1"))
    store.update_job("a1", result={"big": 1}, text="t")
    row = store.list_jobs(ALICE)[0]
    assert row.result is None and row.text is None
    assert store.get_job("a1").result == {"big": 1}


def test_counts(store):
    store.add_job(job("a1", ALICE))
    store.add_job(job("a2", ALICE, state="running"))
    store.add_job(job("b1", BOB, state="done"))
    assert store.count_jobs(("queued", "running")) == 2
    assert store.count_jobs(("queued", "running"), ALICE.id) == 2
    assert store.count_jobs(("queued", "running"), BOB.id) == 0
    assert {j.id for j in store.jobs_in_states(("running",))} == {"a2"}


def test_snapshots(store):
    store.add_snapshot({"id": "s1", "created": 1, "tables": 3})
    store.add_snapshot({"id": "s2", "created": 2, "tables": 4, "pinned": True})
    assert [s["id"] for s in store.list_snapshots()] == ["s2", "s1"]
    assert store.get_snapshot("s2")["pinned"] is True
    store.set_snapshot_pinned("s1", True)
    assert store.get_snapshot("s1")["pinned"] is True
    store.delete_snapshot("s1")
    assert store.get_snapshot("s1") is None


def test_schedule_state_merges(store):
    assert store.schedule_state("routes") == {}
    store.set_schedule_state("routes", last_run=5.0, status="started")
    store.set_schedule_state("routes", status="done")
    assert store.schedule_state("routes") == {"last_run": 5.0, "status": "done"}


def test_purge(store, monkeypatch):
    store.add_job(job("old", created=1.0, state="done"))
    store.add_job(job("oldrun", created=1.0, state="running"))
    store.add_job(job("new", created=100.0, state="done"))
    monkeypatch.setattr("time.time", lambda: 1.0)
    store.put_trace(entry("t-old"), ALICE)
    monkeypatch.undo()
    store.put_trace(entry("t-new"), ALICE)
    assert store.purge(50.0) == 2
    assert store.get_job("old") is None and store.get_job("oldrun") is not None and store.get_job("new")
    assert store.get_trace("t-old") is None and store.get_trace("t-new")


def test_threads_share_the_connection(store):
    def work(n):
        for i in range(20):
            store.add_job(job(f"{n}-{i}"))
    ts = [threading.Thread(target=work, args=(n,)) for n in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert store.count_jobs(("queued",)) == 80
