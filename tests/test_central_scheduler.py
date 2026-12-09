"""Norn Central scheduler: timing with a fake clock, due-on-start, no overlap, disabled schedules."""
from __future__ import annotations

import itertools
from datetime import datetime, timezone
from types import SimpleNamespace as NS

import pytest

from norn_central.jobs import LimitError
from norn_central.scheduler import Scheduler, SystemIdentity
from norn_central.store import JobRecord, Store


class FakeRunner:
    """Records submissions; jobs stay in whatever state the test leaves them."""

    def __init__(self, store):
        self.store = store
        self.calls = []
        self.ids = itertools.count(1)
        self.full = False

    def submit(self, identity, kind, params, *, shared=False):
        if self.full:
            raise LimitError("full")
        job = JobRecord(id=f"j{next(self.ids)}", kind=kind, owner=identity.id, owner_name=identity.name,
                        params=params, created=0.0, shared=shared)
        self.store.add_job(job)
        self.calls.append((identity, kind, shared))
        return job


def utc(h, m=0, day=1):
    return datetime(2026, 12, day, h, m, tzinfo=timezone.utc).timestamp()


@pytest.fixture
def rig(tmp_path):
    store = Store(tmp_path / "c.db")
    runner = FakeRunner(store)
    clock = NS(now=utc(0))
    yield NS(store=store, runner=runner, clock=clock)
    store.close()


def make(rig, schedules, **kw):
    return Scheduler(schedules, rig.runner, rig.store, clock=lambda: rig.clock.now, **kw)


def finish(rig, job_id, state="done"):
    rig.store.update_job(job_id, state=state)


def test_every_due_on_start_then_after_interval(rig):
    s = make(rig, [NS(name="map", kind="aws.map", every="6h", at=None, enabled=True)])
    rig.clock.now = utc(1)
    first = s.tick()
    assert len(first) == 1  # never ran: due on start, once
    finish(rig, first[0])
    rig.clock.now = utc(6, 59)
    assert s.tick() == []
    rig.clock.now = utc(7)
    assert len(s.tick()) == 1
    assert rig.store.schedule_state("map")["last_run"] == utc(7)


def test_due_after_downtime_runs_once(rig):
    rig.store.set_schedule_state("map", last_run=utc(0, day=1))
    s = make(rig, [{"name": "map", "kind": "aws.map", "every": "1h"}])  # dict form works too
    rig.clock.now = utc(0, day=5)
    ids = s.tick()
    assert len(ids) == 1 and s.tick() == []


def test_at_runs_daily_utc(rig):
    s = make(rig, [NS(name="routes", kind="routes.collect", every=None, at="02:00")])
    rig.clock.now = utc(2, 5)
    assert len(s.tick()) == 1  # never ran: due on start
    finish(rig, "j1")
    rig.clock.now = utc(1, 59, day=2)
    assert s.tick() == []
    rig.clock.now = utc(2, 0, day=2)
    assert len(s.tick()) == 1
    finish(rig, "j2")
    rig.clock.now = utc(23, 0, day=2)
    assert s.tick() == []
    rig.clock.now = utc(2, 1, day=3)
    assert len(s.tick()) == 1


def test_at_not_due_before_todays_slot_after_a_run_yesterday(rig):
    rig.store.set_schedule_state("routes", last_run=utc(2, 5, day=1))
    s = make(rig, [NS(name="routes", kind="routes.collect", every=None, at="02:00")])
    rig.clock.now = utc(1, 0, day=2)
    assert s.tick() == []


def test_no_overlap_records_skip(rig):
    s = make(rig, [NS(name="map", kind="aws.map", every="15m", at=None)])
    (jid,) = s.tick()
    rig.store.update_job(jid, state="running")
    rig.clock.now += 20 * 60
    assert s.tick() == []
    assert rig.store.schedule_state("map")["status"] == "skipped: still running"
    assert len(rig.runner.calls) == 1
    finish(rig, jid)
    assert len(s.tick()) == 1  # still due, and now free


def test_disabled_by_flag_and_by_predicate(rig):
    scheds = [NS(name="topo", kind="topology.crawl", every="1d", at=None, enabled=False),
              NS(name="map", kind="aws.map", every="1h", at=None, enabled=True),
              NS(name="routes", kind="routes.collect", every="1h", at=None, enabled=True)]
    s = make(rig, scheds, enabled=lambda sc: sc.kind != "aws.map")
    ids = s.tick()
    assert len(ids) == 1 and rig.runner.calls[0][1] == "routes.collect"
    assert rig.store.schedule_state("topo")["status"] == "skipped: disabled"
    assert rig.store.schedule_state("map")["status"] == "skipped: disabled"


def test_runs_as_shared_system_admin(rig):
    s = make(rig, [NS(name="map", kind="aws.map", every="1h", at=None)])
    s.tick()
    identity, kind, shared = rig.runner.calls[0]
    assert (identity.id, identity.name, identity.role) == ("system:scheduler", "scheduler", "admin")
    assert shared is True
    assert rig.store.get_job("j1").shared is True
    assert SystemIdentity().role == "admin"


def test_limit_error_skips_and_retries_next_tick(rig):
    s = make(rig, [NS(name="map", kind="aws.map", every="1h", at=None)])
    rig.runner.full = True
    assert s.tick() == []
    assert rig.store.schedule_state("map")["status"].startswith("skipped")
    assert "last_run" not in rig.store.schedule_state("map")
    rig.runner.full = False
    assert len(s.tick()) == 1


def test_status_follows_the_job_and_bad_schedule_is_isolated(rig):
    scheds = [NS(name="bad", kind="x", every="soon", at=None), NS(name="map", kind="aws.map", every="1h", at=None)]
    s = make(rig, scheds)
    ids = s.tick()
    assert len(ids) == 1  # the bad one did not stop the good one
    assert rig.store.schedule_state("bad")["status"].startswith("error")
    finish(rig, ids[0], "failed")
    s.tick()
    assert rig.store.schedule_state("map")["status"] == "failed"


def test_run_now(rig):
    s = make(rig, [NS(name="map", kind="aws.map", every="1d", at=None)])
    job = s.run_now("map")
    assert job.shared and rig.store.schedule_state("map")["last_job"] == job.id
    assert s.run_now("nope") is None
