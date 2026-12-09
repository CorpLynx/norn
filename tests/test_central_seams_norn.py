"""Norn Central seams in Norn: device slots (N1), audit actor/stdout/write_record/event (N2), session_name (N3).
Everything is local: lock files live under tmp_path, devices are fakes plugged in below the guards."""

import io
import json
import subprocess
import sys
import threading
import time

import pytest

from norn import audit, limits
from norn.drivers import aws
from norn.drivers.cisco_iosxe import CiscoClient
from norn.drivers.panos import XmlApi
from norn.errors import Cancelled, CancelToken, Deadline, DeadlineExceeded, DeviceError
from norn.inventory import Device

ENV_VARS = ("NORN_AUDIT_ACTOR", "NORN_AUDIT_ACTOR_ID", "NORN_AUDIT_ROLE", "NORN_AUDIT_JOB", "NORN_AUDIT_STDOUT",
            "NORN_DEVICE_LOCK_DIR", "NORN_DEVICE_SLOTS")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(limits, "POLL", 0.02)


@pytest.fixture
def locks(tmp_path, monkeypatch):
    d = tmp_path / "locks"
    monkeypatch.setenv("NORN_DEVICE_LOCK_DIR", str(d))
    return d


def records(tmp_path):
    return [json.loads(x) for x in (tmp_path / "audit" / "audit.log").read_text().splitlines()]


# ---- N1 ------------------------------------------------------------------------------------------
def test_no_lock_dir_means_no_files_and_no_waiting(tmp_path):
    start = time.monotonic()
    with limits.device_slot("ssh", "r1"), limits.device_slot("ssh", "r1"), limits.device_slot("ssh", "r1"):
        pass
    assert time.monotonic() - start < 0.5
    assert list(tmp_path.glob("**/*.lock")) == []


def test_lock_dir_is_private_and_files_are_named_by_kind(locks):
    with limits.device_slot("ssh", "r1"):
        names = [p.name for p in locks.iterdir()]
        assert len(names) == 1 and names[0].startswith("ssh-") and names[0].endswith("-0.lock")
        assert oct(locks.stat().st_mode & 0o777) == "0o700"
        assert oct((locks / names[0]).stat().st_mode & 0o777) == "0o600"


def test_symlinked_lock_dir_is_refused(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    monkeypatch.setenv("NORN_DEVICE_LOCK_DIR", str(link))
    with pytest.raises(OSError, match="symlink"), limits.device_slot("ssh", "r1"):
        pass


def test_second_thread_waits_for_the_only_slot(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=1")
    order = []

    def second():
        with limits.device_slot("ssh", "r1"):
            order.append("second")

    with limits.device_slot("ssh", "r1"):
        t = threading.Thread(target=second)
        t.start()
        time.sleep(0.2)
        assert order == []
        order.append("first-done")
    t.join(5)
    assert order == ["first-done", "second"]


def test_two_slots_allow_two_holders_and_other_devices_are_independent(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=2")
    d = Deadline(0.3)
    with limits.device_slot("ssh", "r1", d), limits.device_slot("ssh", "r1", d), limits.device_slot("ssh", "r2", d):
        with pytest.raises(DeadlineExceeded), limits.device_slot("ssh", "r1", d):
            pass


def test_wait_ends_with_deadline_and_cancel(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=1")
    with limits.device_slot("ssh", "r1"):
        with pytest.raises(DeadlineExceeded):
            with limits.device_slot("ssh", "r1", Deadline(0.1)):
                pass
        token = CancelToken()
        threading.Timer(0.1, token.cancel).start()
        with pytest.raises(Cancelled):
            with limits.device_slot("ssh", "r1", Deadline(30, token)):
                pass


def test_without_deadline_gives_up_with_device_error(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=1")
    monkeypatch.setattr(limits, "GIVE_UP", 0.1)
    with limits.device_slot("ssh", "r1"):
        with pytest.raises(DeviceError, match=r"r1: busy: all 1 sessions in use"):
            with limits.device_slot("ssh", "r1"):
                pass


def test_invalid_slot_setting_means_defaults(monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=two")
    assert limits.slot_counts() == {"ssh": 2, "panos": 4}
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=1,panos=9")
    assert limits.slot_counts() == {"ssh": 1, "panos": 9}


def test_two_processes_share_the_slot(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=1")
    script = (
        "import sys\nfrom norn import limits\nfrom norn.errors import Deadline\n"
        "try:\n    with limits.device_slot('ssh', 'r1', Deadline(0.5)):\n        print('got')\n"
        "except Exception as e:\n    print(type(e).__name__)\n"
    )

    def run():
        return subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30).stdout.strip()

    with limits.device_slot("ssh", "r1"):
        assert run() == "DeadlineExceeded"
    assert run() == "got"


# ---- Cisco and PAN-OS take slots ------------------------------------------------------------------
class FakeConn:
    def disconnect(self):
        pass


def cisco(host="10.0.0.1", deadline=None):
    c = CiscoClient(Device(name="r1", platform="cisco_iosxe", host=host))
    c.deadline = deadline
    return c


def test_cisco_holds_a_slot_until_close(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=1")
    monkeypatch.setattr(CiscoClient, "connection_override", lambda device: FakeConn())
    first = cisco()
    first._connect()
    second = cisco(deadline=Deadline(0.2))
    with pytest.raises(DeadlineExceeded):
        second._connect()
    first.close()
    second.deadline = Deadline(5)
    second._connect()
    second.close()


def test_cisco_releases_the_slot_when_connecting_fails(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "ssh=1")

    def boom(device):
        raise DeviceError("no route")

    monkeypatch.setattr(CiscoClient, "connection_override", boom)
    with pytest.raises(DeviceError, match="no route"):
        cisco()._connect()
    monkeypatch.setattr(CiscoClient, "connection_override", lambda device: FakeConn())
    ok = cisco(deadline=Deadline(0.5))
    ok._connect()
    ok.close()


def test_cisco_without_lock_dir_creates_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(CiscoClient, "connection_override", lambda device: FakeConn())
    c = cisco()
    c._connect()
    c.close()
    assert list(tmp_path.glob("**/*.lock")) == []


class Resp:
    status_code = 200
    content = b'<response status="success"><result/></response>'


def test_panos_takes_a_slot_around_each_request(locks, monkeypatch):
    monkeypatch.setenv("NORN_DEVICE_SLOTS", "panos=1")
    monkeypatch.setenv("FW_KEY", "k")
    seen = []

    class Session:
        def post(self, url, **kw):
            seen.append(sorted(p.name for p in locks.iterdir()))
            return Resp()

    monkeypatch.setattr(XmlApi, "session_override", lambda api: Session())
    api = XmlApi("fw1", ["10.0.0.9"], None, "FW_KEY", True)
    api.request({"type": "op", "cmd": "<show><system><info></info></system></show>"}, "info")
    assert len(seen) == 1 and seen[0][0].startswith("panos-")
    api.deadline = Deadline(0.2)
    with limits.device_slot("panos", "10.0.0.9"):
        with pytest.raises(DeadlineExceeded):
            api.request({"type": "op", "cmd": "<show><clock></clock></show>"}, "clock")


# ---- N2 -------------------------------------------------------------------------------------------
def test_records_are_unchanged_without_actor(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "_demo", False)  # an earlier test may have installed the demo lab (process-wide flag)
    audit.log("ssh", "r1", "show version", "ok")
    rec = records(tmp_path)[0]
    assert list(rec) == ["ts", "pid", "user", "mode", "device", "kind", "request", "status"]


def test_actor_context_adds_fields(tmp_path):
    with audit.actor("u-1", "Ada Lovelace", "operator", job="j-9"):
        assert audit.current_actor() == {"actor": "Ada Lovelace", "actor_id": "u-1", "role": "operator", "job": "j-9"}
        audit.log("ssh", "r1", "show version", "ok")
    with audit.actor("u-1", "Ada", "viewer"):
        audit.log("ssh", "r1", "show clock", "ok")
    assert audit.current_actor() is None
    first, second = records(tmp_path)
    assert (first["actor"], first["actor_id"], first["role"], first["job"]) == ("Ada Lovelace", "u-1", "operator", "j-9")
    assert "job" not in second


def test_actor_context_is_per_thread(tmp_path):
    seen = []
    with audit.actor("u-1", "Ada", "viewer"):
        t = threading.Thread(target=lambda: seen.append(audit.current_actor()))
        t.start()
        t.join()
    assert seen == [None]


def test_env_fallback_and_context_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_AUDIT_ACTOR", "env-name")
    monkeypatch.setenv("NORN_AUDIT_ACTOR_ID", "env-id")
    monkeypatch.setenv("NORN_AUDIT_ROLE", "env-role")
    monkeypatch.setenv("NORN_AUDIT_JOB", "job-1")
    audit.log("ssh", "r1", "a", "ok")
    with audit.actor("ctx-id", "ctx-name", "ctx-role"):
        audit.log("ssh", "r1", "b", "ok")
    env_rec, ctx_rec = records(tmp_path)
    assert (env_rec["actor"], env_rec["actor_id"], env_rec["role"], env_rec["job"]) == \
        ("env-name", "env-id", "env-role", "job-1")
    assert (ctx_rec["actor"], ctx_rec["role"]) == ("ctx-name", "ctx-role")
    assert "job" not in ctx_rec


def test_stdout_copy(tmp_path, monkeypatch, capsys):
    audit.log("ssh", "r1", "quiet", "ok")
    assert capsys.readouterr().out == ""
    monkeypatch.setenv("NORN_AUDIT_STDOUT", "1")
    audit.log("ssh", "r1", "loud", "ok")
    out = capsys.readouterr().out
    assert out.endswith("\n") and json.loads(out) == records(tmp_path)[-1]


def test_write_record_validates_and_writes_verbatim(tmp_path):
    rec = {"ts": "2026-01-01T00:00:00+0000", "kind": "ssh", "request": "show version", "status": "ok", "device": "r1"}
    audit.write_record(rec)
    assert records(tmp_path) == [rec]
    for bad in ({"ts": "x", "kind": "ssh", "request": "r"}, {"ts": 1, "kind": "k", "request": "r", "status": "ok"}, "x"):
        with pytest.raises(ValueError):
            audit.write_record(bad)  # type: ignore[arg-type]


def test_event_record(tmp_path):
    with audit.actor("u-1", "Ada", "admin"):
        audit.event("access_denied", path="/api/x", code=403)
    audit.event("job_finished", status="error", job="j-1")
    denied, finished = records(tmp_path)
    assert (denied["kind"], denied["request"], denied["status"], denied["path"], denied["actor"]) == \
        ("central", "access_denied", "ok", "/api/x", "Ada")
    assert finished["status"] == "error" and finished["job"] == "j-1"
    with pytest.raises(ValueError):
        audit.event("x", bad={"nested": 1})
    with pytest.raises(ValueError):
        audit.event("x", bad=[1])


def test_event_goes_to_stdout_too(monkeypatch):
    monkeypatch.setenv("NORN_AUDIT_STDOUT", "1")
    buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", buf)
    audit.event("login_seen")
    assert json.loads(buf.getvalue())["request"] == "login_seen"


# ---- N3 -------------------------------------------------------------------------------------------
def test_session_name_uses_the_actor():
    with audit.actor("u-1", "Ada Lovelace <ada@example.com>", "viewer"):
        assert aws.session_name() == "norn-Ada-Lovelace--ada@example.com-"
    with audit.actor("u-1", "x" * 100, "viewer"):
        assert aws.session_name() == "norn-" + "x" * 59


def test_session_name_without_actor_is_as_before(monkeypatch):
    monkeypatch.setenv("USER", "bob")
    monkeypatch.setattr(aws.socket, "gethostname", lambda: "box.example.com")
    assert aws.session_name() == "norn-bob-box"
