"""Norn Central: discover.run job and schedule, GET /api/estate, the Estate page."""
import dataclasses
import time
from types import SimpleNamespace as NS

import pytest
from test_central_server import CRED_VARS, ENV_VARS, start_server, stop_server

from norn.discovery.estate import Fact, Observed, SubjectResult, resolve
from norn.discovery.estate_store import estate_path, save_estate
from norn.discovery.policy import DiscoveryPolicy
from norn_central import kinds
from norn_central.app import CentralApp
from norn_central.config import default_schedules
from norn_central.server import CENTRAL_CSP
from norn_central.store import JobRecord

EVIL = "<img src=x onerror=alert(1)>"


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


def make_estate():
    policy = DiscoveryPolicy()
    now = time.time()
    dev = Fact("device", "panos:001", {"platform": "panos", "hostname": EVIL, "serial": "001", "mgmt": "10.0.0.1"})
    hk = Fact("hostkey", "10.0.0.5", {"address": "10.0.0.5", "key_type": "ssh-ed25519", "fingerprint": "SHA256:abc",
                                      "key": "SECRETKEYMATERIAL", "pinned_at": now, "device": None})
    cand = Fact("candidate", "address:10.9.9.9", {"what": "10.9.9.9", "seen_by": "cisco:1", "note": EVIL})
    lead = Fact("lead", "10.255.4.4", {"address": "10.255.4.4", "from": "r1", "origin": "trace", "at": now})
    obs = tuple(Observed(f, "d") for f in (dev, hk, cand, lead))
    return resolve(None, [SubjectResult("s", True, obs, ("device", "hostkey", "candidate", "lead"))], policy, now, "run1")


def test_job_kind_is_admin_and_fixed_argv(srv):
    k = srv.capp.kinds["discover.run"]
    assert k.role == "admin" and k.command == "discover run"
    assert "discover run" not in kinds.NOT_CARRIED
    assert "discover.run" not in {x["name"] for x in srv.get("/api/kinds", "bob")[2]}
    assert "discover.run" in {x["name"] for x in srv.get("/api/kinds", "root")[2]}
    assert srv.post("/api/jobs", "alice", {"kind": "discover.run"})[0] == 403


def test_kind_timeout_and_schedule_follow_the_inventory():
    policy = dataclasses.replace(DiscoveryPolicy(), schedule="2h")
    cfg = NS(schedules=default_schedules())
    stand = NS(cfg=cfg, inv=NS(discovery=policy))
    d = [s for s in CentralApp._schedules_for_inventory(stand) if s.name == "discover"]
    assert d and d[0].kind == "discover.run" and d[0].every == "120m"
    assert CentralApp._kinds_for_inventory(stand)["discover.run"].timeout == policy.limits.timeout + 60
    assert CentralApp._schedule_enabled(stand, d[0]) is True
    off = NS(cfg=cfg, inv=NS(discovery=None))
    assert not [s for s in CentralApp._schedules_for_inventory(off) if s.kind == "discover.run"]
    assert CentralApp._schedule_enabled(off, d[0]) is False
    assert CentralApp._kinds_for_inventory(off)["discover.run"].timeout == 1800


def test_demo_has_no_discover_schedule(srv):
    assert "discover" not in {s["name"] for s in srv.get("/api/admin/schedules", "root")[2]}


def test_estate_api_shape_roles_and_escaping(srv):
    status, _, empty = srv.get("/api/estate", "bob")
    assert status == 200 and empty["present"] is False
    assert srv.get("/api/estate")[0] == 401
    save_estate(make_estate(), estate_path())
    for user in ("bob", "alice", "root"):
        assert srv.get("/api/estate", user)[0] == 200
    status, hdrs, d = srv.get("/api/estate", "bob")
    assert hdrs.getheader("Content-Security-Policy")
    assert d["present"] and d["generation"] == 1
    (row,) = d["entities"]["device"]
    assert row["state"] == "active" and row["sources"] == ["s"]
    assert row["name"] == "panos-001"                  # an unsafe hostname never names a device (the trace name)
    assert row["data"]["hostname"] == EVIL             # still sent raw in the JSON: the page escapes it
    assert "hostkey" not in d["entities"] and "lead" not in d["entities"]
    assert d["leads"][0]["address"] == "10.255.4.4" and d["candidates"][0]["seen_by"] == "cisco:1"
    (hk,) = d["hostkeys"]
    assert hk["fingerprint"] == "SHA256:abc" and set(hk) >= {"address", "pinned_at", "changed"}
    assert "SECRETKEYMATERIAL" not in str(d) and "key" not in hk
    assert d["drift"][0]["counts"]["added"] == 4 and d["drift"][0]["needs_review"] is True
    assert d["review"] and d["review"][0]["kind"] == "hostkey"


def test_estate_state_is_as_of_now(srv):
    save_estate(make_estate(), estate_path())
    capp = srv.capp
    saved = capp.inv
    try:
        capp.inv = NS(discovery=DiscoveryPolicy())
        d = capp.estate_view(now=time.time() + 400 * 86400)
        assert d["entities"]["device"][0]["state"] == "expired"
        assert d["configured"] is True and d["schedule"] == "6h"
    finally:
        capp.inv = saved


def test_estate_page_and_csp(srv):
    status, hdrs, body = srv.get("/central/estate")
    assert status == 200 and 'data-page="estate"' in body
    assert hdrs.getheader("Content-Security-Policy") == CENTRAL_CSP
    status, _, js = srv.get("/central/static/central.js")
    assert "pageEstate" in js
    assert {"label": "Estate", "href": "/central/estate"} in srv.get("/api/me", "bob")[2]["nav"]


def test_second_discovery_run_is_refused_cleanly(srv):
    srv.capp.store.add_job(JobRecord(id="busy1", kind="discover.run", owner="x", owner_name="x", params={},
                                     state="running", created=time.time(), shared=True))
    try:
        status, _, out = srv.post("/api/jobs", "root", {"kind": "discover.run"})
        assert status == 409 and "already" in out["error"]
        assert srv.post("/api/jobs", "root", {"kind": "discover.run", "params": {"dry_run": True}})[0] == 202
    finally:
        srv.capp.store.update_job("busy1", state="failed", finished=time.time())


# ---- names, pending leads, and picking up a finished discovery run ------------------------------------------------
SEEDED = """
defaults:
  cisco_iosxe: {username_env: NORN_CISCO_USERNAME, password_env: NORN_CISCO_PASSWORD}
discovery:
  scope: {login_prefixes: [10.255.0.0/16]}
devices:
  - {name: r1, platform: cisco_iosxe, host: 10.255.0.1, addresses: [10.255.0.1]}
"""


def learned_estate(policy, now):
    dev = Fact("device", "cisco:FDO1234X", {"platform": "cisco_iosxe", "hostname": "EDGE-1", "serial": "FDO1234X",
                                            "mgmt": "10.255.0.9"})
    addr = Fact("address", "10.255.9.1@cisco:FDO1234X", {"ip": "10.255.9.1", "device": "cisco:FDO1234X",
                                                         "interface": "Gi1", "vrf": None, "prefix_len": 24})
    net = Fact("network", "10.255.9.0/24|", {"prefix": "10.255.9.0/24", "vrf": None, "gateway": "cisco:FDO1234X"})
    obs = tuple(Observed(f, "d") for f in (dev, addr, net))
    return resolve(None, [SubjectResult("cisco:10.255.0.9", True, obs, ("device", "address", "network"))], policy, now,
                   "run1")


@pytest.fixture
def seeded_app(tmp_path, monkeypatch):
    from norn_central.config import demo_config

    for name in ("NORN_CISCO_USERNAME", "NORN_CISCO_PASSWORD"):
        monkeypatch.setenv(name, "x")
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "state" / "estate.json"))
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))  # CentralApp overwrites it; restored afterwards
    (tmp_path / "state").mkdir(mode=0o700)
    inv = tmp_path / "inventory.yaml"
    inv.write_text(SEEDED)
    cfg = dataclasses.replace(demo_config(), data_dir=tmp_path / "central", inventory=inv, schedules=())
    capp = CentralApp(cfg, demo=False, run_scheduler=False)
    try:
        yield capp
    finally:
        capp.close()


def test_a_finished_discovery_run_reaches_traces_and_the_map(seeded_app):
    capp = seeded_app
    assert set(capp.inv.devices) == {"r1"} and capp.refresh_inventory() is False   # no estate yet, nothing to do
    save_estate(learned_estate(capp.inv.discovery, time.time()), estate_path())
    assert capp.refresh_inventory() is True
    assert "edge-1" in capp.inv.devices and capp.app.inv is capp.inv
    assert "edge-1" in {n["id"] for n in capp.app.topology["nodes"]}
    assert capp.refresh_inventory() is False                                            # unchanged: one stat, no load


def test_a_bad_reload_keeps_the_current_inventory(seeded_app, monkeypatch):
    capp = seeded_app
    before = capp.inv
    save_estate(learned_estate(capp.inv.discovery, time.time()), estate_path())
    monkeypatch.setattr("norn.inventory.load_inventory", lambda *a, **k: (_ for _ in ()).throw(ValueError("bad")))
    assert capp.refresh_inventory() is False and capp.inv is before and capp.app.inv is before
    assert capp.refresh_inventory() is False                                            # not retried until it changes


def test_demo_never_reloads(srv):
    assert srv.capp.refresh_inventory() is False


def test_estate_names_and_pending_leads(seeded_app):
    from norn.discovery import leads

    capp = seeded_app
    save_estate(learned_estate(capp.inv.discovery, time.time()), estate_path())
    assert leads.record("10.255.7.7", "r1")
    view = capp.estate_view()
    names = {kind: [r["name"] for r in rows] for kind, rows in view["entities"].items()}
    assert names["device"] == ["edge-1"]                          # the name traces use, not the raw hostname
    assert names["network"] == ["10.255.9.0/24"]                  # no stray "|" from the empty VRF
    assert names["address"] == ["10.255.9.1 on edge-1"]
    (lead,) = view["leads"]
    assert lead["address"] == "10.255.7.7" and lead["state"] == "pending" and lead["from"] == "r1"


def test_review_items_and_candidates_say_what_to_act_on(seeded_app):
    capp = seeded_app
    dev = Fact("device", "cisco:FDO1234X", {"platform": "cisco_iosxe", "hostname": "EDGE-1", "serial": "FDO1234X",
                                            "mgmt": "10.255.0.9"})
    hk = Fact("hostkey", "10.255.0.9", {"address": "10.255.0.9", "key_type": "ssh-ed25519", "fingerprint": "SHA256:abc",
                                        "key": "SECRETKEYMATERIAL", "pinned_at": time.time(),
                                        "device": "cisco:FDO1234X", "changed": False})
    cand = Fact("candidate", "neighbor:192.168.77.5", {"what": "device", "address": "192.168.77.5",
                                                       "seen_by": "cisco:FDO1234X", "note": "LLDP neighbour 'sw1'"})
    est = resolve(None, [SubjectResult("cisco:10.255.0.9", True, tuple(Observed(f, "d") for f in (dev, hk, cand)),
                                       ("device", "hostkey", "candidate"))], capp.inv.discovery, time.time(), "run1")
    save_estate(est, estate_path())
    view = capp.estate_view()
    (item,) = [i for i in view["review"] if i["kind"] == "hostkey"]
    assert item["name"] == "edge-1" and item["key"] == "10.255.0.9"
    assert "ssh-ed25519 SHA256:abc" in item["detail"] and "norn discover hostkeys forget 10.255.0.9" in item["detail"]
    (c,) = view["candidates"]
    assert c["what"] == "device 192.168.77.5" and c["seen_by"] == "edge-1"   # the address a scope change would add
    assert view["hostkeys"][0]["device"] == "edge-1"
    assert "SECRETKEYMATERIAL" not in str(view)
