"""discovery/sources/prisma.py: service connections and remote networks from SCM (AD7), on the demo lab's simulator."""

import json

import pytest

from norn.demo import lab
from norn.discovery.estate import SubjectResult, resolve
from norn.discovery.estate_store import load_estate
from norn.discovery.observe import scm as oscm
from norn.discovery.policy import parse_discovery
from norn.discovery.run import run_discovery
from norn.discovery.sources import RunContext
from norn.discovery.sources.prisma import SOURCE
from norn.drivers.prisma import ScmClient
from norn.errors import Deadline, DeviceError
from norn.inventory import Inventory, load_inventory

PSK = "DEMO-PSK-SENTINEL-scm"


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    lab.install()
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    audit = tmp_path / "audit.log"
    monkeypatch.setenv("NORN_AUDIT_LOG", str(audit))
    return audit


def _ctx(prisma=True):
    inv = Inventory(path=None, devices={}, networks=[], aws_accounts=[], links=[], prisma=None)
    return RunContext(inv=inv, policy=parse_discovery({"prisma": prisma}), previous=None, run_id="r", now=1000.0,
                      deadline=Deadline(60))


def _facts(res):
    assert {o.fact.kind for o in res[0].observed} == {"prisma"}
    return {o.fact.key: {k: list(v) if isinstance(v, tuple) else v for k, v in o.fact.data.items()}
            for o in res[0].observed}


def test_lab_gives_the_two_facts():
    res = SOURCE.run(_ctx())
    assert len(res) == 1 and res[0].subject == "scm" and res[0].answered and res[0].covers == ("prisma",)
    assert _facts(res) == {
        "service_connection:SC-US-East": {"kind": "service_connection", "name": "SC-US-East", "prefixes": ["10.0.0.0/8"]},
        "remote_network:branch-12": {"kind": "remote_network", "name": "branch-12", "prefixes": ["10.50.12.0/24"]}}
    assert SOURCE.plan(_ctx()) == ["GET /config/deployment/v1/service-connections",
                                   "GET /config/deployment/v1/remote-networks (folder Remote Networks)"]


def test_prisma_false_asks_nothing(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("SCM was asked")
    monkeypatch.setattr(ScmClient, "transport_override", boom)
    assert SOURCE.run(_ctx(False)) == [] and SOURCE.plan(_ctx(False)) == []


def test_scm_failure_is_unanswered_and_marks_nothing_missing(monkeypatch):
    first = SOURCE.run(_ctx())
    pol = parse_discovery({"prisma": True})
    est = resolve(None, first, pol, 1000.0, "r1")

    def fail(endpoint, params):
        raise DeviceError("SCM GET failed: HTTP 503")
    monkeypatch.setattr(ScmClient, "transport_override", fail)
    bad = SOURCE.run(_ctx())
    assert len(bad) == 1 and not bad[0].answered and "503" in bad[0].error and bad[0].observed == ()
    est2 = resolve(est, bad, pol, 2000.0, "r2")
    assert all(e.state != "missing" and e.missing_runs == 0 for e in est2.entities.values())
    assert len(est2.entities) == 2


def test_bad_prefixes_are_dropped_with_a_note(monkeypatch):
    real = ScmClient.transport_override

    def odd(endpoint, params):
        out = real(endpoint, params)
        if endpoint.endswith("service-connections"):
            out["data"][0]["subnets"] = ["10.1.0.0/16", "not-a-net", "10.1.0.5/16", 7, "10.1.0.0/16"]
        return out
    monkeypatch.setattr(ScmClient, "transport_override", odd)
    d = _facts(SOURCE.run(_ctx()))["service_connection:SC-US-East"]
    assert d["prefixes"] == ["10.1.0.0/16"] and d["dropped"] == ["not-a-net"]  # 7 is cut by the keep-list (strings only)


def test_no_pre_shared_key_anywhere(tmp_path, env):
    res = SOURCE.run(_ctx())
    blob = json.dumps([dict(o.fact.data) | {"d": o.digest} for o in res[0].observed])
    est = resolve(None, res, parse_discovery({"prisma": True}), 1000.0, "r1")
    blob += repr(est.entities)
    run_discovery(load_inventory(_seed(tmp_path), declared_only=True), only=["prisma"])
    cache = "".join(p.read_text() for p in (tmp_path / "cache").rglob("*") if p.is_file())
    audit = env.read_text() if env.exists() else ""
    assert PSK not in blob + cache + audit and "pre_shared" not in blob + cache + audit


def _seed(tmp_path):
    p = tmp_path / "seed.yaml"
    p.write_text(lab.SEED_INVENTORY)
    return p


def test_run_discovery_gives_the_effective_prisma_config(tmp_path):
    p = _seed(tmp_path)
    summary = run_discovery(load_inventory(p, declared_only=True), only=["prisma"])
    assert summary.answered == 1 and not summary.unanswered
    assert load_estate() is not None
    cfg = load_inventory(p).prisma
    assert [(s.name, s.routes) for s in cfg.service_connections] == [("SC-US-East", ["10.0.0.0/8"])]
    assert [(r.name, r.prefixes) for r in cfg.remote_networks] == [("branch-12", ["10.50.12.0/24"])]
    assert cfg.mobile_user_pools == ["100.64.0.0/16"]


def test_result_type():
    assert isinstance(SOURCE.run(_ctx())[0], SubjectResult)


def test_scm_keep_list_keeps_subnets_as_strings_only():
    rows = [{"name": "sc", "ipsec_tunnel": "t", "subnets": ["10.0.0.0/8", {"x": "DEMO-PSK-SENTINEL-scm"}, 7],
             "secret": "DEMO-PSK-SENTINEL-scm"}, {"name": "rn", "subnets": "10.1.0.0/16"}]
    for path in (oscm.SERVICE_CONNECTIONS, oscm.REMOTE_NETWORKS):
        kept = oscm.keep_scm_fields(path, rows)
        assert kept == [{"name": "sc", "ipsec_tunnel": "t", "subnets": ["10.0.0.0/8"]}, {"name": "rn", "subnets": []}]
