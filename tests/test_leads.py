"""Leads from traces (docs/autodiscovery-spec.md section 8): the store, the engine hook, run_discovery."""
import json
import os
import stat
import warnings

import pytest

from norn.discovery import leads
from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.estate_store import load_estate
from norn.discovery.run import run_discovery
from norn.engine import LEAD_NOTE, Tracer
from norn.inventory import load_inventory
from norn.models import Flow, Outcome
from norn.steps import Egress

INV = """
defaults:
  cisco_iosxe: {username_env: NORN_CISCO_USERNAME, password_env: NORN_CISCO_PASSWORD}
discovery:
  scope: {login_prefixes: [10.255.0.0/16]}
devices:
  - {name: r1, platform: cisco_iosxe, host: 10.255.0.1, addresses: [10.255.0.1]}
"""
PLAIN = INV.split("discovery:")[0] + "devices:" + INV.split("devices:")[1]


@pytest.fixture(autouse=True)
def _paths(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "est" / "estate.json"))
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))


def inv_from(tmp_path, text=INV):
    p = tmp_path / "inventory.yaml"
    p.write_text(text)
    return load_inventory(p, declared_only=True)


# ---- store ------------------------------------------------------------------------------------------------------
def test_record_dedupe_and_facts():
    assert leads.record("10.255.3.3", "r1", now=100.0)
    assert not leads.record("10.255.3.3", "r2", now=200.0)
    assert not leads.record("not-an-ip", "r1")
    (f,) = leads.open_leads()
    assert f.kind == "lead" and f.key == "10.255.3.3"
    assert dict(f.data) == {"address": "10.255.3.3", "from": "r1", "origin": "trace", "at": 100.0}
    path = leads.leads_path()
    assert path.parent == path.parent and stat.S_IMODE(path.stat().st_mode) == 0o600


def test_cap_drops_oldest():
    for i in range(leads.MAX_LEADS + 5):
        leads.record(f"10.255.{i // 250}.{i % 250 + 1}", None, now=float(i))
    got = leads.open_leads()
    assert len(got) == leads.MAX_LEADS
    assert got[0].data["at"] == 5.0


def test_bad_file_is_ignored_never_raises():
    p = leads.leads_path()
    p.parent.mkdir(parents=True)
    p.write_text("{not json")
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always")
        assert leads.open_leads() == []
        assert leads.record("10.255.1.1", None)  # starts a fresh file
    assert [f.key for f in leads.open_leads()] == ["10.255.1.1"]
    p.write_text(json.dumps({"schema": 1, "leads": [{"address": "x"}, 5, {"address": "10.0.0.1", "at": 1, "from": None,
                                                                          "origin": "trace"}]}))
    assert [f.key for f in leads.open_leads()] == ["10.0.0.1"]
    p.write_text(json.dumps({"schema": 9, "leads": []}))
    assert leads.open_leads() == []


def test_symlink_is_never_followed(tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"schema": 1, "leads": [{"address": "10.0.0.9", "at": 1, "from": None,
                                                           "origin": "trace"}]}))
    p = leads.leads_path()
    p.parent.mkdir(parents=True)
    os.symlink(target, p)
    with warnings.catch_warnings(record=True):
        warnings.simplefilter("always")
        assert leads.open_leads() == []
        assert leads.record("10.255.1.1", None)
    assert not p.is_symlink()                                   # replaced, not written through
    assert "10.255.1.1" not in target.read_text()


def test_resolve_owned():
    leads.record("10.255.1.1", None)
    leads.record("10.255.1.2", None)
    assert leads.resolve_owned(["10.255.1.1", "junk"]) == 1
    assert [f.key for f in leads.open_leads()] == ["10.255.1.2"]
    assert leads.resolve_owned([]) == 0


# ---- the engine hook ----------------------------------------------------------------------------------------------
def egress(next_hop):
    return Egress(device="r1", interface="Gi0", next_hop=next_hop)


def resolve(inv, next_hop, dst="203.0.113.5"):
    return Tracer(inv)._resolve_egress(egress(next_hop), Flow(src="10.255.0.1", dst=dst, protocol="tcp", dst_port=443))


def test_unknown_in_scope_next_hop_records_lead_and_notes(tmp_path):
    inv = inv_from(tmp_path)
    nxt, term, why, hop = resolve(inv, "10.255.7.7")
    assert term == Outcome.INCOMPLETE and LEAD_NOTE in hop.details
    assert [f.key for f in leads.open_leads()] == ["10.255.7.7"]
    assert leads.open_leads()[0].data["from"] == "r1"


def test_out_of_scope_owned_and_no_section_record_nothing(tmp_path):
    inv = inv_from(tmp_path)
    _, term, _, hop = resolve(inv, "10.99.0.1")
    assert term == Outcome.INCOMPLETE and LEAD_NOTE not in hop.details
    nxt, term, _, _ = resolve(inv, "10.255.0.1")                 # owned by r1
    assert term is None and nxt.device == "r1"
    plain = inv_from(tmp_path, PLAIN)
    assert plain.discovery is None
    _, _, _, hop = resolve(plain, "10.255.7.7")
    assert LEAD_NOTE not in hop.details
    assert leads.open_leads() == []


def test_hook_error_never_fails_the_trace(tmp_path, monkeypatch):
    inv = inv_from(tmp_path)

    def boom(*a, **k):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(leads, "record", boom)
    _, term, _, hop = resolve(inv, "10.255.7.7")
    assert term == Outcome.INCOMPLETE and LEAD_NOTE not in hop.details
    monkeypatch.setattr(leads, "maybe_record_from_trace", boom)
    _, term, _, hop = resolve(inv, "10.255.7.7")
    assert term == Outcome.INCOMPLETE and LEAD_NOTE not in hop.details


def test_learned_vpc_cidr_counts_as_in_scope(tmp_path):
    from norn.discovery.estate import resolve as resolve_estate
    from norn.discovery.estate_store import save_estate

    inv = inv_from(tmp_path)
    vpc = Fact("vpc", "vpc-1", {"vpc_id": "vpc-1", "account_id": "1", "region": "r", "cidrs": ["172.31.0.0/16"]})
    import time

    save_estate(resolve_estate(None, [SubjectResult("aws:1", True, (Observed(vpc, "d"),), ("vpc",))], inv.discovery,
                               time.time(), "r2"))
    _, term, _, hop = resolve(inv, "172.31.4.4", dst="172.31.9.9")
    assert LEAD_NOTE in hop.details
    assert "172.31.4.4" in [f.key for f in leads.open_leads()]


# ---- run_discovery ------------------------------------------------------------------------------------------------
class Spy:
    name = "cisco"

    def __init__(self, results):
        self.results, self.seen = results, None

    def plan(self, ctx):
        return []

    def run(self, ctx):
        self.seen = [f.key for f in ctx.leads]
        return self.results


def test_run_feeds_leads_records_facts_and_drops_owned(tmp_path):
    inv = inv_from(tmp_path)
    leads.record("10.255.5.5", "r1")
    leads.record("10.255.6.6", "r1")
    addr = Fact("address", "10.255.5.5@cisco:S1", {"ip": "10.255.5.5", "device": "cisco:S1"})
    spy = Spy([SubjectResult("cisco:10.255.5.5", True, (Observed(addr, "d"),), ("address",))])
    run_discovery(inv, only=["cisco"], sources={"cisco": spy})
    assert sorted(spy.seen) == ["10.255.5.5", "10.255.6.6"]
    assert [f.key for f in leads.open_leads()] == ["10.255.6.6"]       # the owned one is dropped
    est = load_estate()
    assert ("lead", "10.255.6.6") in est.entities and ("lead", "10.255.5.5") not in est.entities
    s2 = Spy([])
    run_discovery(inv, only=["cisco"], sources={"cisco": s2})
    assert s2.seen == ["10.255.6.6"]


def test_ignored_addresses_are_never_leads(tmp_path):
    """`ignore:` means never: not a lead in scope, and not a lead inside a learned VPC CIDR either."""
    import time

    from norn.discovery.estate import resolve as resolve_estate
    from norn.discovery.estate_store import save_estate

    text = INV.replace("  scope: {login_prefixes: [10.255.0.0/16]}\n",
                       "  scope: {login_prefixes: [10.255.0.0/16]}\n  ignore: [10.255.7.7, 172.31.4.0/24]\n")
    inv = inv_from(tmp_path, text)
    assert inv.discovery.ignored("10.255.7.7") and inv.discovery.ignored("172.31.4.4")
    assert not inv.discovery.ignored("172.31.5.5") and not inv.discovery.may_login("10.255.7.7")
    vpc = Fact("vpc", "vpc-1", {"vpc_id": "vpc-1", "account_id": "1", "region": "r", "cidrs": ["172.31.0.0/16"]})
    save_estate(resolve_estate(None, [SubjectResult("aws:1", True, (Observed(vpc, "d"),), ("vpc",))], inv.discovery,
                               time.time(), "r2"))
    assert not leads.maybe_record_from_trace(inv, "10.255.7.7", "r1")
    assert not leads.maybe_record_from_trace(inv, "172.31.4.4", "r1")
    assert leads.maybe_record_from_trace(inv, "172.31.5.5", "r1")
    assert [f.key for f in leads.open_leads()] == ["172.31.5.5"]
