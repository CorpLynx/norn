"""The golden test of auto-discovery (docs/autodiscovery-spec.md 15, 17; D29).

The demo lab's seed inventory names no device, network, AWS account or tunnel: only Panorama, the discovery seeds and
scope, the declared Mobile Users pools and the internet exit. One `norn discover run` against the lab's simulators must
learn enough that every preset in `lab.PRESETS` keeps the outcome it has with the hand-written inventory.
"""

from __future__ import annotations

import pytest

from norn.demo import lab, sim_aws, sim_cisco, sim_panos, sim_scm
from norn.discovery import hostkeys
from norn.discovery.run import run_discovery
from norn.discovery.sources import cisco, links, panos
from norn.drivers.aws import AwsEnv
from norn.drivers.cisco_iosxe import CiscoClient
from norn.drivers.panos import XmlApi
from norn.drivers.prisma import ScmClient
from norn.engine import Tracer
from norn.inventory import load_inventory
from norn.models import Flow


ORG_ROLE = f"    role_name: NornReadOnly\n    organization_role_arn: arn:aws:iam::{lab.ACCT_NET}:role/NornOrgReader\n"


def _discover(tmp, text, check_declared):
    """Write `text` as the inventory, run one discovery against the lab's simulators, and yield (summary, the
    effective inventory, tmp) with the seams still installed."""
    mp = pytest.MonkeyPatch()
    try:
        # placeholders the simulators ignore; set here, not left to lab.install()'s setdefault, so the result does not
        # depend on which test module ran before this one
        for var in ("NORN_CISCO_USERNAME", "NORN_CISCO_PASSWORD", "NORN_PANORAMA_API_KEY", "NORN_PANOS_API_KEY",
                    "NORN_SCM_CLIENT_ID", "NORN_SCM_CLIENT_SECRET", "NORN_SCM_TSG_ID"):
            mp.setenv(var, "demo")
        lab.install()  # credentials placeholders and audit demo mark; the seams are set again below
        mp.setenv("NORN_ESTATE", str(tmp / "state" / "estate.json"))
        mp.setenv("NORN_CACHE_DIR", str(tmp / "cache"))
        mp.setenv("NORN_AUDIT_LOG", str(tmp / "audit.log"))
        mp.setattr(CiscoClient, "connection_override", sim_cisco.connect)
        mp.setattr(XmlApi, "session_override", sim_panos.session)
        mp.setattr(ScmClient, "transport_override", sim_scm.get)
        mp.setattr(AwsEnv, "backend_override", sim_aws.backend)
        mp.setattr(hostkeys, "probe_override", sim_cisco.probe_host_key)
        for mod, attr in ((cisco, "SLEEP"), (panos, "_sleep"), (links, "SLEEP")):
            if hasattr(mod, attr):
                mp.setattr(mod, attr, lambda s: None)
        path = tmp / "inventory.yaml"
        path.write_text(text)
        declared = load_inventory(path, declared_only=True)
        check_declared(declared)
        summary = run_discovery(declared)
        yield summary, load_inventory(path), tmp
    finally:
        mp.undo()


def _seeds_only(declared):
    assert declared.devices == {} and declared.networks == [] and declared.aws_accounts == []


@pytest.fixture(scope="module")
def learned(tmp_path_factory):
    yield from _discover(tmp_path_factory.mktemp("golden"),
                         lab.SEED_INVENTORY.replace("    role_name: NornReadOnly\n", ORG_ROLE), _seeds_only)


def _hand_written_with_discovery() -> str:
    """The full hand-written lab inventory with the seed's `discovery:` section added: an owner turning discovery on
    for an inventory they already have. Its Cisco router is declared by address, with no serial."""
    seed = lab.SEED_INVENTORY.replace("    role_name: NornReadOnly\n", ORG_ROLE)
    section = "discovery:" + seed.split("\ndiscovery:", 1)[1].split("\nprisma_access:", 1)[0] + "\n"
    return lab.INVENTORY.replace("\nnetworks:", "\n" + section + "networks:", 1)


@pytest.fixture(scope="module")
def migrated(tmp_path_factory):
    def declared_as_written(declared):
        assert set(declared.devices) == {"core-rtr1", "fw-dc1", "fw-aws-1"} and declared.devices["core-rtr1"].serial is None

    yield from _discover(tmp_path_factory.mktemp("migrated"), _hand_written_with_discovery(), declared_as_written)


def test_the_run_answers_every_subject(learned):
    summary, _, _ = learned
    assert summary.unanswered == {}, summary.unanswered


def test_the_estate_holds_what_was_hand_written(learned):
    _, inv, _ = learned
    assert {"core-rtr1", "fw-dc1", "fw-aws-1"} <= set(inv.devices)
    assert inv.devices["fw-aws-1"].aws is not None and inv.devices["fw-aws-1"].aws.instance_id == lab.FW_AWS_INSTANCE
    assert {(a.name, a.account_id) for a in inv.aws_accounts} >= {
        ("network", lab.ACCT_NET), ("app-prod", lab.ACCT_PROD), ("shared-services", lab.ACCT_SHARED)}
    nets = {n.prefix: n.gateway for n in inv.networks}
    for prefix, gw in (("10.1.10.0/24", "core-rtr1"), ("10.1.20.0/24", "core-rtr1"), ("10.1.30.0/24", "fw-dc1"),
                       ("10.1.40.0/24", "core-rtr1")):
        assert nets.get(prefix) == gw, (prefix, nets)
    assert inv.prisma is not None and {sc.name for sc in inv.prisma.service_connections} == {"SC-US-East"}
    assert all(inv.learned[n]["state"] == "active" for n in ("core-rtr1", "fw-dc1", "fw-aws-1"))


def test_an_out_of_scope_neighbour_is_a_readable_candidate(learned):
    from norn.discovery.estate_store import load_estate

    _, _, tmp = learned
    est = load_estate(tmp / "state" / "estate.json")
    (cand,) = [e.fact.data for e in est.entities.values() if e.fact.kind == "candidate" and "lab-switch" in
               str(e.fact.data.get("note"))]
    assert cand["note"] == "LLDP neighbour 'lab-switch' on GigabitEthernet3; outside the login scope; never contacted"


@pytest.mark.parametrize("preset", lab.PRESETS, ids=[p["id"] for p in lab.PRESETS])
def test_every_preset_keeps_its_outcome(learned, preset, monkeypatch):
    _, inv, tmp = learned
    monkeypatch.setenv("NORN_ESTATE", str(tmp / "state" / "estate.json"))
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp / "cache"))
    monkeypatch.setattr(CiscoClient, "connection_override", sim_cisco.connect)
    monkeypatch.setattr(XmlApi, "session_override", sim_panos.session)
    monkeypatch.setattr(ScmClient, "transport_override", sim_scm.get)
    monkeypatch.setattr(AwsEnv, "backend_override", sim_aws.backend)
    f = dict(preset["flow"])
    start_at = f.pop("start_at", None)
    flow = Flow(src=f["src"], dst=f["dst"], protocol=f["protocol"], dst_port=f["port"],
                application=f.get("application"), user=f.get("user"))
    result = Tracer(inv).trace(flow, start_at=start_at)
    assert result.outcome.value == preset["expect"], result.reason


def test_a_cross_site_trace_crosses_learned_links(learned, monkeypatch):
    """DC user -> prod web crosses the fw-dc1 VPN to the Transit Gateway: with nothing declared, that link is learned."""
    _, inv, tmp = learned
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp / "cache"))
    monkeypatch.setattr(CiscoClient, "connection_override", sim_cisco.connect)
    monkeypatch.setattr(XmlApi, "session_override", sim_panos.session)
    monkeypatch.setattr(ScmClient, "transport_override", sim_scm.get)
    monkeypatch.setattr(AwsEnv, "backend_override", sim_aws.backend)
    result = Tracer(inv).trace(Flow(src="10.1.10.25", dst="10.20.1.50", protocol="tcp", dst_port=443))
    assert result.outcome.value == "REACHABLE", result.reason
    text = " ".join(f"{h.node} {h.summary} {' '.join(map(str, h.details or []))}" for h in result.hops).lower()
    assert "learned" in text, text[:2000]
    assert not [n for n in inv.links if n.name == "dc1-aws-vpn"]  # not declared: it came from discovery


# ---- turning discovery on for an inventory that is already written by hand ----------------------------------------
def test_declared_devices_are_not_duplicated(migrated):
    """core-rtr1 is declared by address only. Discovery logged in at that address and read its serial, so the learned
    router is core-rtr1, not a second device that would make every one of its addresses ambiguous."""
    summary, inv, _ = migrated
    assert summary.unanswered == {}, summary.unanswered
    assert set(inv.devices) == {"core-rtr1", "fw-dc1", "fw-aws-1", "dist-rtr2"}
    assert inv.ambiguous == {}
    assert inv.device_by_address("10.1.10.1")[0].name == "core-rtr1"


@pytest.mark.parametrize("preset", lab.PRESETS, ids=[p["id"] for p in lab.PRESETS])
def test_every_preset_keeps_its_outcome_with_discovery_on(migrated, preset, monkeypatch):
    _, inv, tmp = migrated
    monkeypatch.setenv("NORN_ESTATE", str(tmp / "state" / "estate.json"))
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp / "cache"))
    monkeypatch.setattr(CiscoClient, "connection_override", sim_cisco.connect)
    monkeypatch.setattr(XmlApi, "session_override", sim_panos.session)
    monkeypatch.setattr(ScmClient, "transport_override", sim_scm.get)
    monkeypatch.setattr(AwsEnv, "backend_override", sim_aws.backend)
    f = dict(preset["flow"])
    start_at = f.pop("start_at", None)
    flow = Flow(src=f["src"], dst=f["dst"], protocol=f["protocol"], dst_port=f["port"],
                application=f.get("application"), user=f.get("user"))
    result = Tracer(inv).trace(flow, start_at=start_at)
    assert result.outcome.value == preset["expect"], result.reason
