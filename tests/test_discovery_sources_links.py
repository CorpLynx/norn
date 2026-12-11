"""discovery/sources/links.py (AD5): the D18 crawl over the run's inventory (learned devices included), the Direct Connect
join, the mirrored link facts. On the demo lab's simulators; nothing real is contacted."""

import json
import os
from pathlib import Path

import pytest

from norn.demo import lab, sim_aws, sim_cisco, sim_panos, sim_scm
from norn.discovery import hostkeys
from norn.discovery.clients import Budget, DiscoveryCiscoClient
from norn.discovery.crawl import Crawler
from norn.discovery.estate import Fact, SubjectResult
from norn.discovery.estate_store import estate_path, load_estate
from norn.discovery.join import join
from norn.discovery.model import AwsDxAttachment, AwsDxVif, RouterDx, dx_ip
from norn.discovery.observe import directconnect as odx
from norn.discovery.observe import provenance_factory
from norn.discovery.policy import CrawlLimits
from norn.discovery.run import run_discovery
from norn.discovery.sources import cisco, links
from norn.discovery.store import TopologyStore
from norn.discovery.view import Found, TopologyView, Unusable
from norn.drivers.aws import AwsEnv
from norn.drivers.cisco_iosxe import CiscoClient
from norn.drivers.panos import XmlApi
from norn.drivers.prisma import ScmClient
from norn.errors import DeviceError, ReadOnlyViolation
from norn.inventory import Device, Inventory, load_inventory

SOURCES = ["panorama", "aws_accounts", "panos", "cisco", "links"]
SECRETS = ("DEMO-PSK-SENTINEL", lab.DX_SENTINEL)


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    lab.install()
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "state" / "estate.json"))
    monkeypatch.setenv("NORN_AUDIT_LOG", str(tmp_path / "audit.log"))
    # lab.install() is once per process and other tests reset the seams: set them again
    monkeypatch.setattr(CiscoClient, "connection_override", sim_cisco.connect)
    monkeypatch.setattr(CiscoClient, "_auth_failed", {})
    monkeypatch.setattr(hostkeys, "probe_override", sim_cisco.probe_host_key)
    monkeypatch.setattr(XmlApi, "session_override", sim_panos.session)
    monkeypatch.setattr(ScmClient, "transport_override", sim_scm.get)
    monkeypatch.setattr(AwsEnv, "backend_override", sim_aws.backend)
    monkeypatch.setattr(cisco, "SLEEP", lambda s: None)
    monkeypatch.setattr(links, "SLEEP", lambda s: None)
    return tmp_path


def seed(tmp_path) -> Path:
    path = tmp_path / "seed.yaml"
    path.write_text(lab.SEED_INVENTORY.replace("  prisma: true\n", "  prisma: true\n  links: {crawl: {cooldown: 0}}\n"))
    return path


def discover(path, only=SOURCES):
    return run_discovery(load_inventory(path, declared_only=True), only=list(only))


def stored(path):
    inv = load_inventory(path)
    return inv, TopologyStore(inv).load()


def by_kind(state, kind):
    return [lk for lk in state.links if lk.kind == kind]


# ---- the lab, end to end -----------------------------------------------------------------------------------------------

def test_lab_links_on_learned_devices(env):
    path = seed(env)
    declared = load_inventory(path, declared_only=True)
    assert not ({"fw-dc1", "core-rtr1", "dist-rtr2"} & set(declared.devices))  # nothing about devices is declared
    summary = discover(path)
    assert summary.unanswered == {} and summary.exit_code == 0
    inv, state = stored(path)
    assert {"fw-dc1", "core-rtr1", "dist-rtr2"} <= set(inv.devices)  # learned devices
    vpn, = by_kind(state, "aws-vpn")
    assert (vpn.origin, vpn.a.device, vpn.a.interface, vpn.b.aws_tgw_attachment) == ("learned", "fw-dc1", "tunnel.1", lab.ATT_VPN)
    sc, = by_kind(state, "prisma")
    assert (sc.origin, sc.a.device, sc.a.interface, sc.b.prisma_service_connection) == ("learned", "core-rtr1", "tunnel200",
                                                                                      "SC-US-East")  # the store keeps it lower-case
    dx, = by_kind(state, "directconnect")
    assert (dx.origin, dx.a.device, dx.a.interface) == ("learned", "dist-rtr2", "gigabitethernet6")
    assert (dx.b.aws_tgw_attachment, dx.b.aws_account, dx.b.aws_region) == (lab.ATT_DX, lab.ACCT_NET, lab.REGION)
    assert dx.oper == "up" and {p.subject for p in dx.provenance} == {"dist-rtr2", f"aws-dx:{lab.ACCT_NET}/{lab.REGION}"}
    assert len(state.links) == 3  # and no other link
    assert state.runs[-1].subjects_failed == {}


def test_links_are_mirrored_as_facts(env):
    path = seed(env)
    discover(path)
    _inv, state = stored(path)
    est = load_estate()
    facts = {e.fact.key: e.fact.data for e in est.of_kind("link")}
    assert set(facts) == {lk.id for lk in state.links}
    for lk in state.links:
        d = facts[lk.id]
        assert (d["id"], d["kind"], d["origin"], d["oper"], d["name"]) == (lk.id, lk.kind, lk.origin, lk.oper, lk.name)
        assert not {"provenance", "first_seen", "last_confirmed", "absent_since"} & set(d)  # nothing that changes every run
    dx = next(d for d in facts.values() if d["kind"] == "directconnect")
    assert dx["a"] == {"device": "dist-rtr2", "interface": "GigabitEthernet6"}
    assert dx["b"]["aws"]["tgw_attachment"] == lab.ATT_DX and dx["origin"] == "learned"
    assert "cisco:show ip bgp summary" in dx["sources"] and "aws:directconnect.DescribeVirtualInterfaces" in dx["sources"]
    assert all(e.state == "active" for e in est.of_kind("link"))
    # a second run changes nothing (no volatile field in a fact)
    second = discover(path, only=["links"])
    assert (second.added, second.changed, second.missing) == (0, 0, 0) and second.unanswered == {}


def test_a_second_run_over_the_saved_estate(env):
    path = seed(env)
    discover(path, only=["panorama", "aws_accounts", "panos", "cisco"])
    assert not load_estate().of_kind("link")
    summary = discover(path, only=["links"])  # the learned devices and accounts come from the previous estate
    assert summary.unanswered == {} and summary.added == 3
    assert {e.fact.data["kind"] for e in load_estate().of_kind("link")} == {"aws-vpn", "prisma", "directconnect"}


def test_no_secret_in_store_estate_or_audit(env):
    path = seed(env)
    discover(path)
    texts = [(env / "cache" / "topology.json").read_text(), estate_path().read_text(),
             Path(os.environ["NORN_AUDIT_LOG"]).read_text()]
    assert "directconnect.describe_virtual_interfaces" in texts[2] or "directconnect" in texts[2]  # the reads were made
    for secret in SECRETS:
        assert not [t for t in texts if secret in t]
    assert not [t for t in texts if "authKey" in t or "customerRouterConfig" in t]


def test_audit_mode_is_discover_and_bgp_summary_went_through_ssh(env):
    path = seed(env)
    discover(path)
    recs = [json.loads(ln) for ln in Path(os.environ["NORN_AUDIT_LOG"]).read_text().splitlines()]
    assert not [r for r in recs if r.get("mode") == "crawl"]
    bgp = [r for r in recs if "show ip bgp summary" in str(r.get("detail", r.get("command", r)))]
    assert bgp and all(r.get("mode") == "discover" for r in bgp)


# ---- one of the two matches ---------------------------------------------------------------------------------------------

def test_dx_with_only_the_address_match_is_inferred(env, monkeypatch):
    monkeypatch.setitem(lab.CISCO["dist-rtr2"], "bgp_neighbors", [])  # no BGP neighbour: `% BGP not active`
    path = seed(env)
    assert discover(path).unanswered == {}
    _inv, state = stored(path)
    dx, = by_kind(state, "directconnect")
    assert (dx.origin, dx.a.device, dx.a.interface) == ("inferred", "dist-rtr2", "gigabitethernet6")


def test_dx_with_only_the_bgp_match_is_inferred(env, monkeypatch):
    ifaces = [dict(i, ip="169.254.50.9/30") if i["name"] == "GigabitEthernet6" else i
              for i in lab.CISCO["dist-rtr2"]["interfaces"]]
    monkeypatch.setitem(lab.CISCO["dist-rtr2"], "interfaces", ifaces)  # the address is not the VIF's customer address
    path = seed(env)
    assert discover(path).unanswered == {}
    _inv, state = stored(path)
    dx, = by_kind(state, "directconnect")
    assert (dx.origin, dx.a.device, dx.a.interface) == ("inferred", "dist-rtr2", None)


def test_an_inferred_dx_link_never_forwards_a_trace_and_a_learned_one_does(env, monkeypatch):
    path = seed(env)
    discover(path)
    inv, state = stored(path)
    now = max(lk.last_confirmed for lk in state.links) + 5
    hit = TopologyView(inv, state, now).from_device("dist-rtr2", "GigabitEthernet6", None)
    assert isinstance(hit, Found) and hit.far_end.aws_tgw_attachment == lab.ATT_DX and hit.origin == "learned"
    back = TopologyView(inv, state, now).from_aws(lab.ATT_DX)  # the engine reaches it from the TGW side as well
    assert isinstance(back, Found) and (back.far_end.device, back.far_end.interface) == ("dist-rtr2", "gigabitethernet6")
    monkeypatch.setitem(lab.CISCO["dist-rtr2"], "bgp_neighbors", [])
    (env / "cache" / "topology.json").unlink()
    discover(path, only=["links"])
    inv, state = stored(path)
    miss = TopologyView(inv, state, now).from_device("dist-rtr2", "GigabitEthernet6", None)
    assert isinstance(miss, Unusable) and "inferred" in miss.reason


# ---- failure is not absence -------------------------------------------------------------------------------------------

def test_a_failed_crawl_subject_goes_missing_nowhere(env, monkeypatch):
    path = seed(env)
    discover(path)
    before = {e.fact.key: e.state for e in load_estate().of_kind("link")}
    assert len(before) == 3
    real = Crawler._cisco

    def broken(self, dev):
        if dev.name == "core-rtr1":
            raise DeviceError("core-rtr1: SSH failed (simulated)")
        return real(self, dev)
    monkeypatch.setattr(Crawler, "_cisco", broken)
    for _ in range(3):  # more runs than `missing_runs`
        summary = discover(path, only=["links"])
        assert list(summary.unanswered) == ["links:core-rtr1"] and summary.exit_code == 4
        assert summary.missing == 0 and summary.gone == 0
    est = load_estate()
    now = {e.fact.key: e.state for e in est.of_kind("link")}
    assert {k: now[k] for k in before} == before  # none went missing
    # what the crawl now sees from one side only (the SCM names core-rtr1's address) is an inferred link, never a learned one
    extra = [e.fact.data for e in est.of_kind("link") if e.fact.key not in before]
    assert [d["origin"] for d in extra] == ["inferred"]
    _inv, state = stored(path)
    assert all(lk.absent_since is None for lk in state.links)


def test_a_failed_aws_dx_subject_keeps_the_dx_link(env, monkeypatch):
    path = seed(env)
    discover(path)
    real = AwsEnv.call

    def call(self, account_id, region, op, service="ec2", **params):
        if service == "directconnect":
            raise DeviceError("AccessDenied (simulated: the role has no Direct Connect reads yet)")
        return real(self, account_id, region, op, service, **params)
    monkeypatch.setattr(AwsEnv, "call", call)
    for _ in range(3):
        summary = discover(path, only=["links"])
        assert list(summary.unanswered) == [f"links:aws-dx:{acct}/{lab.REGION}" for acct in sorted((lab.ACCT_NET, lab.ACCT_PROD, lab.ACCT_SHARED))]
        assert summary.missing == 0
    assert {e.state for e in load_estate().of_kind("link")} == {"active"}
    assert len(by_kind(stored(path)[1], "directconnect")) == 1


def test_a_link_that_disappears_goes_missing_when_everyone_answered(env, monkeypatch):
    path = seed(env)
    discover(path)
    monkeypatch.setitem(lab.AWS, "dx_virtual_interfaces", [])  # AWS no longer lists the VIF
    for _ in range(2):
        discover(path, only=["links"])
    est = load_estate()
    dx = [e for e in est.of_kind("link") if e.fact.data["kind"] == "directconnect"]
    assert dx and dx[0].state in ("missing", "gone")
    assert len([e for e in est.of_kind("link") if e.state == "active"]) == 2


# ---- plan, guards, topology crawl -----------------------------------------------------------------------------------------

def test_plan_lines(env):
    path = seed(env)
    discover(path, only=["panorama", "aws_accounts", "panos", "cisco"])
    summary = run_discovery(load_inventory(path, declared_only=True), only=["links"], dry_run=True)
    lines = [p["Request"] for p in summary.plan]
    assert all(p["Source"] == "links" for p in summary.plan)
    assert f"aws:{lab.ACCT_NET}/{lab.REGION}: ec2:DescribeVpnConnections [A1]" in lines
    assert f"aws-dx:{lab.ACCT_NET}/{lab.REGION}: directconnect:DescribeVirtualInterfaces [G7]" in lines
    assert any(ln.startswith("aws-dx:") and "DescribeDirectConnectGatewayAttachments [G9]" in ln for ln in lines)
    assert any(ln.startswith("dist-rtr2: show ip bgp summary") for ln in lines)
    assert any(ln.startswith("fw-dc1: ") and "<show><vpn><flow>" in ln for ln in lines)  # a learned firewall
    assert "dist-rtr2: show interfaces Tunnel<n> (each tunnel in the brief) [B6]" in lines
    assert any(ln.startswith("scm: GET") for ln in lines)
    assert not load_estate().of_kind("link")  # a dry run sends and writes nothing


def test_the_topology_crawl_is_unchanged_without_direct_connect(env):
    path = seed(env)
    discover(path, only=["panorama", "aws_accounts", "panos", "cisco"])
    inv = load_inventory(path)
    result = Crawler(inv, sleep=lambda s: None).run()  # what `norn topology crawl` builds
    assert not [lk for lk in result.state.links if lk.kind == "directconnect"]
    assert not [s for s in result.run.subjects_ok if s.startswith("aws-dx:")]
    from norn.discovery.plan import plan
    assert not [p for p in plan(inv) if p.subject.startswith("aws-dx:") or "bgp" in p.request]


def test_discovery_client_sends_bgp_summary_only_when_told_to():
    dev = Device(name="r", platform="cisco_iosxe", host="10.0.0.1")
    budget = Budget("r", CrawlLimits())
    plain = DiscoveryCiscoClient(dev, budget)
    with pytest.raises(ReadOnlyViolation):
        plain._check_command("show ip bgp summary")
    allowed = DiscoveryCiscoClient(dev, budget, trace_commands=("show ip bgp summary",))
    assert allowed._check_command("show ip bgp summary") == "show ip bgp summary"
    with pytest.raises(ReadOnlyViolation):
        allowed._check_command("show ip route")  # on the trace list, but not named
    with pytest.raises(ReadOnlyViolation):
        allowed._check_command("show running-config")
    assert allowed._check_command("show version") == "show version"


# ---- parsers and the join, on their own ----------------------------------------------------------------------------------------

BGP = """BGP router identifier 10.255.0.2, local AS number 65001
BGP table version is 12, main routing table version 12

Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
169.254.50.1    4       64512    1234    1240       12    0    0 2d03h           3
10.0.0.9        4       65010       0       0        1    0    0 never        Idle
"""


def test_bgp_summary_parser():
    assert odx.bgp_neighbors(BGP) == (("169.254.50.1", "up"), ("10.0.0.9", "down"))
    assert odx.bgp_neighbors("% BGP not active\n") == ()
    with pytest.raises(DeviceError):
        odx.bgp_neighbors("% Invalid input detected at '^' marker.\n")
    with pytest.raises(DeviceError):
        odx.bgp_neighbors("something else entirely\n")
    with pytest.raises(DeviceError):
        odx.bgp_neighbors(BGP + "10.0.0.3 garbage row\n")


def test_dx_ip_keeps_link_local_and_ignores_the_mask():
    assert dx_ip("169.254.50.2/30") == dx_ip("169.254.50.2") == "169.254.50.2"
    assert dx_ip(" 192.0.2.1/31 ") == "192.0.2.1"
    assert [dx_ip(x) for x in ("0.0.0.0", "127.0.0.1", "224.0.0.5", "::1", "fe80::1", "x", None, 5)] == [None] * 8


def prov(subject="aws-dx:net/us-east-1"):
    return provenance_factory(subject, "run1", 100.0)("test", {})


def _inv(*names, platform="cisco_iosxe"):
    return Inventory(path=None, devices={n: Device(name=n, platform=platform, host="10.0.0.1") for n in names},
                     networks=[], aws_accounts=[], links=[], prisma=None)


def _vif(customer="169.254.0.2", amazon="169.254.0.1", gw="dxgw-1", vgw=None, vid="dxvif-aaaaaaaa", oper="up"):
    return AwsDxVif("net", "us-east-1", vid, "v", "transit", customer, amazon, gw, vgw, oper, prov())


def _att(gw="dxgw-1", att="tgw-attach-0abc", acct="net"):
    return AwsDxAttachment(gw, att, acct, "us-east-1", prov())


def _rtr(name, ifaces, bgp):
    return RouterDx(name, tuple(ifaces), None if bgp is None else tuple(bgp), prov(name))


def test_join_both_matches_is_learned():
    inv = _inv("r1")
    out = join([_vif(), _att(), _rtr("r1", [("Gi1", "169.254.0.2")], [("169.254.0.1", "up")])], inv).links
    assert [(lk.kind, lk.origin) for lk in out] == [("directconnect", "learned")]
    lk = out[0]
    assert (lk.a.device, lk.a.interface, lk.b.aws_tgw_attachment, lk.b.aws_account) == ("r1", "GigabitEthernet1", "tgw-attach-0abc", "net")


def test_join_one_match_or_unread_bgp_is_inferred():
    inv = _inv("r1")
    only_addr = join([_vif(), _att(), _rtr("r1", [("Gi1", "169.254.0.2")], [])], inv).links
    only_bgp = join([_vif(), _att(), _rtr("r1", [("Gi1", "10.1.1.1")], [("169.254.0.1", "up")])], inv).links
    unread = join([_vif(), _att(), _rtr("r1", [("Gi1", "169.254.0.2")], None)], inv).links  # PAN-OS: BGP not read
    assert [lk.origin for lk in only_addr + only_bgp + unread] == ["inferred"] * 3
    assert only_bgp[0].a.interface is None and only_addr[0].a.interface == "GigabitEthernet1"
    assert join([_vif(), _att(), _rtr("r1", [("Gi1", "10.9.9.9")], [("10.8.8.8", "up")])], inv).links == []


def test_join_far_end_must_be_exact():
    inv = _inv("r1")
    r = _rtr("r1", [("Gi1", "169.254.0.2")], [("169.254.0.1", "up")])
    assert join([_vif(), r], inv).links == []                                          # no TGW attachment for the gateway
    assert join([_vif(), _att(), _att(att="tgw-attach-0def"), r], inv).links == []     # two: never pick
    assert join([_vif(), _att(gw="dxgw-other"), r], inv).links == []                   # another gateway's attachment
    private = join([_vif(gw=None, vgw="vgw-0abc"), r], inv).links                     # private VIF on a VGW
    assert private[0].b.aws_vgw == "vgw-0abc" and private[0].origin == "learned"
    assert join([_vif(gw=None), r], inv).links == []                                   # neither gateway nor VGW


def test_join_two_routers_for_one_virtual_interface_is_a_conflict():
    inv = _inv("r1", "r2")
    out = join([_vif(), _att(), _rtr("r1", [("Gi1", "169.254.0.2")], [("169.254.0.1", "up")]),
                _rtr("r2", [("Gi2", "169.254.0.2")], [("169.254.0.1", "up")])], inv).links
    assert len(out) == 2 and {lk.origin for lk in out} == {"inferred"} and all(lk.conflicts for lk in out)


def test_join_oper_and_unknown_routers():
    inv = _inv("r1")
    r = _rtr("r1", [("Gi1", "169.254.0.2")], [("169.254.0.1", "down")])
    assert join([_vif(), _att(), r], inv).links[0].oper == "down"
    assert join([_vif(oper="unknown"), _att(), _rtr("ghost", [("Gi1", "169.254.0.2")], [("169.254.0.1", "up")])], inv).links == []


def test_virtual_interface_answer_parsing():
    p = provenance_factory("aws-dx:net/us-east-1", "run1", 100.0)
    vif = {"virtualInterfaceId": "dxvif-aaaaaaaa", "virtualInterfaceType": "transit", "virtualInterfaceName": "v",
           "virtualInterfaceState": "available", "customerAddress": "169.254.0.2/30", "amazonAddress": "169.254.0.1/30",
           "addressFamily": "ipv4", "directConnectGatewayId": "dxgw-1"}

    def parse(vifs, gws=None, atts=None, tgw=None, owners=None):
        return odx.direct_connect("net", "us-east-1", {"virtualInterfaces": vifs},
                                  {"directConnectGateways": gws if gws is not None else [
                                      {"directConnectGatewayId": "dxgw-1", "directConnectGatewayState": "available"}]},
                                  {"directConnectGatewayAttachments": atts or []},
                                  {"TransitGatewayAttachments": tgw or []}, p, owners=owners)
    got = parse([vif])
    assert [(v.customer_ip, v.amazon_ip, v.dxgw_id, v.oper) for v in got] == [("169.254.0.2", "169.254.0.1", "dxgw-1", "up")]
    assert parse([dict(vif, virtualInterfaceState="deleted")]) == [] and parse([dict(vif, addressFamily="ipv6")]) == []
    with pytest.raises(DeviceError):
        parse([dict(vif, customerAddress="nonsense")])
    with pytest.raises(DeviceError):
        odx.direct_connect("net", "us-east-1", {}, {"directConnectGateways": []}, {"directConnectGatewayAttachments": []},
                           {"TransitGatewayAttachments": []}, p)
    # the interface and the attachments disagree about the gateway: no gateway
    other = [{"directConnectGatewayId": "dxgw-2", "virtualInterfaceId": "dxvif-aaaaaaaa", "attachmentState": "attached"}]
    assert parse([vif], atts=other)[0].dxgw_id is None
    both = [{"directConnectGatewayId": g, "directConnectGatewayState": "available"} for g in ("dxgw-1", "dxgw-2")]
    assert parse([dict(vif, directConnectGatewayId=None)], gws=both, atts=other)[0].dxgw_id == "dxgw-2"
    assert parse([vif], gws=[{"directConnectGatewayId": "dxgw-1", "directConnectGatewayState": "deleted"},
                             {"directConnectGatewayId": "dxgw-9", "directConnectGatewayState": "available"}])[0].dxgw_id is None
    tgw = [{"TransitGatewayAttachmentId": "tgw-attach-0abc", "ResourceType": "direct-connect-gateway",
            "ResourceId": "dxgw-1", "State": "available", "TransitGatewayOwnerId": "111122223333"},
           {"TransitGatewayAttachmentId": "tgw-attach-0dead", "ResourceType": "direct-connect-gateway",
            "ResourceId": "dxgw-1", "State": "deleted"},
           {"TransitGatewayAttachmentId": "tgw-attach-0vpn", "ResourceType": "vpn", "ResourceId": "vpn-1", "State": "available"}]
    atts = [o for o in parse([], atts=None, tgw=tgw, owners={"111122223333": "network"})]
    assert [(a.tgw_attachment, a.account) for a in atts] == [("tgw-attach-0abc", "network")]


def test_simulated_aws_answers_are_cut_before_anything_sees_them(env):
    inv = load_inventory(seed(env), declared_only=True)
    aws_env = AwsEnv(inv)
    out = aws_env.call(lab.ACCT_NET, lab.REGION, "describe_virtual_interfaces", service="directconnect")
    text = json.dumps(out) + json.dumps([e.__dict__ for e in aws_env.evidence], default=str)
    assert out["virtualInterfaces"][0]["customerAddress"] == lab.DX_CUSTOMER
    assert lab.DX_SENTINEL not in text and "authKey" not in text and "customerRouterConfig" not in text
    assert Fact and SubjectResult  # imported for the estate-level tests above


# ---- crawl candidates reach the estate ---------------------------------------------------------------------------------

def _fake_result(candidates, ok, failed=()):
    from types import SimpleNamespace

    from norn.discovery.store import RunRecord, StoreState
    run = RunRecord(id="r1", started=0.0, ended=1.0, subjects_ok=list(ok), subjects_failed={s: "boom" for s in failed})
    state = StoreState(candidates=list(candidates))
    return SimpleNamespace(run=run, state=state)


def test_a_crawl_candidate_is_a_candidate_fact_on_its_subject():
    from norn.discovery.model import Candidate
    subj = "aws:network/us-east-1"
    res = _fake_result([Candidate(subj, "198.51.100.10", "customer gateway of AWS VPN vpn-1 (TGW tgw-1), 0/2 tunnels up\x07"),
                        Candidate("rtr9", "10.1.1.1", "tunnel peer"), Candidate("fw1", "10.2.2.2", "not answered")],
                       ok=[subj, "rtr9"], failed=["fw1"])
    facts = links.candidate_facts(res)
    assert set(facts) == {subj, "rtr9"}  # nothing for the failed subject
    f = facts[subj][0].fact
    assert (f.kind, f.key) == ("candidate", f"peer:{subj}|198.51.100.10")
    assert f.data == {"what": "198.51.100.10", "seen_by": subj, "source": "links",
                      "note": "customer gateway of AWS VPN vpn-1 (TGW tgw-1), 0/2 tunnels up"}


def test_links_subjects_cover_candidates():
    assert "candidate" in links.COVERS and "link" in links.COVERS
