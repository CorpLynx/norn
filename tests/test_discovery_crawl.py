"""Discovery M2-M4 (docs/discovery-spec.md 13): guards, the crawl through the transport seams, the engine hook, the
CLI, and hostile input. Everything runs against the demo lab's simulators, below the read-only guards."""

from __future__ import annotations

import json
import os
import re

import pytest
from click.testing import CliRunner

from norn import audit
from norn.demo import PRESETS, install
from norn.demo import lab
from norn.discovery.clients import Budget, DiscoveryCiscoClient, DiscoveryPanorama, DiscoveryPanos
from norn.discovery.crawl import Crawler
from norn.discovery.policy import CrawlLimits
from norn.discovery.store import TopologyStore
from norn.drivers.aws import AwsEnv
from norn.drivers.cisco_iosxe import CiscoClient
from norn.drivers.panos import XmlApi
from norn.drivers.prisma import ScmClient
from norn.engine import Tracer
from norn.errors import DeviceError, ReadOnlyViolation
from norn.inventory import load_inventory
from norn.models import Flow, Status
from norn.readonly import (check_cisco_command, check_cisco_discovery_command, check_panos_discovery_request,
                               check_scm_endpoint)

SENTINEL = "DEMO-PSK-SENTINEL"
LEARNABLE = ("dc1-aws-vpn", "dc1-prisma-sc")
NO_SLEEP = {"sleep": lambda s: None}


@pytest.fixture(scope="module")
def demo():
    return install()  # plugs the simulators into the four seams


def _inventory(tmp_path, monkeypatch, *, drop_learnable: bool, topology: str = "topology: {}\n"):
    """The demo inventory as a file, optionally without the links a crawl can learn, plus a topology section."""
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    text = lab.INVENTORY
    if drop_learnable:
        for name in LEARNABLE:
            text = re.sub(rf"  - name: {name}\n(?:    .*\n)+?(?=  - name|\S|\Z)", "", text)
    p = tmp_path / "inv.yaml"
    p.write_text(text + topology)
    inv = load_inventory(p)
    found: dict[str, dict[str, str]] = {}
    for ip, v in lab.discovered_addresses().items():  # persisted, so a CLI run that reloads the file sees it too
        found.setdefault(v["device"], {})[ip] = v.get("interface") or ""
    inv.merge_discovered(found)
    return inv


def _flow(preset):
    f = dict(preset["flow"])
    start_at = f.pop("start_at", None)
    return Flow(src=f["src"], dst=f["dst"], protocol=f["protocol"], dst_port=f["port"],
                application=f.get("application"), user=f.get("user")), start_at


def _audit_lines():
    path = os.environ["NORN_AUDIT_LOG"]
    return [json.loads(ln) for ln in open(path)] if os.path.exists(path) else []


# ---- guards ---------------------------------------------------------------------------------

@pytest.mark.parametrize("cmd", ["show version", "show vrf", "show ip interface brief", "show interfaces Tunnel200",
                                 "show crypto session"])
def test_cisco_discovery_list_allows(cmd):
    assert check_cisco_discovery_command(cmd) == cmd


@pytest.mark.parametrize("cmd", ["show running-config", "show run", "show interfaces", "show interfaces Gi1",
                                 "show interfaces Tunnel1 | inc key", "show crypto isakmp key", "show crypto session detail",
                                 "show int Tunnel1", "show interfaces Tunnel12345678901", "show crypto session\nreload"])
def test_cisco_discovery_list_refuses(cmd):
    with pytest.raises(ReadOnlyViolation):
        check_cisco_discovery_command(cmd)


def test_trace_allowlist_does_not_gain_discovery_commands():
    for cmd in ("show interfaces Tunnel200", "show crypto session"):
        with pytest.raises(ReadOnlyViolation):
            check_cisco_command(cmd)


@pytest.mark.parametrize("cmd,panorama", [
    ("<show><system><info></info></system></show>", False), ("<show><interface>all</interface></show>", False),
    ("<show><vpn><flow></flow></vpn></show>", False), ("<show><devices><all></all></devices></show>", True)])
def test_panos_discovery_list_allows(cmd, panorama):
    check_panos_discovery_request({"type": "op", "cmd": cmd}, panorama=panorama)


@pytest.mark.parametrize("params,panorama", [
    ({"type": "op", "cmd": "<show><devices><all></all></devices></show>"}, False),
    ({"type": "op", "cmd": "<show><vpn><flow></flow></vpn></show>"}, True),
    ({"type": "op", "cmd": "<show><config><running/></config></show>"}, False),
    ({"type": "op", "cmd": "<request><restart><system/></restart></request>"}, False),
    ({"type": "op", "cmd": "<test><routing><fib-lookup/></routing></test>"}, False),
    ({"type": "config", "action": "get", "xpath": "/config/devices"}, False),
    ({"type": "op", "cmd": "<show><vpn><flow></flow></vpn></show>", "key": "x"}, False),
    ({"type": "op", "cmd": "<show><devices><all></all></devices></show>", "target": "0071"}, True),
])
def test_panos_discovery_list_refuses(params, panorama):
    with pytest.raises(ReadOnlyViolation):
        check_panos_discovery_request(params, panorama=panorama)


def test_scm_endpoint_allowlist():
    check_scm_endpoint("/config/network/v1/ike-gateways")
    for path in ("/config/security/v1/security-rules/123", "/config/network/v1/ike-gateways?x=1", "/config/setup/v1/jobs",
                 "/../config"):
        with pytest.raises(ReadOnlyViolation):
            check_scm_endpoint(path)


def test_iam_policies_match_and_fit():
    from importlib import resources
    repo = json.load(open("iam/norn-readonly-policy.json"))
    packaged = json.loads(resources.files("norn.data").joinpath("norn-readonly-policy.json").read_text())
    assert repo == packaged
    actions = repo["Statement"][0]["Action"]
    assert {"ec2:DescribeVpnConnections", "ec2:DescribeCustomerGateways"} <= set(actions)
    assert len(json.dumps(repo, separators=(",", ":"))) < 2048


def test_discovery_clients_refuse_off_list_requests(demo):
    dev = demo.devices["core-rtr1"]
    c = DiscoveryCiscoClient(dev, Budget(dev.name, CrawlLimits(), sleep=lambda s: None))
    with pytest.raises(ReadOnlyViolation):
        c.show("show running-config")
    with pytest.raises(ReadOnlyViolation):
        c.show("show ip route")  # on the TRACE list, not the discovery list
    fw = demo.devices["fw-dc1"]
    p = DiscoveryPanos(object(), fw, Budget(fw.name, CrawlLimits(), sleep=lambda s: None))
    with pytest.raises(ReadOnlyViolation):
        p.op("<request><restart><system/></restart></request>")
    with pytest.raises(ReadOnlyViolation):
        DiscoveryPanorama(object()).op("<show><config><running/></config></show>")
    refused = [r for r in _audit_lines() if r.get("status") == "refused"]
    assert len(refused) == 4


def test_aws_env_refuses_unlisted_calls_from_crawler_code(demo):
    env = AwsEnv(demo)
    with pytest.raises(ReadOnlyViolation):
        env.call(demo.aws_accounts[0].account_id, "us-east-1", "delete_vpn_connection", VpnConnectionId="vpn-1")
    with pytest.raises(ReadOnlyViolation):
        env.call(demo.aws_accounts[0].account_id, "us-east-1", "describe_vpn_connection_device_sample_configuration")


def test_budget_gap_and_limits():
    t = [0.0]
    slept = []
    b = Budget("d", CrawlLimits(command_gap=1.0, device_commands=3, device_seconds=10), sleep=slept.append,
               clock=lambda: t[0])
    b.spend()
    t[0] = 0.25
    b.spend()
    assert slept == [0.75]
    b.spend()
    with pytest.raises(DeviceError, match="3 commands"):
        b.spend()
    b2 = Budget("d", CrawlLimits(device_seconds=5), sleep=lambda s: None, clock=lambda: t[0])
    t[0] = 0
    b2.spend()
    t[0] = 6
    with pytest.raises(DeviceError, match="5s"):
        b2.spend()


# ---- the crawl through the seams ------------------------------------------------------------------

class Recorder:
    """Wraps the four seams and records every request that reaches them (below the guards)."""

    def __init__(self, monkeypatch):
        self.cisco, self.panos, self.aws, self.scm = [], [], [], []
        conn, sess, scm, backend = (CiscoClient.connection_override, XmlApi.session_override,
                                    ScmClient.transport_override, AwsEnv.backend_override)
        rec = self

        def cisco_factory(device):
            c = conn(device)
            orig = c.send_command

            def send(command, read_timeout=60):
                rec.cisco.append((device.name, command))
                return orig(command, read_timeout=read_timeout)
            c.send_command = send
            return c

        def session_factory(api):
            s = sess(api)
            orig = s.post

            def post(url, data=None, **kw):
                rec.panos.append(dict(data or {}))
                return orig(url, data=data, **kw)
            s.post = post
            return s

        def scm_get(endpoint, params):
            rec.scm.append(endpoint)
            return scm(endpoint, params)

        def backend_factory(env):
            b = backend(env)
            orig = b.call

            def call(account, region, op, params):
                rec.aws.append(op)
                return orig(account, region, op, params)
            b.call = call
            return b

        monkeypatch.setattr(CiscoClient, "connection_override", cisco_factory)
        monkeypatch.setattr(XmlApi, "session_override", session_factory)
        monkeypatch.setattr(ScmClient, "transport_override", scm_get)
        monkeypatch.setattr(AwsEnv, "backend_override", backend_factory)


def test_crawl_sends_only_discovery_requests(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    rec = Recorder(monkeypatch)
    result = Crawler(inv, **NO_SLEEP).run()
    assert result.complete, result.run.subjects_failed
    assert rec.cisco and rec.panos and rec.aws and rec.scm
    for _dev, cmd in rec.cisco:
        check_cisco_discovery_command(cmd)
    for params in rec.panos:
        if params.get("type") in ("op", "config"):
            check_panos_discovery_request({k: v for k, v in params.items() if k != "key"},
                                          panorama="target" not in params and "devices" in params.get("cmd", ""))
    assert set(rec.aws) == {"describe_vpn_connections", "describe_customer_gateways",
                            "describe_transit_gateway_attachments"}
    for path in rec.scm:
        check_scm_endpoint(path)
        assert path.startswith(("/config/deployment/", "/config/network/"))


def test_crawl_learns_the_lab_links(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    result = Crawler(inv, **NO_SLEEP).run()
    learned = {(lk.kind, lk.origin): lk for lk in result.state.links}
    vpn, sc = learned[("aws-vpn", "learned")], learned[("prisma", "learned")]
    assert (vpn.a.device, vpn.a.interface, vpn.b.aws_tgw_attachment) == ("fw-dc1", "tunnel.1", lab.ATT_VPN)
    assert (sc.a.device, sc.a.interface, sc.b.prisma_service_connection) == ("core-rtr1", "Tunnel200", "SC-US-East")
    assert len(result.state.links) == 2


def test_crawl_confirms_declared_links(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=False)
    result = Crawler(inv, **NO_SLEEP).run()
    assert sorted(result.report.confirmed) == sorted(LEARNABLE) and not result.report.new


def test_no_secret_reaches_store_evidence_audit_or_cli(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    result = Crawler(inv, **NO_SLEEP).run()
    assert SENTINEL not in open(result.path).read()
    assert SENTINEL not in open(os.environ["NORN_AUDIT_LOG"]).read()
    env = AwsEnv(inv)  # the per-run cache and evidence of a direct read
    ans = env.call(lab.ACCT_NET, "us-east-1", "describe_vpn_connections")
    assert SENTINEL not in json.dumps(ans) + json.dumps([e.__dict__ for e in env.evidence], default=str)
    scm = ScmClient()
    gws = scm.get_all("/config/network/v1/ike-gateways", {"folder": "Service Connections"})
    assert gws and SENTINEL not in json.dumps(gws) + json.dumps([e.__dict__ for e in scm.evidence], default=str)
    out = CliRunner().invoke(_cli(), ["-i", str(inv.path), "-o", "json", "topology", "show"])
    assert out.exit_code == 0 and SENTINEL not in out.output


def test_crawl_audit_is_marked_and_bracketed(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    before = len(_audit_lines())
    Crawler(inv, **NO_SLEEP).run()
    lines = _audit_lines()[before:]
    assert lines and all(r["mode"] == "crawl" for r in lines)
    assert lines[0]["request"].startswith("begin run=") and lines[-1]["request"].startswith("end run=")


def test_unanswered_subject_keeps_its_links_and_exits_incomplete(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    first = Crawler(inv, **NO_SLEEP).run()
    real = AwsEnv.backend_override

    def broken(env):
        b = real(env)

        def call(*a, **k):
            raise DeviceError("simulated AWS outage")
        b.call = call
        return b
    monkeypatch.setattr(AwsEnv, "backend_override", broken)
    for _ in range(3):
        again = Crawler(inv, force=True, **NO_SLEEP).run()
        assert not again.complete and "aws:network/us-east-1" in again.run.subjects_failed
        assert not again.report.absent and not again.report.removed
    assert {lk.id for lk in again.state.links} == {lk.id for lk in first.state.links}


def test_cooldown_skips_and_force_overrides(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    Crawler(inv, **NO_SLEEP).run()
    second = Crawler(inv, **NO_SLEEP).run()
    assert set(second.skipped) == {"core-rtr1", "fw-dc1", "fw-aws-1"} and not second.report.absent
    assert not Crawler(inv, force=True, **NO_SLEEP).run().skipped


# ---- engine hook (the golden test) -----------------------------------------------------------------

def _crawled(tmp_path, monkeypatch, *, clock=None):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    kw = dict(NO_SLEEP, **({"clock": clock} if clock else {}))
    Crawler(inv, **kw).run()
    return inv


@pytest.fixture
def golden(demo, tmp_path, monkeypatch):
    return _crawled(tmp_path, monkeypatch)


@pytest.mark.parametrize("preset", PRESETS, ids=[p["id"] for p in PRESETS])
def test_golden_learned_links_give_every_preset_its_outcome(golden, preset):
    flow, start_at = _flow(preset)
    result = Tracer(golden).trace(flow, start_at=start_at)
    assert result.outcome.value == preset["expect"], result.reason


def _uses_learned(inv, preset, now=None) -> bool:
    """True if a trace of `preset` crosses a learned link (a hop whose `link` field says origin learned). `now` sets
    the view's clock, so a store crawled at a fake time can be read as fresh."""
    from norn.discovery.view import TopologyView

    flow, start_at = _flow(preset)
    tracer = Tracer(inv)
    if now is not None:
        tracer.view = TopologyView(inv, TopologyStore(inv).load(), now, use_learned=True)
    res = tracer.trace(flow, start_at=start_at)
    return any((h.link or {}).get("origin") == "learned" for h in res.hops)


@pytest.mark.parametrize("preset", PRESETS, ids=[p["id"] for p in PRESETS])
def test_expired_learned_links_end_incomplete(demo, tmp_path, monkeypatch, preset):
    crawled_at = 1_000_000.0
    inv = _crawled(tmp_path, monkeypatch, clock=lambda: crawled_at)  # crawled long ago: every link expired now
    flow, start_at = _flow(preset)
    result = Tracer(inv).trace(flow, start_at=start_at)
    if _uses_learned(inv, preset, now=crawled_at + 60):
        assert result.outcome.value == "INCOMPLETE", result.reason
        assert any(h.status == Status.UNKNOWN and "expired" in h.summary for h in result.hops)
    else:
        assert result.outcome.value == preset["expect"]


def _first_learned_preset(golden):
    return next(p for p in PRESETS if _uses_learned(golden, p))


def test_learned_link_hop_is_tagged(golden):
    flow, start_at = _flow(_first_learned_preset(golden))
    hops = Tracer(golden).trace(flow, start_at=start_at).to_dict()["Hops"]
    tagged = [h for h in hops if h.get("link")]
    assert tagged and tagged[0]["link"]["origin"] == "learned" and "[learned" in tagged[0]["summary"]


def test_no_learned_flag_ignores_the_store(golden):
    preset = _first_learned_preset(golden)
    flow, start_at = _flow(preset)
    res = Tracer(golden, use_learned=False).trace(flow, start_at=start_at)
    assert not any((h.link or {}).get("origin") == "learned" for h in res.hops)
    assert res.outcome.value != preset["expect"] or preset["expect"] == "EXITED"


def test_without_topology_section_traces_are_unchanged(demo):
    result = Tracer(demo).trace(*_flow(PRESETS[0]))
    assert all("link" not in h for h in result.to_dict()["Hops"])
    assert not any("[declared" in h.summary for h in result.hops)


# ---- CLI --------------------------------------------------------------------------------------------

def _cli():
    from norn.cli import cli
    return cli


def test_cli_crawl_show_diff_clear(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    r = CliRunner()
    base = ["-i", str(inv.path), "-o", "json", "topology"]
    dry = r.invoke(_cli(), base + ["crawl", "--dry-run"])
    assert dry.exit_code == 0 and "show crypto session" in dry.output
    assert not TopologyStore(inv).path.exists()  # dry run writes nothing
    crawl = r.invoke(_cli(), base + ["crawl"])
    assert crawl.exit_code == 0, crawl.output
    show = json.loads(r.invoke(_cli(), base + ["show", "--origin", "learned"]).output)
    assert len(show) == 2
    yml = r.invoke(_cli(), base + ["show", "--as-inventory"]).output
    assert yml.startswith("links:") and "tunnel.1" in yml
    diff = r.invoke(_cli(), base + ["diff"])
    assert diff.exit_code == 5 and "not declared" in diff.output
    clear = r.invoke(_cli(), base + ["clear"])
    assert json.loads(clear.output)["Deleted"] is True and not TopologyStore(inv).path.exists()


def test_cli_trace_no_learned(golden):
    f = _first_learned_preset(golden)["flow"]
    args = ["-i", str(golden.path), "-o", "json", "trace", "run", "-s", f["src"], "-d", f["dst"],
            "--protocol", f["protocol"]] + (["-p", str(f["port"])] if f.get("port") else [])
    on = CliRunner().invoke(_cli(), args)
    off = CliRunner().invoke(_cli(), args + ["--no-learned"])
    assert '"link"' in on.output and '"link"' not in off.output


# ---- hostile input (M4) ------------------------------------------------------------------------------

def _patch_cisco(monkeypatch, fn):
    real = CiscoClient.connection_override

    def factory(device):
        c = real(device)
        orig = c.send_command
        c.send_command = lambda command, read_timeout=60: fn(device, command, orig)
        return c
    monkeypatch.setattr(CiscoClient, "connection_override", factory)


def test_5000_tunnel_rows_hit_the_row_cap(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    rows = "Interface  IP-Address  OK? Method Status  Protocol\n" + "".join(
        f"Tunnel{i}  unassigned  YES unset  up  up\n" for i in range(5000))
    _patch_cisco(monkeypatch, lambda d, c, orig: rows if c == "show ip interface brief" else orig(c))
    res = Crawler(inv, devices=("core-rtr1",), scope="devices", **NO_SLEEP).run()
    assert "row cap" in res.run.subjects_failed["core-rtr1"]


def test_control_characters_never_reach_output(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    evil = "\x1b[2J<script>alert(1)</script>\u2028"

    def fn(d, c, orig):
        out = orig(c)
        return out.replace("192.0.2.200", "192.0.2.200" + evil) if c.startswith("show interfaces") else out
    _patch_cisco(monkeypatch, fn)
    res = Crawler(inv, devices=("core-rtr1",), scope="all", **NO_SLEEP).run()
    blob = open(res.path).read() + open(os.environ["NORN_AUDIT_LOG"]).read()
    assert "\x1b" not in blob and "<script>" not in blob and "\u2028" not in blob


def test_unreadable_device_rejects_its_whole_set(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    _patch_cisco(monkeypatch, lambda d, c, orig: "garbage\n" if c == "show crypto session" else orig(c))
    res = Crawler(inv, **NO_SLEEP).run()
    assert "core-rtr1" in res.run.subjects_failed
    assert not [lk for lk in res.state.links if lk.kind == "prisma" and lk.origin == "learned"]


def test_two_auth_failures_stop_the_credential(demo, tmp_path, monkeypatch):
    extra = "".join(f"  - {{name: rtr{i}, platform: cisco_iosxe, host: 10.9.9.{i}}}\n" for i in range(4))
    text = lab.INVENTORY.replace("devices:\n", "devices:\n" + extra, 1)
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    p = tmp_path / "inv.yaml"
    p.write_text(text)
    inv = load_inventory(p)
    opened = []

    def refuse(device):
        opened.append(device.name)
        CiscoClient._auth_failed[device.name] = 0.0  # what CiscoClient._connect records on a real auth failure
        raise DeviceError(f"{device.name}: SSH failed: Authentication failed")
    monkeypatch.setattr(CiscoClient, "connection_override", refuse)
    monkeypatch.setattr(CiscoClient, "_auth_failed", {})
    inv.topology = None
    from norn.discovery.policy import TopologyPolicy
    inv.topology = TopologyPolicy(crawl=CrawlLimits(device_sessions=1))
    res = Crawler(inv, scope="devices", **NO_SLEEP).run()
    cisco = [d for d in inv.devices.values() if d.platform == "cisco_iosxe"]
    assert len(opened) == 2 and all(d.name in res.run.subjects_failed for d in cisco)
    assert len(res.state.auth_failed) == 2
    # a second process honours the persisted cooldown: nothing is opened
    opened.clear()
    monkeypatch.setattr(CiscoClient, "_auth_failed", {})
    res2 = Crawler(inv, scope="devices", force=True, **NO_SLEEP).run()
    assert len(opened) == 2  # the two that never failed are tried; the two that did are not
    assert "authentication failed" in res2.run.subjects_failed[sorted(res.state.auth_failed)[0]]


def test_hung_device_is_bounded_by_the_crawl_deadline(demo, tmp_path, monkeypatch):
    inv = _inventory(tmp_path, monkeypatch, drop_learnable=True)
    import time as _t

    def slow(d, c, orig):
        _t.sleep(0.3)
        return orig(c)
    _patch_cisco(monkeypatch, slow)
    c = Crawler(inv, devices=("core-rtr1",), scope="devices", timeout=10, **NO_SLEEP)
    c.deadline = type(c.deadline)(0.2)
    res = c.run()
    assert "deadline" in res.run.subjects_failed["core-rtr1"]


def test_audit_never_holds_keys_even_on_refusal(demo):
    with audit.mode("crawl"):
        with pytest.raises(ReadOnlyViolation):
            check_scm_endpoint("/config/identity/v1/secrets")


def test_a_long_failure_reason_still_saves_and_loads(demo, tmp_path, monkeypatch):
    # Real AWS error messages run past the store's 128-character limit; a run that saved one could not be read back.
    from norn.discovery.crawl import _dx_gateway_attachments
    from norn.discovery.store import RunRecord, StoreState

    crawler = Crawler.__new__(Crawler)
    crawler.clock, crawler.run_id = (lambda: 1.0), "r1"
    why = crawler._unanswered("aws-dx:net/us-east-1", "aws", RuntimeError("x" * 400)).reason
    assert len(why) <= 128
    store = TopologyStore(_inventory(tmp_path, monkeypatch, drop_learnable=False), tmp_path / "topology.json")
    store.save(StoreState(runs=[RunRecord("r1", 1.0, 2.0, [], {"aws-dx:net/us-east-1": why})]))
    assert store.load().runs[0].subjects_failed == {"aws-dx:net/us-east-1": why}

    # Direct Connect gateway attachments are asked per gateway and per interface (AWS refuses the bare call), once each
    calls = []

    class Env:
        def call(self, acct, region, op, service=None, **kw):
            calls.append(kw)
            return {"directConnectGatewayAttachments": [{"directConnectGatewayId": "dxgw-1", "virtualInterfaceId": "vif-1"}]}
    out = _dx_gateway_attachments(Env(), "111111111111", "us-east-1", {"virtualInterfaces": [{"virtualInterfaceId": "vif-1"}]},
                                  {"directConnectGateways": [{"directConnectGatewayId": "dxgw-1"}]})
    assert calls == [{"directConnectGatewayId": "dxgw-1"}, {"virtualInterfaceId": "vif-1"}]
    assert len(out["directConnectGatewayAttachments"]) == 1
    assert _dx_gateway_attachments(Env(), "1", "r", {}, {}) == {"directConnectGatewayAttachments": []}
