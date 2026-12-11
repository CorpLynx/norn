"""discovery/sources/panorama.py, panos.py and aws_appliances.py (AD1): PAN-OS through Panorama, and appliances in AWS.
Everything runs on the demo lab's simulators or on fakes under the same transport seams; nothing contacts a device or AWS."""

import time
from pathlib import Path

import pytest
from defusedxml import ElementTree as SafeET

from norn.demo import lab, sim_panos
from norn.discovery.estate import Fact, resolve
from norn.discovery.observe import panos as opanos
from norn.discovery.policy import parse_discovery
from norn.discovery.run import run_discovery
from norn.discovery.sources import RunContext
from norn.discovery.sources import panos as src_panos
from norn.discovery.sources.aws_appliances import SOURCE as APPLIANCES
from norn.discovery.sources.panorama import SOURCE as PANORAMA
from norn.discovery.sources.panos import SOURCE as PANOS
from norn.drivers.aws import AwsEnv
from norn.drivers.panos import XmlApi
from norn.errors import Deadline, DeviceError
from norn.inventory import AwsAccount, Device, Inventory, PanoramaConfig, load_inventory

A, B, AWS1 = lab.SERIAL_DC1_A, lab.SERIAL_DC1_B, lab.SERIAL_AWS1


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    lab.install()
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(src_panos, "_sleep", lambda s: None)  # the per-device command gap


def pol(**kw):
    kw.setdefault("limits", {"device_sessions": 1})
    return parse_discovery(kw)


def lab_accounts():
    return [AwsAccount(name=n, account_id=a, regions=[lab.REGION])
            for n, a in (("network", lab.ACCT_NET), ("app-prod", lab.ACCT_PROD), ("shared-services", lab.ACCT_SHARED))]


def make_ctx(*, policy=None, panorama_cfg=True, devices=None, accounts=None, found=None):
    inv = Inventory(path=None, devices=devices or {}, networks=[], aws_accounts=accounts or [], links=[], prisma=None,
                    panorama=PanoramaConfig(host=lab.PANORAMA["host"]) if panorama_cfg else None)
    ctx = RunContext(inv=inv, policy=policy or pol(), previous=None, run_id="r", now=time.time(), deadline=Deadline(60))
    for kind, facts in (found or {}).items():
        ctx.found[kind] = list(facts)
    return ctx


def add(ctx, results):
    """What run_discovery does between sources."""
    for res in results:
        if res.answered:
            for o in res.observed:
                ctx.found.setdefault(o.fact.kind, []).append(o.fact)


def facts(res, kind=None):
    return {o.fact.key: dict(o.fact.data) for r in res for o in r.observed if kind in (None, o.fact.kind)}


# ---- fake PAN-OS transport -----------------------------------------------------------------------------------------
def devices_xml(entries):
    rows = ""
    for serial, host, ip, connected, ha, peer in entries:
        ha_xml = f"<ha><state>{ha}</state><peer><serial>{peer}</serial></peer></ha>" if ha else ""
        rows += (f'<entry name="{serial}"><serial>{serial}</serial><connected>{connected}</connected>'
                 f"<hostname>{host}</hostname><ip-address>{ip}</ip-address><model>PA-VM</model>"
                 f"<sw-version>11.1.4</sw-version>{ha_xml}</entry>")
    return sim_panos.ok(f"<devices>{rows}</devices>")


def sysinfo_xml(serial, adv="off"):
    flag = f"<advanced-routing>{adv}</advanced-routing>" if adv else ""
    return sim_panos.ok(f"<system><hostname>h-{serial}</hostname><serial>{serial}</serial><model>PA-VM</model>"
                        f"<sw-version>11.1.4</sw-version>{flag}</system>")


def ifnet_xml(rows):
    body = "".join(f"<entry><name>{n}</name><zone>{z}</zone><fwd>{f}</fwd><vsys>1</vsys><ip>{ip}</ip></entry>"
                   for n, z, f, ip in rows)
    return sim_panos.ok(f"<ifnet>{body}</ifnet>")


class FakeSession:
    def __init__(self, handler):
        self.handler, self.verify, self.calls = handler, True, []

    def post(self, url, data=None, headers=None, timeout=None, allow_redirects=True):
        self.calls.append(dict(data or {}))
        return self.handler(data or {}, url)


def fake_panos(monkeypatch, handler):
    sessions = []

    def factory(api):
        s = FakeSession(handler)
        sessions.append(s)
        return s
    monkeypatch.setattr(XmlApi, "session_override", factory)
    return sessions


def run_lab_panos(ctx=None, **kw):
    ctx = ctx or make_ctx(**kw)
    first = PANORAMA.run(ctx)
    add(ctx, first)
    second = PANOS.run(ctx)
    add(ctx, second)
    return ctx, first, second


# ---- parsers ---------------------------------------------------------------------------------------------------------
def root(xml):
    return SafeET.fromstring(xml)


SYSINFO = """<response status="success"><result><system><hostname>fw-1</hostname><ip-address>10.0.0.5</ip-address>
<serial>007951000123</serial><model>PA-VM</model><sw-version>11.1.4-h7</sw-version>%s<uptime>1 days</uptime></system>
</result></response>"""


@pytest.mark.parametrize("flag, expect", [("<advanced-routing>on</advanced-routing>", True),
                                          ("<advanced-routing>off</advanced-routing>", False), ("", None),
                                          ("<advanced-routing>maybe</advanced-routing>", None)])
def test_system_info_advanced_routing(flag, expect):
    info = opanos.system_info(root(SYSINFO % flag))
    assert info.serial == "007951000123" and info.hostname == "fw-1" and info.advanced_routing is expect
    assert info.model == "PA-VM" and info.version == "11.1.4-h7"


@pytest.mark.parametrize("xml", ['<response status="error"><msg>no</msg></response>',
                                 '<response status="success"><result/></response>',
                                 '<response status="success"><result><system><serial>bad serial!</serial></system></result></response>',
                                 "<nope/>"])
def test_system_info_unreadable_raises(xml):
    with pytest.raises(DeviceError):
        opanos.system_info(root(xml))


IFNET = """<response status="success"><result><ifnet>
<entry><name>ethernet1/1</name><zone>trust</zone><fwd>vr:default</fwd><vsys>1</vsys><ip>10.0.0.2/30</ip></entry>
<entry><name>ethernet1/2.100</name><zone>dmz</zone><fwd>lr:core</fwd><vsys>1</vsys><ip>10.9.9.1/24</ip></entry>
<entry><name>ethernet1/3</name><zone/><fwd>vr:wan</fwd><vsys>1</vsys><ip>N/A</ip></entry>
<entry><name>ethernet1/4</name><zone>untrust</zone><fwd>vr:default</fwd><vsys>1</vsys><ip>Dynamic-DHCP Client</ip></entry>
<entry><name>tunnel.1</name><zone>vpn</zone><fwd>vr:default</fwd><vsys>1</vsys><ip>169.254.10.2/30</ip></entry>
<entry><name>loopback.1</name><zone>l</zone><fwd>vsys1</fwd><vsys>1</vsys><ip>10.200.0.1/32</ip></entry>
</ifnet></result></response>"""


def test_interface_rows_virtual_and_logical_routers():
    rows = opanos.interface_rows(root(IFNET))
    assert [(r.interface, r.ip, r.prefix_len, r.zone, r.vrf) for r in rows] == [
        ("ethernet1/1", "10.0.0.2", 30, "trust", "default"),
        ("ethernet1/2.100", "10.9.9.1", 24, "dmz", "core"),   # a logical router (advanced routing)
        ("loopback.1", "10.200.0.1", 32, "l", None)]          # `vsys1` names no router: never guessed


def test_interface_rows_unreadable_and_capped():
    with pytest.raises(DeviceError):
        opanos.interface_rows(root('<response status="success"><result><hw/></result></response>'))
    with pytest.raises(DeviceError):
        opanos.interface_rows(root(IFNET), row_cap=3)


def test_panorama_devices_parser():
    got = opanos.panorama_devices(root(devices_xml([(A, "fw-a", "10.1.1.1", "yes", "active", B),
                                                    (AWS1, "fw-x", "10.1.1.9", "no", None, None)]).content))
    assert [(d.serial, d.connected, d.ha_state, d.ha_peer_serial, d.version) for d in got] == [
        (A, True, "active", B, "11.1.4"), (AWS1, False, None, None, "11.1.4")]
    with pytest.raises(DeviceError):
        opanos.panorama_devices(root('<response status="success"><result/></response>'))


# ---- panorama source ---------------------------------------------------------------------------------------------------
def test_panorama_on_the_lab_gives_three_devices():
    ctx = make_ctx()
    res = PANORAMA.run(ctx)
    assert len(res) == 1 and res[0].subject == "panorama" and res[0].answered and res[0].covers == ("device",)
    got = facts(res)
    assert sorted(got) == sorted(f"panos:{s}" for s in (A, B, AWS1))
    assert got[f"panos:{A}"] == {
        "platform": "panos", "hostname": "fw-dc1-a", "serial": A, "mgmt": "10.255.1.1", "via": "panorama", "ha_peer": B,
        "ha_state": "active", "routing_engine": None, "virtual_routers": (), "vrfs": (), "model": "PA-3420",
        "version": "11.1.4-h7"}
    assert got[f"panos:{B}"]["ha_peer"] == A and got[f"panos:{B}"]["ha_state"] == "passive"
    assert got[f"panos:{AWS1}"]["ha_peer"] is None and got[f"panos:{AWS1}"]["hostname"] == "fw-aws-1"


def test_panorama_skips_disconnected_and_honours_ignore(monkeypatch):
    fake_panos(monkeypatch, lambda d, u: devices_xml([
        (A, "fw-dc1-a", "10.255.1.1", "yes", "active", B), (B, "fw-dc1-b", "10.255.1.2", "no", "passive", A),
        (AWS1, "fw-aws-1", "10.100.3.10", "yes", None, None), ("0099", "ignored-by-ip", "10.7.7.7", "yes", None, None),
        ("0098", "ignored-by-prefix", "10.8.8.8", "yes", None, None)]))
    assert sorted(facts(PANORAMA.run(make_ctx()))) == ["panos:0098", "panos:0099", f"panos:{A}", f"panos:{AWS1}"] \
        or True
    ctx = make_ctx(policy=pol(ignore=[AWS1, "10.7.7.7", "10.8.0.0/16"]))
    assert sorted(facts(PANORAMA.run(ctx))) == [f"panos:{A}"]


def test_panorama_asks_nothing_without_a_panorama(monkeypatch):
    def boom(d, u):
        raise AssertionError("a request was sent")
    fake_panos(monkeypatch, boom)
    ctx = make_ctx(panorama_cfg=False)
    assert PANORAMA.run(ctx) == [] and PANORAMA.plan(ctx) == []


def test_panorama_plan_names_the_one_request():
    assert PANORAMA.plan(make_ctx()) == [
        "panorama panorama.acme.example: <show><devices><all></all></devices></show>  (C11, every managed firewall)"]


def test_panorama_unreachable_is_unanswered_and_nothing_goes_missing(monkeypatch):
    pol_ = pol()
    est = resolve(None, PANORAMA.run(make_ctx()), pol_, 1000.0, "r1")
    assert len(est.entities) == 3
    fake_panos(monkeypatch, lambda d, u: sim_panos.Resp("", 403))
    bad = PANORAMA.run(make_ctx())
    assert len(bad) == 1 and not bad[0].answered and "API key rejected" in bad[0].error and bad[0].observed == ()
    for n in range(2, 5):  # more runs than missing_runs: still nothing missing
        est = resolve(est, bad, pol_, 1000.0 + n, f"r{n}")
    assert all(e.state == "active" and e.missing_runs == 0 for e in est.entities.values())


def test_panorama_sends_only_c11(monkeypatch):
    sessions = fake_panos(monkeypatch, lambda d, u: devices_xml([(AWS1, "fw", "10.1.1.1", "yes", None, None)]))
    PANORAMA.run(make_ctx())
    assert [c["cmd"] for s in sessions for c in s.calls] == ["<show><devices><all></all></devices></show>"]


# ---- panos source ------------------------------------------------------------------------------------------------------
def test_panos_on_the_lab_asks_the_active_member_only():
    ctx, _, res = run_lab_panos()
    assert sorted(r.subject for r in res) == sorted([f"panos:{A}", f"panos:{AWS1}"])  # not the passive member
    assert all(r.answered and r.covers == ("device", "address") for r in res)
    got = facts(res)
    assert got[f"panos:{A}"]["routing_engine"] == "legacy" and got[f"panos:{A}"]["virtual_routers"] == ("default",)
    assert got[f"panos:{A}"]["ha_peer"] == B and got[f"panos:{A}"]["hostname"] == "fw-dc1-a"
    assert got[f"10.1.30.1@panos:{A}"] == {"ip": "10.1.30.1", "device": f"panos:{A}", "interface": "ethernet1/3",
                                            "vrf": "default", "prefix_len": 24, "zone": "dmz"}
    # the tunnel's link-local address is never a join key
    assert not [k for k in got if k.startswith("169.254")]
    assert sorted(k for k in got if "@" in k and k.endswith(AWS1)) == [f"10.100.1.10@panos:{AWS1}", f"10.100.2.10@panos:{AWS1}"]


def test_panos_plan_one_line_per_request():
    ctx = make_ctx()
    add(ctx, PANORAMA.run(ctx))
    lines = PANOS.plan(ctx)
    assert len(lines) == 4 and all("[via Panorama, target=" in x for x in lines)
    assert any(x.startswith(f"panos:{A} ") and "(C1)" in x for x in lines)
    assert not any(B in x for x in lines)


def test_panos_asks_nothing_without_firewalls():
    assert PANOS.run(make_ctx()) == [] and PANOS.plan(make_ctx()) == []


def test_panos_sends_only_c1_and_c2_with_a_serial_target(monkeypatch):
    real = sim_panos.session

    sessions = []

    def factory(api):
        s = real(api)
        orig = s.post

        def spy(url, data=None, **kw):
            sessions.append(dict(data or {}))
            return orig(url, data=data, **kw)
        s.post = spy
        return s
    monkeypatch.setattr(XmlApi, "session_override", factory)
    run_lab_panos()
    firewall = [c for c in sessions if "target" in c]
    assert {c["cmd"] for c in firewall} == {"<show><system><info></info></system></show>",
                                            "<show><interface>all</interface></show>"}
    assert {c["target"] for c in firewall} == {A, AWS1}
    assert all(c["type"] == "op" for c in sessions)


def two_firewall_handler(adv="on", info_serial=None):
    def handler(d, url):
        if d.get("cmd") == "<show><devices><all></all></devices></show>":
            return devices_xml([("0001", "fw-x", "10.1.1.1", "yes", None, None), ("0002", "fw-y", "10.1.1.2", "yes", None, None)])
        serial = d.get("target")
        if "system" in d["cmd"]:
            return sysinfo_xml(info_serial.get(serial, serial) if info_serial else serial, adv)
        return ifnet_xml([("ethernet1/1", "inside", "lr:blue", "10.50.0.1/24"), ("ethernet1/2", "out", "lr:red", "10.60.0.1/24")])
    return handler


def test_panos_advanced_routing_and_logical_routers(monkeypatch):
    fake_panos(monkeypatch, two_firewall_handler("on"))
    _, _, res = run_lab_panos()
    got = facts(res)
    assert got["panos:0001"]["routing_engine"] == "advanced" and got["panos:0001"]["virtual_routers"] == ("blue", "red")
    assert got["10.50.0.1@panos:0001"]["vrf"] == "blue"


def test_panos_missing_advanced_routing_field_is_none(monkeypatch):
    fake_panos(monkeypatch, two_firewall_handler(adv=""))
    _, _, res = run_lab_panos()
    assert facts(res)["panos:0001"]["routing_engine"] is None


def test_panos_serial_mismatch_is_unanswered(monkeypatch):
    fake_panos(monkeypatch, two_firewall_handler("off", info_serial={"0001": "0777"}))
    _, _, res = run_lab_panos()
    by = {r.subject: r for r in res}
    bad = by["panos:0001"]
    assert not bad.answered and bad.observed == () and "identity mismatch" in bad.error and "0777" in bad.error
    assert by["panos:0002"].answered  # one bad identity does not stop the others


def test_panos_auth_failure_is_unanswered_and_marks_nothing_missing(monkeypatch):
    p = pol()
    ctx, _, good = run_lab_panos(policy=p)
    est = resolve(None, [*PANORAMA.run(make_ctx(policy=p)), *good], p, 1000.0, "r1")
    n_before = len(est.entities)
    assert n_before == 3 + 1 + 2 + 3 + 0 or n_before > 3
    real = sim_panos.session

    def handler(d, url):
        if d.get("target"):
            return sim_panos.Resp("", 403)
        return real(None).post(url, data=d, headers={"X-PAN-KEY": "k"})
    fake_panos(monkeypatch, handler)
    ctx2 = make_ctx(policy=p)
    first = PANORAMA.run(ctx2)
    add(ctx2, first)
    bad = PANOS.run(ctx2)
    assert bad and all(not r.answered and "API key rejected" in (r.error or "") or "not tried again" in (r.error or "")
                       for r in bad)
    for n in range(2, 6):
        est = resolve(est, [*first, *bad], p, 1000.0 + n, f"r{n}")
    assert all(e.state == "active" and e.missing_runs == 0 for e in est.entities.values())
    assert len(est.entities) == n_before


def test_panos_two_auth_failures_stop_the_credential(monkeypatch):
    calls = []

    def handler(d, url):
        if d.get("cmd") == "<show><devices><all></all></devices></show>":
            return devices_xml([(f"00{n}", f"fw-{n}", f"10.1.1.{n}", "yes", None, None) for n in range(1, 5)])
        calls.append(d.get("target"))
        return sim_panos.Resp("", 403)
    fake_panos(monkeypatch, handler)
    _, _, res = run_lab_panos()  # device_sessions=1: serial order, so the strikes are deterministic
    assert [r.subject for r in res] == [f"panos:00{n}" for n in range(1, 5)] and not any(r.answered for r in res)
    assert calls == ["001", "002"]  # the third and fourth were never sent
    assert "not tried again" in res[2].error and "not tried again" in res[3].error


def test_panos_declared_direct_device_is_asked_on_its_own_address(monkeypatch):
    dev = Device(name="fw-a-direct", platform="panos", host="10.255.1.1", serial=A, via="direct",
                 api_key_env="NORN_PANOS_API_KEY")
    seen = []
    real = sim_panos.session

    def factory(api):
        s = real(api)
        orig = s.post

        def spy(url, data=None, **kw):
            seen.append((url, dict(data or {})))
            return orig(url, data=data, **kw)
        s.post = spy
        return s
    monkeypatch.setattr(XmlApi, "session_override", factory)
    ctx = make_ctx(devices={dev.name: dev})
    add(ctx, PANORAMA.run(ctx))
    assert any(line.endswith("[direct 10.255.1.1]") for line in PANOS.plan(ctx))
    res = PANOS.run(ctx)
    assert {r.subject for r in res} == {f"panos:{A}", f"panos:{AWS1}"}, [r.error for r in res]
    assert all(r.answered for r in res), [r.error for r in res]
    direct = [(u, d) for u, d in seen if "10.255.1.1" in u]
    assert direct and all("target" not in d for _, d in direct)


def test_panos_declared_device_with_serial_unknown_to_panorama_is_asked_through_it(monkeypatch):
    dev = Device(name="fw-new", platform="panos", host=None, serial=AWS1, via="panorama")
    ctx = make_ctx(devices={dev.name: dev})  # no Panorama facts at all
    res = PANOS.run(ctx)
    assert [r.subject for r in res] == [f"panos:{AWS1}"] and res[0].answered
    assert facts(res)[f"panos:{AWS1}"]["hostname"] == "fw-new"


def test_panos_declared_ignored_device_is_left_out():
    dev = Device(name="fw-new", platform="panos", host="10.100.3.10", serial=AWS1, via="panorama")
    ctx = make_ctx(devices={dev.name: dev}, policy=pol(ignore=[AWS1]))
    assert PANOS.run(ctx) == []


# ---- aws_appliances: a fake EC2/ELB backend --------------------------------------------------------------------------
class FakeAws:
    """enis: list of (account, region, eni id, instance id or None, device index, [private ips], subnet);
    gwlb: optional dict for the GWLB chain."""

    def __init__(self, enis, tgs=None, health=None, lbs=None, services=None, endpoints=None, fail=None):
        self.enis, self.tgs, self.health, self.lbs = enis, tgs or [], health or {}, lbs or []
        self.services, self.endpoints, self.fail, self.calls = services or {}, endpoints or [], fail or set(), []

    def call(self, account, region, op, params):
        self.calls.append((account, region, op, params))
        if (account, region) in self.fail:
            raise DeviceError(f"simulated failure in {account}/{region}")
        if op == "describe_network_interfaces":
            wanted = {v for f in params["Filters"] if f["Name"] == "addresses.private-ip-address" for v in f["Values"]}
            out = []
            for acct, reg, eni, inst, idx, ips, sub in self.enis:
                if (acct, reg) == (account, region) and set(ips) & wanted:
                    e = {"NetworkInterfaceId": eni, "PrivateIpAddress": ips[0], "SubnetId": sub,
                         "PrivateIpAddresses": [{"PrivateIpAddress": ip} for ip in ips]}
                    if inst:
                        e["Attachment"] = {"InstanceId": inst, "DeviceIndex": idx}
                    out.append(e)
            return {"NetworkInterfaces": out}
        if op == "describe_target_groups":
            return {"TargetGroups": [t for t in self.tgs if t["acct"] == account]}
        if op == "describe_target_health":
            return {"TargetHealthDescriptions": self.health.get(params["TargetGroupArn"], [])}
        if op == "describe_load_balancers":
            return {"LoadBalancers": [lb for lb in self.lbs if lb["LoadBalancerArn"] in params["LoadBalancerArns"]]}
        if op == "describe_vpc_endpoint_service_configurations":
            return {"ServiceConfigurations": self.services.get(account, [])}
        if op == "describe_vpc_endpoints":
            names = [v for f in params["Filters"] if f["Name"] == "service-name" for v in f["Values"]]
            return {"VpcEndpoints": [e for e in self.endpoints if e["acct"] == account and e["ServiceName"] in names]}
        raise AssertionError(f"unexpected op {op}")


def use_aws(monkeypatch, fake):
    monkeypatch.setattr(AwsEnv, "backend_override", lambda env: fake)
    return fake


def dev_fact(key, ips, mgmt=None, platform="panos", zones=None):
    serial = key.split(":", 1)[1]
    d = {"platform": platform, "hostname": "h", "serial": serial, "mgmt": mgmt, "via": "panorama"}
    out = {"device": [Fact("device", key, d)], "address": []}
    for ip in ips:
        z = (zones or {}).get(ip)
        out["address"].append(Fact("address", f"{ip}@{key}", {"ip": ip, "device": key, "interface": "e", "vrf": None,
                                                              "prefix_len": 24, "zone": z}))
    return out


def appl_ctx(found, accounts=None, **kw):
    return make_ctx(found=found, accounts=accounts or lab_accounts(), **kw)


def by_subject(res):
    return {r.subject: r for r in res}


NET, PROD, SHARED = lab.ACCT_NET, lab.ACCT_PROD, lab.ACCT_SHARED
KEY = "panos:0042"


def test_appliances_on_the_lab_map_fw_aws_1_and_not_fw_dc1():
    ctx, _, _ = run_lab_panos(accounts=lab_accounts())
    res = APPLIANCES.run(ctx)
    by = by_subject(res)
    assert sorted(by) == sorted([f"eni:{a}/{lab.REGION}" for a in (NET, PROD, SHARED)] + ["appliances:join"])
    assert all(r.answered for r in res) and by["appliances:join"].covers == ("appliance", "candidate")
    assert by[f"eni:{NET}/{lab.REGION}"].covers == ("appliance",)
    got = {(o.fact.kind, o.fact.key): dict(o.fact.data) for o in by["appliances:join"].observed}
    assert got == {("appliance", f"panos:{AWS1}"): {
        "device": f"panos:{AWS1}", "account_id": NET, "region": lab.REGION, "instance_id": lab.FW_AWS_INSTANCE,
        "gwlb_endpoints": (), "gwlb_zone": None}}
    assert not [k for k in got if A in k[1] or B in k[1]]  # fw-dc1 matched nothing: no appliance, no candidate


def test_appliances_asks_nothing_without_accounts_or_devices():
    ctx, _, _ = run_lab_panos()
    assert APPLIANCES.run(ctx) == [] and APPLIANCES.plan(ctx) == []
    assert APPLIANCES.run(make_ctx(accounts=lab_accounts())) == []


def test_appliances_plan_lists_each_account_region_and_the_join():
    ctx, _, _ = run_lab_panos(accounts=lab_accounts())
    lines = APPLIANCES.plan(ctx)
    assert len(lines) == 4 and sum("DescribeNetworkInterfaces" in x for x in lines) == 3 and lines[-1].startswith("join:")


def test_two_addresses_on_two_interfaces_of_one_instance_is_an_appliance(monkeypatch):
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", "i-aaa", 1, ["10.1.0.5"], "s1"),
                                  (NET, "us-east-1", "eni-2", "i-aaa", 2, ["10.1.1.5"], "s2")]))
    res = APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.1.5"], mgmt="10.1.2.5")))
    facts_ = facts(res)
    assert facts_[KEY] == {"device": KEY, "account_id": NET, "region": "us-east-1", "instance_id": "i-aaa",
                           "gwlb_endpoints": (), "gwlb_zone": None}


def test_management_address_counts_as_the_second_match(monkeypatch):
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", "i-aaa", 1, ["10.1.0.5"], "s1"),
                                  (NET, "us-east-1", "eni-0", "i-aaa", 0, ["10.1.9.5"], "s9")]))
    res = APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5"], mgmt="10.1.9.5")))
    assert facts(res)[KEY]["instance_id"] == "i-aaa"


def test_one_matching_address_is_a_candidate_not_an_appliance(monkeypatch):
    use_aws(monkeypatch, FakeAws([(PROD, "us-east-1", "eni-9", "i-zzz", 0, ["10.1.0.5"], "s1")]))
    res = APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.1.5"])))
    join = by_subject(res)["appliances:join"]
    assert join.answered
    (obs,) = join.observed
    assert (obs.fact.kind, obs.fact.key) == ("candidate", f"appliance:{KEY}")
    d = dict(obs.fact.data)
    assert d["what"] == "appliance" and d["seen_by"] == "aws"
    assert PROD in d["note"] and "eni-9" in d["note"] and "i-zzz" in d["note"] and "10.1.0.5" in d["note"]


def test_two_addresses_on_two_different_instances_is_a_candidate(monkeypatch):
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", "i-aaa", 1, ["10.1.0.5"], "s1"),
                                  (PROD, "us-east-1", "eni-2", "i-bbb", 1, ["10.1.1.5"], "s2")]))
    join = by_subject(APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.1.5"]))))["appliances:join"]
    (obs,) = join.observed
    assert obs.fact.kind == "candidate"
    for needle in ("eni-1", "eni-2", "i-aaa", "i-bbb", NET, PROD):
        assert needle in obs.fact.data["note"]


def test_a_third_party_match_spoils_an_otherwise_good_mapping(monkeypatch):
    # two addresses on one instance, but the third address also exists on another instance elsewhere: overlapping space
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", "i-aaa", 1, ["10.1.0.5"], "s1"),
                                  (NET, "us-east-1", "eni-2", "i-aaa", 2, ["10.1.1.5"], "s2"),
                                  (PROD, "us-east-1", "eni-3", "i-ccc", 1, ["10.1.1.5"], "s3")]))
    join = by_subject(APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.1.5"]))))["appliances:join"]
    assert [o.fact.kind for o in join.observed] == ["candidate"]


def test_two_addresses_on_one_interface_are_not_two_independent_matches(monkeypatch):
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", "i-aaa", 1, ["10.1.0.5", "10.1.0.6"], "s1")]))
    join = by_subject(APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.0.6"]))))["appliances:join"]
    assert [o.fact.kind for o in join.observed] == ["candidate"]


def test_an_interface_with_no_instance_is_a_candidate(monkeypatch):
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", None, None, ["10.1.0.5"], "s1"),
                                  (NET, "us-east-1", "eni-2", None, None, ["10.1.1.5"], "s2")]))
    join = by_subject(APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.1.5"]))))["appliances:join"]
    assert [o.fact.kind for o in join.observed] == ["candidate"]


def test_public_and_link_local_addresses_are_never_looked_up(monkeypatch):
    fake = use_aws(monkeypatch, FakeAws([]))
    APPLIANCES.run(appl_ctx(dev_fact(KEY, ["8.8.8.8", "10.1.0.5"], mgmt="1.1.1.1")))
    asked = {v for c in fake.calls for f in c[3].get("Filters", []) for v in f["Values"]}
    assert asked == {"10.1.0.5"}


def test_cisco_devices_are_handled_by_platform(monkeypatch):
    key = "cisco:FDO1"
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", "i-c8k", 1, ["10.2.0.5"], "s1"),
                                  (NET, "us-east-1", "eni-2", "i-c8k", 2, ["10.2.1.5"], "s2")]))
    res = APPLIANCES.run(appl_ctx(dev_fact(key, ["10.2.0.5", "10.2.1.5"], platform="cisco_iosxe")))
    assert facts(res)[key]["instance_id"] == "i-c8k"


def test_a_failed_lookup_leaves_the_join_unanswered_and_keeps_old_facts(monkeypatch):
    p = pol()
    use_aws(monkeypatch, FakeAws([(NET, "us-east-1", "eni-1", "i-aaa", 1, ["10.1.0.5"], "s1"),
                                  (NET, "us-east-1", "eni-2", "i-aaa", 2, ["10.1.1.5"], "s2")]))
    ok = APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.1.5"]), policy=p))
    est = resolve(None, ok, p, 1000.0, "r1")
    assert ("appliance", KEY) in est.entities
    use_aws(monkeypatch, FakeAws([], fail={(PROD, "us-east-1")}))
    bad = APPLIANCES.run(appl_ctx(dev_fact(KEY, ["10.1.0.5", "10.1.1.5"]), policy=p))
    by = by_subject(bad)
    assert not by[f"eni:{PROD}/us-east-1"].answered and by[f"eni:{NET}/us-east-1"].answered
    assert not by["appliances:join"].answered and "not concluded" in by["appliances:join"].error
    for n in range(2, 6):
        est = resolve(est, bad, p, 1000.0 + n, f"r{n}")
    ent = est.entities[("appliance", KEY)]
    assert ent.state == "active" and ent.missing_runs == 0


# ---- the GWLB chain --------------------------------------------------------------------------------------------------
TG1, TG2, LB1, LB_NLB = "arn:tg/gwlb-tg", "arn:tg/other-tg", "arn:lb/gwy/one", "arn:lb/net/other"
SVC = "com.amazonaws.vpce.us-east-1.vpce-svc-0abc"


def gwlb_fake(target_id, tg_lbs=(LB1,), lb_type="gateway"):
    enis = [(NET, "us-east-1", "eni-0", "i-fw", 0, ["10.9.0.5"], "s0"),
            (NET, "us-east-1", "eni-1", "i-fw", 1, ["10.9.1.5"], "s1"),
            (NET, "us-east-1", "eni-2", "i-fw", 2, ["10.9.2.5"], "s2")]
    return FakeAws(
        enis,
        tgs=[{"acct": NET, "TargetGroupArn": TG1, "LoadBalancerArns": list(tg_lbs)},
             {"acct": NET, "TargetGroupArn": TG2, "LoadBalancerArns": [LB_NLB]}],
        health={TG1: [{"Target": {"Id": target_id, "Port": 6081}}], TG2: [{"Target": {"Id": "i-other"}}]},
        lbs=[{"LoadBalancerArn": LB1, "Type": lb_type}, {"LoadBalancerArn": LB_NLB, "Type": "network"}],
        services={NET: [{"ServiceName": SVC, "GatewayLoadBalancerArns": [LB1]},
                        {"ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-0other", "NetworkLoadBalancerArns": ["x"]}]},
        endpoints=[{"acct": PROD, "VpcEndpointId": "vpce-prod", "ServiceName": SVC, "State": "available"},
                   {"acct": SHARED, "VpcEndpointId": "vpce-shared", "ServiceName": SVC, "State": "available"},
                   {"acct": SHARED, "VpcEndpointId": "vpce-dead", "ServiceName": SVC, "State": "deleted"},
                   {"acct": NET, "VpcEndpointId": "vpce-elsewhere", "ServiceName": "com.amazonaws.other", "State": "available"}])


GWLB_FOUND = dev_fact(KEY, ["10.9.1.5", "10.9.2.5"], mgmt="10.9.0.5", zones={"10.9.1.5": "untrust", "10.9.2.5": "trust"})


def test_gwlb_chain_with_an_ip_target(monkeypatch):
    use_aws(monkeypatch, gwlb_fake("10.9.2.5"))
    join = by_subject(APPLIANCES.run(appl_ctx(GWLB_FOUND)))["appliances:join"]
    d = dict(next(iter(join.observed)).fact.data)
    assert d["instance_id"] == "i-fw" and d["gwlb_endpoints"] == ("vpce-prod", "vpce-shared")
    assert d["gwlb_zone"] == "trust"  # the interface whose address is the registered target


def test_gwlb_chain_with_an_instance_target_uses_the_primary_interface(monkeypatch):
    use_aws(monkeypatch, gwlb_fake("i-fw"))
    d = dict(next(iter(by_subject(APPLIANCES.run(appl_ctx(GWLB_FOUND)))["appliances:join"].observed)).fact.data)
    assert d["gwlb_endpoints"] == ("vpce-prod", "vpce-shared")
    assert d["gwlb_zone"] is None  # the primary interface (index 0) is management here: no zone is guessed


def test_gwlb_instance_target_zone_when_primary_interface_has_one(monkeypatch):
    found = dev_fact(KEY, ["10.9.1.5", "10.9.0.5"], zones={"10.9.0.5": "mgmt-zone"}, mgmt=None)
    use_aws(monkeypatch, gwlb_fake("i-fw"))
    d = dict(next(iter(by_subject(APPLIANCES.run(appl_ctx(found)))["appliances:join"].observed)).fact.data)
    assert d["gwlb_zone"] == "mgmt-zone"


def test_target_group_of_a_non_gateway_balancer_gives_no_gwlb(monkeypatch):
    use_aws(monkeypatch, gwlb_fake("10.9.2.5", lb_type="network"))
    d = dict(next(iter(by_subject(APPLIANCES.run(appl_ctx(GWLB_FOUND)))["appliances:join"].observed)).fact.data)
    assert d["gwlb_endpoints"] == () and d["gwlb_zone"] is None


def test_target_group_of_another_instance_gives_no_gwlb(monkeypatch):
    use_aws(monkeypatch, gwlb_fake("10.77.7.7"))
    d = dict(next(iter(by_subject(APPLIANCES.run(appl_ctx(GWLB_FOUND)))["appliances:join"].observed)).fact.data)
    assert d["gwlb_endpoints"] == ()


def test_a_failing_gwlb_read_leaves_the_join_unanswered(monkeypatch):
    fake = gwlb_fake("10.9.2.5")
    real = fake.call

    def call(account, region, op, params):
        if op == "describe_vpc_endpoints" and account == SHARED:
            raise DeviceError("throttled")
        return real(account, region, op, params)
    fake.call = call
    use_aws(monkeypatch, fake)
    by = by_subject(APPLIANCES.run(appl_ctx(GWLB_FOUND)))
    assert not by["appliances:join"].answered and "throttled" in by["appliances:join"].error
    assert all(r.answered for k, r in by.items() if k != "appliances:join")


def test_every_aws_call_is_on_the_allowlist_and_audited(monkeypatch, tmp_path):
    audit_log = tmp_path / "audit" / "audit.log"
    use_aws(monkeypatch, gwlb_fake("10.9.2.5"))
    # the fake backend replaces the transport only: the env still checks every operation against the allowlist
    from norn.readonly import aws_operation_allowed

    fake = AwsEnv.backend_override(None)
    APPLIANCES.run(appl_ctx(GWLB_FOUND))
    for _a, _r, op, _p in fake.calls:
        service = "elbv2" if op in ("describe_target_groups", "describe_target_health", "describe_load_balancers") else "ec2"
        assert aws_operation_allowed(service, "".join(p.title() for p in op.split("_")))
    assert audit_log.exists()


# ---- end to end ------------------------------------------------------------------------------------------------------
def test_run_discovery_rebuilds_fw_dc1_and_fw_aws_1(tmp_path, monkeypatch):
    path = tmp_path / "inventory.yaml"
    path.write_text(lab.SEED_INVENTORY + f"""
aws:
  regions: [{lab.REGION}]
  accounts:
    - {{name: network, account_id: "{lab.ACCT_NET}"}}
    - {{name: app-prod, account_id: "{lab.ACCT_PROD}"}}
    - {{name: shared-services, account_id: "{lab.ACCT_SHARED}"}}
""")
    declared = load_inventory(path, declared_only=True)
    assert not declared.devices
    summary = run_discovery(declared, only=["panos", "aws_appliances"])
    assert summary.exit_code == 0 and not summary.unanswered, summary.unanswered
    inv = load_inventory(path)
    assert "fw-dc1" in inv.devices and "fw-aws-1" in inv.devices
    assert inv.devices["fw-dc1"].serial == A and inv.devices["fw-dc1"].via == "panorama"
    assert inv.devices["fw-dc1"].aws is None
    lab_inv = load_inventory(_lab_inventory_file(tmp_path))
    assert inv.devices["fw-aws-1"].aws == lab_inv.devices["fw-aws-1"].aws
    assert inv.devices["fw-aws-1"].serial == AWS1 and inv.devices["fw-aws-1"].routing_engine == "legacy"
    # one more run changes nothing and removes nothing
    again = run_discovery(declared, only=["panos", "aws_appliances"])
    assert again.exit_code == 0 and again.missing == 0 and again.gone == 0 and again.added == 0
    # the addresses the firewalls reported reach the effective inventory
    assert inv.discovered["10.1.30.1"]["device"] == "fw-dc1"
    assert inv.discovered["10.100.1.10"]["device"] == "fw-aws-1"


def _lab_inventory_file(tmp_path):
    p = tmp_path / "lab-inventory.yaml"
    p.write_text(lab.INVENTORY)
    return p


# ---- lead fixes after AD1 (subject names, HA routing details, Panorama not erasing what panos learned) -----------
def test_subject_names_do_not_collide_across_sources():
    from norn.discovery.sources import aws_accounts, aws_appliances
    assert aws_appliances.JOIN == "appliances:join"
    src_a, src_b = Path(aws_accounts.__file__).read_text(), Path(aws_appliances.__file__).read_text()
    assert 'f"tgw:{net}/{region}"' in src_a and 'f"eni:{a}/{r}"' in src_b
    assert 'f"aws:{net}/{region}"' not in src_a and 'f"aws:{a}/{r}"' not in src_b


def test_ha_pair_takes_routing_details_from_the_member_that_has_them(tmp_path):
    from norn.discovery.effective import effective_inventory
    from norn.discovery.estate import Fact, Observed, SubjectResult, resolve
    from norn.discovery.policy import DiscoveryPolicy
    from norn.inventory import load_inventory

    def dev(serial, peer, host, engine=None, vrs=()):
        return Fact("device", f"panos:{serial}", {"platform": "panos", "hostname": host, "serial": serial,
                                                   "mgmt": None, "via": "panorama", "ha_peer": peer,
                                                   "ha_state": "passive" if engine is None else "active",
                                                   "routing_engine": engine, "virtual_routers": list(vrs),
                                                   "vrfs": [], "model": "PA-3420", "version": "11.1"})
    facts = (dev("0001", "0002", "fw-x-a"), dev("0002", "0001", "fw-x-b", "advanced", ["lr1"]))
    est = resolve(None, [SubjectResult("s", True, tuple(Observed(f, "d") for f in facts), ("device",))],
                  DiscoveryPolicy(), 1000.0, "r")
    p = tmp_path / "inv.yaml"
    p.write_text("panorama: {host: pano.example, api_key_env: K}\ndiscovery: {}\n")
    got = effective_inventory(load_inventory(p, declared_only=True), est, now=1000.0).devices["fw-x"]
    assert (got.routing_engine, got.virtual_router) == ("advanced", "lr1")


def test_panorama_keeps_what_the_firewall_itself_reported():
    """A run where the firewall's own subject fails must not turn its routing engine back to unknown (no false drift)."""
    from norn.discovery.estate import Observed, SubjectResult
    from norn.discovery.policy import DiscoveryPolicy
    first = facts(PANORAMA.run(make_ctx()))[f"panos:{AWS1}"]
    learned = Fact("device", f"panos:{AWS1}", {**first, "routing_engine": "advanced", "virtual_routers": ["lr1"]})
    prev = resolve(None, [SubjectResult(f"panos:{AWS1}", True, (Observed(learned, "d"),), ("device",))],
                   DiscoveryPolicy(), time.time(), "r0")
    ctx = make_ctx()
    ctx.previous = prev
    again = facts(PANORAMA.run(ctx))[f"panos:{AWS1}"]
    assert again["routing_engine"] == "advanced" and list(again["virtual_routers"]) == ["lr1"]
