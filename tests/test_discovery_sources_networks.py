"""discovery/sources/networks.py (AD3): connected prefixes into networks, the gateway rules of spec 6.5, the join's answer,
and the demo lab end to end. Routers are fakes behind `CiscoClient.connection_override`; nothing real is contacted."""

import ipaddress
import time

import pytest

from norn.demo import lab, sim_aws, sim_cisco
from norn.discovery import hostkeys
from norn.discovery.estate import Fact, Observed, SubjectResult, resolve
from norn.discovery.policy import parse_discovery
from norn.discovery.run import run_discovery
from norn.discovery.sources import RunContext, cisco, panos
from norn.discovery.sources.networks import JOIN, SOURCE, parse_connected
from norn.drivers.aws import AwsEnv
from norn.drivers.cisco_iosxe import CiscoClient
from norn.engine import Tracer
from norn.errors import Deadline, DeviceError, NornError
from norn.inventory import Device, Inventory, Network, load_inventory
from norn.models import Flow

PRESET_SOURCES = ("10.20.1.50", "10.50.12.40", "100.64.3.7", "198.51.100.77")


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "state" / "estate.json"))
    monkeypatch.setenv("NORN_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("NORN_CISCO_USERNAME", "u")
    monkeypatch.setenv("NORN_CISCO_PASSWORD", "p")
    monkeypatch.setattr(CiscoClient, "connection_override", None)


def route_text(connected, vrf=None, extra=()):
    lines = ["Codes: L - local, C - connected, S - static, B - BGP", "", "Gateway of last resort is not set", ""]
    for prefix, name in connected:
        net = ipaddress.ip_network(prefix)
        lines.append(f"C        {prefix} is directly connected, {name}")
        if net.prefixlen < 32:
            lines.append(f"L        {next(net.hosts(), net.network_address)}/32 is directly connected, {name}")
    lines += list(extra)
    return "\n".join(lines) + "\n"


class Fabric:
    """host -> {command: output}; an Exception value is raised. Records the commands sent."""

    def __init__(self, routers):
        self.routers, self.commands = routers, []

    def __call__(self, device):
        if device.host not in self.routers:
            raise DeviceError(f"{device.host}: unreachable")
        outputs, fabric = self.routers[device.host], self

        class Conn:
            def send_command(self, command, read_timeout=60):
                fabric.commands.append((device.host, command))
                out = outputs.get(command, "% Invalid input detected at '^' marker.\n")
                if isinstance(out, Exception):
                    raise out
                return out

            def disconnect(self):
                pass

            def enable(self):
                pass
        return Conn()


def dev_fact(key, **kw):
    platform = "panos" if key.startswith("panos:") else "cisco_iosxe"
    data = {"platform": platform, "hostname": key, "serial": key.split(":", 1)[1], "mgmt": kw.pop("mgmt", None),
            "via": "ssh", "ha_peer": None, "ha_state": None, "routing_engine": None, "virtual_routers": [],
            "vrfs": [], "model": "", "version": ""}
    data.update(kw)
    return Fact("device", key, data)


def addr(dev, ip, prefix_len=None, vrf=None, interface="eth", fhrp=()):
    return Fact("address", f"{ip}@{dev}", {"ip": ip, "device": dev, "interface": interface, "vrf": vrf,
                                          "prefix_len": prefix_len, "fhrp": [dict(f) for f in fhrp]})


def hsrp(state, group=1):
    return {"group": group, "protocol": "hsrp", "state": state, "virtual_ip": "10.9.9.254", "priority": 100}


def vrrp(state):
    return {"group": 1, "protocol": "vrrp", "state": state, "virtual_ip": "10.9.9.254", "priority": 100}


def make_ctx(found=(), declared_devices=(), networks=(), previous=None, **policy):
    inv = Inventory(path=None, devices={d.name: d for d in declared_devices}, networks=list(networks), aws_accounts=[],
                    links=[], prisma=None)
    ctx = RunContext(inv=inv, policy=parse_discovery({"limits": {"device_sessions": 1}, **policy}), previous=previous,
                     run_id="r", now=time.time(), deadline=Deadline(60))
    for f in found:
        ctx.found.setdefault(f.kind, []).append(f)
    return ctx


def router(name, serial, host):
    return Device(name=name, platform="cisco_iosxe", host=host, serial=serial, username_env="NORN_CISCO_USERNAME",
                  password_env="NORN_CISCO_PASSWORD")


def nets(results):
    join = next(r for r in results if r.subject == JOIN)
    assert join.answered, join.error
    return {o.fact.key: dict(o.fact.data) for o in join.observed}


def run_cisco(monkeypatch, routers, found, declared, **kw):
    fab = Fabric(routers)
    monkeypatch.setattr(CiscoClient, "connection_override", fab)
    ctx = make_ctx(found, declared, **kw)
    return SOURCE.run(ctx), fab, ctx


# ---- parsing --------------------------------------------------------------------------------------------------------
def test_parse_connected_keeps_C_and_skips_local_and_loopback():
    text = route_text([("10.1.10.0/24", "GigabitEthernet2"), ("10.255.0.1/32", "Loopback0"), ("10.7.7.0/30", "Loopback7")],
                      extra=["S*    0.0.0.0/0 [1/0] via 10.1.10.254"])
    got = parse_connected(text, "show ip route", None)
    assert [(str(n), v) for n, v in got] == [("10.1.10.0/24", None)]


def test_parse_connected_vrf_and_unreadable_output():
    got = parse_connected(route_text([("172.16.5.0/24", "Gi3")]), "show ip route vrf RED", "RED")
    assert [(str(n), v) for n, v in got] == [("172.16.5.0/24", "RED")]
    with pytest.raises(DeviceError):
        parse_connected("% Invalid input detected at '^' marker.\n", "show ip route vrf NOPE", "NOPE")


# ---- rules on PAN-OS address facts (no request) --------------------------------------------------------------------------
P1, P2 = "panos:AAA1", "panos:BBB2"


def panos_ctx(rows, **kw):
    found = [dev_fact(P1, routing_engine="legacy"), *[addr(P1, ip, n, **a) for ip, n, a in rows]]
    return make_ctx(found, **kw)


def test_one_device_is_the_gateway_and_transit_is_flagged():
    got = nets(SOURCE.run(panos_ctx([("10.1.30.1", 24, {}), ("10.0.0.2", 30, {}), ("10.0.1.2", 31, {}),
                                     ("2001:db8::1", 127, {}), ("2001:db8:1::1", 64, {})])))
    assert got["10.1.30.0/24|"] == {"prefix": "10.1.30.0/24", "vrf": None, "connected_on": (P1,), "gateway": P1,
                                    "transit": False, "via": "connected"}
    assert got["10.0.0.0/30|"]["transit"] and got["10.0.1.2/31|"]["transit"] and got["2001:db8::/127|"]["transit"]
    assert not got["2001:db8:1::/64|"]["transit"]


def test_host_link_local_and_loopback_are_dropped():
    got = nets(SOURCE.run(panos_ctx([("10.255.0.1", 32, {}), ("169.254.10.2", 30, {}), ("fe80::1", 64, {}),
                                     ("10.9.0.1", 24, {"interface": "loopback.1"}), ("10.8.0.1", 24, {})])))
    assert set(got) == {"10.8.0.0/24|"}


def test_appliance_and_vpc_prefixes_are_dropped():
    ctx = panos_ctx([("10.100.1.10", 24, {}), ("10.20.5.1", 24, {}), ("10.20.0.1", 16, {}), ("10.8.0.1", 24, {})])
    ctx.found["appliance"] = [Fact("appliance", P1, {"device": P1})]
    assert SOURCE.run(ctx)[-1].observed == ()  # P1 is an appliance: nothing of it is a learned network
    ctx = panos_ctx([("10.20.5.1", 24, {}), ("10.20.0.1", 16, {}), ("10.8.0.1", 24, {})])
    ctx.found["vpc"] = [Fact("vpc", "vpc-1", {"vpc_id": "vpc-1", "cidrs": ["10.20.0.0/16"]})]
    assert set(nets(SOURCE.run(ctx))) == {"10.8.0.0/24|"}  # inside, and equal to, a VPC CIDR


def test_appliance_in_the_previous_estate_counts():
    prev = resolve(None, [SubjectResult("aws", True, (Observed(Fact("appliance", P1, {"device": P1}), "d"),),
                                        ("appliance",))], parse_discovery({}), time.time(), "r0")
    assert SOURCE.run(panos_ctx([("10.8.0.1", 24, {})], previous=prev))[-1].observed == ()


def test_declared_networks_win():
    ctx = panos_ctx([("10.1.30.1", 24, {}), ("10.1.5.1", 24, {}), ("10.7.7.1", 24, {})],
                    networks=[Network("10.1.0.0/16", "core"), Network("10.1.30.0/24", "fw")])
    assert set(nets(SOURCE.run(ctx))) == {"10.7.7.0/24|"}


def test_vrfs_are_kept_apart():
    got = nets(SOURCE.run(panos_ctx([("10.5.0.1", 24, {"vrf": "red"}), ("10.5.0.1", 24, {"vrf": "blue"})])))
    assert set(got) == {"10.5.0.0/24|red", "10.5.0.0/24|blue"}
    assert got["10.5.0.0/24|red"]["vrf"] == "red" and got["10.5.0.0/24|blue"]["gateway"] == P1


def two_device_ctx(fhrp_a, fhrp_b):
    found = [dev_fact(P1, routing_engine="legacy"), dev_fact(P2, routing_engine="legacy"),
             addr(P1, "10.9.9.2", 24, fhrp=fhrp_a), addr(P2, "10.9.9.3", 24, fhrp=fhrp_b)]
    return make_ctx(found)


@pytest.mark.parametrize("a,b,winner", [
    ([hsrp("active")], [hsrp("standby")], P1), ([hsrp("standby")], [hsrp("active")], P2),
    ([vrrp("master")], [vrrp("backup")], P1), ([vrrp("backup")], [vrrp("master")], P2)])
def test_two_devices_with_an_active_router_use_it(a, b, winner):
    got = nets(SOURCE.run(two_device_ctx(a, b)))["10.9.9.0/24|"]
    assert got["gateway"] == winner and got["via"] == "fhrp" and got["connected_on"] == (P1, P2)


@pytest.mark.parametrize("a,b", [([], []), ([hsrp("standby")], [hsrp("standby")]),
                                 ([hsrp("active")], [hsrp("active")]), ([vrrp("active")], [])])
def test_two_devices_without_one_active_router_have_no_gateway(a, b):
    got = nets(SOURCE.run(two_device_ctx(a, b)))["10.9.9.0/24|"]
    assert got["gateway"] is None and got["via"] == "connected" and got["connected_on"] == (P1, P2)


def test_unresolved_network_reaches_locate_source_as_a_request_for_start_at():
    from norn.discovery.effective import effective_inventory

    ctx = two_device_ctx([], [])
    ctx.found["network"] = [o.fact for o in next(r for r in SOURCE.run(ctx) if r.subject == JOIN).observed]
    est = resolve(None, [SubjectResult("x", True, tuple(Observed(f, "d") for f in
                                                         [*ctx.found["device"], *ctx.found["network"]]))],
                  ctx.policy, ctx.now, "r")
    mgmt = [dev_fact(P1, mgmt="10.255.1.1", hostname="fw-a"), dev_fact(P2, mgmt="10.255.1.2", hostname="fw-b")]
    est = resolve(est, [SubjectResult("y", True, tuple(Observed(f, "d") for f in mgmt))], ctx.policy, ctx.now, "r2")
    eff = effective_inventory(make_ctx().inv, est, now=ctx.now)
    assert eff.unresolved_networks == {"10.9.9.0/24": ["fw-a", "fw-b"]} and eff.networks == []
    with pytest.raises(NornError) as exc:
        Tracer(eff).locate_source(Flow(src="10.9.9.50", dst="10.20.1.1", protocol="tcp", dst_port=443), None)
    assert "--start-at" in str(exc.value) and "fw-a" in str(exc.value) and "fw-b" in str(exc.value)


def test_network_facts_carry_a_digest_of_their_inputs():
    a = next(r for r in SOURCE.run(two_device_ctx([hsrp("active")], [hsrp("standby")])) if r.subject == JOIN).observed[0]
    b = next(r for r in SOURCE.run(two_device_ctx([hsrp("standby")], [hsrp("active")])) if r.subject == JOIN).observed[0]
    assert len(a.digest) == 64 and a.digest != b.digest


# ---- Cisco route tables -------------------------------------------------------------------------------------------------
C1, C2 = "cisco:SN1", "cisco:SN2"


def cisco_found(*keys_hosts, vrfs=None):
    out = []
    for key, host in keys_hosts:
        out.append(dev_fact(key, mgmt=host, vrfs=(vrfs or {}).get(key, [])))
    return out


def test_cisco_connected_routes_with_a_vrf(monkeypatch):
    routers = {"10.255.0.1": {"show ip route": route_text([("10.1.10.0/24", "Gi2"), ("10.255.0.1/32", "Loopback0")]),
                              "show ip route vrf RED": route_text([("10.1.10.0/24", "Gi5"), ("10.6.0.0/24", "Gi6")])}}
    res, fab, _ = run_cisco(monkeypatch, routers, cisco_found((C1, "10.255.0.1"), vrfs={C1: ["RED"]}),
                            [router("r1", "SN1", "10.255.0.1")])
    got = nets(res)
    assert set(got) == {"10.1.10.0/24|", "10.1.10.0/24|RED", "10.6.0.0/24|RED"}
    assert all(g["gateway"] == C1 for g in got.values())
    assert [s for s in res if s.subject.startswith("routes:")][0].covers == ()
    assert [c for _h, c in fab.commands if c.startswith("show ip")] == ["show ip route", "show ip route vrf RED"]


def test_cisco_two_routers_and_hsrp(monkeypatch):
    routers = {"10.255.0.1": {"show ip route": route_text([("10.2.10.0/24", "Gi2"), ("10.0.9.0/30", "Gi1")])},
               "10.255.0.2": {"show ip route": route_text([("10.2.10.0/24", "Gi2"), ("10.0.9.0/30", "Gi5")])}}
    found = [*cisco_found((C1, "10.255.0.1"), (C2, "10.255.0.2")),
             addr(C1, "10.2.10.2", fhrp=[hsrp("active")], interface="Gi2"),
             addr(C2, "10.2.10.3", fhrp=[hsrp("standby")], interface="Gi2"),
             addr(C1, "10.0.9.1", interface="Gi1"), addr(C2, "10.0.9.2", interface="Gi5")]
    res, _, _ = run_cisco(monkeypatch, routers, found, [router("r1", "SN1", "10.255.0.1"), router("r2", "SN2", "10.255.0.2")])
    got = nets(res)
    assert got["10.2.10.0/24|"]["gateway"] == C1 and got["10.2.10.0/24|"]["via"] == "fhrp"
    assert got["10.0.9.0/30|"]["gateway"] is None and got["10.0.9.0/30|"]["transit"] is True


def test_a_failed_routes_subject_leaves_the_join_unanswered_and_nothing_missing(monkeypatch):
    good = {"show ip route": route_text([("10.1.10.0/24", "Gi2")])}
    first, _, _ = run_cisco(monkeypatch, {"10.255.0.1": good, "10.255.0.2": {"show ip route": route_text([("10.3.0.0/24", "Gi2")])}},
                            cisco_found((C1, "10.255.0.1"), (C2, "10.255.0.2")),
                            [router("r1", "SN1", "10.255.0.1"), router("r2", "SN2", "10.255.0.2")])
    pol = parse_discovery({})
    est1 = resolve(None, first, pol, 1000.0, "r1")
    assert {e.fact.key for e in est1.of_kind("network")} == {"10.1.10.0/24|", "10.3.0.0/24|"}
    second, _, _ = run_cisco(monkeypatch, {"10.255.0.1": good, "10.255.0.2": {"show ip route": DeviceError("timed out")}},
                             cisco_found((C1, "10.255.0.1"), (C2, "10.255.0.2")),
                             [router("r1", "SN1", "10.255.0.1"), router("r2", "SN2", "10.255.0.2")])
    by = {r.subject: r for r in second}
    assert by["routes:" + C1].answered and not by["routes:" + C2].answered and "timed out" in by["routes:" + C2].error
    assert not by[JOIN].answered and by[JOIN].covers == ("network",)
    est2 = resolve(est1, second, pol, 2000.0, "r2")
    assert {e.state for e in est2.of_kind("network")} == {"active"} and len(est2.of_kind("network")) == 2


def test_a_device_known_before_but_silent_now_leaves_the_join_unanswered(monkeypatch):
    prev = resolve(None, [SubjectResult("cisco:x", True, (Observed(dev_fact(C2, mgmt="10.255.0.2"), "d"),), ("device",))],
                   parse_discovery({}), time.time(), "r0")
    res, _, _ = run_cisco(monkeypatch, {"10.255.0.1": {"show ip route": route_text([("10.1.10.0/24", "Gi2")])}},
                          cisco_found((C1, "10.255.0.1")), [router("r1", "SN1", "10.255.0.1")], previous=prev)
    join = next(r for r in res if r.subject == JOIN)
    assert not join.answered and C2 in join.error


def test_a_declared_panos_firewall_that_gave_no_addresses_leaves_the_join_unanswered():
    fw = Device(name="fw", platform="panos", host=None, serial="CCC3", via="panorama")
    res = SOURCE.run(make_ctx([dev_fact(P1, routing_engine="legacy"), addr(P1, "10.8.0.1", 24)], declared_devices=[fw]))
    assert not res[-1].answered and "fw" in res[-1].error


def test_unknown_device_in_the_inventory_is_an_unanswered_subject(monkeypatch):
    res, _, _ = run_cisco(monkeypatch, {}, cisco_found((C1, None)), [])
    by = {r.subject: r for r in res}
    assert not by["routes:" + C1].answered and not by[JOIN].answered


def test_route_reads_use_the_trace_allowlist_only(monkeypatch):
    from norn.readonly import check_cisco_command

    for cmd in ("show ip route", "show ip route vrf RED"):
        check_cisco_command(cmd)


# ---- plan -------------------------------------------------------------------------------------------------------------
def test_plan_lines():
    found = [*cisco_found((C1, "10.255.0.1"), vrfs={C1: ["RED", "BLUE"]})]
    lines = SOURCE.plan(make_ctx(found, [router("r1", "SN1", "10.255.0.1"), router("r9", "SN9", "10.255.0.9")]))
    assert f"routes:{C1}: ssh `show ip route`" in lines
    assert f"routes:{C1}: ssh `show ip route vrf RED`" in lines and f"routes:{C1}: ssh `show ip route vrf BLUE`" in lines
    assert any(l.startswith("routes:r9: ssh `show ip route`") for l in lines)
    assert not any(l.startswith("routes:r1") for l in lines)
    assert any(l.startswith(JOIN) for l in lines)


# ---- the demo lab, end to end ----------------------------------------------------------------------------------------
def test_lab_seed_gives_the_declared_networks_and_keeps_preset_sources_where_they_start(monkeypatch, tmp_path):
    lab.install()
    monkeypatch.setattr(CiscoClient, "connection_override", sim_cisco.connect)
    monkeypatch.setattr(hostkeys, "probe_override", sim_cisco.probe_host_key)
    monkeypatch.setattr(AwsEnv, "backend_override", sim_aws.backend)
    monkeypatch.setattr(cisco, "SLEEP", lambda s: None)
    monkeypatch.setattr(panos, "_sleep", lambda s: None)
    seed = lab.SEED_INVENTORY.replace("    role_name: NornReadOnly\n",
                                      f"    role_name: NornReadOnly\n    organization_role_arn: "
                                      f"arn:aws:iam::{lab.ACCT_NET}:role/NornOrgReader\n")
    path = tmp_path / "seed.yaml"
    path.write_text(seed)
    summary = run_discovery(load_inventory(path, declared_only=True))
    assert summary.unanswered == {}, summary.unanswered
    eff = load_inventory(path)
    declared = load_inventory(_write(tmp_path, lab.INVENTORY), declared_only=True)
    got = {n.prefix: n.gateway for n in eff.networks}
    for n in declared.networks:
        assert got[n.prefix] == n.gateway
    assert {p for p in got if p not in {n.prefix for n in declared.networks}} == {
        "10.2.10.0/24", "10.2.20.0/24", "10.0.9.0/30", "203.0.113.0/24"}  # dist-rtr2's, and fw-dc1's untrust side
    assert got["10.2.10.0/24"] == "dist-rtr2"
    assert "10.0.0.0/30" not in got and eff.unresolved_networks == {"10.0.0.0/30": ["core-rtr1", "fw-dc1"]}
    for ip in PRESET_SOURCES:
        net = ipaddress.ip_address(ip)
        assert not [n for n in eff.networks if net in ipaddress.ip_network(n.prefix)
                    and n.prefix not in {d.prefix for d in declared.networks}], ip
        assert not [p for p in eff.unresolved_networks if net in ipaddress.ip_network(p)]
    # every preset source still starts where it started
    for ip in PRESET_SOURCES:
        a = _start(eff, ip)
        b = _start(declared, ip)
        assert a == b, (ip, a, b)


def _write(tmp_path, text):
    p = tmp_path / "declared.yaml"
    p.write_text(text)
    return p


def _start(inv, ip):
    try:
        pos, _hop = Tracer(inv).locate_source(Flow(src=ip, dst="10.20.9.9", protocol="tcp", dst_port=443), None)
        return repr(pos)
    except NornError as exc:
        return str(exc)[:60]
