"""discovery/sources/cisco.py (AD4): seeds, the neighbour walk, scope, limits, host-key pinning, lockout protection, and the
demo lab end to end. Routers are fakes behind `CiscoClient.connection_override`; nothing real is contacted."""

import base64
import hashlib
import json
import os
import stat
import time
from pathlib import Path

import pytest

from norn.demo import lab
from norn.discovery import hostkeys
from norn.discovery.estate import SubjectResult, resolve
from norn.discovery.estate_store import estate_path, load_estate
from norn.discovery.policy import parse_discovery
from norn.discovery.run import run_discovery
from norn.discovery.sources import RunContext, cisco
from norn.drivers.cisco_iosxe import CiscoClient
from norn.errors import Deadline, DeviceError
from norn.inventory import Inventory, load_inventory
from norn.readonly import check_cisco_discovery_command


def _out_version(serial, host, with_serial=True):
    return (f"Cisco IOS XE Software, Version 17.9.1\n{host} uptime is 1 week\n"
            "cisco C8000V (VXE) processor with 3755424K/6147K bytes of memory.\n"
            + (f"Processor board ID {serial}\n" if with_serial else ""))


def _out_cdp(neighbors):
    out = []
    for name, ip in neighbors:
        out += ["-------------------------", f"Device ID: {name}", "Entry address(es): ", f"  IP address: {ip}",
                "Platform: cisco C8000V,  Capabilities: Router IGMP ",
                "Interface: GigabitEthernet1,  Port ID (outgoing port): GigabitEthernet2", "Holdtime : 148 sec", ""]
    return "\n".join(out) + "\n"


def router(serial, host, ips, cdp=(), lldp="% LLDP is not enabled\n", with_serial=True, standby=""):
    brief = ["Interface              IP-Address      OK? Method Status                Protocol"]
    brief += [f"{n:<22} {ip:<15} YES manual up                    up" for n, ip in ips]
    return {
        "show version": _out_version(serial, host, with_serial),
        "show inventory": f'NAME: "Chassis", DESCR: "x"\nPID: C8000V, VID: V01, SN: {serial}\n',
        "show ip interface brief": "\n".join(brief) + "\n",
        "show vrf": "  Name      Default RD  Protocols  Interfaces\n",
        "show standby brief": standby, "show vrrp brief": "",
        "show cdp neighbors detail": _out_cdp(cdp), "show lldp neighbors detail": lldp,
    }


class Fabric:
    """The fake network: address -> router outputs. Records every login (`calls`), command and probe."""

    def __init__(self, routers):
        self.routers, self.calls, self.commands, self.probes = routers, [], [], []

    def __call__(self, device):
        self.calls.append(device.host)
        if device.host not in self.routers:
            raise DeviceError(f"{device.host}: unreachable")
        outputs = self.routers[device.host]
        fabric = self

        class Conn:
            def send_command(self, command, read_timeout=60):
                fabric.commands.append(command)
                return outputs.get(command, "% Invalid input detected at '^' marker.\n")

            def disconnect(self):
                pass

            def enable(self):
                pass
        return Conn()

    def probe(self, address, port=22):
        self.probes.append(address)
        blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + hashlib.sha256(address.encode()).digest()
        key = base64.b64encode(blob).decode()
        return "ssh-ed25519", key, hostkeys.fingerprint(key)


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "state" / "estate.json"))
    monkeypatch.setattr(cisco, "SLEEP", lambda s: None)
    monkeypatch.setattr(CiscoClient, "_auth_failed", {})
    monkeypatch.setattr(hostkeys, "probe_override", None)
    monkeypatch.setattr(CiscoClient, "connection_override", None)


def install(monkeypatch, routers):
    fab = Fabric(routers)
    monkeypatch.setattr(CiscoClient, "connection_override", fab)
    monkeypatch.setattr(hostkeys, "probe_override", fab.probe)
    return fab


def ctx_for(seeds, *, host_keys="known_hosts", max_depth=3, max_devices=500, exclude=(), ignore=(),
            prefixes=("10.255.0.0/16",), previous=None, leads=(), devices=None, sessions=1):
    policy = parse_discovery({
        "scope": {"login_prefixes": list(prefixes), "exclude": list(exclude)},
        "cisco": {"seeds": list(seeds), "max_depth": max_depth, "host_keys": host_keys},
        "ignore": list(ignore), "limits": {"max_devices": max_devices, "device_sessions": sessions}})
    inv = Inventory(path=None, devices=devices or {}, networks=[], aws_accounts=[], links=[], prisma=None)
    return RunContext(inv=inv, policy=policy, previous=previous, run_id="r", now=time.time(),
                      deadline=Deadline(120), leads=list(leads))


def facts(results, kind=None):
    return [o.fact for r in results if r.answered for o in r.observed if kind in (None, o.fact.kind)]


def by_subject(results):
    return {r.subject: r for r in results}


CORE = ("FDO0000000A", "10.255.0.1")


def test_walks_an_in_scope_neighbour_and_records_the_rest_as_candidates(monkeypatch):
    fab = install(monkeypatch, {
        "10.255.0.1": router("FDO0000000A", "CORE", [("GigabitEthernet1", "10.255.0.1")],
                             cdp=[("DIST.example", "10.255.0.2"), ("outside", "192.168.1.1"),
                                  ("excl", "10.255.9.9"), ("ign", "10.255.7.7")]),
        "10.255.0.2": router("FDO0000000B", "DIST", [("GigabitEthernet1", "10.255.0.2")]),
        # the three below exist, so a wrongful login would be visible in fab.calls
        "192.168.1.1": router("FDO0000000C", "OUT", []), "10.255.9.9": router("FDO0000000D", "EX", []),
        "10.255.7.7": router("FDO0000000E", "IG", [])})
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use", exclude=["10.255.9.0/24"],
                                   ignore=["10.255.7.7"]))
    assert sorted(fab.calls) == ["10.255.0.1", "10.255.0.2"]
    assert sorted(fab.probes) == ["10.255.0.1", "10.255.0.2"]  # outside, excluded and ignored: never probed either
    cands = {f.key: f for f in facts(res, "candidate")}
    assert sorted(cands) == ["neighbor:10.255.7.7", "neighbor:10.255.9.9", "neighbor:192.168.1.1"]
    c = cands["neighbor:192.168.1.1"].data
    assert c["what"] == "device" and c["seen_by"] == "cisco:FDO0000000A" and "outside" in c["note"]
    devs = {f.key: f.data for f in facts(res, "device")}
    assert sorted(devs) == ["cisco:FDO0000000A", "cisco:FDO0000000B"]
    d = devs["cisco:FDO0000000A"]
    assert (d["platform"], d["hostname"], d["serial"], d["mgmt"], d["via"], d["model"], d["version"]) == (
        "cisco_iosxe", "CORE", "FDO0000000A", "10.255.0.1", "ssh", "C8000V", "17.9.1")
    assert d["ha_peer"] is None and d["routing_engine"] is None and list(d["virtual_routers"]) == []
    addr = {f.key: f.data for f in facts(res, "address")}
    assert addr["10.255.0.2@cisco:FDO0000000B"]["interface"] == "GigabitEthernet1"
    assert addr["10.255.0.2@cisco:FDO0000000B"]["prefix_len"] is None


def test_a_neighbour_name_is_never_an_identity(monkeypatch):
    install(monkeypatch, {
        "10.255.0.1": router("FDO0000000A", "CORE", [("Gi1", "10.255.0.1")], cdp=[("CORE-IMPOSTOR", "10.255.0.2")]),
        "10.255.0.2": router("FDO0000000B", "REAL", [("Gi1", "10.255.0.2")])})
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"]))
    assert sorted(f.key for f in facts(res, "device")) == ["cisco:FDO0000000A", "cisco:FDO0000000B"]
    assert {f.data["hostname"] for f in facts(res, "device")} == {"CORE", "REAL"}


def test_max_depth_and_max_devices(monkeypatch):
    chain = {
        "10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")], cdp=[("b", "10.255.0.2")]),
        "10.255.0.2": router("S2", "B", [("Gi1", "10.255.0.2")], cdp=[("c", "10.255.0.3")]),
        "10.255.0.3": router("S3", "C", [("Gi1", "10.255.0.3")], cdp=[("d", "10.255.0.4")]),
        "10.255.0.4": router("S4", "D", [("Gi1", "10.255.0.4")])}
    fab = install(monkeypatch, chain)
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"], max_depth=1))
    assert fab.calls == ["10.255.0.1", "10.255.0.2"]
    cand = {f.key: f.data["note"] for f in facts(res, "candidate")}
    assert list(cand) == ["neighbor:10.255.0.3"] and "max_depth" in cand["neighbor:10.255.0.3"]
    fab.calls.clear()
    cisco.SOURCE.run(ctx_for(["10.255.0.1"], max_depth=0))
    assert fab.calls == ["10.255.0.1"]
    fab.calls.clear()
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"], max_devices=2))
    assert fab.calls == ["10.255.0.1", "10.255.0.2"]
    assert "max_devices" in {f.key: f.data["note"] for f in facts(res, "candidate")}["neighbor:10.255.0.3"]
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1", "10.255.0.4"], max_devices=1))  # a seed over the limit is reported
    assert by_subject(res)["cisco:10.255.0.4"].answered is False


def test_same_serial_on_two_addresses_is_one_device(monkeypatch):
    out = router("FDO0000000A", "CORE", [("Gi1", "10.255.0.1"), ("Lo0", "10.255.0.9")])
    fab = install(monkeypatch, {"10.255.0.1": out, "10.255.0.9": out})
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1", "10.255.0.9"]))
    devs = facts(res, "device")
    assert len(devs) == 1 and devs[0].data["mgmt"] == "10.255.0.1"
    assert sorted(fab.calls) == ["10.255.0.1", "10.255.0.9"]
    assert by_subject(res)["cisco:10.255.0.9"].answered is True and not by_subject(res)["cisco:10.255.0.9"].observed
    assert len({f.key for f in facts(res, "address")}) == 2


def test_serial_from_show_inventory_when_show_version_has_none(monkeypatch):
    fab = install(monkeypatch, {"10.255.0.1": router("FDO0000000A", "CORE", [("Gi1", "10.255.0.1")], with_serial=False)})
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"]))
    assert [f.key for f in facts(res, "device")] == ["cisco:FDO0000000A"] and "show inventory" in fab.commands


def test_out_of_scope_seed_is_not_contacted(monkeypatch):
    fab = install(monkeypatch, {"172.16.0.1": router("X1", "X", [])})
    res = cisco.SOURCE.run(ctx_for(["172.16.0.1"], host_keys="pin_on_first_use"))
    assert fab.calls == [] and fab.probes == [] and res[0].answered is False


def test_declared_devices_and_leads_are_visited_only_in_scope(monkeypatch):
    from norn.discovery.estate import Fact
    from norn.inventory import Device

    fab = install(monkeypatch, {
        "10.255.0.5": router("D1", "DECL", [("Gi1", "10.255.0.5")]),
        "10.255.0.6": router("L1", "LEAD", [("Gi1", "10.255.0.6")]),
        "203.0.113.5": router("O1", "OUT", [])})
    declared = {"decl": Device("decl", "cisco_iosxe", "10.255.0.5"), "far": Device("far", "cisco_iosxe", "203.0.113.5")}
    leads = [Fact("lead", "10.255.0.6", {"address": "10.255.0.6", "from": None, "origin": "trace", "at": 1.0}),
             Fact("lead", "203.0.113.9", {"address": "203.0.113.9", "from": None, "origin": "trace", "at": 1.0})]
    res = cisco.SOURCE.run(ctx_for([], devices=declared, leads=leads))
    assert sorted(fab.calls) == ["10.255.0.5", "10.255.0.6"]
    assert sorted(f.data["serial"] for f in facts(res, "device")) == ["D1", "L1"]


def test_commands_are_only_the_discovery_allowlist(monkeypatch):
    fab = install(monkeypatch, {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")])})
    cisco.SOURCE.run(ctx_for(["10.255.0.1"]))
    assert set(fab.commands) <= set(cisco.COMMANDS) and "show version" in fab.commands
    for cmd in fab.commands:
        check_cisco_discovery_command(cmd)  # raises if it is not on the discovery allowlist


def test_unsupported_command_is_not_a_failure_but_a_parser_error_is(monkeypatch):
    r = router("S1", "A", [("Gi1", "10.255.0.1")])
    r["show lldp neighbors detail"] = "% LLDP is not enabled\n"
    r["show vrrp brief"] = "% Invalid input detected at '^' marker.\n"
    install(monkeypatch, {"10.255.0.1": r})
    assert by_subject(cisco.SOURCE.run(ctx_for(["10.255.0.1"])))["cisco:10.255.0.1"].answered is True
    r["show cdp neighbors detail"] = "this is not cdp output\n"
    res = by_subject(cisco.SOURCE.run(ctx_for(["10.255.0.1"])))["cisco:10.255.0.1"]
    assert res.answered is False and "show cdp neighbors detail" in res.error


def test_fhrp_and_vrf_ride_on_the_address_facts(monkeypatch):
    r = router("S1", "A", [("GigabitEthernet2", "10.2.10.2")],
               standby="Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
                       "Gi2         10   110 P Active  local           unknown         10.2.10.254\n")
    r["show vrf"] = ("  Name      Default RD  Protocols  Interfaces\n  CORP      65001:1     ipv4       Gi2\n")
    install(monkeypatch, {"10.255.0.1": r})
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"]))
    addr = facts(res, "address")[0].data
    assert addr["vrf"] == "CORP"
    assert [dict(x) for x in addr["fhrp"]] == [{"group": 10, "protocol": "hsrp", "state": "active",
                                                 "virtual_ip": "10.2.10.254", "priority": 110}]
    assert list(facts(res, "device")[0].data["vrfs"]) == ["CORP"]


# ---- host keys ------------------------------------------------------------------------------------------------------

def test_pin_on_first_use(monkeypatch, tmp_path):
    fab = install(monkeypatch, {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")])})
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use"))
    path = tmp_path / "state" / "known_hosts"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.read_text().startswith("10.255.0.1 ssh-ed25519 ")
    hk = by_subject(res)["hostkey:10.255.0.1"]
    assert hk.answered and hk.covers == ("hostkey",)
    d = hk.observed[0].fact
    assert d.kind == "hostkey" and d.key == "10.255.0.1"
    assert d.data["fingerprint"] == hostkeys.get("10.255.0.1").fingerprint and d.data["changed"] is False
    assert d.data["key_type"] == "ssh-ed25519" and d.data["device"] == "cisco:S1" and d.data["address"] == "10.255.0.1"
    assert "hostkey.pin" in Path(os.environ["NORN_AUDIT_LOG"]).read_text()
    assert fab.calls == ["10.255.0.1"]
    # second run: nothing new is pinned, and the fact is reported exactly as it was (no new review)
    estate1 = resolve(None, res, parse_discovery({}), 1000.0, "r1")
    res2 = cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use", previous=estate1))
    assert Path(os.environ["NORN_AUDIT_LOG"]).read_text().count("hostkey.pin") == 1
    estate2 = resolve(estate1, res2, parse_discovery({}), 2000.0, "r2")
    assert estate2.drift[-1]["review"] == [] and estate1.drift[-1]["review"][0]["kind"] == "hostkey"


def test_first_use_goes_to_the_drift_review(monkeypatch):
    install(monkeypatch, {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")])})
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use"))
    est = resolve(None, res, parse_discovery({}), 1000.0, "r1")
    assert [(i["kind"], i["key"]) for i in est.drift[-1]["review"]] == [("hostkey", "10.255.0.1")]


def test_a_changed_key_refuses_the_login_and_sends_no_credential(monkeypatch, tmp_path):
    fab = install(monkeypatch, {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")])})
    res1 = cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use"))
    est1 = resolve(None, res1, parse_discovery({}), 1000.0, "r1")
    pinned = hostkeys.get("10.255.0.1")
    fab.calls.clear()
    other = hashlib.sha256(b"attacker").digest()
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + other
    new_key = base64.b64encode(blob).decode()
    monkeypatch.setattr(hostkeys, "probe_override", lambda a, p=22: ("ssh-ed25519", new_key, hostkeys.fingerprint(new_key)))
    res2 = cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use", previous=est1))
    assert fab.calls == []  # the connection factory was never called: no login, so no credential, was attempted
    sub = by_subject(res2)["cisco:10.255.0.1"]
    assert sub.answered is False and "not the pinned one" in sub.error and "forget" in sub.error
    hk = by_subject(res2)["hostkey:10.255.0.1"].observed[0].fact.data
    assert hk["changed"] is True and hk["fingerprint"] == hostkeys.fingerprint(new_key) != pinned.fingerprint
    assert hostkeys.get("10.255.0.1") == pinned  # the pin is untouched
    log = Path(os.environ["NORN_AUDIT_LOG"]).read_text()
    assert "hostkey.changed" in log and '"status": "refused"' in log
    est2 = resolve(est1, res2, parse_discovery({}), 2000.0, "r2")
    assert [(i["kind"], i["why"]) for i in est2.drift[-1]["review"]] == [("hostkey", "host key changed for 10.255.0.1")]
    # still refused on the next run, and forget is the only way back
    cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use", previous=est2))
    assert fab.calls == []
    assert hostkeys.forget("10.255.0.1")
    cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use", previous=est2))
    assert fab.calls == ["10.255.0.1"] and hostkeys.get("10.255.0.1").key == new_key


def test_pinned_store_behind_a_symlink_means_no_login(monkeypatch, tmp_path):
    fab = install(monkeypatch, {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")])})
    state = tmp_path / "state"
    state.mkdir()
    (tmp_path / "x").write_text("")
    (state / "known_hosts").symlink_to(tmp_path / "x")
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use"))
    assert fab.calls == [] and by_subject(res)["cisco:10.255.0.1"].answered is False
    assert (tmp_path / "x").read_text() == ""


def test_known_hosts_mode_never_probes_or_pins(monkeypatch, tmp_path):
    fab = install(monkeypatch, {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")])})
    monkeypatch.setattr(hostkeys, "probe_override", lambda *a: pytest.fail("probed in known_hosts mode"))
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"]))
    assert fab.calls == ["10.255.0.1"] and not (tmp_path / "state" / "known_hosts").exists()
    assert not [r for r in res if r.subject.startswith("hostkey:")] and not facts(res, "hostkey")


def test_pinned_file_reaches_netmiko_strict(monkeypatch, tmp_path):
    import netmiko

    seen = []

    class Boom(Exception):
        pass

    def fake_connect(**kw):
        seen.append(kw)
        raise netmiko.exceptions.NetmikoTimeoutException("nope")

    monkeypatch.setattr(netmiko, "ConnectHandler", fake_connect)
    monkeypatch.setenv("NORN_CISCO_USERNAME", "u")
    monkeypatch.setenv("NORN_CISCO_PASSWORD", "p")
    monkeypatch.setattr(hostkeys, "probe_override", Fabric({}).probe)
    cisco.SOURCE.run(ctx_for(["10.255.0.1"], host_keys="pin_on_first_use"))
    kw = seen[0]
    assert kw["ssh_strict"] is True and kw["alt_host_keys"] is True and kw["system_host_keys"] is True
    assert kw["alt_key_file"] == str(tmp_path / "state" / "known_hosts") and kw["host"] == "10.255.0.1"
    seen.clear()
    cisco.SOURCE.run(ctx_for(["10.255.0.1"]))
    assert seen[0]["ssh_strict"] is True and "alt_host_keys" not in seen[0]  # known_hosts mode: as for a trace


# ---- lockout protection ----------------------------------------------------------------------------------------------

def _auth_failing(monkeypatch, addresses):
    calls = []

    def factory(device):
        calls.append(device.host)
        CiscoClient._auth_failed[device.name] = time.monotonic()  # what CiscoClient._connect does on a bad password
        raise DeviceError(f"{device.name}: SSH failed: Authentication failed.")
    monkeypatch.setattr(CiscoClient, "connection_override", factory)
    return calls


def test_two_authentication_failures_stop_the_credential(monkeypatch, tmp_path):
    calls = _auth_failing(monkeypatch, None)
    seeds = ["10.255.0.1", "10.255.0.2", "10.255.0.3", "10.255.0.4"]
    res = cisco.SOURCE.run(ctx_for(seeds, sessions=1))
    assert calls == ["10.255.0.1", "10.255.0.2"]
    stopped = by_subject(res)["cisco:10.255.0.3"]
    assert stopped.answered is False and "not tried again" in stopped.error
    # persisted: a second run does not retry the two that failed (AUTH_COOLDOWN)
    calls.clear()
    CiscoClient._auth_failed.clear()
    res = cisco.SOURCE.run(ctx_for(seeds[:2], sessions=1))
    assert calls == [] and "not retrying" in by_subject(res)["cisco:10.255.0.1"].error
    saved = json.loads((tmp_path / "state" / "discover-auth.json").read_text())
    assert {"10.255.0.1", "10.255.0.2"} <= set(saved) and "NORN_CISCO_PASSWORD" not in json.dumps(saved)
    assert stat.S_IMODE((tmp_path / "state" / "discover-auth.json").stat().st_mode) == 0o600


def test_an_unreachable_device_is_not_an_auth_strike(monkeypatch):
    fab = install(monkeypatch, {})
    cisco.SOURCE.run(ctx_for(["10.255.0.1", "10.255.0.2", "10.255.0.3"], sessions=1))
    assert fab.calls == ["10.255.0.1", "10.255.0.2", "10.255.0.3"]


# ---- failure is not absence --------------------------------------------------------------------------------------------

def test_an_unanswered_subject_marks_nothing_missing(monkeypatch):
    routers = {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")], cdp=[("b", "10.255.0.2")]),
               "10.255.0.2": router("S2", "B", [("Gi1", "10.255.0.2")])}
    install(monkeypatch, routers)
    policy = parse_discovery({"missing_runs": 1})
    est1 = resolve(None, cisco.SOURCE.run(ctx_for(["10.255.0.1"])), policy, 1000.0, "r1")
    assert {e.fact.key for e in est1.of_kind("device")} == {"cisco:S1", "cisco:S2"}
    del routers["10.255.0.2"]  # B stops answering (unreachable)
    res = cisco.SOURCE.run(ctx_for(["10.255.0.1"]))
    assert by_subject(res)["cisco:10.255.0.2"].answered is False
    est2 = resolve(est1, res, policy, 2000.0, "r2")
    assert est2.drift[-1]["missing"] == [] and est2.drift[-1]["gone"] == []
    assert {(e.fact.key, e.state, e.missing_runs) for e in est2.of_kind("device")} == {
        ("cisco:S1", "active", 0), ("cisco:S2", "active", 0)}
    assert {e.state for e in est2.of_kind("address")} == {"active"}
    # when it does answer without a neighbour, the candidate really is gone
    routers["10.255.0.2"] = router("S2", "B", [("Gi1", "10.255.0.2")])
    est3 = resolve(est2, cisco.SOURCE.run(ctx_for(["10.255.0.1"])), policy, 3000.0, "r3")
    assert est3.drift[-1]["missing"] == []


def test_plan_lists_each_request_and_probes_nothing(monkeypatch):
    monkeypatch.setattr(hostkeys, "probe_override", lambda *a: pytest.fail("plan must not probe"))
    fab = install(monkeypatch, {})
    monkeypatch.setattr(hostkeys, "probe_override", lambda *a: pytest.fail("plan must not probe"))
    lines = cisco.SOURCE.plan(ctx_for(["10.255.0.1", "172.16.0.1"], host_keys="pin_on_first_use"))
    assert fab.calls == []
    assert any("key exchange only" in ln and "10.255.0.1" in ln for ln in lines)
    for cmd in cisco.COMMANDS:
        assert any(f"`{cmd}`" in ln and "10.255.0.1" in ln for ln in lines)
    assert any("172.16.0.1" in ln and "not contacted" in ln for ln in lines)
    assert not any("172.16.0.1" in ln and "ssh `" in ln for ln in lines)


def test_expired_deadline_leaves_subjects_unanswered(monkeypatch):
    fab = install(monkeypatch, {"10.255.0.1": router("S1", "A", [("Gi1", "10.255.0.1")])})
    ctx = ctx_for(["10.255.0.1"])
    ctx.deadline = Deadline(0)
    time.sleep(0.01)
    res = cisco.SOURCE.run(ctx)
    assert fab.calls == [] and res[0].answered is False


# ---- the demo lab, end to end ------------------------------------------------------------------------------------------

def test_lab_seed_inventory_discovers_core_and_dist(monkeypatch, tmp_path):
    lab.install()
    from norn.demo import sim_cisco

    # lab.install() is once per process and other tests reset the seams: set them again, so nothing real is contacted
    monkeypatch.setattr(CiscoClient, "connection_override", sim_cisco.connect)
    monkeypatch.setattr(hostkeys, "probe_override", sim_cisco.probe_host_key)
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "state" / "estate.json"))
    monkeypatch.setattr(cisco, "SLEEP", lambda s: None)
    path = tmp_path / "seed.yaml"
    path.write_text(lab.SEED_INVENTORY)
    inv = load_inventory(path, declared_only=True)
    assert "dist-rtr2" not in lab.INVENTORY and "dist-rtr2" not in lab.SEED_INVENTORY
    summary = run_discovery(inv, only=["cisco"])
    assert summary.unanswered == {} and summary.exit_code == 0
    eff = load_inventory(path)
    assert {"core-rtr1", "dist-rtr2"} <= set(eff.devices)
    assert eff.devices["core-rtr1"].host == "10.255.0.1" and eff.devices["dist-rtr2"].host == "10.255.0.2"
    assert "lab-switch" not in eff.devices and not any(d.host == "192.168.77.5" for d in eff.devices.values())
    est = load_estate()
    cands = [e.fact for e in est.of_kind("candidate")]
    assert [(c.key, c.data["seen_by"]) for c in cands] == [("neighbor:192.168.77.5", "cisco:FDO2231A0BC")]
    assert "lab-switch" in cands[0].data["note"]
    assert sorted(e.fact.key for e in est.of_kind("hostkey")) == ["10.255.0.1", "10.255.0.2"]
    assert stat.S_IMODE(estate_path().parent.joinpath("known_hosts").stat().st_mode) == 0o600
    assert eff.discovered["10.2.10.2"]["device"] == "dist-rtr2"
    hsrp = [e.fact.data for e in est.of_kind("address") if e.fact.data["interface"] == "GigabitEthernet2"
            and e.fact.data["device"] == "cisco:FDO2231A0CD"][0]["fhrp"]
    assert hsrp[0]["virtual_ip"] == "10.2.10.254" and hsrp[0]["state"] == "active"
    # the lab's switch was never logged in to or probed: only two audited sessions (plus their login prep)
    log = Path(os.environ["NORN_AUDIT_LOG"]).read_text()
    assert "192.168.77.5" not in log.replace('"note"', "")


def test_lab_dry_run_sends_nothing(monkeypatch, tmp_path):
    lab.install()
    from norn.demo import sim_cisco

    # lab.install() is once per process and other tests reset the seams: set them again, so nothing real is contacted
    monkeypatch.setattr(CiscoClient, "connection_override", sim_cisco.connect)
    monkeypatch.setattr(hostkeys, "probe_override", sim_cisco.probe_host_key)
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "state" / "estate.json"))
    path = tmp_path / "seed.yaml"
    path.write_text(lab.SEED_INVENTORY)
    summary = run_discovery(load_inventory(path, declared_only=True), only=["cisco"], dry_run=True)
    assert any("show cdp neighbors detail" in p["Request"] for p in summary.plan)
    assert not (tmp_path / "state").exists()
    _ = SubjectResult
