"""Traces check a Cisco device against the SSH host keys auto-discovery pinned (D29, decision B), read-only: the file
is added to what Netmiko trusts, host-key checking stays strict, and a trace never pins anything."""

import os

from norn.discovery.effective import effective_inventory
from norn.discovery.estate import Fact, Observed, SubjectResult, resolve
from norn.discovery.hostkeys import pinned_path
from norn.discovery.policy import DiscoveryPolicy
from norn.drivers.cisco_iosxe import CiscoClient
from norn.inventory import Device, load_inventory


def _estate():
    rtr = Fact("device", "cisco:FDO1", {"platform": "cisco_iosxe", "hostname": "RTR9", "serial": "FDO1",
                                        "mgmt": "10.255.0.9", "via": "ssh", "ha_peer": None, "ha_state": None,
                                        "routing_engine": None, "virtual_routers": [], "vrfs": [], "model": "C8300",
                                        "version": "17.12"})
    return resolve(None, [SubjectResult("cisco:10.255.0.9", True, (Observed(rtr, "d"),), ("device",))],
                   DiscoveryPolicy(), 1000.0, "r")


def _inv(tmp_path, host_keys):
    p = tmp_path / "inv.yaml"
    p.write_text("discovery:\n  scope: {login_prefixes: [10.255.0.0/16]}\n"
                 f"  cisco: {{seeds: [10.255.0.9], host_keys: {host_keys}}}\n"
                 "devices:\n  - {name: core, platform: cisco_iosxe, host: 10.255.0.1}\n")
    return load_inventory(p, declared_only=True)


def test_pin_mode_gives_every_cisco_device_the_pinned_file(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "estate.json"))
    eff = effective_inventory(_inv(tmp_path, "pin_on_first_use"), _estate(), now=1000.0)
    assert {n: d.pinned_keys for n, d in eff.devices.items()} == {"core": str(pinned_path()),
                                                                  "rtr9": str(pinned_path())}
    assert all(d.ssh_strict for d in eff.devices.values())


def test_known_hosts_mode_leaves_it_unset(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "estate.json"))
    eff = effective_inventory(_inv(tmp_path, "known_hosts"), _estate(), now=1000.0)
    assert all(d.pinned_keys is None for d in eff.devices.values())


def test_trace_client_adds_the_pinned_file_only_when_it_is_a_real_file(tmp_path):
    keys = tmp_path / "known_hosts"
    dev = Device(name="r", platform="cisco_iosxe", host="10.255.0.9", pinned_keys=str(keys))
    assert CiscoClient(dev)._host_key_params() == {}  # no file yet
    keys.write_text("10.255.0.9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
    got = CiscoClient(dev)._host_key_params()
    assert got == {"alt_host_keys": True, "alt_key_file": str(keys)}
    assert "ssh_strict" not in got  # strictness is never changed here
    link = tmp_path / "link"
    os.symlink(keys, link)
    assert CiscoClient(Device(name="r", platform="cisco_iosxe", host="h", pinned_keys=str(link)))._host_key_params() == {}
    assert CiscoClient(Device(name="r", platform="cisco_iosxe", host="h"))._host_key_params() == {}
