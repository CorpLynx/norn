"""sources/run_inventory.py: the inventory as a run knows it so far."""

from norn.discovery.estate import Fact, Observed, SubjectResult, resolve
from norn.discovery.policy import parse_discovery
from norn.discovery.sources import RunContext
from norn.discovery.sources.run_inventory import run_inventory
from norn.errors import Deadline
from norn.inventory import load_inventory


def _rtr(serial, host, mgmt):
    return Fact("device", f"cisco:{serial}", {"platform": "cisco_iosxe", "hostname": host, "serial": serial,
                                              "mgmt": mgmt, "via": "ssh", "ha_peer": None, "ha_state": None,
                                              "routing_engine": None, "virtual_routers": [], "vrfs": [],
                                              "model": "C8300", "version": "17.12"})


def _ctx(tmp_path, previous=None):
    p = tmp_path / "inv.yaml"
    p.write_text("discovery:\n  scope: {login_prefixes: [10.255.0.0/16]}\n"
                 "devices:\n  - {name: core, platform: cisco_iosxe, host: 10.255.0.1}\n")
    inv = load_inventory(p, declared_only=True)
    return RunContext(inv=inv, policy=inv.discovery, previous=previous, run_id="r", now=1000.0, deadline=Deadline(60))


def test_declared_plus_found_plus_previous(tmp_path):
    prev = resolve(None, [SubjectResult("cisco:10.255.0.3", True, (Observed(_rtr("FDO3", "OLD3", "10.255.0.3"), "d"),),
                                        ("device",))], parse_discovery({}), 990.0, "r0")
    ctx = _ctx(tmp_path, prev)
    assert sorted(run_inventory(ctx).devices) == ["core", "old3"]
    ctx.found["device"] = [_rtr("FDO2", "RTR2", "10.255.0.2")]
    inv = run_inventory(ctx)
    assert sorted(inv.devices) == ["core", "old3", "rtr2"] and inv.devices["rtr2"].host == "10.255.0.2"
    assert run_inventory(ctx) is inv  # cached until another fact arrives
    assert ctx.inv.devices.keys() == {"core"}  # the declared inventory is not changed
