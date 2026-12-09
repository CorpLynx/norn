"""The effective inventory: declared plus learned (docs/autodiscovery-spec.md sections 4, 9, 16.5)."""

import textwrap

import pytest

from norn.discovery.effective import common_name, effective_inventory, export_document
from norn.discovery.estate import Fact, Observed, SubjectResult, resolve
from norn.discovery.estate_store import save_estate
from norn.discovery.policy import DiscoveryPolicy
from norn.engine import Tracer
from norn.errors import NornError
from norn.inventory import load_inventory
from norn.models import Flow

ACCT = "111122223333"

SEED = """
defaults:
  cisco_iosxe: {username_env: NORN_CISCO_USERNAME, password_env: NORN_CISCO_PASSWORD}
  panos: {api_key_env: NORN_PANOS_API_KEY}
panorama: {host: panorama.example.com, api_key_env: NORN_PANORAMA_API_KEY}
discovery:
  scope: {login_prefixes: [10.255.0.0/16]}
  aws: {regions: [us-east-1]}
"""


@pytest.fixture(autouse=True)
def _paths(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "estate.json"))
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))


def write(tmp_path, text=SEED, extra=""):
    p = tmp_path / "inventory.yaml"
    p.write_text(textwrap.dedent(text) + textwrap.dedent(extra))
    return p


def declared(tmp_path, extra=""):
    return load_inventory(write(tmp_path, extra=extra), declared_only=True)


def dev(serial, hostname, platform="panos", mgmt="10.255.1.1", peer=None, via="panorama", **more):
    data = {"platform": platform, "hostname": hostname, "serial": serial, "mgmt": mgmt, "via": via, "ha_peer": peer,
            "ha_state": None, "routing_engine": None, "virtual_routers": [], "vrfs": [], "model": "x", "version": "1"}
    data.update(more)
    return Fact("device", f"{'panos' if platform == 'panos' else 'cisco'}:{serial}", data)


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    """The estates here are built at t=1000; read them as of t=1060, not as of today (estate.state_now)."""
    from types import SimpleNamespace

    from norn.discovery import effective
    monkeypatch.setattr(effective, "time", SimpleNamespace(time=lambda: 1060.0))


def estate_of(*facts, now=1000.0):
    kinds = tuple({f.kind for f in facts})
    res = SubjectResult("s", True, tuple(Observed(f, "d") for f in facts), kinds)
    return resolve(None, [res], DiscoveryPolicy(), now, "run1")


# ---- no estate / no discovery section --------------------------------------------------------------------------------
def test_no_estate_is_declared(tmp_path):
    inv = declared(tmp_path)
    assert effective_inventory(inv, None) is inv
    assert load_inventory(write(tmp_path)) == inv  # no estate saved: the same inventory


def test_empty_estate_changes_nothing(tmp_path):
    inv = declared(tmp_path, "devices: [{name: r1, platform: cisco_iosxe, host: 10.255.0.1}]\n")
    eff = effective_inventory(inv, estate_of())
    assert eff.devices == inv.devices and eff.networks == inv.networks and eff.discovered == inv.discovered
    assert eff.learned == {} and eff.unresolved_networks == {} and eff.disagreements == []


def test_inventory_without_discovery_loads_as_before(tmp_path):
    p = tmp_path / "plain.yaml"
    p.write_text("devices: [{name: r1, platform: cisco_iosxe, host: 10.0.0.1}]\n")
    save_estate(estate_of(dev("0001", "fw-a")))
    inv = load_inventory(p)
    assert inv.discovery is None and inv.topology is None and list(inv.devices) == ["r1"]
    assert (inv.unresolved_networks, inv.learned, inv.disagreements) == ({}, {}, [])


def test_loader_returns_effective_unless_declared_only(tmp_path):
    p = write(tmp_path)
    save_estate(estate_of(dev("0001", "fw-a")))
    assert list(load_inventory(p).devices) == ["fw-a"]
    assert load_inventory(p, declared_only=True).devices == {}
    assert load_inventory(p).discovery is not None


def test_discovery_inventory_may_have_no_devices_and_links_to_learned_devices(tmp_path):
    inv = declared(tmp_path, """
        links:
          - {name: exit, a: {device: fw-later, interface: e1/4}, b: {external: "Internet"}}
    """)
    assert inv.devices == {} and inv.links[0].a.device == "fw-later"
    assert inv.topology is not None  # discovery implies the link policy


def test_topology_section_still_works_and_cannot_be_given_twice(tmp_path):
    inv = declared(tmp_path, "topology: {ttl_fresh: 120, ttl_max: 240}\n")
    assert inv.topology.ttl_fresh == 120
    from norn.errors import InventoryError
    p = tmp_path / "both.yaml"
    p.write_text(SEED.replace("aws: {regions: [us-east-1]}", "links: {ttl_fresh: 60}") + "topology: {ttl_fresh: 120}\n")
    with pytest.raises(InventoryError, match="once"):
        load_inventory(p)
    p.write_text(SEED.replace("aws: {regions: [us-east-1]}", "links: {ttl_fresh: 60}"))
    assert load_inventory(p).topology.ttl_fresh == 60


# ---- naming ----------------------------------------------------------------------------------------------------------
def names(tmp_path, *facts, extra=""):
    return list(effective_inventory(declared(tmp_path, extra), estate_of(*facts)).devices)


def test_hostname_is_lower_cased(tmp_path):
    assert names(tmp_path, dev("0001", "FW-DC1")) == ["fw-dc1"]


def test_unsafe_hostname_falls_back_to_platform_serial(tmp_path):
    assert names(tmp_path, dev("0001", "fw dc1!")) == ["panos-0001"]
    assert names(tmp_path, dev("FDO2231A0BC", "-bad", platform="cisco_iosxe")) == ["cisco-FDO2231A0BC"]
    assert names(tmp_path, dev("0001", "")) == ["panos-0001"]


def test_duplicate_hostname_falls_back_for_the_later_key(tmp_path):
    assert names(tmp_path, dev("0002", "edge"), dev("0001", "edge")) == ["edge", "panos-0002"]


def test_declared_name_wins_and_learned_collision_falls_back(tmp_path):
    extra = "devices: [{name: fw-a, platform: cisco_iosxe, host: 10.255.0.9}]\n"
    assert names(tmp_path, dev("0001", "fw-a"), extra=extra) == ["fw-a", "panos-0001"]


def test_ha_pair_is_one_device_named_by_common_prefix(tmp_path):
    inv = effective_inventory(declared(tmp_path), estate_of(dev("0002", "fw-dc1-b", peer="0001"),
                                                            dev("0001", "FW-DC1-A", peer="0002")))
    assert list(inv.devices) == ["fw-dc1"]
    assert inv.devices["fw-dc1"].serial == "0001"  # the lower serial stands for the pair
    assert inv.learned["fw-dc1"]["state"] == "active"


def test_ha_pair_with_one_fact_uses_its_hostname(tmp_path):
    assert names(tmp_path, dev("0001", "fw-dc1-a", peer="0002")) == ["fw-dc1-a"]


def test_ha_pair_short_prefix_uses_lower_serials_hostname(tmp_path):
    assert names(tmp_path, dev("0002", "b1", peer="0001"), dev("0001", "a1", peer="0002")) == ["a1"]
    assert names(tmp_path, dev("0002", "fw-b", peer="0001"), dev("0001", "fw-a", peer="0002")) == ["fw-a"]


def test_common_name_rule():
    assert common_name(["fw-dc1-a", "fw-dc1-b"]) == "fw-dc1"
    assert common_name(["fw_dc1.a", "fw_dc1.b"]) == "fw_dc1"
    assert common_name(["ab-1", "ab-2"]) is None
    assert common_name(["only"]) is None


def test_names_and_order_are_stable_between_runs(tmp_path):
    facts = [dev("0003", "c"), dev("0001", "a"), dev("0002", "b")]
    first = names(tmp_path, *facts)
    assert first == names(tmp_path, *reversed(facts)) == ["a", "b", "c"]


def test_learned_devices_are_usable_by_the_drivers(tmp_path):
    inv = effective_inventory(declared(tmp_path), estate_of(
        dev("0001", "fw-a"), dev("FDO1", "r1", platform="cisco_iosxe", mgmt="10.255.0.1", via="ssh")))
    fw, r1 = inv.devices["fw-a"], inv.devices["r1"]
    assert (fw.platform, fw.via, fw.serial, fw.api_key_env) == ("panos", "panorama", "0001", "NORN_PANOS_API_KEY")
    assert (r1.host, r1.via, r1.username_env, r1.password_env, r1.ssh_strict) == (
        "10.255.0.1", "direct", "NORN_CISCO_USERNAME", "NORN_CISCO_PASSWORD", True)
    assert inv.device_by_serial("0001") is fw


def test_device_without_a_reachable_address_is_left_out(tmp_path):
    assert names(tmp_path, dev("0001", "fw-a", mgmt=None, via="direct")) == []
    assert names(tmp_path, dev("FDO1", "r1", platform="cisco_iosxe", mgmt=None)) == []


def test_missing_gone_and_expired_are_not_used(tmp_path):
    inv = declared(tmp_path)
    e1 = estate_of(dev("0001", "fw-a"))
    gone = resolve(e1, [SubjectResult("s", True, (), ("device",))], inv.discovery, 2000.0, "r2")
    assert effective_inventory(inv, gone).devices == {}


def test_stale_learned_device_is_still_used_and_marked(tmp_path):
    inv = declared(tmp_path)
    e1 = estate_of(dev("0001", "fw-a"))
    stale = resolve(e1, [SubjectResult("s", False, error="x")], inv.discovery, 1000.0 + 13 * 3600, "r2")
    eff = effective_inventory(inv, stale)
    assert "fw-a" in eff.devices and eff.learned["fw-a"]["state"] == "stale"
    assert eff.learned["fw-a"]["sources"] == ["s"] and eff.learned["fw-a"]["last_confirmed"] == 1000.0


# ---- declared wins field by field ------------------------------------------------------------------------------------
DECLARED_FW = """
devices:
  - name: fw-decl
    platform: panos
    serial: "0001"
    aws: {account: network, region: us-east-1}
aws:
  accounts: [{name: network, account_id: "111122223333", regions: [us-east-1]}]
"""


def appliance(**over):
    data = {"device": "panos:0001", "account_id": ACCT, "region": "us-west-2", "instance_id": "i-0abc",
            "gwlb_endpoints": ["vpce-1"], "gwlb_zone": "us-west-2a"}
    data.update(over)
    return Fact("appliance", "panos:0001", data)


def test_declared_wins_and_disagreement_is_recorded(tmp_path):
    inv = declared(tmp_path, DECLARED_FW)
    eff = effective_inventory(inv, estate_of(dev("0001", "other-name", routing_engine="advanced"), appliance()))
    d = eff.devices["fw-decl"]
    assert list(eff.devices) == ["fw-decl"] and "other-name" not in eff.devices
    assert d.aws.region == "us-east-1"                      # declared kept
    assert (d.aws.instance_id, d.aws.gwlb_endpoints, d.aws.gwlb_zone) == ("i-0abc", ["vpce-1"], "us-west-2a")  # unset: filled
    assert d.routing_engine == "legacy"
    whys = sorted(x["why"] for x in eff.disagreements)
    assert any("aws.region us-east-1, learned us-west-2" in w for w in whys)
    assert any("routing_engine legacy, learned advanced" in w for w in whys)
    assert all({"kind", "key", "why"} <= set(x) for x in eff.disagreements)
    assert "fw-decl" not in eff.learned                       # nothing was learned about it as a new device
    assert inv.devices["fw-decl"].aws.instance_id is None     # the declared inventory is not modified


def test_declared_account_name_and_id_compare_equal(tmp_path):
    inv = declared(tmp_path, DECLARED_FW)
    eff = effective_inventory(inv, estate_of(dev("0001", "x"), appliance(region="us-east-1")))
    assert eff.disagreements == []


def test_declared_address_owner_wins_over_learned(tmp_path):
    inv = declared(tmp_path, "devices: [{name: r1, platform: cisco_iosxe, host: 10.255.0.1, addresses: [10.1.1.1]}]\n")
    eff = effective_inventory(inv, estate_of(dev("FDO1", "r2", platform="cisco_iosxe"), address("10.1.1.1", "cisco:FDO1")))
    assert eff.device_by_address("10.1.1.1")[0].name == "r1"
    assert "declared on r1, learned on r2" in eff.disagreements[0]["why"]


# ---- addresses ---------------------------------------------------------------------------------------------------------
def address(ip, device, interface="Gi1"):
    return Fact("address", f"{ip}@{device}", {"ip": ip, "device": device, "interface": interface, "vrf": None,
                                              "prefix_len": 24})


def test_learned_addresses_resolve_and_ambiguous_ones_do_not(tmp_path):
    eff = effective_inventory(declared(tmp_path), estate_of(
        dev("0001", "fw-a"), dev("0002", "fw-b"),
        address("10.1.1.1", "panos:0001", "e1/1"), address("10.9.9.9", "panos:0001"), address("10.9.9.9", "panos:0002"),
        address("not-an-ip", "panos:0001"), address("10.7.7.7", "panos:gone")))
    assert eff.discovered == {"10.1.1.1": {"device": "fw-a", "interface": "e1/1"}}
    assert eff.ambiguous == {"10.9.9.9": [{"device": "fw-a", "interface": "Gi1"}, {"device": "fw-b", "interface": "Gi1"}]}
    assert eff.device_by_address("10.1.1.1")[0].name == "fw-a" and eff.device_by_address("10.9.9.9") is None
    assert eff.ambiguous_owners("10.9.9.9") == ["fw-a", "fw-b"]


def test_ha_pair_members_claiming_one_address_are_one_device(tmp_path):
    eff = effective_inventory(declared(tmp_path), estate_of(
        dev("0001", "fw-a", peer="0002"), dev("0002", "fw-b", peer="0001"),
        address("10.1.1.1", "panos:0001"), address("10.1.1.1", "panos:0002")))
    assert list(eff.devices) == ["fw-a"] and eff.discovered["10.1.1.1"]["device"] == "fw-a"
    assert eff.ambiguous == {}


# ---- networks ----------------------------------------------------------------------------------------------------------
def network(prefix, gateway, connected=("panos:0001",), vrf=None, transit=False):
    return Fact("network", f"{prefix}|{vrf or ''}", {"prefix": prefix, "vrf": vrf, "connected_on": list(connected),
                                                      "gateway": gateway, "transit": transit,
                                                      "via": "connected" if gateway else "fhrp"})


def flow(src):
    return Flow(src=src, dst="10.20.1.1", protocol="tcp", dst_port=443)


def test_network_with_a_gateway_becomes_a_network_and_places_the_source(tmp_path):
    eff = effective_inventory(declared(tmp_path), estate_of(dev("0001", "fw-a"), network("10.1.10.0/24", "panos:0001", vrf="v1")))
    assert [(n.prefix, n.gateway, n.vrf) for n in eff.networks] == [("10.1.10.0/24", "fw-a", "v1")]
    pos, hop = Tracer(eff).locate_source(flow("10.1.10.5"), None)
    assert pos.device == "fw-a" and pos.vrf == "v1"


def test_ambiguous_network_is_unresolved_and_locate_source_names_the_candidates(tmp_path):
    eff = effective_inventory(declared(tmp_path), estate_of(
        dev("0001", "fw-a"), dev("0002", "fw-b"),
        network("10.1.20.0/24", None, connected=("panos:0002", "panos:0001"))))
    assert eff.unresolved_networks == {"10.1.20.0/24": ["fw-a", "fw-b"]} and eff.networks == []
    with pytest.raises(NornError) as err:
        Tracer(eff).locate_source(flow("10.1.20.5"), None)
    assert "10.1.20.0/24" in str(err.value) and "fw-a" in str(err.value) and "fw-b" in str(err.value)
    assert "--start-at" in str(err.value)
    pos, _ = Tracer(eff).locate_source(flow("10.1.20.5"), "fw-b")  # --start-at skips the check
    assert pos.device == "fw-b"
    with pytest.raises(NornError, match="can't tell where"):  # an address outside it is not affected
        Tracer(eff).locate_source(flow("10.2.2.2"), None)


def test_more_specific_resolved_network_beats_an_unresolved_one(tmp_path):
    eff = effective_inventory(declared(tmp_path), estate_of(
        dev("0001", "fw-a"), dev("0002", "fw-b"),
        network("10.1.0.0/16", None, connected=("panos:0001", "panos:0002")),
        network("10.1.5.0/24", "panos:0002")))
    pos, _ = Tracer(eff).locate_source(flow("10.1.5.9"), None)
    assert pos.device == "fw-b"
    with pytest.raises(NornError, match="10.1.0.0/16"):
        Tracer(eff).locate_source(flow("10.1.6.9"), None)


def test_declared_network_wins_and_learned_inside_it_is_dropped(tmp_path):
    inv = declared(tmp_path, "devices: [{name: r1, platform: cisco_iosxe, host: 10.255.0.1}]\n"
                             "networks: [{prefix: 10.1.0.0/16, gateway: r1}]\n")
    eff = effective_inventory(inv, estate_of(
        dev("0001", "fw-a"), network("10.1.10.0/24", "panos:0001"), network("10.1.0.0/16", "panos:0001"),
        network("10.1.30.0/24", None, connected=("panos:0001",)), network("10.5.0.0/24", "panos:0001")))
    assert [(n.prefix, n.gateway) for n in eff.networks] == [("10.1.0.0/16", "r1"), ("10.5.0.0/24", "fw-a")]
    assert eff.unresolved_networks == {}
    assert "declared gateway r1, learned fw-a" in eff.disagreements[0]["why"]


# ---- accounts, appliances, Prisma --------------------------------------------------------------------------------------
def account(acct_id, name="net", access="ok", regions=("us-east-1",), role="arn:aws:iam::111122223333:role/NornReadOnly"):
    return Fact("account", acct_id, {"account_id": acct_id, "name": name, "role_arn": role, "regions": list(regions),
                                     "access": access, "source": "organizations"})


def test_learned_accounts_and_appliances_merge(tmp_path):
    seed = SEED.replace("aws: {regions: [us-east-1]}", "aws: {regions: [us-east-1], external_id_env: NORN_EXT}")
    p = tmp_path / "i.yaml"
    p.write_text(seed)
    inv = load_inventory(p, declared_only=True)
    eff = effective_inventory(inv, estate_of(
        dev("0001", "fw-aws"), account(ACCT), account("444455556666", name="bad name!", role=None),
        account("777788889999", name="noaccess", access="no_access"), account("555566667777", regions=()),
        appliance(account_id=ACCT, region="us-east-1")))
    assert [(a.name, a.account_id, a.regions, a.role_arn, a.external_id_env) for a in eff.aws_accounts] == [
        ("net", ACCT, ["us-east-1"], "arn:aws:iam::111122223333:role/NornReadOnly", "NORN_EXT"),
        ("444455556666", "444455556666", ["us-east-1"], None, None),   # unsafe name: the id; no role: none, no external id
        ("555566667777", "555566667777", ["us-east-1"], "arn:aws:iam::111122223333:role/NornReadOnly", "NORN_EXT"),
    ]  # no regions given: the policy's; no_access left out
    assert eff.devices["fw-aws"].aws.account == "net" and eff.devices["fw-aws"].aws.instance_id == "i-0abc"
    assert eff.account("net") is eff.aws_accounts[0]


def test_declared_account_is_kept_over_learned(tmp_path):
    inv = declared(tmp_path, DECLARED_FW)
    eff = effective_inventory(inv, estate_of(account(ACCT, name="learned-name", role="arn:aws:iam::111122223333:role/X")))
    assert [a.name for a in eff.aws_accounts] == ["network"] and eff.aws_accounts[0].role_arn is None


def prisma(kind, name, prefixes):
    return Fact("prisma", f"{kind}:{name}", {"kind": kind, "name": name, "prefixes": prefixes})


def test_prisma_facts_merge_into_declared_config(tmp_path):
    inv = declared(tmp_path, "prisma_access:\n  mobile_users: {folder: Mobile Users, ip_pools: [100.64.0.0/16]}\n"
                             "  remote_networks: {networks: [{name: branch-1, prefixes: [10.50.1.0/24]}]}\n")
    eff = effective_inventory(inv, estate_of(
        prisma("remote_network", "branch-12", ["10.50.12.0/24"]), prisma("remote_network", "branch-1", ["10.99.0.0/24"]),
        prisma("service_connection", "SC-1", ["10.0.0.0/8", "bogus"])))
    p = eff.prisma
    assert p.mobile_user_pools == ["100.64.0.0/16"]
    assert [(r.name, r.prefixes) for r in p.remote_networks] == [("branch-1", ["10.50.1.0/24"]), ("branch-12", ["10.50.12.0/24"])]
    assert [(s.name, s.routes) for s in p.service_connections] == [("SC-1", ["10.0.0.0/8"])]
    assert eff.prisma_location("10.50.12.4") == ("remote_network", "branch-12")
    assert any("branch-1" in x["why"] for x in eff.disagreements)
    assert inv.prisma.remote_networks[0].name == "branch-1" and len(inv.prisma.remote_networks) == 1


def test_prisma_config_is_created_when_none_declared(tmp_path):
    eff = effective_inventory(declared(tmp_path), estate_of(prisma("service_connection", "SC-1", ["10.0.0.0/8"])))
    assert eff.prisma is not None and eff.prisma.mobile_user_pools == [] and eff.prisma.service_connections[0].name == "SC-1"
    assert effective_inventory(declared(tmp_path), estate_of(dev("0001", "x"))).prisma is None


# ---- export ------------------------------------------------------------------------------------------------------------
def test_export_document(tmp_path):
    eff = effective_inventory(declared(tmp_path), estate_of(
        dev("0001", "fw-a", routing_engine="advanced"), network("10.1.10.0/24", "panos:0001"), account(ACCT),
        prisma("remote_network", "b", ["10.50.1.0/24"])))
    doc = export_document(eff)
    assert doc["devices"][0] == {"name": "fw-a", "platform": "panos", "host": "10.255.1.1", "serial": "0001",
                                 "routing_engine": "advanced"}
    assert doc["networks"] == [{"prefix": "10.1.10.0/24", "gateway": "fw-a"}]
    assert doc["aws"]["accounts"][0]["account_id"] == ACCT
    assert doc["prisma_access"]["remote_networks"]["networks"] == [{"name": "b", "prefixes": ["10.50.1.0/24"]}]
    assert export_document(declared(tmp_path)) == {}


# ---- a declared device without a serial, matched by the address discovery logged in at ----------------------------
def test_declared_router_without_serial_is_matched_by_its_host(tmp_path):
    extra = "devices: [{name: core, platform: cisco_iosxe, host: 10.255.0.1}]\n"
    router = dev("FDO1", "CORE-RTR1", platform="cisco_iosxe", mgmt="10.255.0.1", via="direct")
    addr = Fact("address", "10.1.10.1@cisco:FDO1", {"ip": "10.1.10.1", "device": "cisco:FDO1", "interface": "Gi2",
                                                    "vrf": None, "prefix_len": 24})
    eff = effective_inventory(declared(tmp_path, extra), estate_of(router, addr))
    assert list(eff.devices) == ["core"]                       # not a second, learned copy of the same router
    assert eff.device_by_address("10.1.10.1")[0].name == "core"
    assert "core" not in eff.learned and eff.disagreements == []


def test_host_match_needs_one_declared_and_one_learned_device(tmp_path):
    two = ("devices: [{name: a, platform: cisco_iosxe, host: 10.255.0.1},"
           " {name: b, platform: cisco_iosxe, host: 10.255.0.1}]\n")
    router = dev("FDO1", "core-rtr1", platform="cisco_iosxe", mgmt="10.255.0.1", via="direct")
    eff = effective_inventory(declared(tmp_path, two), estate_of(router))
    assert sorted(eff.devices) == ["a", "b", "core-rtr1"]      # never guessed: a learned device of its own
    assert any("2 declared and 1 learned devices at 10.255.0.1" in d["why"] for d in eff.disagreements)
    one = "devices: [{name: a, platform: cisco_iosxe, host: 10.255.0.1}]\n"
    twins = (router, dev("FDO2", "core-rtr2", platform="cisco_iosxe", mgmt="10.255.0.1", via="direct"))
    eff = effective_inventory(declared(tmp_path, one), estate_of(*twins))
    assert sorted(eff.devices) == ["a", "core-rtr1", "core-rtr2"]


def test_host_match_ignores_declared_devices_with_a_serial_or_another_platform(tmp_path):
    extra = ("devices: [{name: a, platform: cisco_iosxe, host: 10.255.0.1, serial: OTHER},"
             " {name: b, platform: panos, host: 10.255.0.2}]\n")
    eff = effective_inventory(declared(tmp_path, extra), estate_of(
        dev("FDO1", "r1", platform="cisco_iosxe", mgmt="10.255.0.1", via="direct"),
        dev("FDO2", "r2", platform="cisco_iosxe", mgmt="10.255.0.2", via="direct")))
    assert sorted(eff.devices) == ["a", "b", "r1", "r2"]
