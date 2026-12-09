"""Norn Central job kinds: argv templates, validation, parity with Norn's commands."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import click
import pytest

from norn.cli import cli
from norn_central import kinds
from norn_central.kinds import REGISTRY, ParamError, validate

FLOW = {"source": "10.0.0.1", "destination": "10.1.0.9", "port": 443, "protocol": "TCP", "source_port": 1234,
        "application": "ssl", "user": "alice"}
TYPICAL = {
    "aws.find-ip": {"ip": "10.0.0.5"},
    "aws.describe-route": {"account": "prod", "region": "us-east-1", "subnet_id": "subnet-0abc", "destination": "10.2.0.1"},
    "aws.search-tgw-routes": {"account": "prod", "region": "us-east-1", "route_table_id": "tgw-rtb-1",
                              "destination": "10.2.0.1"},
    "aws.map": {},
    "cisco.show-route": {"device": "r1", "destination": "10.0.0.9", "vrf": "MGMT"},
    "cisco.check-acl": {"device": "r1", "acl": "OUTSIDE_IN", **FLOW},
    "panos.lookup-route": {"device": "fw1", "destination": "10.0.0.9", "virtual_router": "default"},
    "panos.test-security-policy": {"device": "fw1", "from_zone": "trust", "to_zone": "untrust", **FLOW},
    "panos.test-nat-policy": {"device": "fw1", "from_zone": "trust", "to_zone": "untrust", **FLOW},
    "prisma.list-security-rules": {"folder": "Shared"},
    "prisma.test-security-policy": {"folder": "Shared", "from_zone": "trust", "to_zone": "trust", **FLOW},
    "panorama.list-devices": {"connected_only": True},
    "panorama.show-device": {"device": "fw1"},
    "inventory.list": {},
    "inventory.resolve": {"ip": "10.0.0.1", "aws": True},
    "inventory.validate": {},
    "inventory.discover": {"devices": ["r1", "fw1"]},
    "panorama.generate-inventory": {"all": True, "include_passive": True},
    "configure.check": {"test_connections": True},
    "topology.show": {"origin": "learned", "stale": True, "device": "r1", "as_inventory": True},
    "topology.diff": {},
    "topology.crawl": {"devices": ["r1"], "scope": "devices", "no_aws": True, "no_prisma": True, "force": True},
    "topology.clear": {},
    "discover.run": {"only": ["aws", "cisco"], "dry_run": True},
    "routes.collect": {"only": ["r1", "fw1"], "platforms": ["aws", "iosxe"]},
}
ROLES = {
    "viewer": {"inventory.list", "topology.show", "topology.diff"},
    "admin": {"aws.map", "inventory.validate", "inventory.discover", "panorama.generate-inventory",
              "configure.check", "topology.crawl", "topology.clear", "discover.run"},
}


@pytest.fixture
def ctx(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(job_id="j1", job_dir=tmp_path / "job", data_dir=tmp_path)


def _leaves(group: click.Group, prefix: str = "") -> dict[str, click.Command]:
    out: dict[str, click.Command] = {}
    for name, cmd in group.commands.items():
        if isinstance(cmd, click.Group):
            out.update(_leaves(cmd, f"{prefix}{name} "))
        else:
            out[f"{prefix}{name}"] = cmd
    return out


def test_every_kind_has_typical_params() -> None:
    assert set(TYPICAL) == set(REGISTRY)


@pytest.mark.parametrize("name", sorted(TYPICAL))
def test_argv_is_accepted_by_norn_parser(name: str, ctx: SimpleNamespace) -> None:
    kind = REGISTRY[name]
    argv = kind.argv(validate(kind, TYPICAL[name]), ctx)
    assert argv[: len(kind.command.split())] == kind.command.split()
    cmd = _leaves(cli)[kind.command]
    cmd.make_context(kind.command.split()[-1], argv[len(kind.command.split()):], resilient_parsing=False)


def test_argv_shapes(ctx: SimpleNamespace) -> None:
    k = REGISTRY["cisco.show-route"]
    assert k.argv(validate(k, {"device": "r1", "destination": "10.0.0.9", "vrf": "V"}), ctx) == [
        "cisco", "show-route", "--device", "r1", "--destination", "10.0.0.9", "--vrf", "V"]
    k = REGISTRY["inventory.discover"]
    assert k.argv(validate(k, {"devices": ["a", "b"]}), ctx) == [
        "inventory", "discover", "--device", "a", "--device", "b"]
    k = REGISTRY["topology.crawl"]
    assert k.argv(validate(k, {"no_aws": False}), ctx) == ["topology", "crawl"]
    k = REGISTRY["inventory.resolve"]
    assert k.argv(validate(k, {"ip": "::1", "aws": True}), ctx) == ["inventory", "resolve", "--ip", "::1", "--aws"]


def test_routes_collect_out_dir_is_job_dir(ctx: SimpleNamespace) -> None:
    k = REGISTRY["routes.collect"]
    argv = k.argv(validate(k, {"only": ["r1"], "platforms": ["aws"]}), ctx)
    assert argv == ["routes", "collect", "--out-dir", str(ctx.job_dir / "captures"), "--only", "r1",
                    "--platform", "aws"]
    assert "out_dir" not in {p.name for p in k.params}


def test_normalization() -> None:
    k = REGISTRY["cisco.check-acl"]
    clean = validate(k, {"device": "r1", "acl": "100", "source": "0:0:0:0:0:0:0:1", "destination": "10.0.0.1",
                         "protocol": "ICMP"})
    assert clean["source"] == "::1"
    assert clean["protocol"] == "icmp"
    assert validate(k, {**clean, "protocol": 47})["protocol"] == "47"
    assert validate(k, {**clean, "protocol": "006"})["protocol"] == "6"


def test_output_for() -> None:
    assert REGISTRY["panorama.generate-inventory"].output_for({}) == "text"
    assert REGISTRY["topology.show"].output_for({"as_inventory": True}) == "text"
    assert REGISTRY["topology.show"].output_for({"as_inventory": False}) == "json"
    assert REGISTRY["topology.show"].output_for({}) == "json"
    assert {n for n, k in REGISTRY.items() if k.output_for({}) == "text"} == {"panorama.generate-inventory"}
    assert REGISTRY["aws.find-ip"].output_for({"ip": "10.0.0.1"}) == "json"


def test_on_done() -> None:
    assert {n: k.on_done for n, k in REGISTRY.items() if k.on_done} == {
        "routes.collect": "routes_snapshot", "aws.map": "aws_map"}


def test_roles_match_spec() -> None:
    for name, kind in REGISTRY.items():
        want = "viewer" if name in ROLES["viewer"] else "admin" if name in ROLES["admin"] else "operator"
        assert kind.role == want, name


def test_timeouts() -> None:
    assert REGISTRY["routes.collect"].timeout == 1800
    assert REGISTRY["topology.crawl"].timeout == 1800
    assert REGISTRY["aws.map"].timeout == 900
    assert REGISTRY["inventory.list"].timeout == 30


BAD_STRINGS = ["-x", "--inventory=/etc/passwd", "a b", "", "10.0.0.1; rm", "a\nb", "a\n", "x" * 5000, "-", "/etc/passwd",
               ".hidden", "a;b", "$(id)", "a\x00b"]


@pytest.mark.parametrize("value", BAD_STRINGS + [5, None.__class__, ["a"], {"a": 1}, True])
def test_bad_names_refused(value: object) -> None:
    with pytest.raises(ParamError) as e:
        validate(REGISTRY["panorama.show-device"], {"device": value})
    assert e.value.field == "device"


@pytest.mark.parametrize("value", BAD_STRINGS + ["10.0.0", "10.0.0.256", "10.0.0.1/24", " 10.0.0.1", "1", 5, True,
                                                  ["10.0.0.1"], "１０.0.0.1"])
def test_bad_ips_refused(value: object) -> None:
    with pytest.raises(ParamError) as e:
        validate(REGISTRY["aws.find-ip"], {"ip": value})
    assert e.value.field == "ip"


@pytest.mark.parametrize("value", [0, 65536, -1, "443", 443.0, True, False, None.__class__, [443], "-1"])
def test_bad_ports_refused(value: object) -> None:
    with pytest.raises(ParamError):
        validate(REGISTRY["cisco.check-acl"], {"device": "r", "acl": "a", "source": "10.0.0.1",
                                               "destination": "10.0.0.2", "port": value})


@pytest.mark.parametrize("value", ["gre", "-1", 256, 1.5, True, "tcp ", "1000", "-tcp", ["tcp"]])
def test_bad_protocols_refused(value: object) -> None:
    with pytest.raises(ParamError) as e:
        validate(REGISTRY["panos.test-nat-policy"], {"device": "d", "source": "10.0.0.1", "destination": "10.0.0.2",
                                                     "protocol": value})
    assert e.value.field == "protocol"


@pytest.mark.parametrize("value", ["true", "yes", 1, 0, "false", [], None.__class__])
def test_bool_must_be_real(value: object) -> None:
    with pytest.raises(ParamError) as e:
        validate(REGISTRY["panorama.list-devices"], {"connected_only": value})
    assert e.value.field == "connected_only"


def test_enum_exact() -> None:
    k = REGISTRY["topology.crawl"]
    for bad in ["ALL", "all ", "--force", "", 1]:
        with pytest.raises(ParamError):
            validate(k, {"scope": bad})
    with pytest.raises(ParamError):
        validate(REGISTRY["routes.collect"], {"platforms": ["aws", "junos"]})


def test_lists() -> None:
    k = REGISTRY["inventory.discover"]
    with pytest.raises(ParamError):
        validate(k, {"devices": "r1"})
    with pytest.raises(ParamError):
        validate(k, {"devices": ["r1", "-x"]})
    with pytest.raises(ParamError):
        validate(k, {"devices": [f"d{i}" for i in range(51)]})
    assert validate(k, {"devices": [f"d{i}" for i in range(50)]})["devices"][-1] == "d49"


def test_unknown_and_missing() -> None:
    with pytest.raises(ParamError) as e:
        validate(REGISTRY["aws.find-ip"], {"ip": "10.0.0.1", "out_dir": "/tmp"})
    assert e.value.field == "out_dir"
    with pytest.raises(ParamError) as e:
        validate(REGISTRY["routes.collect"], {"out-dir": "/tmp"})
    assert e.value.field == "out-dir"
    with pytest.raises(ParamError) as e:
        validate(REGISTRY["aws.find-ip"], {})
    assert e.value.field == "ip"
    with pytest.raises(ParamError):
        validate(REGISTRY["aws.find-ip"], ["10.0.0.1"])  # type: ignore[arg-type]


def test_name_limits() -> None:
    k = REGISTRY["panorama.show-device"]
    assert validate(k, {"device": "a" * 128}) == {"device": "a" * 128}
    with pytest.raises(ParamError):
        validate(k, {"device": "a" * 129})
    assert validate(k, {"device": "fw-1.corp:443/x_y"})["device"] == "fw-1.corp:443/x_y"


def test_dash_items_are_only_template_options(ctx: SimpleNamespace) -> None:
    for name, kind in REGISTRY.items():
        known = {o for p in _leaves(cli)[kind.command].params for o in p.opts}
        argv = kind.argv(validate(kind, TYPICAL[name]), ctx)
        assert all(a in known for a in argv if a.startswith("-")), (name, argv)


def test_parity_with_norn_commands() -> None:
    leaves = set(_leaves(cli))
    carried = {k.command for k in REGISTRY.values()}
    assert not carried & set(kinds.IN_PROCESS)
    assert not carried & set(kinds.NOT_CARRIED)
    assert not set(kinds.IN_PROCESS) & set(kinds.NOT_CARRIED)
    missing = leaves - carried - set(kinds.IN_PROCESS) - set(kinds.NOT_CARRIED)
    assert not missing, f"place these commands in kinds before they build: {sorted(missing)}"
    ghosts = (carried | set(kinds.IN_PROCESS) | set(kinds.NOT_CARRIED)) - leaves
    assert not ghosts, f"no such Norn command: {sorted(ghosts)}"
    assert all(reason.strip() for reason in [*kinds.IN_PROCESS.values(), *kinds.NOT_CARRIED.values()])


@pytest.mark.parametrize("value", ["corp\\alice", "alice@corp.com", "Mobile Users", "o'brien"])
def test_labels_take_names_other_systems_choose(value):
    kind = kinds.REGISTRY["prisma.test-security-policy"]
    clean = kinds.validate(kind, {"source": "10.0.0.1", "destination": "10.0.0.2", "user": value, "folder": value})
    assert clean["user"] == value and clean["folder"] == value


@pytest.mark.parametrize("value", ["-x", "--inventory=/etc/passwd", " lead", "trail ", "a\nb", "a\x00b", "x" * 129, "",
                                   "a\u2028b"])
def test_labels_refuse_options_and_control_characters(value):
    with pytest.raises(kinds.ParamError):
        kinds.validate(kinds.REGISTRY["panos.test-security-policy"],
                       {"device": "fw1", "source": "10.0.0.1", "destination": "10.0.0.2", "user": value})


def test_discover_run_argv_role_and_groups(ctx):
    from norn.discovery.sources import GROUPS

    k = REGISTRY["discover.run"]
    assert k.role == "admin" and k.timeout == 1800
    assert k.argv({}, ctx) == ["discover", "run"]
    assert k.argv(validate(k, {"only": ["aws", "links"], "dry_run": True}), ctx) == [
        "discover", "run", "--only", "aws", "--only", "links", "--dry-run"]
    assert set(kinds.DISCOVER_GROUPS) == set(GROUPS)
    for bad in ({"only": ["--inventory"]}, {"only": "aws"}, {"dry_run": "yes"}, {"x": 1}):
        with pytest.raises(kinds.ParamError):
            validate(k, bad)
