"""The multi-account demo: generated files are stable, hosts and security groups are read, and every
planted finding traces the way tests/fixtures/routes/multi-account/README.md says."""

import importlib.util
from pathlib import Path

import pytest

from norn.routes.build import build_snapshot
from norn.routes.lookup import trace

DEMO = Path(__file__).parent / "fixtures" / "routes" / "multi-account"


@pytest.fixture(scope="module")
def snap():
    return build_snapshot([DEMO / "captures"])


def _ids(snap):
    return {t.name: t.id for t in snap.tables}, {h.name: h for h in snap.hosts}


def run(snap, ip, start):
    tables, hosts = _ids(snap)
    start = hosts[start].table if start in hosts else tables[start]
    names = {**{t.id: t.name for t in snap.tables}, **{g.id: g.name for g in snap.gateways}}
    return [(p.result, [names[s.node] for s in p.steps], p.detail) for p in trace(snap, ip, start)]


def test_generator_matches_the_committed_files(tmp_path):
    spec = importlib.util.spec_from_file_location("make_captures", DEMO / "make_captures.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for path in mod.build().write(tmp_path):
        assert path.read_text() == (DEMO / "captures" / path.name).read_text(), path.name


def test_counts(snap):
    assert (len(snap.devices), len(snap.tables), len(snap.hosts)) == (8, 22, 44)
    assert not hasattr(snap, "security_groups")
    assert snap.warnings == []
    assert {g.name.split(" · ")[0] for g in snap.groups} == {"network", "security", "shared-services", "prod", "dev"}


def test_hosts(snap):
    _, hosts = _ids(snap)
    kinds = {h.kind for h in snap.hosts}
    assert kinds >= {
        "instance",
        "nlb",
        "alb",
        "gwlb",
        "gwlb-endpoint",
        "vpce",
        "nat",
        "lambda",
        "rds",
        "resolver",
        "tgw-attachment",
    }
    nlb = hosts["prod-web-nlb"]
    assert nlb.ips == ["10.10.0.50", "10.10.1.50"] and nlb.meta["public_ips"] == ["203.0.113.50", "203.0.113.51"]
    assert len(nlb.subnets) == 2 and nlb.table.startswith("aws:rtb:")
    assert hosts["orders-processor"].kind == "lambda" and len(hosts["orders-processor"].ips) == 2
    assert hosts["ssm-endpoint"].kind == "vpce"
    assert hosts["dev-jenkins"].ips == ["10.30.10.15", "2600:1f18:3c00:3010::15"]


def test_security_groups_are_names_only(snap):
    """Rules are never read into the snapshot: norn trace run evaluates security groups, a walk does not."""
    _, hosts = _ids(snap)
    assert [g.split(" (")[0] for g in hosts["dev-jenkins"].security_groups] == ["dev-ci"]
    assert hosts["dev-jenkins"].security_groups[0].startswith("dev-ci (sg-")
    assert hosts["prod-web-1"].security_groups[0].startswith("prod-web (sg-")
    assert "0.0.0.0/0" not in str(snap.to_dict()["hosts"])


def test_prod_to_dev_is_inspected_in_both_zones(snap):
    paths = run(snap, "10.30.10.80", "prod-web-1")
    assert [p[0] for p in paths] == ["local", "local"]
    assert {p[1][2] for p in paths} == {"insp-tgw-rt-a", "insp-tgw-rt-b"}
    assert all("insp-gwlbe-rt" in p[1] and p[1][-1] == "dev-rt" for p in paths)
    assert paths[0][2] == "10.30.10.80 is RDS database (10.30.0.0/16 in dev)"


def test_dev_to_prod_bypasses_inspection(snap):
    ((result, steps, detail),) = run(snap, "10.10.20.50", "dev-jenkins")
    assert result == "local" and steps == ["dev-rt", "nonprod-rt", "prod-tgw-rt"]


def test_cross_region_through_the_peering(snap):
    paths = run(snap, "10.20.10.31", "prod-api-1")
    assert all(p[0] == "local" and "use1-usw2-peering" in p[1] and "peer-rt" in p[1] for p in paths)
    assert paths[0][2].startswith("10.20.10.31 is dr-api-1, EC2 instance")
    back = run(snap, "10.3.1.10", "dr-api-1")
    assert all(p[0] == "local" and p[1][:3] == ["prod-dr-rt", "dr-rt", "use1-usw2-peering"] for p in back)


@pytest.mark.parametrize(
    ("ip", "start", "result", "where"),
    [
        ("8.8.8.8", "prod-api-1", "leaves", "egress-igw"),
        ("10.77.1.1", "prod-app-rt", "loop", ""),
        ("172.31.4.4", "prod-data-rt", "blackhole", "prod-data-rt"),
        ("10.99.0.9", "dev-rt", "blackhole", "firewall-rt"),
        ("172.16.10.5", "dev-rt", "leaves", "dc1-vpn"),
        ("172.20.1.1", "shared-app-rt", "leaves", "dx-dc2"),
        ("192.168.50.10", "shared-app-rt", "leaves", "branch-nyc-vpn"),
        ("10.200.1.1", "ad-dc-1", "leaves", "vendor-analytics"),
        ("52.216.10.10", "prod-api-1", "leaves", "s3-gateway-endpoint"),
        ("2001:4860:4860::8888", "dev-jenkins", "leaves", "dev-eigw"),
    ],
)
def test_planted_outcomes(snap, ip, start, result, where):
    paths = run(snap, ip, start)
    assert paths and all(p[0] == result for p in paths)
    assert where in paths[0][2]


def test_vpn_tunnel_down_is_shown(snap):
    vpn = next(g for g in snap.gateways if g.name == "dc1-vpn")
    tunnels = vpn.meta["vpns"][0]["tunnels"]
    assert [t["status"] for t in tunnels] == ["UP", "DOWN"]
    assert [t["inside"] for t in tunnels] == ["169.254.21.0/30", "169.254.21.4/30"]


def test_cli_names_the_owner_and_starts_from_a_host():
    from click.testing import CliRunner

    from norn import cli

    res = CliRunner().invoke(cli.cli, ["routes", "lookup", "10.10.20.50", str(DEMO / "captures"), "--from", "dev-jenkins"])
    assert res.exit_code == 0, res.output
    assert "path 1: LOCAL" in res.output
    assert "norn trace run -s 10.30.10.15 -d 10.10.20.50 -p PORT" in res.output
    owners = CliRunner().invoke(cli.cli, ["routes", "lookup", "10.10.20.50", str(DEMO / "captures")])
    assert "10.10.20.50 is RDS database in prod" in owners.output
    assert "security groups: prod-db (sg-" in owners.output and "(not evaluated)" in owners.output
