"""`norn routes diff`: what changed in the routing between two captures, and nothing that was merely not seen."""

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from norn import cli
from norn.routes import diff as rdiff
from norn.routes.build import build_snapshot
from norn.routes.model import NextHop, Route

from test_routes_boundary import VERDICT_WORDS

MULTI = Path(__file__).parent / "fixtures" / "routes" / "multi-account" / "captures"
PROD = "prod-us-east-1.aws.json"
APP_RT, PUBLIC_RT, DATA_RT = "rtb-0519ea25a25674df5", "rtb-0d2e1e4b7c293e476", "rtb-0c59914262cc2d563"


@pytest.fixture
def sides(tmp_path):
    before, after = tmp_path / "before", tmp_path / "after"
    shutil.copytree(MULTI, before)
    shutil.copytree(MULTI, after)
    return before, after


def _edit(path: Path, change) -> None:
    doc = json.loads(path.read_text())
    change(doc)
    path.write_text(json.dumps(doc))


def _rtb(doc, rtb_id):
    return next(r for r in doc["data"]["RouteTables"] if r["RouteTableId"] == rtb_id)


def _run(before: Path, after: Path) -> dict:
    return rdiff.diff(build_snapshot([before]), build_snapshot([after]), before, after)


def _changes(data: dict) -> list[tuple[str, str, str]]:
    return [(r["Change"], r["Table"], r["Item"]) for r in data["Rows"]]


def test_the_same_captures_have_no_changes(sides):
    data = _run(*sides)
    assert data["Rows"] == [] and data["Summary"] == {}
    assert rdiff.footer_lines(data)[0] == "No routing changes in what both sides collected."


def test_routes_added_removed_and_changed(sides):
    def change(doc):
        app = _rtb(doc, APP_RT)
        default = next(r for r in app["Routes"] if r.get("DestinationCidrBlock") == "0.0.0.0/0")
        default.pop("TransitGatewayId")
        default["NatGatewayId"] = "nat-0123456789abcdef0"
        app["Routes"].append({"DestinationCidrBlock": "172.16.0.0/12", "TransitGatewayId": "tgw-0b7a2c60cef80c8f3",
                              "Origin": "CreateRoute", "State": "active"})
        _rtb(doc, PUBLIC_RT)["Routes"] = [r for r in _rtb(doc, PUBLIC_RT)["Routes"]
                                          if r.get("DestinationCidrBlock") != "10.0.0.0/8"]

    _edit(sides[1] / PROD, change)
    data = _run(*sides)
    assert _changes(data) == [("changed", "prod/prod-app-rt", "0.0.0.0/0"),
                              ("added", "prod/prod-app-rt", "172.16.0.0/12"),
                              ("removed", "prod/prod-public-rt", "10.0.0.0/8")]
    changed = data["Rows"][0]
    assert changed["Before"] == "static tgw-0b7a2c60cef80c8f3" and changed["After"] == "static nat-0123456789abcdef0"
    assert data["Summary"] == {"added": 1, "removed": 1, "changed": 1}


def test_a_subnet_moved_to_another_table(sides):
    def change(doc):
        app, public = _rtb(doc, APP_RT), _rtb(doc, PUBLIC_RT)
        moved = next(a for a in app["Associations"] if a.get("SubnetId") == "subnet-025f69ed2764e95bd")
        app["Associations"].remove(moved)
        public["Associations"].append({**moved, "RouteTableId": PUBLIC_RT})

    _edit(sides[1] / PROD, change)
    [row] = _run(*sides)["Rows"]
    assert row["Change"] == "association" and row["Item"].startswith("subnet-025f69ed2764e95bd 10.10.10.0/24")
    assert (row["Before"], row["After"]) == ("prod/prod-app-rt", "prod/prod-public-rt")


def test_a_removed_table_and_where_its_subnets_went(sides):
    """A deleted route table's subnets fall back to the VPC's main table: both are real changes."""
    def change(doc):
        doc["data"]["RouteTables"] = [r for r in doc["data"]["RouteTables"] if r["RouteTableId"] != DATA_RT]

    _edit(sides[1] / PROD, change)
    data = _run(*sides)
    assert ("table-removed", "prod/prod-data-rt", "") in _changes(data)
    moved = [r for r in data["Rows"] if r["Change"] == "association"]
    assert len(moved) == 2 and {(r["Before"], r["After"]) for r in moved} == {("prod/prod-data-rt", "prod/prod-app-rt")}


def test_a_place_only_one_side_collected_is_not_a_removal(sides):
    (sides[1] / "prod-us-west-2.aws.json").unlink()
    data = _run(*sides)
    assert _changes(data) == [("not-collected", "prod us-west-2", "")]
    assert data["Rows"][0]["After"] == "not in these captures"
    (sides[0] / "dev-us-east-1.aws.json").unlink()
    assert ("newly-collected", "dev us-east-1", "") in _changes(_run(*sides))


def test_a_table_the_collector_could_not_read_is_not_a_removal(sides):
    def change(doc):
        rts = doc["data"]["TransitGatewayRouteTables"]
        unread = sorted(rts)[0]
        rts.pop(unread)
        doc["notes"] = [f"ec2:SearchTransitGatewayRoutes {unread}: AccessDenied"]

    _edit(sides[1] / "network-us-east-1.aws.json", change)
    data = _run(*sides)
    assert [r["Change"] for r in data["Rows"]] == ["not-collected"]  # and no association row for its attachments
    assert "could not read" in data["Rows"][0]["After"]
    assert any("SearchTransitGatewayRoutes" in w and w.startswith("after: ") for w in data["Warnings"])


def test_swapped_sides_are_pointed_out(sides):
    _edit(sides[0] / PROD, lambda doc: doc.update(collected="2026-12-09T14:00:00+00:00"))
    for f in sides[1].glob("*.json"):
        _edit(f, lambda doc: doc.update(collected="2026-12-01T00:00:00Z"))
    assert any("newer" in n for n in _run(*sides)["Notes"])


def test_a_routes_age_is_not_a_change():
    hop = [NextHop(ip="10.0.0.2", interface="GigabitEthernet2")]
    a = Route(prefix="10.20.0.0/16", protocol="ospf", next_hops=hop, distance=110, metric=2, age="00:12:11")
    b = Route(prefix="10.20.0.0/16", protocol="ospf", next_hops=hop, distance=110, metric=2, age="1d02h")
    assert rdiff.route_text(a) == rdiff.route_text(b) == "ospf via 10.0.0.2 GigabitEthernet2 [110/2]"
    assert rdiff.route_text(Route(prefix="10.20.0.0/16", protocol="ospf", next_hops=hop, distance=110, metric=3)) != \
        rdiff.route_text(a)


def test_device_tables(route_fixtures, tmp_path):
    before, after = tmp_path / "before", tmp_path / "after"
    shutil.copytree(route_fixtures, before)
    shutil.copytree(route_fixtures, after)
    log = after / "iosxe" / "edge1.log"
    log.write_text(log.read_text().replace("00:12:11", "3d01h")  # ages only: no change
                   .replace("O E2     10.30.0.0/16 [110/20] via 10.0.0.2", "O E2     10.30.0.0/16 [110/20] via 10.0.4.2"))
    (after / "panos" / "fw2-are.xml").unlink()
    rows = _run(before, after)["Rows"]
    assert [r["Change"] for r in rows] == ["not-collected", "changed"]
    assert rows[1]["Item"] == "10.30.0.0/16" and "via 10.0.4.2" in rows[1]["After"]


def test_change_words_are_not_verdicts():
    assert not {w for c in rdiff.CHANGES for w in c.split("-")} & VERDICT_WORDS


def test_cli(sides):
    before, after = (str(p) for p in sides)
    _edit(sides[1] / PROD, lambda doc: _rtb(doc, PUBLIC_RT)["Routes"].pop(-1))
    run = CliRunner().invoke
    res = run(cli.cli, cli.hoist_global_options(["routes", "diff", before, after, "-o", "json"]))
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["Kind"] == "diff" and data["Summary"] == {"removed": 1} and data["Before"]["Tables"] == 22
    res = run(cli.cli, ["routes", "diff", before, after])
    assert res.exit_code == 0 and res.output.startswith("before: ") and "1 route removed" in res.output
    res = run(cli.cli, cli.hoist_global_options(["routes", "diff", before, after, "-o", "text"]))
    lines = res.output.splitlines()
    assert lines[0].split()[0] == "BEFORE" and lines[1].split()[0] == "AFTER" and lines[2].split()[0] == "removed"
    res = run(cli.cli, ["routes", "diff", before, str(sides[1] / "missing")])
    assert res.exit_code == 2
