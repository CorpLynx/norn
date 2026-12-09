from pathlib import Path

import pytest

from norn.routes.build import build_snapshot
from norn.routes.lookup import best_routes, lookup_all, trace
from norn.routes.model import Snapshot


def test_cross_source_resolution(route_fixtures):
    snap = build_snapshot([route_fixtures])
    edge = next(t for t in snap.tables if t.id == "dev:edge1:vrf:default")
    via_fw = next(r for r in edge.routes if r.prefix == "172.31.0.0/24")
    assert via_fw.next_hops[0].to == "dev:fw1-routes:vr:default"  # 10.0.0.2 is fw1's (from its connected route)
    vpn = next(g for g in snap.gateways if g.id == "aws:gw:vpn-1")
    assert "dev:edge1:vrf:default" in vpn.next  # customer gateway IP is edge1's Gi1
    links = {(e.source, e.target) for e in snap.edges if e.kind == "link"}
    assert ("dev:edge1:vrf:default", "dev:fw1-routes:vr:default") in links


def test_longest_prefix_and_inactive_routes(route_fixtures):
    snap = build_snapshot([route_fixtures])
    fw = next(t for t in snap.tables if t.id == "dev:fw1-routes:vr:default")
    best = best_routes(fw, "10.20.5.5")
    assert [r.protocol for r in best] == ["ospf"]  # the inactive static never matches
    hits = lookup_all(snap, "10.1.1.9")
    assert hits[0]["prefixlen"] == 16 and hits[0]["table"].startswith("aws:")


def test_walk_tgw_to_vpc_ends_local(route_fixtures):
    snap = build_snapshot([route_fixtures])
    [p] = trace(snap, "10.1.2.20", "aws:tgw-rtb:tgw-rtb-1")
    assert p.result == "local" and [s.node for s in p.steps] == ["aws:tgw-rtb:tgw-rtb-1", "aws:rtb:rtb-main-a"]


def test_trace_drop_and_exit(route_fixtures):
    snap = build_snapshot([route_fixtures])
    assert trace(snap, "192.168.1.1", "aws:rtb:rtb-a")[0].result == "blackhole"
    out = trace(snap, "8.8.8.8", "aws:rtb:rtb-a")[0]  # private subnet -> NAT -> public table -> IGW
    assert out.result == "leaves" and [s.node for s in out.steps][-1] == "aws:gw:igw-1"
    assert "aws:gw:nat-1" in [s.node for s in out.steps]


def test_trace_leak_and_no_route(route_fixtures):
    snap = build_snapshot([route_fixtures])
    p = trace(snap, "10.40.1.1", "dev:edge1:vrf:CUST-A")[0]
    assert p.steps[1].node == "dev:edge1:vrf:default"  # leaked into the global table
    assert trace(snap, "10.9.9.9", "dev:edge1:vrf:CUST-A")[0].result == "no-route"


def test_trace_detects_loops():
    snap = Snapshot.from_dict(
        {
            "devices": [
                {"id": "d1", "name": "r1", "platform": "iosxe", "kind": "router"},
                {"id": "d2", "name": "r2", "platform": "iosxe", "kind": "router"},
            ],
            "tables": [
                {
                    "id": "a",
                    "device": "d1",
                    "name": "default",
                    "kind": "vrf",
                    "routes": [
                        {"prefix": "10.0.0.0/8", "protocol": "static", "next_hops": [{"ip": "1.1.1.2", "to": "b"}]}
                    ],
                },
                {
                    "id": "b",
                    "device": "d2",
                    "name": "default",
                    "kind": "vrf",
                    "routes": [
                        {"prefix": "10.0.0.0/8", "protocol": "static", "next_hops": [{"ip": "1.1.1.1", "to": "a"}]}
                    ],
                },
            ],
        }
    )
    assert trace(snap, "10.1.1.1", "a")[0].result == "loop"


def test_demo_lab_end_to_end(demo_captures: Path):
    snap = build_snapshot([demo_captures])
    core = "dev:core-rtr1:vrf:default"
    [p] = trace(snap, "10.20.1.50", core)
    nodes = [s.node for s in p.steps]
    assert p.result == "local"
    # core -> fw-dc1 -> IPsec VPN -> TGW -> inspection VPC -> VM-Series -> TGW -> prod VPC
    assert nodes[:3] == [core, "dev:fw-dc1:vr:default", "aws:gw:vpn-032d22ac3423bdeef"]
    assert "dev:fw-aws-1:vr:default" in nodes and nodes[-1].startswith("aws:rtb:")
    back = trace(snap, "10.1.10.25", nodes[-1])[0]
    assert back.result == "local" and back.steps[-1].node == core
    assert trace(snap, "8.8.8.8", core)[0].result == "leaves"


@pytest.mark.parametrize("ip", ["not-an-ip", "10.0.0.256"])
def test_trace_rejects_bad_ip(route_fixtures, ip):
    snap = build_snapshot([route_fixtures])
    with pytest.raises(ValueError):
        trace(snap, ip, snap.tables[0].id)
