from norn.routes.parsers import aws


def _snap(route_fixtures):
    return aws.build([aws.load_file(route_fixtures / "aws" / "network-us-east-1.aws.json")])


def _routes(snap, table_id):
    t = next(t for t in snap.tables if t.id == table_id)
    return {r.prefix: r for r in t.routes}


def test_vpc_route_targets(route_fixtures):
    snap = _snap(route_fixtures)
    r = _routes(snap, "aws:rtb:rtb-a")
    assert r["10.1.0.0/16"].protocol == "local"
    assert r["10.0.0.0/8"].next_hops[0].to == "aws:tgw-rtb:tgw-rtb-1"  # through the VPC's attachment association
    assert r["10.2.0.0/16"].next_hops[0].to == "aws:rtb:rtb-b"  # peering lands in the peer VPC's main table
    assert r["0.0.0.0/0"].next_hops[0].to == "aws:gw:nat-1"
    assert r["::/0"].next_hops[0].to == "aws:gw:eigw-1"


def test_prefix_list_expands(route_fixtures):
    r = _routes(_snap(route_fixtures), "aws:rtb:rtb-a")
    assert r["172.20.0.0/16"].prefix_list == "pl-corp" and "172.21.0.0/16" in r


def test_blackhole_drops_and_leaves_no_orphan_gateway(route_fixtures):
    snap = _snap(route_fixtures)
    r = _routes(snap, "aws:rtb:rtb-a")["192.168.0.0/16"]
    assert r.state == "blackhole" and r.next_hops[0].discard and not r.next_hops[0].to
    assert not [g for g in snap.gateways if "tgw-gone" in g.id]
    tgw = _routes(snap, "aws:tgw-rtb:tgw-rtb-1")
    assert tgw["10.66.0.0/16"].next_hops[0].discard


def test_tgw_vpc_route_goes_to_attachment_subnet_table(route_fixtures):
    tgw = _routes(_snap(route_fixtures), "aws:tgw-rtb:tgw-rtb-1")
    # The attachment sits in subnet-a2, which has no explicit association: the VPC's main table routes it.
    assert tgw["10.1.0.0/16"].next_hops[0].to == "aws:rtb:rtb-main-a"


def test_nat_continues_in_its_subnet_table(route_fixtures):
    nat = next(g for g in _snap(route_fixtures).gateways if g.id == "aws:gw:nat-1")
    assert nat.next == ["aws:rtb:rtb-main-a"] and not nat.pass_through


def test_vpn_anchors_and_far_end(route_fixtures):
    snap = _snap(route_fixtures)
    vpn = next(g for g in snap.gateways if g.id == "aws:gw:vpn-1")
    assert vpn.pass_through and vpn.next == ["aws:tgw-rtb:tgw-rtb-1"]
    assert set(vpn.match_ips) == {"169.254.10.2", "169.254.11.2", "198.51.100.2"}
    anchors = {a.ip: a.to for a in snap.anchors}
    assert anchors["169.254.10.1"] == "aws:gw:vpn-1"
    assert anchors["10.1.1.1"] == "aws:rtb:rtb-a"  # VPC router of subnet-a1


def test_bare_describe_route_tables_output():
    text = (
        '{"RouteTables": [{"RouteTableId": "rtb-x", "VpcId": "vpc-x", "OwnerId": "222", "Associations": [],'
        ' "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "State": "active"}]}]}'
    )
    assert aws.looks_like(text)
    snap = aws.build([aws.load(text, source="rt.json")])
    assert [t.id for t in snap.tables] == ["aws:rtb:rtb-x"] and snap.devices[0].id == "aws:vpc:vpc-x"
