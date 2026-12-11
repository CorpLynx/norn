from norn.routes.parsers import iosxe


def _routes(snap, vrf="default"):
    t = next(t for t in snap.tables if t.name == vrf)
    return {r.prefix: r for r in t.routes}


def test_terminal_log_with_prompts(route_fixtures):
    snap = iosxe.parse((route_fixtures / "iosxe" / "edge1.log").read_text(), source="edge1.log")
    assert [d.name for d in snap.devices] == ["edge1"]
    assert sorted(t.name for t in snap.tables) == ["CUST-A", "default"]
    r = _routes(snap)
    assert r["0.0.0.0/0"].code == "S*" and r["0.0.0.0/0"].next_hops[0].ip == "198.51.100.1"
    ia = r["10.20.0.0/16"]
    assert (ia.protocol, ia.code, ia.distance, ia.metric) == ("ospf", "O IA", 110, 2)
    assert ia.next_hops[0].interface == "GigabitEthernet2" and ia.age == "00:12:11"


def test_ecmp_continuation_lines(route_fixtures):
    r = _routes(iosxe.parse((route_fixtures / "iosxe" / "edge1.log").read_text()))
    hops = r["10.30.0.0/16"].next_hops
    assert [(h.ip, h.interface) for h in hops] == [("10.0.0.2", "GigabitEthernet2"), ("10.0.4.2", "GigabitEthernet4")]


def test_wrapped_route_and_classful_subnetted_mask(route_fixtures):
    r = _routes(iosxe.parse((route_fixtures / "iosxe" / "edge1.log").read_text()))
    assert r["172.16.0.0/16"].code == "D EX" and r["172.16.0.0/16"].next_hops[0].ip == "10.0.4.2"
    # "172.31.0.0/24 is subnetted": the entries under it carry no mask of their own
    assert "172.31.0.0/24" in r and "172.31.1.0/24" in r
    assert r["10.99.0.0/16"].next_hops[0].discard  # Null0


def test_vrf_header_and_leaked_route(route_fixtures):
    r = _routes(iosxe.parse((route_fixtures / "iosxe" / "edge1.log").read_text()), "CUST-A")
    leak = r["10.40.0.0/16"].next_hops[0]
    assert (leak.ip, leak.vrf) == ("10.255.0.9", "default")


def test_ipv6_routes(route_fixtures):
    r = _routes(iosxe.parse((route_fixtures / "iosxe" / "edge1.log").read_text()))
    assert r["::/0"].next_hops[0].ip.lower() == "2001:db8:ffff::1"
    o = r["2001:db8:20::/48"]
    assert o.protocol == "ospf" and o.next_hops[0].interface == "GigabitEthernet2"
    assert r["2001:db8:1::/64"].protocol == "connected"


def test_interfaces_with_vrf_and_secondary(route_fixtures):
    snap = iosxe.parse((route_fixtures / "iosxe" / "edge1.log").read_text())
    by = {i.name: i for i in snap.interfaces}
    assert by["GigabitEthernet2"].addresses == ["10.0.0.1/30", "10.0.9.1/24"]
    assert by["GigabitEthernet2"].description == "to core"
    assert by["GigabitEthernet3"].table.endswith(":vrf:CUST-A")
    assert "GigabitEthernet5" not in by  # no address


def test_collector_markers_and_no_interface_capture():
    text = "\n".join(
        [
            "!! device: core9",
            "!! command: show ip route",
            "C        10.0.0.0/30 is directly connected, GigabitEthernet1",
            "L        10.0.0.1/32 is directly connected, GigabitEthernet1",
            "!! command: show ip route vrf RED",
            "Routing Table: RED",
            "S        10.7.0.0/16 [1/0] via 10.0.7.2",
        ]
    )
    snap = iosxe.parse(text, source="x")
    assert snap.devices[0].name == "core9"
    assert {t.name: len(t.routes) for t in snap.tables} == {"default": 2, "RED": 1}


def test_content_without_command_lines_is_recognised():
    text = "Codes: L - local, C - connected, S - static\n\nS*    0.0.0.0/0 [1/0] via 10.0.0.1\n"
    assert iosxe.looks_like(text)
    snap = iosxe.parse(text, name_hint="r1")
    assert snap.devices[0].name == "r1" and snap.tables[0].routes[0].prefix == "0.0.0.0/0"


def test_vrf_names_from_show_vrf():
    from norn.routes.collect import vrf_names

    out = """  Name                             Default RD            Protocols   Interfaces
  CUST-A                           65000:1               ipv4,ipv6   Gi3
  Mgmt-intf                        <not set>             ipv4,ipv6   Gi8
  V6-ONLY                          65000:9               ipv6        Gi9
"""
    assert vrf_names(out) == ["CUST-A", "Mgmt-intf"]
