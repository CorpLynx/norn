from norn.routes.parsers import panos


def _table(snap, name):
    return next(t for t in snap.tables if t.name == name)


def test_legacy_flags(route_fixtures):
    snap = panos.parse((route_fixtures / "panos" / "fw1-routes.xml").read_text(), name_hint="fw1")
    t = _table(snap, "default")
    by = {}
    for r in t.routes:
        by.setdefault(r.prefix, []).append(r)
    ospf, static = by["10.20.0.0/16"]
    assert (ospf.protocol, ospf.active) == ("ospf", True)
    assert (static.protocol, static.active) == ("static", False)  # no "A" flag: not in the FIB
    assert by["10.60.0.0/16"][0].next_hops[0].vrf == "guest"  # next-vr
    assert by["10.70.0.0/16"][0].next_hops[0].discard
    assert by["10.0.0.0/30"][0].protocol == "connected" and not by["10.0.0.0/30"][0].next_hops[0].ip


def test_addresses_learned_from_connected_routes(route_fixtures):
    snap = panos.parse((route_fixtures / "panos" / "fw1-routes.xml").read_text(), name_hint="fw1")
    assert {(i.name, tuple(i.addresses)) for i in snap.interfaces} == {
        ("ethernet1/2", ("10.0.0.2/30",)),
        ("ethernet1/5", ("10.60.0.1/24",)),
    }


def test_advanced_routing_json(route_fixtures):
    snap = panos.parse((route_fixtures / "panos" / "fw2-are.xml").read_text(), name_hint="fw2")
    t = _table(snap, "lr-core")
    assert t.kind == "logical-router"
    bgp, ospf = [r for r in t.routes if r.prefix == "10.8.0.0/16"]
    assert bgp.active and [h.ip for h in bgp.next_hops] == ["192.0.2.7", "192.0.2.8"]
    assert not ospf.active  # lost to BGP: no "selected"


def test_collector_bundle_with_interfaces_and_failed_engine():
    xml = """<routeviewer-panos device="fw-x">
      <command cmd="&lt;show&gt;&lt;system&gt;&lt;info&gt;&lt;/info&gt;&lt;/system&gt;&lt;/show&gt;"><response status="success">
        <result><system><hostname>fw-x-a</hostname><model>PA-440</model><sw-version>11.1.2</sw-version></system></result></response></command>
      <command cmd="&lt;show&gt;&lt;interface&gt;all&lt;/interface&gt;&lt;/show&gt;"><response status="success"><result><ifnet>
        <entry><name>ethernet1/1</name><zone>untrust</zone><fwd>vr:default</fwd><ip>198.51.100.9/29</ip></entry>
        <entry><name>ethernet1/9</name><zone>vw</zone><fwd>N/A</fwd><ip>N/A</ip></entry>
      </ifnet></result></response></command>
      <command cmd="&lt;show&gt;&lt;routing&gt;&lt;route&gt;&lt;/route&gt;&lt;/routing&gt;&lt;/show&gt;"><response status="success"><result>
        <entry><virtual-router>default</virtual-router><destination>0.0.0.0/0</destination><nexthop>198.51.100.1</nexthop>
        <metric>10</metric><flags>A S</flags><interface>ethernet1/1</interface></entry></result></response></command>
    </routeviewer-panos>"""
    snap = panos.parse(xml, source="fw-x.panos.xml")
    d = snap.devices[0]
    assert d.name == "fw-x" and d.meta["model"] == "PA-440"  # the inventory name, not the HA member's hostname
    assert [(i.name, i.zone) for i in snap.interfaces] == [("ethernet1/1", "untrust")]
