"""Learned devices and links on the web map (docs/autodiscovery-spec.md 9, 11): auto_topology data and the page's drawing code."""

import re
from dataclasses import replace
from importlib import resources

from norn.discovery.model import Provenance
from norn.discovery.store import StoreState
from norn.inventory import Device, Inventory, Link, LinkEnd
from norn.web import server
from norn.web.topology import auto_topology

NOW = 100000.0


def prov(src="cisco:show crypto session"):
    return (Provenance(src, "r1", NOW - 60, "run1", "d"),)


def lk(name, a, b, origin="learned", age=120, **kw):
    return Link(name, a, b, origin=origin, last_confirmed=NOW - age, provenance=prov(), **kw)


def inv_with(tmp_path, learned=True):
    from norn.discovery.policy import TopologyPolicy
    devs = {n: Device(n, "cisco_iosxe", f"10.0.0.{i}", site="HQ") for i, n in enumerate(("r1", "r2", "r3"), 1)}
    inv = Inventory(path=tmp_path / "inventory.yaml", devices=devs, networks=[], links=[], aws_accounts=[], prisma=None,
                    topology=TopologyPolicy())
    if learned:
        inv = replace(inv, learned={"r2": {"state": "fresh", "last_confirmed": NOW - 300, "sources": ["cisco", "panos"]},
                                    "r3": {"state": "stale", "last_confirmed": NOW - 90000, "sources": ["cisco"]}})
    return inv


def state():
    d = lambda n: LinkEnd(device=n, interface="Tu1")  # noqa: E731
    return StoreState(links=[
        lk("l-fresh", d("r1"), d("r2")),
        lk("l-stale", d("r2"), d("r3"), age=7200),
        lk("l-inf", d("r1"), d("r3"), origin="inferred"),
        lk("l-off", d("r1"), LinkEnd(device="ghost")),
        lk("l-decl", d("r1"), d("r2"), origin="declared"),
    ])


def test_learned_devices_carry_badge_data(tmp_path):
    topo = auto_topology(inv_with(tmp_path), state=state(), now=NOW)
    nodes = {n["id"]: n for n in topo["nodes"]}
    assert "learned" not in nodes["r1"]
    assert nodes["r2"]["learned"] == {"state": "fresh", "age_seconds": 300, "sources": ["cisco", "panos"]}
    assert nodes["r3"]["learned"]["state"] == "stale" and nodes["r3"]["learned"]["age_seconds"] == 90000


def test_learned_and_inferred_links(tmp_path):
    topo = auto_topology(inv_with(tmp_path), state=state(), now=NOW)
    by = {lnk["label"]: lnk for lnk in topo["links"]}
    assert by["l-fresh"]["kind"] == "learned" and by["l-fresh"]["state"] == "fresh" and by["l-fresh"]["age_seconds"] == 120
    assert by["l-fresh"]["sources"] == ["cisco:show crypto session"]
    assert by["l-stale"]["state"] == "stale" and by["l-stale"]["kind"] == "learned"
    assert by["l-inf"]["kind"] == "inferred"
    assert "l-off" not in by      # an end not on the map is skipped
    assert "l-decl" not in by     # declared records are not drawn as learned


def test_nothing_without_learned_data(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    plain = auto_topology(inv_with(tmp_path, learned=False))
    assert plain["links"] == [] and all("learned" not in n for n in plain["nodes"])
    # a stored link is ignored when the inventory has no `topology:` policy and no state is passed
    inv = replace(inv_with(tmp_path, learned=False), topology=None)
    assert auto_topology(inv)["links"] == []


def test_declared_links_unchanged(tmp_path):
    inv = inv_with(tmp_path)
    inv.links.append(Link("decl", LinkEnd(device="r1", interface="Gi1"), LinkEnd(device="r2", interface="Gi2")))
    topo = auto_topology(inv, state=state(), now=NOW)
    decl = [lnk for lnk in topo["links"] if lnk["label"] == "decl"]
    assert decl == [{"a": "r1", "b": "r2", "label": "decl", "kind": "tunnel", "a_if": "Gi1", "b_if": "Gi2"}]
    assert not any(lnk["label"] == "l-fresh" for lnk in topo["links"])  # same pair: the declared link wins


def test_page_draws_learned_fields_safely():
    page = resources.files("norn.web").joinpath("static/app.html").read_text(encoding="utf-8")
    assert len(re.findall(r"<script>", page)) == 1 and not re.search(r"<[^>]+\son[a-z]+\s*=", page, re.I)
    for needle in (".link.learned", ".link.inferred", ".link.stale", "n.learned", "lg-learned", "lg-inferred"):
        assert needle in page
    assert "${esc(l.kind)}" in page and "ageText" in page
    import base64
    import hashlib
    script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    assert f"'sha256-{digest}'" in server.PAGE_CSP


def test_learned_link_ends_use_the_devices_spelling(tmp_path):
    """The store keeps interface names lower-cased to join on; the map shows the device's own text."""
    inv = replace(inv_with(tmp_path), discovered={"10.9.0.1": {"device": "r1", "interface": "GigabitEthernet6"}})
    st = StoreState(links=[
        lk("r1 GigabitEthernet6 <-> r2 Tunnel200", LinkEnd(device="r1", interface="gigabitethernet6"),
           LinkEnd(device="r2", interface="tunnel200")),
        lk("odd name", LinkEnd(device="r1", interface="gi7"), LinkEnd(device="r3", interface="ethernet1/4")),
    ])
    by = {lnk["label"]: lnk for lnk in auto_topology(inv, state=st, now=NOW)["links"]}
    assert (by["r1 GigabitEthernet6 <-> r2 Tunnel200"]["a_if"], by["r1 GigabitEthernet6 <-> r2 Tunnel200"]["b_if"]) == (
        "GigabitEthernet6", "Tunnel200")                       # from the address cache, then from the link's name
    assert (by["odd name"]["a_if"], by["odd name"]["b_if"]) == ("gi7", "ethernet1/4")   # nothing better: as stored


def test_a_stale_badge_is_dimmed_below_the_zoom_rule():
    html = resources.files("norn.web").joinpath("static/app.html").read_text()
    # `#stage[data-lod=mid] .lod-mid{opacity:1}` outranks a class rule on the badge group itself, so dim its parts
    assert ".node.stale .badge rect,.node.stale .badge text{opacity:.55}" in html
    assert ".node.stale .badge{" not in html


def test_a_link_label_steps_off_devices():
    # The mid-link pill is checked against every device's footprint and slides along its link when it would cover one.
    html = resources.files("norn.web").joinpath("static/app.html").read_text()
    assert "const onNode = " in html
    assert "!clash(mx, my, w, h) && !onNode(mx, my, w, h)" in html
