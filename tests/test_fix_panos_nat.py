"""NAT translation fixes: bi-directional static NAT, pools, unresolved interface IPs, zoneless post-DNAT egress."""
import re

import pytest

from norn.drivers import panos
from norn.errors import DeviceError
from norn.inventory import Device
from norn.models import Flow, Status
from norn.steps import DeviceAt


class _R:
    def __init__(self, body):
        self.status_code = 200
        self.content = body.encode()


def _ok(inner):
    return _R(f'<response status="success"><result>{inner}</result></response>')


IFS = """<ifnet>
<entry><name>ethernet1/1</name><zone>trust</zone><fwd>vr:default</fwd><ip>10.0.0.1/24</ip></entry>
<entry><name>ethernet1/2</name><zone>untrust</zone><fwd>vr:default</fwd><ip>N/A</ip></entry>
<entry><name>ethernet1/3</name><zone>dmz</zone><fwd>vr:default</fwd><ip>172.16.0.1/24</ip></entry>
<entry><name>ethernet1/4</name><zone></zone><fwd>vr:default</fwd><ip>192.168.9.1/24</ip></entry>
</ifnet>"""


def _run(monkeypatch, nat_xml, flow, ingress, fib=None, addresses=None, ifs=IFS):
    monkeypatch.setenv("PAN_KEY", "k")
    fib = fib or {}
    addresses = addresses or {}
    seen = {"fib": [], "sec": []}

    def handler(data):
        if data["type"] == "config":
            xp = data["xpath"]
            if "/nat/rules/entry" in xp:
                return _ok(f'<entry name="n1">{nat_xml}</entry>')
            m = re.search(r"address/entry\[@name='([^']+)'\]", xp)
            if m and m.group(1) in addresses:
                return _ok(f'<entry name="{m.group(1)}">{addresses[m.group(1)]}</entry>')
            return _ok("")
        cmd = data["cmd"]
        if "<show><interface>" in cmd:
            return _ok(ifs)
        if "fib-lookup" in cmd:
            ip = re.search(r"<ip>([^<]+)</ip>", cmd).group(1)
            seen["fib"].append(ip)
            i, nh = fib.get(ip, ("ethernet1/2", "10.9.9.9"))
            return _ok(f"<nh>ip</nh><src>x</src><ip>{nh}</ip><interface>{i}</interface>")
        if "nat-policy-match" in cmd:
            return _ok('<rules><entry name="n1"/></rules>')
        if "security-policy-match" in cmd:
            seen["sec"].append(cmd)
            return _ok('<rules><entry name="r1"><action>allow</action></entry></rules>')
        return _ok("")

    class S:
        def post(self, url, data=None, headers=None, timeout=None, allow_redirects=None):
            return handler(data)

    monkeypatch.setattr(panos.XmlApi, "session_override", lambda api: S())
    c = panos.PanosClient(Device(name="fw1", platform="panos", host="fw.example", api_key_env="PAN_KEY"))
    return panos.step(c, DeviceAt(device="fw1", arrival_interface=ingress), flow), seen


def _static(translated="1.1.1.1", bidir="yes"):
    return (f"<source-translation><static-ip><translated-address>{translated}</translated-address>"
            f"<bi-directional>{bidir}</bi-directional></static-ip></source-translation>")


def _src(*members):
    return "<source>" + "".join(f"<member>{m}</member>" for m in members) + "</source>"


def test_bidirectional_reverse_is_dnat_to_original(monkeypatch):
    r, seen = _run(monkeypatch, _static() + _src("10.0.0.5"), Flow(src="8.8.8.8", dst="1.1.1.1", dst_port=443),
                   "ethernet1/2", fib={"10.0.0.5": ("ethernet1/1", None)})
    hop = r.hops[0]
    assert hop.status == Status.PASS
    assert hop.nat.endswith("DNAT -> 10.0.0.5") and "SNAT" not in hop.nat
    assert r.flow.dst == "10.0.0.5" and r.flow.src == "8.8.8.8"
    assert "10.0.0.5" in seen["fib"]  # post-NAT route lookup on the original address
    assert hop.location["zone_to"] == "trust"


def test_bidirectional_forward_still_snat(monkeypatch):
    r, _ = _run(monkeypatch, _static() + _src("10.0.0.5"), Flow(src="10.0.0.5", dst="8.8.8.8", dst_port=443),
                "ethernet1/1")
    assert r.hops[0].nat.endswith("SNAT -> 1.1.1.1")
    assert r.flow.src == "1.1.1.1" and r.flow.dst == "8.8.8.8"


def test_non_bidirectional_is_not_reversed(monkeypatch):
    r, _ = _run(monkeypatch, _static(bidir="no") + _src("10.0.0.5"),
                Flow(src="8.8.8.8", dst="1.1.1.1", dst_port=443), "ethernet1/2")
    assert "SNAT -> 1.1.1.1" in r.hops[0].nat


@pytest.mark.parametrize("src_xml, addrs", [
    (_src("any"), {}),
    (_src("10.0.0.0/24"), {}),
    (_src("10.0.0.5", "10.0.0.6"), {}),
    (_src("obj-range"), {"obj-range": "<ip-range>10.0.0.5-10.0.0.9</ip-range>"}),
    (_src("missing-obj"), {}),
])
def test_bidirectional_unresolvable_original_is_unknown(monkeypatch, src_xml, addrs):
    # DeviceError from a driver step becomes an UNKNOWN hop in the engine (hard rule 3)
    with pytest.raises(DeviceError, match="bi-directional NAT reverse translation unresolved"):
        _run(monkeypatch, _static() + src_xml, Flow(src="8.8.8.8", dst="1.1.1.1", dst_port=443),
             "ethernet1/2", addresses=addrs)


def test_bidirectional_ambiguous_direction_is_unknown(monkeypatch):
    with pytest.raises(DeviceError, match="ambiguous"):
        _run(monkeypatch, _static() + _src("10.0.0.5"), Flow(src="10.0.0.5", dst="1.1.1.1", dst_port=443),
             "ethernet1/1")


def test_bidirectional_object_original_resolves(monkeypatch):
    r, _ = _run(monkeypatch, _static() + _src("web1"), Flow(src="8.8.8.8", dst="1.1.1.1", dst_port=443),
                "ethernet1/2", fib={"10.0.0.5": ("ethernet1/1", None)},
                addresses={"web1": "<ip-netmask>10.0.0.5/32</ip-netmask>"})
    assert r.flow.dst == "10.0.0.5"


def test_pool_snat_is_unknown(monkeypatch):
    nat = ("<source-translation><dynamic-ip-and-port><translated-address><member>pool</member></translated-address>"
           "</dynamic-ip-and-port></source-translation>")
    with pytest.raises(DeviceError, match=r"translated source is a pool \(203\.0\.113\.0/28\)"):
        _run(monkeypatch, nat, Flow(src="10.0.0.5", dst="8.8.8.8", dst_port=443), "ethernet1/1",
             addresses={"pool": "<ip-netmask>203.0.113.0/28</ip-netmask>"})


def test_single_address_object_snat_still_works(monkeypatch):
    nat = ("<source-translation><dynamic-ip-and-port><translated-address><member>one</member></translated-address>"
           "</dynamic-ip-and-port></source-translation>")
    r, _ = _run(monkeypatch, nat, Flow(src="10.0.0.5", dst="8.8.8.8", dst_port=443), "ethernet1/1",
                addresses={"one": "<ip-netmask>203.0.113.7/32</ip-netmask>"})
    assert r.flow.src == "203.0.113.7"


def test_na_interface_ip_is_unresolved(monkeypatch):
    nat = ("<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/2</interface>"
           "</interface-address></dynamic-ip-and-port></source-translation>")
    with pytest.raises(DeviceError, match="source translation is unresolved"):
        _run(monkeypatch, nat, Flow(src="10.0.0.5", dst="8.8.8.8", dst_port=443), "ethernet1/1")


def test_zoneless_post_dnat_egress_is_unknown(monkeypatch):
    nat = ("<destination-translation><translated-address>192.168.9.10</translated-address>"
           "</destination-translation>")
    r, seen = _run(monkeypatch, nat, Flow(src="8.8.8.8", dst="1.1.1.1", dst_port=443), "ethernet1/2",
                   fib={"192.168.9.10": ("ethernet1/4", None)})
    assert r.hops[0].status == Status.UNKNOWN
    assert "zone unknown" in r.hops[0].summary
    assert not seen["sec"]  # security policy was not evaluated with a guessed zone


@pytest.mark.parametrize("ip, addrs", [("203.0.113.5/24", {}), ("if-untrust", {"if-untrust": "<ip-netmask>203.0.113.5/24</ip-netmask>"})])
def test_interface_address_ip_with_mask_is_the_interface_address_not_a_pool(monkeypatch, ip, addrs):
    # interface-address/ip holds the interface's own address with its mask; it is one address, never a /24 pool
    nat = ("<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/2</interface>"
           f"<ip>{ip}</ip></interface-address></dynamic-ip-and-port></source-translation>")
    r, _ = _run(monkeypatch, nat, Flow(src="10.0.0.5", dst="8.8.8.8", dst_port=443), "ethernet1/1", addresses=addrs)
    assert r.flow.src == "203.0.113.5" and r.hops[0].nat.endswith("SNAT -> 203.0.113.5")
