"""Return-flow reply semantics in Cisco ACLs, EXITED return paths, and the engine EXITED / loop-key rules."""

import pytest

from norn.demo import install
from norn.drivers.cisco_acl import evaluate_acl
from norn.engine import Tracer
from norn.models import Flow, Hop, Outcome, Status, SymmetryStatus, TraceResult
from norn.output import exit_code
from norn.steps import Egress
from norn.symmetry import compare, return_flow

HDR = "Extended IP access list T\n"
NEW = Flow(src="10.1.10.5", dst="10.1.20.5", protocol="tcp", src_port=40000, dst_port=443)
REPLY = Flow(src="10.1.20.5", dst="10.1.10.5", protocol="tcp", src_port=443, dst_port=40000, reply=True)


def acl(lines, flow):
    return evaluate_acl("T", HDR + "".join(f"    {x}\n" for x in lines), flow)


def test_return_flow_sets_reply():
    fwd = TraceResult(flow=NEW, outcome=Outcome.REACHABLE, reason="ok", hops=[])
    flow, _ = return_flow(fwd)
    assert flow.reply is True and not NEW.reply


def test_established_permits_a_reply_not_a_new_flow():
    lines = ["10 permit tcp any any established", "20 deny ip any any"]
    r = acl(lines, REPLY)
    assert r.action == "permit" and r.line.startswith("10") and r.certain
    n = acl(lines, NEW)
    assert n.action == "deny" and n.certain


def test_echo_reply_entry_matches_only_a_reply_icmp():
    lines = ["10 permit icmp any any echo-reply", "20 deny ip any any"]
    req = Flow(src="10.1.10.5", dst="10.1.20.5", protocol="icmp")
    rep = Flow(src="10.1.20.5", dst="10.1.10.5", protocol="icmp", reply=True)
    assert acl(lines, rep).action == "permit"
    assert acl(lines, req).action == "deny"
    assert acl(["10 permit icmp any any echo", "20 deny ip any any"], rep).action == "deny"


def test_match_any_flag_list_is_uncertain():
    r = acl(["10 permit tcp any any match-any +ack +syn", "20 deny ip any any"], NEW)
    assert r.uncertain and r.uncertain[0].startswith("10")


def test_precedence_qualifier_is_uncertain_for_icmp():
    r = acl(["10 deny ip any any precedence critical", "20 permit ip any any"],
            Flow(src="10.1.10.5", dst="10.1.20.5", protocol="icmp"))
    assert r.uncertain and r.uncertain[0].startswith("10")
    assert r.action == "permit" and not r.certain


def test_exited_return_is_unknown_and_exit_4():
    fwd = TraceResult(flow=NEW, outcome=Outcome.REACHABLE, reason="ok", hops=[
        Hop(domain="panos", node="fw", component="firewall", status=Status.PASS, summary="s",
            location={"serial": "S1"})])
    rflow, notes = return_flow(fwd)
    rres = TraceResult(flow=rflow, outcome=Outcome.EXITED, reason="left", hops=[])
    fwd.return_path = compare(fwd, rflow, rres, notes)
    rp = fwd.return_path
    assert rp.symmetry.status == SymmetryStatus.UNKNOWN
    assert any("leaves the known network" in d for d in rp.symmetry.details)
    assert not any("forward path only" in d for d in rp.symmetry.details)
    assert exit_code(fwd) == 4


@pytest.fixture
def tracer():
    return Tracer(install())


def egress(t, dst, nh):
    return t._resolve_egress(Egress(device="core-rtr1", interface="Gi0/0", next_hop=nh), Flow(src="10.1.10.5", dst=dst))


def test_public_next_hop_with_public_destination_exits(tracer):
    pos, out, why, hop = egress(tracer, "1.1.1.1", "8.8.4.4")
    assert out == Outcome.EXITED


@pytest.mark.parametrize("dst", ["10.99.0.1", "10.1.20.5"])
def test_public_next_hop_with_internal_destination_is_incomplete(tracer, dst):
    pos, out, why, hop = egress(tracer, dst, "8.8.4.4")
    assert out == Outcome.INCOMPLETE and hop.status == Status.UNKNOWN and hop.component == "next-hop"
    assert "internal" in why


def test_multicast_next_hop_is_not_exited(tracer):
    pos, out, why, hop = egress(tracer, "1.1.1.1", "224.0.0.5")
    assert out != Outcome.EXITED


@pytest.mark.parametrize("dst, outcome", [
    ("1.1.1.1", Outcome.EXITED),        # a public destination out the declared ISP link: exits
    ("192.168.77.5", Outcome.EXITED),   # private but in no inventory network: the declared link says where it goes
    ("10.1.20.5", Outcome.INCOMPLETE),  # a known internal network leaving via the ISP link: misroute, not verified
])
def test_declared_external_link_exits_unless_the_destination_is_a_known_internal_network(tracer, dst, outcome):
    nxt, term, why, hop = tracer._resolve_egress(Egress(device="fw-dc1", interface="ethernet1/4", next_hop=None),
                                                 Flow(src="10.1.10.5", dst=dst))
    assert nxt is None and term == outcome
    if outcome == Outcome.INCOMPLETE:
        assert hop.status == Status.UNKNOWN and "known internal network" in why


def test_loop_key_includes_ports():
    import inspect
    from norn import engine
    src = inspect.getsource(engine.Tracer._trace)
    assert "{flow.protocol}|{flow.src_port}|{flow.dst_port}" in src  # a port-only NAT revisit is not a loop
