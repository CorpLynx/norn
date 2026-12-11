"""AWS verdict fixes: internet gateway / VGW exits, prefix-list read failures, security-group references across VPCs,
and network ACL ICMP on a return flow. Everything runs against the demo lab's simulated AWS."""

import copy
from typing import Any

import pytest

from norn.demo import install, lab, sim_aws
from norn.drivers import aws
from norn.engine import Tracer
from norn.errors import Cancelled, DeadlineExceeded, DeviceError
from norn.models import Flow, Outcome, Status
from norn.steps import AwsAt

ACCT, REGION = lab.ACCT_NET, lab.REGION
FW_UNTRUST = lab.ENI["fw-untrust"]


@pytest.fixture
def inv() -> Any:
    return install()


@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    m = copy.deepcopy(sim_aws.AWS)
    monkeypatch.setattr(sim_aws, "AWS", m)
    return m


def _eni(model: dict[str, Any], eni_id: str) -> dict[str, Any]:
    return next(e for e in model["enis"] if e["NetworkInterfaceId"] == eni_id)


def _walk(inv: Any, flow: Flow, subnet: str | None = None) -> Any:
    env = aws.AwsEnv(inv)
    sub = subnet or _eni(sim_aws.AWS, FW_UNTRUST)["SubnetId"]
    return aws.AwsWalker(env, inv).walk(AwsAt(kind="subnet", account=ACCT, region=REGION, resource_id=sub), flow)


# ---- 1. internet gateway -----------------------------------------------------------------------------------
def test_igw_with_public_ip_and_global_destination_exits(inv: Any, model: dict[str, Any]) -> None:
    r = _walk(inv, Flow("10.100.2.10", "52.94.236.248", "tcp", 443))
    assert r.outcome is Outcome.EXITED, r.reason
    assert r.hops[-1].component == "internet-gateway" and "198.51.100.60" in r.hops[-1].summary


@pytest.mark.parametrize("dst", ["172.16.5.5", "192.168.50.5", "224.0.0.1"])
def test_igw_never_exits_a_non_public_destination(inv: Any, model: dict[str, Any], dst: str) -> None:
    r = _walk(inv, Flow("10.100.2.10", dst, "tcp", 443))
    assert r.outcome is Outcome.INCOMPLETE and r.hops[-1].status is Status.UNKNOWN
    assert "internet gateway" in r.reason or "igw-" in r.reason


def test_igw_blocks_a_source_eni_without_public_ip(inv: Any, model: dict[str, Any]) -> None:
    eni = _eni(model, FW_UNTRUST)
    eni.pop("Association", None)
    for pa in eni["PrivateIpAddresses"]:
        pa.pop("Association", None)
    r = _walk(inv, Flow("10.100.2.10", "52.94.236.248", "tcp", 443))
    assert r.outcome is Outcome.BLOCKED
    assert r.hops[-1].status is Status.BLOCK and "no public IPv4" in r.hops[-1].summary


def test_igw_unknown_when_source_eni_is_not_found(inv: Any, model: dict[str, Any]) -> None:
    r = _walk(inv, Flow("10.100.2.99", "52.94.236.248", "tcp", 443))
    assert r.outcome is Outcome.INCOMPLETE and r.hops[-1].status is Status.UNKNOWN


@pytest.mark.parametrize(("public", "outcome"), [("203.0.113.50", Outcome.EXITED), (None, Outcome.BLOCKED)])
def test_igw_after_nat_gateway_uses_the_nat_public_ip(inv: Any, model: dict[str, Any], public: str | None,
                                                      outcome: Outcome) -> None:
    walker = aws.AwsWalker(aws.AwsEnv(inv), inv)
    vpc = lab.VPC_INSP
    walker._nat_public[(vpc, "10.100.2.200")] = public  # what _via_nat records (a private NAT gateway has no public IP)
    r = walker._exit_igw(ACCT, REGION, vpc, "igw-1", Flow("10.100.2.200", "52.94.236.248", "tcp", 443), [])
    assert r.outcome is outcome


# ---- 2. VGW / VPN exit without a link ----------------------------------------------------------------------
def _vgw_route(model: dict[str, Any], cidr: str) -> None:
    rtb = next(t for t in model["route_tables"] if t["RouteTableId"] == lab.rid("rtb", "insp-fw-rt"))
    rtb["Routes"].append({"DestinationCidrBlock": cidr, "GatewayId": "vgw-0123456789abcdef0", "State": "active"})


def test_vgw_exit_to_an_inventory_network_without_a_link_is_incomplete(inv: Any, model: dict[str, Any]) -> None:
    _vgw_route(model, "10.1.20.0/24")
    r = _walk(inv, Flow("10.100.2.10", "10.1.20.10", "tcp", 22))
    assert r.outcome is Outcome.INCOMPLETE and r.hops[-1].component == "exit"
    assert r.hops[-1].status is Status.UNKNOWN and "add a link" in r.reason


def test_vgw_exit_to_a_public_destination_without_a_link_still_exits(inv: Any, model: dict[str, Any]) -> None:
    _vgw_route(model, "52.0.0.0/8")
    r = _walk(inv, Flow("10.100.2.10", "52.94.236.248", "tcp", 443))
    assert r.outcome is Outcome.EXITED


# ---- 3. prefix lists -----------------------------------------------------------------------------------------
def _failing_prefix_reads(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    real = aws.AwsEnv.call

    def call(self: Any, account_id: str, region: str, op: str, service: str = "ec2", **params: Any) -> Any:
        if op == "get_managed_prefix_list_entries":
            raise exc
        return real(self, account_id, region, op, service, **params)

    monkeypatch.setattr(aws.AwsEnv, "call", call)


def test_prefix_list_read_failure_is_a_device_error(inv: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _failing_prefix_reads(monkeypatch, RuntimeError("AccessDenied"))
    with pytest.raises(DeviceError, match="pl-1"):
        aws.AwsEnv(inv).prefix_list(ACCT, REGION, "pl-1")


@pytest.mark.parametrize("exc", [Cancelled("x"), DeadlineExceeded("x")])
def test_prefix_list_never_swallows_cancel_or_deadline(inv: Any, monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    _failing_prefix_reads(monkeypatch, exc)
    with pytest.raises(type(exc)):
        aws.AwsEnv(inv).prefix_list(ACCT, REGION, "pl-1")


def test_unreadable_prefix_list_route_ends_incomplete_not_blocked(inv: Any, model: dict[str, Any],
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    rtb = next(t for t in model["route_tables"] if t["RouteTableId"] == lab.rid("rtb", "prod-rt"))
    rtb["Routes"].append({"DestinationPrefixListId": "pl-0abc", "TransitGatewayId": lab.TGW, "State": "active"})
    _failing_prefix_reads(monkeypatch, RuntimeError("AccessDenied"))
    r = Tracer(inv).trace(Flow("10.20.1.50", "10.30.1.53", "udp", 53))
    assert r.outcome is Outcome.INCOMPLETE
    assert any(h.status is Status.UNKNOWN for h in r.hops)


def test_unreadable_prefix_list_in_a_security_group_is_not_a_deny(inv: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _failing_prefix_reads(monkeypatch, RuntimeError("AccessDenied"))
    groups = [{"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                                     "PrefixListIds": [{"PrefixListId": "pl-1"}]}]}]
    with pytest.raises(DeviceError):
        aws.evaluate_sg(aws.AwsEnv(inv), ACCT, REGION, groups, egress=False, peer_ip="10.0.0.1", peer_sgs=set(),
                        flow=Flow("10.0.0.1", "10.0.0.2", "tcp", 22))


# ---- 4. security-group references -----------------------------------------------------------------------------
def _ref_groups(**pair: Any) -> list[dict[str, Any]]:
    return [{"GroupId": "sg-own", "GroupName": "own", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "UserIdGroupPairs": [{"GroupId": "sg-peer", **pair}]}]}]


def _sg(inv: Any, groups: list[dict[str, Any]], **kw: Any) -> aws.Decision:
    return aws.evaluate_sg(aws.AwsEnv(inv), ACCT, REGION, groups, egress=False, peer_ip="10.9.9.9",
                           peer_sgs={"sg-peer"}, flow=Flow("10.9.9.9", "10.1.1.1", "tcp", 22), **kw)


def test_same_vpc_reference_matches(inv: Any) -> None:
    assert _sg(inv, _ref_groups(), own_vpc="vpc-a", peer_vpc="vpc-a").allowed


def test_cross_vpc_reference_is_uncertain_not_allowed(inv: Any) -> None:
    d = _sg(inv, _ref_groups(), own_vpc="vpc-a", peer_vpc="vpc-b")
    assert not d.allowed and d.uncertain and "sg-peer" in d.detail


def test_reference_without_vpc_information_is_uncertain(inv: Any) -> None:
    assert _sg(inv, _ref_groups()).uncertain


def test_reference_over_a_crossed_active_peering_matches(inv: Any) -> None:
    pair = {"VpcPeeringConnectionId": "pcx-1", "PeeringStatus": "active"}
    assert _sg(inv, _ref_groups(**pair), own_vpc="vpc-a", peer_vpc="vpc-b", crossed_pcx=frozenset({"pcx-1"})).allowed
    assert _sg(inv, _ref_groups(**pair), own_vpc="vpc-a", peer_vpc="vpc-b").uncertain  # peering not on this path


def test_cidr_rule_beats_an_uncertain_reference(inv: Any) -> None:
    groups = _ref_groups()
    groups[0]["IpPermissions"][0]["IpRanges"] = [{"CidrIp": "10.9.0.0/16"}]
    d = _sg(inv, groups, own_vpc="vpc-a", peer_vpc="vpc-b")
    assert d.allowed and not d.uncertain


def test_reference_across_the_tgw_is_not_a_confident_pass(inv: Any, model: dict[str, Any]) -> None:
    dns = next(g for g in model["security_groups"] if g["GroupName"] == "dns-resolvers")
    web = next(g for g in model["security_groups"] if g["GroupName"] == "web-tier")
    dns["IpPermissions"] = [{"IpProtocol": "udp", "FromPort": 53, "ToPort": 53, "IpRanges": [], "Ipv6Ranges": [],
                             "PrefixListIds": [], "UserIdGroupPairs": [{"GroupId": web["GroupId"]}]}]
    r = Tracer(inv).trace(Flow("10.20.1.50", "10.30.1.53", "udp", 53))
    assert r.outcome is Outcome.INCOMPLETE, r.reason
    sg_hop = next(h for h in r.hops if h.component == "security-group" and h.ingress == lab.ENI["dns01"])
    assert sg_hop.status is Status.UNKNOWN and "not verified" in (sg_hop.policy or "")


def test_same_vpc_reference_in_the_lab_still_passes(inv: Any) -> None:
    r = Tracer(inv).trace(Flow("10.20.1.50", "10.20.2.10", "tcp", 5432))
    hop = next(h for h in r.hops if h.component == "security-group" and h.ingress == lab.ENI["db01"])
    assert hop.status is Status.PASS and "references" in (hop.policy or "")


# ---- 5. network ACL ICMP on a return flow -----------------------------------------------------------------------
def _nacl(type_code: int | None) -> dict[str, Any]:
    entry: dict[str, Any] = {"RuleNumber": 100, "Egress": False, "RuleAction": "allow", "CidrBlock": "0.0.0.0/0",
                             "Protocol": "1"}
    if type_code is not None:
        entry["IcmpTypeCode"] = {"Type": type_code, "Code": -1}
    return {"NetworkAclId": "acl-1", "Entries": [entry]}


def _icmp(nacl: dict[str, Any], reply: bool) -> bool:
    return aws.evaluate_nacl(nacl, egress=False, peer_ip="10.0.0.5", protocol="icmp", port=None, reply=reply).allowed


def test_nacl_echo_request_rule_matches_request_not_reply() -> None:
    assert _icmp(_nacl(8), reply=False) and not _icmp(_nacl(8), reply=True)


def test_nacl_echo_reply_rule_matches_reply_not_request() -> None:
    assert _icmp(_nacl(0), reply=True) and not _icmp(_nacl(0), reply=False)


def test_nacl_any_icmp_rule_matches_both() -> None:
    assert _icmp(_nacl(-1), reply=True) and _icmp(_nacl(-1), reply=False) and _icmp(_nacl(None), reply=True)
