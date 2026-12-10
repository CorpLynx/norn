"""The live AWS map for the web UI (D22), built from the demo lab's simulated AWS. Nothing here talks to AWS."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from norn.demo import install, lab, sim_aws
from norn.drivers import aws
from norn.drivers.aws import AwsEnv
from norn.engine import Tracer
from norn.models import Flow
from norn.readonly import _AWS_ALLOWED, AWS_IAM_PREFIX, aws_operation_allowed
from norn.web import aws_map
from norn.web.topology import Locator, overlay

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def inv() -> Any:
    return install()


@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    m = copy.deepcopy(sim_aws.AWS)
    monkeypatch.setattr(sim_aws, "AWS", m)
    return m


def by_kind(topo: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [n for n in topo["nodes"] if n["kind"] == kind]


def test_groups_nest_account_vpc_subnet(inv: Any) -> None:
    t = aws_map.build_aws_map(inv)
    g = {x["id"]: x for x in t["groups"]}
    assert {x["kind"] for x in g.values()} == {"aws", "vpc", "subnet"}
    for x in g.values():
        if x["kind"] == "aws":
            assert "parent" not in x
            continue
        p = g[x["parent"]]
        assert p["kind"] == {"vpc": "aws", "subnet": "vpc"}[x["kind"]]
        assert p["x"] <= x["x"] and p["y"] <= x["y"] and x["x"] + x["w"] <= p["x"] + p["w"] and x["y"] + x["h"] <= p["y"] + p["h"]
    vpc = next(x for x in g.values() if x["kind"] == "vpc")
    assert "/16" in vpc["label"]
    sub = next(x for x in g.values() if x["kind"] == "subnet")
    assert "/" in sub["label"] and "us-east-1" in sub["meta"]
    for n in t["nodes"]:  # every node with a group sits inside its box
        if n.get("group"):
            b = g[n["group"]]
            assert b["x"] <= n["x"] <= b["x"] + b["w"] and b["y"] <= n["y"] <= b["y"] + b["h"], n["id"]


def test_infrastructure_nodes_and_links(inv: Any) -> None:
    t = aws_map.build_aws_map(inv)
    ids = {n["id"] for n in t["nodes"]}
    assert len(by_kind(t, "tgw")) == 1 and len(by_kind(t, "natgw")) == 1 and len(by_kind(t, "nlb")) == 1
    assert len(by_kind(t, "vpce")) == 1 and "internet" in ids and by_kind(t, "igw")
    pairs = {frozenset((lk["a"], lk["b"])) for lk in t["links"]}
    tgw, nlb, ep = by_kind(t, "tgw")[0]["id"], by_kind(t, "nlb")[0]["id"], by_kind(t, "vpce")[0]["id"]
    assert sum(1 for lk in t["links"] if tgw in (lk["a"], lk["b"]) and lk.get("kind") == "attachment") == 3  # three VPC attachments
    assert frozenset((ep, nlb)) in pairs  # endpoint -> its service NLB
    assert any(nlb in p and any(n["kind"] == "host" and n["id"] in p for n in t["nodes"]) for p in pairs)  # NLB -> target
    igw = by_kind(t, "igw")[0]["id"]
    assert frozenset((igw, "internet")) in pairs and frozenset((by_kind(t, "natgw")[0]["id"], igw)) in pairs
    assert all(lk["a"] in ids and lk["b"] in ids for lk in t["links"])
    nlb_detail = json.dumps(by_kind(t, "nlb")[0]["detail"])
    assert "TCP:443" in nlb_detail and "tools-tg" in nlb_detail and "healthy" in nlb_detail


def test_internet_sits_above_the_accounts_over_its_gateways(inv: Any) -> None:
    t = aws_map.build_aws_map(inv)
    nodes = {n["id"]: n for n in t["nodes"]}
    inet, igws = nodes["internet"], by_kind(t, "igw")
    accounts = [g for g in t["groups"] if g["kind"] == "aws"]
    assert all(inet["y"] + 40 < g["y"] for g in accounts)  # its own row, above every account box
    assert min(g["x"] for g in accounts) <= inet["x"] <= max(g["x"] + g["w"] for g in accounts)  # not off to the right
    assert inet["x"] == round(sum(n["x"] for n in igws) / len(igws))


def test_default_vpc_folds_its_empty_subnets_and_unnamed_vpcs_do_not_repeat_the_id(inv: Any, model: dict[str, Any]) -> None:
    owner = model["vpcs"][0]["OwnerId"]
    model["vpcs"].append({"VpcId": "vpc-0000000000000dead", "CidrBlock": "172.31.0.0/16", "OwnerId": owner, "State": "available",
                          "IsDefault": True})
    for k, az in enumerate("abcdef"):
        model["subnets"].append({"SubnetId": f"subnet-00000000000000d{k}", "VpcId": "vpc-0000000000000dead",
                                 "CidrBlock": f"172.31.{16 * k}.0/20", "AvailabilityZone": f"us-east-1{az}", "OwnerId": owner})
    eni = copy.deepcopy(next(e for e in model["enis"] if e["NetworkInterfaceId"] == lab.ENI["web01"]))  # one host: the VPC is drawn
    eni.update({"NetworkInterfaceId": "eni-0000000000000dead", "SubnetId": "subnet-00000000000000d0", "VpcId": "vpc-0000000000000dead",
                "PrivateIpAddress": "172.31.0.9", "PrivateIpAddresses": [{"PrivateIpAddress": "172.31.0.9", "Primary": True}]})
    eni.pop("Attachment")
    model["enis"].append(eni)
    t = aws_map.build_aws_map(inv)
    g = {x["id"]: x for x in t["groups"]}
    dflt = g["g-vpc-vpc-0000000000000dead"]
    assert dflt["label"].startswith("default VPC") and "5 empty subnets not drawn" in dflt["meta"]
    assert [x["id"] for x in t["groups"] if x.get("parent") == dflt["id"]] == ["g-sub-subnet-00000000000000d0"]  # no empty subnet boxes
    assert "vpc-router-vpc-0000000000000dead" in {n["id"] for n in t["nodes"]}  # its router is still drawn
    for x in t["groups"]:
        if x["kind"] == "vpc" and x["label"].startswith("vpc-"):
            assert x["label"].split(" ")[0] not in x["meta"], x  # the id is in the title once, not again in the meta line


def test_instance_names_come_from_describe_instances_and_sgs_show(inv: Any, model: dict[str, Any]) -> None:
    for r in model["instances"]:
        for i in r["Instances"]:
            if i["InstanceId"] == lab.TOOLS01_INSTANCE:
                i["Tags"] = [{"Key": "Name", "Value": "renamed-tools"}]
    t = aws_map.build_aws_map(inv)
    labels = {n["label"] for n in t["nodes"]}
    assert "renamed-tools" in labels and "web01" in labels
    web = next(n for n in t["nodes"] if n["label"] == "web01")
    sgs = next(s for s in web["detail"] if s["title"] == "Security groups")["rows"]
    assert sgs[0][0].startswith("web-tier") and "tcp/443 from 10.0.0.0/8" in sgs[0][1]
    assert "web-tier" in web["find"] and "10.20.1.50" in web["ips"]
    fw = next(n for n in t["nodes"] if n.get("devices") == ["fw-aws-1"])  # inventory device placed on its instance's ENIs
    assert fw["kind"] == "firewall" and lab.ENI["fw-trust"] in fw["ids"]


def test_failing_account_shows_a_note_and_never_raises(inv: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    real = sim_aws.Backend.call

    def call(self: Any, account: str, region: str, op: str, params: dict[str, Any]) -> dict[str, Any]:
        if account == lab.ACCT_PROD:
            raise sim_aws.SimAwsError("UnauthorizedOperation: not allowed to " + op)
        if op == "describe_load_balancers":
            raise sim_aws.SimAwsError("AccessDenied: elb")
        return real(self, account, region, op, params)

    monkeypatch.setattr(sim_aws.Backend, "call", call)
    t = aws_map.build_aws_map(inv)
    acct = next(n for n in t["nodes"] if n["id"] == f"aws-{lab.ACCT_PROD}")
    assert acct["kind"] == "error" and acct["sub"].startswith("could not read: ") and "UnauthorizedOperation" in acct["sub"]
    assert any(g["id"] == f"g-aws-{lab.ACCT_PROD}" for g in t["groups"])  # still drawn
    assert t["notes"] and t["counts"]["read_failures"] == len(t["notes"])
    other = next(n for n in t["nodes"] if n["id"] == f"aws-{lab.ACCT_SHARED}")
    assert other["kind"] == "account" and "reads failed" in other["sub"]
    assert not by_kind(t, "nlb")  # the failed call is reported, not guessed around


def test_hops_light_the_most_specific_node(inv: Any) -> None:
    t = aws_map.build_aws_map(inv)
    nodes = {n["id"]: n for n in t["nodes"]}
    flow = Flow(src="10.20.1.50", dst=lab.EP_TOOLS_IP, protocol="tcp", dst_port=443)
    trace = Tracer(inv).trace(flow).to_dict()
    ov = overlay(t, trace)
    by_comp: dict[str, set[str]] = {}
    for h in trace["Hops"]:
        nid = ov["hop_nodes"][str(h["index"])]
        assert nid is not None, (h["component"], h["node"])
        by_comp.setdefault(h["component"], set()).add(nodes[nid]["kind"])
    assert by_comp["interface-endpoint"] == {"vpce"} and by_comp["nlb"] == {"nlb"} and by_comp["target-group"] == {"nlb"}
    assert by_comp["route-table"] == {"vpc-router"} and by_comp["nacl"] == {"vpc-router"}
    assert nodes[ov["hop_nodes"]["1"]]["label"] == "web01"  # source: exact address
    assert nodes[ov["path"][-1]]["label"] == "tools01"  # the target behind the NLB
    # a hybrid flow crosses the TGW and the VM-Series
    trace = Tracer(inv).trace(Flow(src="10.1.10.25", dst="10.20.1.50", protocol="tcp", dst_port=443)).to_dict()
    ov = overlay(t, trace)
    kinds = [nodes[n]["kind"] for n in ov["path"] if n in nodes]
    assert "tgw" in kinds and "firewall" in kinds
    loc = Locator(t)
    assert nodes[loc.hop({"domain": "aws", "component": "tgw-route-table", "node": "tgw-rtb-x", "location": {"tgw": lab.TGW}}, {})]["kind"] == "tgw"


def test_an_address_claimed_by_two_nodes_is_not_attributed() -> None:
    topo = {"nodes": [{"id": "a", "ips": ["10.0.0.5"]}, {"id": "b", "ips": ["10.0.0.5"]}, {"id": "c", "ips": ["10.0.0.6"]}]}
    loc = Locator(topo)
    assert loc.by_ip("10.0.0.5") is None and loc.by_ip("10.0.0.6") == "c"


def test_aws_text_is_cleaned_and_the_ui_escapes_it(inv: Any, model: dict[str, Any]) -> None:
    evil = '<img src=x onerror=alert(1)> \x00 ' + "A" * 300
    for r in model["instances"]:
        for i in r["Instances"]:
            i["Tags"] = [{"Key": "Name", "Value": evil}]
    t = aws_map.build_aws_map(inv)
    names = [n.get("full", n["label"]) for n in t["nodes"] if n["kind"] in ("host", "firewall")]
    assert names and all("\x00" not in x and " " not in x and len(x) <= 80 for x in names)
    blob = json.dumps(t)
    assert " " not in blob and "\\u0000" not in blob
    html = (ROOT / "src" / "norn" / "web" / "static" / "app.html").read_text()
    # every interpolation of map text in the group, node and detail renderers goes through esc()
    for snippet in ("${esc(g.label)}", "${esc(g.meta)}", "${esc(n.full || n.label)}", "${esc(sec.title)}",
                    "${esc(r[0])}", "${esc(r[1])}", "${esc(i)}"):
        assert snippet in html, snippet
    sec = html[html.index("function detailHtml"): html.index("function deviceHops")]
    assert "${sec." not in sec.replace("${sec.rows", "").replace("${sec.items", "")  # no raw sec.* interpolation


def test_big_subnet_is_capped_with_a_more_node(inv: Any, model: dict[str, Any]) -> None:
    base = next(e for e in model["enis"] if e["NetworkInterfaceId"] == lab.ENI["web01"])
    for k in range(40):
        e = copy.deepcopy(base)
        e["NetworkInterfaceId"] = f"eni-{k:017x}"
        e["PrivateIpAddress"] = f"10.20.1.{100 + k}"
        e["PrivateIpAddresses"] = [{"PrivateIpAddress": e["PrivateIpAddress"], "Primary": True}]
        e.pop("Attachment")
        e["Description"] = f"lambda {k}"
        model["enis"].append(e)
    t = aws_map.build_aws_map(inv)
    more = next(n for n in t["nodes"] if n["id"].startswith("more-"))
    assert more["label"].startswith("+") and "10.20.1.139" in more["ips"]
    assert Locator(t).by_ip("10.20.1.139") == more["id"]


def test_allowlist_policy_and_size_agree() -> None:
    assert aws_operation_allowed("ec2", "DescribeInstances")
    for bad in ("RunInstances", "TerminateInstances", "DescribeInstanceAttribute", "GetConsoleOutput", "DescribeInternetGateways"):
        assert not aws_operation_allowed("ec2", bad)
    expected = {f"{AWS_IAM_PREFIX.get(s, s)}:{o}" for s, o in _AWS_ALLOWED if s != "sts"}
    for p in (ROOT / "iam" / "norn-readonly-policy.json", ROOT / "src" / "norn" / "data" / "norn-readonly-policy.json"):
        assert set(json.loads(p.read_text())["Statement"][0]["Action"]) == expected
    doc = aws.session_policy()
    assert doc is not None and "ec2:DescribeInstances" in doc and len(doc) <= 2048


def test_every_map_call_goes_through_awsenv_and_is_read_only(inv: Any) -> None:
    env = AwsEnv(inv)
    aws_map.build_aws_map(inv, env=env)
    ops = {e.request.split()[0] for e in env.evidence}
    assert "ec2.describe_instances" in ops
    assert all(o.split(".")[1].startswith("describe_") for o in ops)


# ---- layout: folded default VPCs, region boxes, packing --------------------------------------
def _vpc(vid: str, region: str, default: bool = False, name: str = "") -> dict[str, Any]:
    v: dict[str, Any] = {"VpcId": vid, "CidrBlock": "10.%d.0.0/16" % (int(vid[-3:], 16) % 250), "State": "available", "IsDefault": default}
    if name:
        v["Tags"] = [{"Key": "Name", "Value": name}]
    return v


def _igw_rtb(vid: str) -> dict[str, Any]:
    return {"RouteTableId": "rtb-" + vid[4:], "VpcId": vid, "Associations": [{"Main": True}],
            "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-" + vid[4:]}]}


def _regions(inv: Any, spec: list[tuple[str, list[dict[str, Any]]]], igw: bool = True, **extra: list[dict[str, Any]]) -> list[aws_map.Region]:
    acct = inv.aws_accounts[0].account_id
    out = []
    for region, vpcs in spec:
        d: dict[str, list[dict[str, Any]]] = {"vpcs": vpcs, "rtbs": [_igw_rtb(v["VpcId"]) for v in vpcs] if igw else []}
        d.update(extra)
        out.append(aws_map.Region(acct, region, d=d))
    return out


def check_groups(t: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every group inside its parent, no two siblings overlapping."""
    g = {x["id"]: x for x in t["groups"]}
    for x in g.values():
        if x.get("parent"):
            p = g[x["parent"]]
            assert p["x"] <= x["x"] and p["y"] <= x["y"] and x["x"] + x["w"] <= p["x"] + p["w"] and x["y"] + x["h"] <= p["y"] + p["h"], x["id"]
    sibs: dict[Any, list[dict[str, Any]]] = {}
    for x in g.values():
        sibs.setdefault(x.get("parent"), []).append(x)
    for xs in sibs.values():
        for i, p in enumerate(xs):
            for q in xs[i + 1:]:
                assert p["x"] + p["w"] <= q["x"] or q["x"] + q["w"] <= p["x"] or p["y"] + p["h"] <= q["y"] or q["y"] + q["h"] <= p["y"], (p["id"], q["id"])
    return g


def test_empty_default_vpcs_fold_into_one_node(inv: Any) -> None:
    regions = [f"r-{i:02d}-1" for i in range(15)]
    spec = [(r, [_vpc(f"vpc-{i:017x}", r, default=True)]) for i, r in enumerate(regions)]
    spec.append(("us-east-1", [_vpc("vpc-0000000000000a001", "us-east-1", name="real")]))
    t = aws_map.build_map(inv, _regions(inv, spec))
    acct = inv.aws_accounts[0].account_id
    node = next(n for n in t["nodes"] if n["id"] == f"defaults-{acct}")
    assert node["label"] == "15 default VPCs" and node["sub"] == "empty · not drawn" and node["kind"] == "vpc-router" and not node["minor"]
    assert node["group"] == f"g-aws-{acct}"
    assert set(node["vpcs"]) == {f"vpc-{i:017x}" for i in range(15)}
    for i in range(15):
        vid = f"vpc-{i:017x}"
        assert f"vpc-router-{vid}" in node["ids"] and "igw-" + vid[4:] in node["ids"] and vid in node["find"]
    assert regions[3] in node["find"]
    assert [r[0] for r in node["detail"][0]["rows"]] == sorted(regions)
    ids = {n["id"] for n in t["nodes"]}
    assert not any(i.endswith(f"{k:017x}"[1:]) and i.startswith(("igw-", "vpc-router-")) for i in ids for k in range(15))
    assert all(lk["a"] in ids and lk["b"] in ids for lk in t["links"])
    assert "internet" in ids  # the real VPC still reaches the Internet
    g = check_groups(t)
    assert [x["id"] for x in g.values() if x["kind"] == "vpc"] == ["g-vpc-vpc-0000000000000a001"]
    assert not any(x["kind"] == "region" for x in g.values())
    assert t["counts"]["vpcs"] == 16
    assert next(n for n in t["nodes"] if n["id"] == f"aws-{acct}")["sub"].startswith("16 VPCs")


def test_internet_node_goes_when_every_gateway_is_folded(inv: Any) -> None:
    t = aws_map.build_map(inv, _regions(inv, [("us-east-1", [_vpc("vpc-0000000000000b001", "us-east-1", default=True)])]))
    ids = {n["id"] for n in t["nodes"]}
    assert "internet" not in ids and any(i.startswith("defaults-") for i in ids)
    assert next(n for n in t["nodes"] if n["id"].startswith("defaults-"))["label"] == "1 default VPC"
    assert all(g["y"] < 100 for g in t["groups"] if g["kind"] == "aws")  # no row reserved for it
    check_groups(t)


def test_default_vpc_with_a_host_is_still_drawn(inv: Any) -> None:
    vid = "vpc-0000000000000c001"
    sub = {"SubnetId": "subnet-0000000000000c001", "VpcId": vid, "CidrBlock": "10.9.0.0/24", "AvailabilityZone": "us-east-1a"}
    eni = {"NetworkInterfaceId": "eni-0000000000000c001", "SubnetId": sub["SubnetId"], "VpcId": vid, "PrivateIpAddress": "10.9.0.5",
           "PrivateIpAddresses": [{"PrivateIpAddress": "10.9.0.5"}], "Description": "thing"}
    t = aws_map.build_map(inv, _regions(inv, [("us-east-1", [_vpc(vid, "us-east-1", default=True)])], subnets=[sub], enis=[eni]))
    g = check_groups(t)
    assert f"g-vpc-{vid}" in g and f"g-sub-{sub['SubnetId']}" in g
    assert not any(n["id"].startswith("defaults-") for n in t["nodes"])


def test_regions_get_boxes_only_with_two_or_more(inv: Any) -> None:
    acct = inv.aws_accounts[0].account_id
    spec = [("eu-west-1", [_vpc("vpc-0000000000000d001", "eu-west-1", name="a")]),
            ("us-east-1", [_vpc("vpc-0000000000000d002", "us-east-1", name="b"), _vpc("vpc-0000000000000d003", "us-east-1", name="c")])]
    t = aws_map.build_map(inv, _regions(inv, spec))
    g = check_groups(t)
    regs = [x for x in g.values() if x["kind"] == "region"]
    assert {x["id"] for x in regs} == {f"g-region-{acct}-eu-west-1", f"g-region-{acct}-us-east-1"}
    assert all(x["parent"] == f"g-aws-{acct}" for x in regs)
    assert next(x for x in regs if x["label"] == "us-east-1")["meta"] == "2 VPCs"
    assert regs[0]["label"] == "us-east-1"  # more drawn VPCs first
    assert g["g-vpc-vpc-0000000000000d001"]["parent"] == f"g-region-{acct}-eu-west-1"
    assert g["g-vpc-vpc-0000000000000d003"]["parent"] == f"g-region-{acct}-us-east-1"
    t = aws_map.build_map(inv, _regions(inv, spec[1:]))
    g = check_groups(t)
    assert not any(x["kind"] == "region" for x in g.values())
    assert g["g-vpc-vpc-0000000000000d002"]["parent"] == f"g-aws-{acct}"


def test_a_tgw_attached_vpc_sits_above_an_unattached_one(inv: Any) -> None:
    acct = inv.aws_accounts[0].account_id
    vpcs = [_vpc(f"vpc-0000000000000e{i:03x}", "us-east-1", name=f"a-{i}") for i in range(6)]
    attached = vpcs[-1]["VpcId"]  # the last by name, so only the attachment can lift it
    tgw = {"TransitGatewayId": "tgw-0000000000000e001", "OwnerId": acct, "State": "available"}
    att = {"TransitGatewayAttachmentId": "tgw-attach-0000000000000e001", "TransitGatewayId": tgw["TransitGatewayId"],
           "ResourceType": "vpc", "ResourceId": attached, "State": "available"}
    t = aws_map.build_map(inv, _regions(inv, [("us-east-1", vpcs)], igw=False, tgws=[tgw], tgw_atts=[att]))
    g = check_groups(t)
    assert any(lk["b"] == tgw["TransitGatewayId"] or lk["a"] == tgw["TransitGatewayId"] for lk in t["links"])
    ys = {x["id"]: x["y"] for x in g.values() if x["kind"] == "vpc"}
    assert all(ys[f"g-vpc-{attached}"] <= y for y in ys.values())


def test_twelve_vpcs_in_one_region_make_a_wide_block_not_a_column(inv: Any) -> None:
    vpcs = [_vpc(f"vpc-0000000000000f{i:03x}", "us-east-1", name=f"v{i:02d}") for i in range(12)]
    t = aws_map.build_map(inv, _regions(inv, [("us-east-1", vpcs)]))
    check_groups(t)
    assert len([x for x in t["groups"] if x["kind"] == "vpc"]) == 12
    ratio = t["size"][0] / t["size"][1]
    assert 0.8 <= ratio <= 3, t["size"]


def test_shelf_wraps_and_handles_wide_boxes_and_nothing() -> None:
    offs, w, h = aws_map._shelf([(100, 10), (100, 30), (100, 20)], 250, 10)
    assert offs == [(0, 0), (110, 0), (0, 40)] and w == 210 and h == 60
    offs, w, h = aws_map._shelf([(50, 10), (400, 20), (50, 10)], 250, 10)  # the wide one gets a row of its own
    assert offs == [(0, 0), (0, 20), (0, 50)] and w == 400 and h == 60
    assert aws_map._shelf([], 250, 10) == ([], 0.0, 0.0)
    assert aws_map._shelf([(80, 5)], 250, 10) == ([(0, 0)], 80, 5)


def test_linked_vpcs_share_the_top_row():
    from norn.web.aws_map import _pack_lead_row
    sizes = [(400.0, 300.0)] * 3 + [(200.0, 100.0)] * 6
    offs, w, h = _pack_lead_row(sizes, 3)
    assert {y for _x, y in offs[:3]} == {0.0}  # the three linked boxes in one row, however wide
    assert all(y > 0 for _x, y in offs[3:])
    assert w >= 3 * 400 and h > 300
    assert _pack_lead_row(sizes, 1) == __import__("norn.web.aws_map", fromlist=["_pack"])._pack(sizes)


def test_gateway_label_wording_and_label_max(inv: Any) -> None:
    t = aws_map.build_aws_map(inv)
    igw = by_kind(t, "igw")[0]
    assert igw["label"] == "Internet gateway" and igw["sub"] == igw["id"] == igw["ids"][0] and igw["sub"].startswith("igw-")
    assert aws_map.LABEL_MAX == 20
    b = aws_map._Build(inv, [])
    whole = b.add({"id": "x1", "label": "n" * 20, "sub": "", "kind": "generic"})
    assert whole["label"] == "n" * 20 and "full" not in whole
    cut = b.add({"id": "x2", "label": "norn-lab app endpoint", "sub": "", "kind": "generic"})
    assert len(cut["label"]) == 20 and cut["label"].endswith("…")
    assert cut["label"] == "norn-lab app endpoi…" and cut["full"] == "norn-lab app endpoint"


def test_plural_wording_and_default_route_link_labels(inv: Any) -> None:
    for n in (1, 3):
        subs = [{"SubnetId": f"subnet-00000000000000e{k}", "VpcId": "vpc-0000000000000d001", "CidrBlock": f"10.1.{k}.0/24",
                 "AvailabilityZone": "us-east-1a"} for k in range(n)]
        rtbs = [_igw_rtb("vpc-0000000000000d001")]
        rtbs[0]["Associations"] = [{"Main": False, "SubnetId": s["SubnetId"]} for s in subs]
        t = aws_map.build_map(inv, _regions(inv, [("us-east-1", [_vpc("vpc-0000000000000d001", "us-east-1", name="a")])], subnets=subs))
        router = next(x for x in t["nodes"] if x["id"] == "vpc-router-vpc-0000000000000d001")
        assert router["sub"] == ("1 subnet" if n == 1 else f"{n} subnets")
        labels = [lk.get("label") for lk in t["links"] if "vpc-router-vpc-0000000000000d001" in (lk["a"], lk["b"]) and lk.get("label", "").startswith("0.0.0.0/0")]
        assert labels == (["0.0.0.0/0"] if n == 1 else [f"0.0.0.0/0 · {n} subnets"]), labels


def test_plural_helper_and_empty_subnet_wording() -> None:
    assert aws_map._plural(1, "empty subnet") == "1 empty subnet" and aws_map._plural(5, "empty subnet") == "5 empty subnets"


def test_vpc_subnet_region_groups_are_findable(inv: Any) -> None:
    acct = inv.aws_accounts[0].account_id
    subs = [{"SubnetId": "subnet-00000000000000e1", "VpcId": "vpc-0000000000000d002", "CidrBlock": "10.2.1.0/24", "AvailabilityZone": "us-east-1a",
             "Tags": [{"Key": "Name", "Value": "web"}]}]
    spec = [("eu-west-1", [_vpc("vpc-0000000000000d001", "eu-west-1", name="a")]),
            ("us-east-1", [_vpc("vpc-0000000000000d002", "us-east-1", name="b")])]
    t = aws_map.build_map(inv, _regions(inv, spec, subnets=subs))
    g = {x["id"]: x for x in t["groups"]}
    v = g["g-vpc-vpc-0000000000000d002"]
    assert v["find"][:2] == ["vpc-0000000000000d002", "b"] and v["find"][-1] == "us-east-1" and v["cidrs"] and set(v["cidrs"]) <= set(v["find"])
    r = g[f"g-region-{acct}-us-east-1"]
    assert r["find"] == ["us-east-1"] and "cidrs" not in r
    s = next(x for x in t["groups"] if x["kind"] == "subnet")
    assert s["find"] == ["subnet-00000000000000e1", "web", "10.2.1.0/24", "us-east-1a"] and s["cidrs"] == ["10.2.1.0/24"]


def test_page_find_covers_groups() -> None:
    page = (ROOT / "src/norn/web/static/app.html").read_text()
    assert "S.topo.groups" in page[page.index("function findNodes"):page.index("function renderFind")]
    for text in ('placeholder="Find device, VPC, subnet or IP"', 'aria-label="Find a device, VPC or subnet by name or IP address"',
                 'aria-label="Matches"', "Nothing matches", "li[data-g]", ".group.found rect"):
        assert text in page, text


def test_find_list_shows_whole_box_names_and_ranks_boxes_first(inv: Any) -> None:
    t = aws_map.build_aws_map(inv)
    for g in t["groups"]:
        if g["kind"] in ("vpc", "subnet"):
            assert "…" not in g["full"] and g["full"].split(" · ")[-1] in " ".join(g["cidrs"]) + " " + g["label"]
    page = (ROOT / "src" / "norn" / "web" / "static" / "app.html").read_text()
    assert "h.g.full || h.g.label" in page and "rank(a) - rank(b)" in page


# ---- VPC peering and Site-to-Site VPN ----------------------------------------------------------
def _pcx(pid: str, a: str, b: str, state: str = "active", b_owner: str = "999999999999") -> dict[str, Any]:
    return {"VpcPeeringConnectionId": pid, "Status": {"Code": state},
            "RequesterVpcInfo": {"VpcId": a, "OwnerId": "111111111111", "Region": "us-east-1", "CidrBlock": "10.1.0.0/16"},
            "AccepterVpcInfo": {"VpcId": b, "OwnerId": b_owner, "Region": "us-east-1", "CidrBlock": "10.2.0.0/16"}}


def _build(inv: Any, regions: list[aws_map.Region]) -> dict[str, Any]:
    return aws_map.build_map(inv, regions)


def test_peering_between_two_drawn_vpcs_is_one_link(inv: Any) -> None:
    a, b = "vpc-00000000000000a01", "vpc-00000000000000b02"
    regs = _regions(inv, [("us-east-1", [_vpc(a, "us-east-1"), _vpc(b, "us-east-1")])], pcx=[_pcx("pcx-1", a, b)])
    regs += _regions(inv, [("us-west-2", [])], pcx=[_pcx("pcx-1", a, b)])  # the other side reports it too
    t = _build(inv, regs)
    links = [lk for lk in t["links"] if lk.get("kind") == "peering"]
    assert len(links) == 1 and {links[0]["a"], links[0]["b"]} == {f"vpc-router-{a}", f"vpc-router-{b}"}
    assert links[0]["label"] == "peering"
    router = next(n for n in t["nodes"] if n["id"] == f"vpc-router-{a}")
    sec = next(s for s in router["detail"] if s["title"] == "Peering")
    assert sec["rows"][0][0] == "pcx-1" and b in sec["rows"][0][1] and "10.2.0.0/16" in sec["rows"][0][1]


def test_peering_state_in_label_and_deleted_draws_nothing(inv: Any) -> None:
    a, b = "vpc-00000000000000a01", "vpc-00000000000000b02"
    vpcs = [_vpc(a, "us-east-1"), _vpc(b, "us-east-1")]
    t = _build(inv, _regions(inv, [("us-east-1", vpcs)], pcx=[_pcx("pcx-1", a, b, "pending-acceptance")]))
    assert [lk["label"] for lk in t["links"] if lk.get("kind") == "peering"] == ["peering · pending-acceptance"]
    for state in ("deleted", "rejected", "failed", "expired"):
        t = _build(inv, _regions(inv, [("us-east-1", vpcs)], pcx=[_pcx("pcx-1", a, b, state)]))
        assert not [lk for lk in t["links"] if lk.get("kind") == "peering"]
        assert not [n for n in t["nodes"] if n["id"].startswith("peer-")]


def test_peering_to_an_undrawn_vpc_adds_a_peer_node(inv: Any) -> None:
    a, far = "vpc-00000000000000a01", "vpc-0000000000000ff09"
    t = _build(inv, _regions(inv, [("us-east-1", [_vpc(a, "us-east-1")])], pcx=[_pcx("pcx-9", a, far)]))
    n = next(n for n in t["nodes"] if n["id"] == f"peer-{far}")
    assert n["label"] == "Peer VPC" and n["kind"] == "vpc-router" and n["ids"] == [far, "pcx-9"]
    assert far in n["sub"] and "999999999999" in n["sub"] and "us-east-1" in n["sub"] and n["detail"]
    assert "x" in n and "y" in n
    assert [(lk["a"], lk["b"], lk["kind"]) for lk in t["links"] if lk.get("kind") == "peering"] == [(f"vpc-router-{a}", n["id"], "peering")]


def _vpn_regions(inv: Any, statuses: list[str]) -> list[aws_map.Region]:
    v = "vpc-00000000000000a01"
    tg = {"TransitGatewayId": "tgw-0abc", "State": "available", "OwnerId": inv.aws_accounts[0].account_id}
    vpn = {"VpnConnectionId": "vpn-0111", "CustomerGatewayId": "cgw-0222", "TransitGatewayId": "tgw-0abc", "State": "available",
           "Type": "ipsec.1",
           "VgwTelemetry": [{"OutsideIpAddress": f"203.0.113.{i + 1}", "Status": s} for i, s in enumerate(statuses)]}
    return _regions(inv, [("us-east-1", [_vpc(v, "us-east-1")])], tgws=[tg], vpns=[vpn], cgws=[
        {"CustomerGatewayId": "cgw-0222", "IpAddress": "198.51.100.10", "State": "available"}],
        tgw_atts=[{"TransitGatewayAttachmentId": "tgw-attach-0333", "TransitGatewayId": "tgw-0abc", "ResourceType": "vpn",
                   "ResourceId": "vpn-0111", "State": "available"}])


def test_tgw_vpn_draws_customer_gateway_and_link(inv: Any) -> None:
    t = _build(inv, _vpn_regions(inv, ["DOWN", "DOWN"]))
    cgw = next(n for n in t["nodes"] if n["id"] == "cgw-0222")
    assert cgw["label"] == "Customer gateway" and cgw["sub"] == "198.51.100.10" and cgw["kind"] == "router"
    assert cgw["ids"] == ["cgw-0222", "vpn-0111"] and cgw["addrs"] == [{"if": "cgw-0222", "ip": "198.51.100.10"}]
    text = json.dumps(cgw["detail"])
    assert "tgw-0abc (tgw-attach-0333)" in text and "203.0.113.1" in text and "ipsec.1" in text
    assert not any(w in text.lower() for w in ("presharedkey", "pre_shared", "configuration"))
    vpn_rows = next(s for s in cgw["detail"] if s["title"] == "VPN vpn-0111")["rows"]
    assert ["203.0.113.1", "DOWN"] in vpn_rows and ["203.0.113.2", "DOWN"] in vpn_rows
    lk = next(lk for lk in t["links"] if lk.get("kind") == "vpn")
    assert {lk["a"], lk["b"]} == {"tgw-0abc", "cgw-0222"}
    assert lk["label"] == "VPN · 0/2 tunnels up" and lk["oper"] == "down"
    acct = next(n for n in t["nodes"] if n["id"] == f"aws-{inv.aws_accounts[0].account_id}")
    assert ["Site-to-Site VPNs", "1"] in acct["detail"][0]["rows"]
    inet_row = [g for g in t["groups"] if g["kind"] == "aws"]
    assert all(cgw["y"] + 40 < g["y"] for g in inet_row)


def test_tgw_vpn_with_one_tunnel_up(inv: Any) -> None:
    t = _build(inv, _vpn_regions(inv, ["UP", "DOWN"]))
    lk = next(lk for lk in t["links"] if lk.get("kind") == "vpn")
    assert lk["label"] == "VPN · 1/2 tunnels up" and lk["oper"] == "up"


def test_deleted_vpn_draws_nothing(inv: Any) -> None:
    regs = _vpn_regions(inv, ["DOWN"])
    regs[0].d["vpns"][0]["State"] = "deleted"
    t = _build(inv, regs)
    assert not [n for n in t["nodes"] if n["id"] == "cgw-0222"] and not [lk for lk in t["links"] if lk.get("kind") == "vpn"]


def test_page_has_the_down_class_and_link_styles() -> None:
    html = (ROOT / "src/norn/web/static/app.html").read_text(encoding="utf-8")
    assert '${l.oper === "down" ? " down" : ""}' in html
    for rule in (".link.vpn line,.link.vpn path{stroke-dasharray:7 5}", ".link.peering line,.link.peering path{stroke:#6f86b3}",
                 ".link.down line,.link.down path{opacity:.6}"):
        assert rule in html
