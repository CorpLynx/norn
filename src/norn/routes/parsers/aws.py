"""AWS: VPC route tables, Transit Gateway route tables and what their routes point at.

A capture is JSON. The collector writes one file per account and region:

    {"routeviewer": "aws", "account": {"id": "111111111111", "name": "network"}, "region": "us-east-1",
     "data": {"Vpcs": [...], "Subnets": [...], "RouteTables": [...], "TransitGateways": [...],
              "TransitGatewayAttachments": [...], "TransitGatewayVpcAttachments": [...],
              "TransitGatewayPeeringAttachments": [...],
              "TransitGatewayRouteTables": {"tgw-rtb-...": {"Routes": [...], "AdditionalRoutesAvailable": false}},
              "VpnConnections": [...], "CustomerGateways": [...], "VpnGateways": [...],
              "VpcPeeringConnections": [...], "NatGateways": [...], "NetworkInterfaces": [...],
              "VpcEndpoints": [...], "PrefixLists": {"pl-...": ["10.0.0.0/8", ...]},
              "InternetGateways": [...], "EgressOnlyInternetGateways": [...], "Instances": [...],
              "SecurityGroups": [...]}}

NetworkInterfaces, Instances and SecurityGroups are not routing: they say what owns an address (an
instance, a load balancer, an endpoint...), for lookups and walks to show. Security groups are kept as names
only (their Name tag or group name); their rules are never read here: `norn trace run` evaluates them.

Every key under "data" is the EC2 API's own answer, so a file can also be assembled by hand from
``aws ec2 describe-...`` output. A bare ``aws ec2 describe-route-tables`` answer ({"RouteTables": [...]})
is accepted too.

All AWS files are built together: a VPC route in one account points at a transit gateway whose
route-table associations are only visible from the account that owns it.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..model import Anchor, Device, Gateway, Group, Host, NextHop, Route, Snapshot, Table, network

DATA_KEYS = (
    "Vpcs",
    "Subnets",
    "RouteTables",
    "TransitGateways",
    "TransitGatewayAttachments",
    "TransitGatewayVpcAttachments",
    "TransitGatewayPeeringAttachments",
    "TransitGatewayRouteTables",
    "VpnConnections",
    "CustomerGateways",
    "VpnGateways",
    "VpcPeeringConnections",
    "NatGateways",
    "NetworkInterfaces",
    "VpcEndpoints",
    "PrefixLists",
    "InternetGateways",
    "EgressOnlyInternetGateways",
    "Instances",
    "SecurityGroups",
)


@dataclass
class RegionData:
    account: str
    account_name: str
    region: str
    data: dict[str, Any]
    source: str
    collected: str = ""  # ISO time the file was written, when it says
    notes: list[str] = field(default_factory=list)  # what the collector could not read


@dataclass
class _Index:
    """Every capture's objects keyed by id, so a route in one account can find a transit gateway, attachment or peer
    VPC described in another. First seen wins (setdefault), except a transit gateway, where its owner's view wins."""

    vpcs: dict[str, tuple[dict[str, Any], RegionData]] = field(default_factory=dict)
    subnets: dict[str, dict[str, Any]] = field(default_factory=dict)
    rtbs: dict[str, tuple[dict[str, Any], RegionData]] = field(default_factory=dict)
    subnet_rtb: dict[str, str] = field(default_factory=dict)
    main_rtb: dict[str, str] = field(default_factory=dict)
    edge_rtb: dict[str, str] = field(default_factory=dict)  # gateway id -> route table (edge association)
    tgws: dict[str, tuple[dict[str, Any], RegionData]] = field(default_factory=dict)
    attachments: dict[str, dict[str, Any]] = field(default_factory=dict)
    assoc: dict[str, set[str]] = field(default_factory=dict)  # attachment -> TGW route tables it is associated with
    vpc_attachments: dict[str, dict[str, Any]] = field(default_factory=dict)
    tgw_rtbs: dict[str, tuple[str, dict[str, Any], RegionData]] = field(default_factory=dict)  # id -> (tgw, data, rd)
    vpns: dict[str, dict[str, Any]] = field(default_factory=dict)
    cgws: dict[str, dict[str, Any]] = field(default_factory=dict)
    vgws: dict[str, dict[str, Any]] = field(default_factory=dict)
    pcxs: dict[str, dict[str, Any]] = field(default_factory=dict)
    nats: dict[str, dict[str, Any]] = field(default_factory=dict)
    enis: dict[str, dict[str, Any]] = field(default_factory=dict)
    instance_enis: dict[str, list[str]] = field(default_factory=dict)
    endpoints: dict[str, dict[str, Any]] = field(default_factory=dict)
    prefix_lists: dict[str, list[str]] = field(default_factory=dict)
    igws: dict[str, dict[str, Any]] = field(default_factory=dict)  # internet and egress-only gateways
    instances: dict[str, dict[str, Any]] = field(default_factory=dict)
    sgs: dict[str, dict[str, Any]] = field(default_factory=dict)


TARGET_KEYS = (
    "GatewayId",
    "NatGatewayId",
    "TransitGatewayId",
    "VpcPeeringConnectionId",
    "NetworkInterfaceId",
    "InstanceId",
    "EgressOnlyInternetGatewayId",
    "LocalGatewayId",
    "CarrierGatewayId",
    "CoreNetworkArn",
)


def looks_like(text: str) -> bool:
    head = text[:4000].lstrip()
    if not head.startswith("{"):
        return False
    return '"routeviewer": "aws"' in head or any(f'"{k}"' in head for k in ("RouteTables", "TransitGatewayRouteTables"))


def load(text: str, source: str = "") -> RegionData:
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError(f"{source}: AWS capture must be a JSON object")
    if doc.get("routeviewer") == "aws":
        acct = doc.get("account") or {}
        data = doc.get("data") or {}
        return RegionData(
            str(acct.get("id", "")),
            str(acct.get("name", "")),
            str(doc.get("region", "")),
            data,
            source,
            collected=str(doc.get("collected") or ""),
            notes=[str(n) for n in doc.get("notes") or []],
        )
    data = {k: v for k, v in doc.items() if k in DATA_KEYS}
    if not data:
        raise ValueError(f"{source}: no AWS data found (expected keys such as RouteTables)")
    owner = next((r.get("OwnerId", "") for r in data.get("RouteTables", []) if r.get("OwnerId")), "")
    region = ""
    for s in data.get("Subnets", []):
        az = s.get("AvailabilityZone", "")
        if az:
            region = az[:-1]
            break
    return RegionData(owner, "", region, data, source)


def name_tag(obj: dict[str, Any]) -> str:
    for t in obj.get("Tags", []) or []:
        if t.get("Key") == "Name":
            return str(t.get("Value", ""))
    return ""


def build(regions: list[RegionData]) -> Snapshot:
    """All AWS captures together -> devices (VPCs, transit gateways), tables (VPC and TGW route tables), gateways,
    hosts, and anchors for the addresses AWS answers itself (each subnet's .1 router, VPN tunnel ends)."""
    snap = Snapshot()
    ix = _index(regions, snap)
    groups: dict[str, Group] = {}

    def group(account: str, region: str, name: str = "") -> str:
        gid = f"aws:{account or 'unknown'}:{region or 'unknown'}"
        if gid not in groups:
            label = f"{name or account or 'AWS'} · {region or 'unknown region'}"
            groups[gid] = Group(id=gid, name=label, kind="aws-region", meta={"account": account, "region": region})
        elif name and groups[gid].name.startswith(account):
            groups[gid].name = f"{name} · {region}"
        return gid

    names = {rd.account: rd.account_name for rd in regions if rd.account_name}
    for rd in regions:
        group(rd.account, rd.region, rd.account_name)
        snap.sources.append(
            {"file": rd.source, "platform": "aws", "device": f"{rd.account_name or rd.account} {rd.region}",
             "account": rd.account, "region": rd.region}
        )

    gateways: dict[str, Gateway] = {}

    def gateway(gid: str, **kw: Any) -> Gateway:
        if gid not in gateways:
            gateways[gid] = Gateway(id=gid, **kw)
        return gateways[gid]

    # ---- VPCs and their route tables --------------------------------------------------------------
    for vpc_id, (vpc, rd) in ix.vpcs.items():
        cidrs = [a.get("CidrBlock") for a in vpc.get("CidrBlockAssociationSet", []) if a.get("CidrBlock")]
        cidrs += [a.get("Ipv6CidrBlock") for a in vpc.get("Ipv6CidrBlockAssociationSet", []) if a.get("Ipv6CidrBlock")]
        if not cidrs and vpc.get("CidrBlock"):
            cidrs = [vpc["CidrBlock"]]
        owner = vpc.get("OwnerId") or rd.account
        snap.devices.append(
            Device(
                id=f"aws:vpc:{vpc_id}",
                name=name_tag(vpc) or vpc_id,
                platform="aws",
                kind="vpc",
                group=group(owner, rd.region, names.get(owner, "")),
                meta={"vpc_id": vpc_id, "cidrs": cidrs, "account": owner, "region": rd.region},
                source=rd.source,
            )
        )

    for rtb_id, (rtb, rd) in ix.rtbs.items():
        vpc_id = rtb.get("VpcId", "")
        dev = f"aws:vpc:{vpc_id}"
        if vpc_id not in ix.vpcs:  # route tables without their VPC (a bare describe-route-tables file)
            owner = rtb.get("OwnerId") or rd.account
            snap.devices.append(
                Device(
                    id=dev,
                    name=vpc_id,
                    platform="aws",
                    kind="vpc",
                    group=group(owner, rd.region),
                    meta={"vpc_id": vpc_id, "account": owner, "region": rd.region},
                    source=rd.source,
                )
            )
            ix.vpcs[vpc_id] = ({"VpcId": vpc_id}, rd)
        subnets = []
        edges = []
        main = False
        for a in rtb.get("Associations", []) or []:
            if a.get("Main"):
                main = True
            if a.get("SubnetId"):
                s = ix.subnets.get(a["SubnetId"], {})
                subnets.append(
                    {
                        "id": a["SubnetId"],
                        "cidr": s.get("CidrBlock", ""),
                        "name": name_tag(s),
                        "az": s.get("AvailabilityZone", ""),
                    }
                )
            if a.get("GatewayId"):
                edges.append(a["GatewayId"])
        # A main route table also serves every subnet of its VPC that has no explicit association.
        if main:
            implicit = [s for s, sub in ix.subnets.items() if sub.get("VpcId") == vpc_id and s not in ix.subnet_rtb]
            for s in implicit:
                sub = ix.subnets[s]
                subnets.append(
                    {
                        "id": s,
                        "cidr": sub.get("CidrBlock", ""),
                        "name": name_tag(sub),
                        "az": sub.get("AvailabilityZone", ""),
                        "implicit": True,
                    }
                )
        t = Table(
            id=f"aws:rtb:{rtb_id}",
            device=dev,
            name=name_tag(rtb) or rtb_id,
            kind="vpc-route-table",
            meta={
                "route_table_id": rtb_id,
                "vpc": vpc_id,
                "main": main,
                "subnets": subnets,
                "edge_associations": edges,
                "account": rtb.get("OwnerId") or rd.account,
                "region": rd.region,
                "propagating_vgws": [p.get("GatewayId") for p in rtb.get("PropagatingVgws", []) or []],
            },
        )
        for r in rtb.get("Routes", []) or []:
            t.routes.extend(_vpc_routes(r, rtb, rd, ix, gateway, snap))
        snap.tables.append(t)

    # ---- Transit gateways ---------------------------------------------------------------------------
    for tgw_id, (tgw, rd) in ix.tgws.items():
        owner = tgw.get("OwnerId") or rd.account
        opts = tgw.get("Options", {}) or {}
        snap.devices.append(
            Device(
                id=f"aws:tgw:{tgw_id}",
                name=name_tag(tgw) or tgw_id,
                platform="aws",
                kind="tgw",
                group=group(owner, rd.region, names.get(owner, "")),
                meta={"tgw_id": tgw_id, "asn": opts.get("AmazonSideAsn"), "account": owner, "region": rd.region},
                source=rd.source,
            )
        )
    for rt_id, (tgw_id, rt, rd) in ix.tgw_rtbs.items():
        if tgw_id not in ix.tgws:
            snap.devices.append(
                Device(
                    id=f"aws:tgw:{tgw_id}",
                    name=tgw_id,
                    platform="aws",
                    kind="tgw",
                    group=group(rd.account, rd.region),
                    source=rd.source,
                )
            )
            ix.tgws[tgw_id] = ({"TransitGatewayId": tgw_id}, rd)
        associated = sorted(a for a, rts in ix.assoc.items() if rt_id in rts)
        t = Table(
            id=f"aws:tgw-rtb:{rt_id}",
            device=f"aws:tgw:{tgw_id}",
            name=rt.get("Name") or rt_id,
            kind="tgw-route-table",
            meta={
                "route_table_id": rt_id,
                "tgw": tgw_id,
                "account": rd.account,
                "region": rd.region,
                "associations": [_attachment_label(a, ix) for a in associated],
            },
        )
        if rt.get("AdditionalRoutesAvailable"):
            snap.warnings.append(f"{rt_id}: AWS returned the first 1000 routes only; the table is incomplete")
            t.meta["truncated"] = True
        for r in rt.get("Routes", []) or []:
            t.routes.extend(_tgw_routes(r, tgw_id, ix, gateway, snap))
        snap.tables.append(t)

    # ---- VPC routers: every subnet's .1 answers for the VPC (a VM-Series in a VPC routes to it) -----
    for sid, s in ix.subnets.items():
        net = network(s.get("CidrBlock", ""))
        rtb = ix.subnet_rtb.get(sid) or ix.main_rtb.get(s.get("VpcId", ""))
        if net and rtb and net.num_addresses > 4:
            snap.anchors.append(
                Anchor(ip=str(net.network_address + 1), to=f"aws:rtb:{rtb}", note=f"VPC router of {sid}")
            )

    snap.groups.extend(groups.values())
    snap.gateways.extend(gateways.values())
    snap.hosts = _hosts(ix)
    return snap


# ---- what owns the addresses: hosts and their security groups ------------------------------------------

ELB_KINDS = {"net": "nlb", "app": "alb", "gwy": "gwlb"}
_LAMBDA_SUFFIX = re.compile(r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _tagset_name(obj: dict[str, Any]) -> str:
    for t in obj.get("TagSet", []) or obj.get("Tags", []) or []:
        if t.get("Key") == "Name":
            return str(t.get("Value", ""))
    return ""


def _service_short(service: str) -> str:
    """com.amazonaws.us-east-1.ssm -> ssm; an endpoint service's own name is kept."""
    if service.startswith("com.amazonaws."):
        return service.split(".", 3)[-1]
    return service


# ENI descriptions are the only hint AWS gives about who owns an ENI, so these rules match on the text AWS writes
# ("ELB net/...", "VPC Endpoint Interface vpce-...", "AWS Lambda VPC ENI-..."); an unmatched one stays a plain ENI.
def _owner(e: dict[str, Any], ix: _Index, nat_by_eni: dict[str, dict[str, Any]]) -> tuple[str, str, str]:
    """(host key, kind, name) for an ENI: several ENIs of one load balancer or instance are one host."""
    eni_id = e["NetworkInterfaceId"]
    desc = str(e.get("Description") or "")
    itype = str(e.get("InterfaceType") or "")
    vpc = e.get("VpcId", "")
    inst = (e.get("Attachment") or {}).get("InstanceId", "")
    if inst:
        return f"aws:instance:{inst}", "instance", name_tag(ix.instances.get(inst, {})) or inst
    if desc.startswith("ELB "):  # "ELB net/prod-api/50dc6c495c0c9188", or "ELB my-classic-lb"
        lb = desc[4:]
        kind, _, rest = lb.partition("/")
        if not rest:
            return f"aws:lb:{lb}", "elb", lb
        return f"aws:lb:{lb}", ELB_KINDS.get(kind, "elb"), rest.split("/")[0]
    if itype == "nat_gateway" or eni_id in nat_by_eni:
        n = nat_by_eni.get(eni_id, {})
        nat_id = n.get("NatGatewayId", "")
        return f"aws:nat:{nat_id or eni_id}", "nat", name_tag(n) or nat_id or desc or eni_id
    last = desc.split()[-1] if desc.split() else ""
    if itype in ("vpc_endpoint", "gateway_load_balancer_endpoint") or desc.startswith("VPC Endpoint Interface"):
        ep_id = last if last.startswith("vpce-") else ""
        ep = ix.endpoints.get(ep_id, {})
        gwlb = itype == "gateway_load_balancer_endpoint" or ep.get("VpcEndpointType") == "GatewayLoadBalancer"
        name = name_tag(ep) or _service_short(ep.get("ServiceName", "")) or ep_id or eni_id
        return f"aws:vpce:{ep_id or eni_id}", "gwlb-endpoint" if gwlb else "vpce", name
    if itype == "lambda" or desc.startswith("AWS Lambda VPC ENI"):
        fn = _LAMBDA_SUFFIX.sub("", desc.removeprefix("AWS Lambda VPC ENI-")) or desc
        return f"aws:lambda:{vpc}:{fn}", "lambda", fn
    if desc.startswith("RDSNetworkInterface") or e.get("RequesterId") == "amazon-rds":
        return f"aws:eni:{eni_id}", "rds", _tagset_name(e) or "RDS database"
    if itype == "transit_gateway" or desc.startswith("Network Interface for Transit Gateway Attachment"):
        return f"aws:tgw-eni:{last}", "tgw-attachment", name_tag(ix.attachments.get(last, {})) or last
    if desc.startswith("Route 53 Resolver"):
        return f"aws:resolver:{last}", "resolver", desc.split(":", 1)[-1].strip() or desc
    return f"aws:eni:{eni_id}", "eni", _tagset_name(e) or desc or eni_id


def _hosts(ix: _Index) -> list[Host]:
    nat_by_eni = {
        a.get("NetworkInterfaceId", ""): n for n in ix.nats.values() for a in n.get("NatGatewayAddresses", []) or []
    }
    hosts: dict[str, Host] = {}
    for eni_id, e in ix.enis.items():
        key, kind, name = _owner(e, ix, nat_by_eni)
        vpc = e.get("VpcId", "")
        sid = e.get("SubnetId", "")
        sub = ix.subnets.get(sid, {})
        rtb = ix.subnet_rtb.get(sid) or ix.main_rtb.get(vpc, "")
        h = hosts.get(key)
        if h is None:
            h = hosts[key] = Host(
                id=key,
                name=name,
                kind=kind,
                device=f"aws:vpc:{vpc}" if vpc else "",
                table=f"aws:rtb:{rtb}" if rtb else "",
            )
        ips = [p["PrivateIpAddress"] for p in e.get("PrivateIpAddresses", []) or [] if p.get("PrivateIpAddress")]
        if not ips and e.get("PrivateIpAddress"):
            ips = [e["PrivateIpAddress"]]
        ips += [a["Ipv6Address"] for a in e.get("Ipv6Addresses", []) or [] if a.get("Ipv6Address")]
        publics = [(p.get("Association") or {}).get("PublicIp") for p in e.get("PrivateIpAddresses", []) or []] + [
            (e.get("Association") or {}).get("PublicIp")
        ]
        for ip in ips:
            if ip not in h.ips:
                h.ips.append(ip)
        label = " ".join(x for x in (sid, sub.get("CidrBlock", ""), name_tag(sub)) if x)
        if label and label not in h.subnets:
            h.subnets.append(label)
        for g in e.get("Groups", []) or []:
            gid = g.get("GroupId", "")
            name = name_tag(ix.sgs.get(gid, {})) or g.get("GroupName", "") or ix.sgs.get(gid, {}).get("GroupName", "")
            label = f"{name} ({gid})" if name and name != gid else gid
            if label and label not in h.security_groups:
                h.security_groups.append(label)
        h.meta.setdefault("enis", []).append(eni_id)
        for ip in publics:
            if ip and ip not in h.meta.setdefault("public_ips", []):
                h.meta["public_ips"].append(ip)
        if kind == "instance":
            inst = ix.instances.get((e.get("Attachment") or {}).get("InstanceId", ""), {})
            h.meta["instance"] = inst.get("InstanceId") or (e.get("Attachment") or {}).get("InstanceId", "")
            if inst.get("InstanceType"):
                h.meta["type"] = inst["InstanceType"]
            state = (inst.get("State") or {}).get("Name") if isinstance(inst.get("State"), dict) else inst.get("State")
            if state:
                h.meta["state"] = state
        elif e.get("Description") and kind not in ("eni",):
            h.meta.setdefault("description", e["Description"])
        if e.get("AvailabilityZone") and e["AvailabilityZone"] not in h.meta.setdefault("zones", []):
            h.meta["zones"].append(e["AvailabilityZone"])
    return sorted(hosts.values(), key=lambda h: (h.device, h.kind, h.name))


# ---- indexes -----------------------------------------------------------------------------------------


def _index(regions: list[RegionData], snap: Snapshot) -> _Index:
    ix = _Index()
    for rd in regions:
        d = rd.data
        for v in d.get("Vpcs", []) or []:
            ix.vpcs.setdefault(v["VpcId"], (v, rd))
        for s in d.get("Subnets", []) or []:
            ix.subnets.setdefault(s["SubnetId"], s)
        for r in d.get("RouteTables", []) or []:
            ix.rtbs.setdefault(r["RouteTableId"], (r, rd))
            for a in r.get("Associations", []) or []:
                if a.get("Main"):
                    ix.main_rtb[r.get("VpcId", "")] = r["RouteTableId"]
                if a.get("SubnetId"):
                    ix.subnet_rtb[a["SubnetId"]] = r["RouteTableId"]
                if a.get("GatewayId"):
                    ix.edge_rtb[a["GatewayId"]] = r["RouteTableId"]
        for t in d.get("TransitGateways", []) or []:
            # Prefer the owner's view (it carries the options).
            if t["TransitGatewayId"] not in ix.tgws or t.get("OwnerId") == rd.account:
                ix.tgws[t["TransitGatewayId"]] = (t, rd)
        for a in d.get("TransitGatewayAttachments", []) or []:
            att = a["TransitGatewayAttachmentId"]
            ix.attachments.setdefault(att, a)
            assoc = a.get("Association") or {}
            if assoc.get("TransitGatewayRouteTableId") and assoc.get("State", "associated") == "associated":
                ix.assoc.setdefault(att, set()).add(assoc["TransitGatewayRouteTableId"])
        for a in d.get("TransitGatewayVpcAttachments", []) or []:
            ix.vpc_attachments.setdefault(a["TransitGatewayAttachmentId"], a)
        for a in d.get("TransitGatewayPeeringAttachments", []) or []:
            ix.attachments.setdefault(a["TransitGatewayAttachmentId"], {**a, "ResourceType": "peering"})
        for rt_id, rt in (d.get("TransitGatewayRouteTables", {}) or {}).items():
            tgw = rt.get("TransitGatewayId") or ""
            if not tgw:
                tgw = next(
                    (
                        a.get("TransitGatewayId", "")
                        for a in d.get("TransitGatewayAttachments", []) or []
                        if (a.get("Association") or {}).get("TransitGatewayRouteTableId") == rt_id
                    ),
                    "",
                )
            ix.tgw_rtbs.setdefault(rt_id, (tgw or "tgw-unknown", rt, rd))
        for v in d.get("VpnConnections", []) or []:
            ix.vpns.setdefault(v["VpnConnectionId"], v)
        for c in d.get("CustomerGateways", []) or []:
            ix.cgws.setdefault(c["CustomerGatewayId"], c)
        for g in d.get("VpnGateways", []) or []:
            ix.vgws.setdefault(g["VpnGatewayId"], g)
        for p in d.get("VpcPeeringConnections", []) or []:
            ix.pcxs.setdefault(p["VpcPeeringConnectionId"], p)
        for n in d.get("NatGateways", []) or []:
            ix.nats.setdefault(n["NatGatewayId"], n)
        for e in d.get("NetworkInterfaces", []) or []:
            ix.enis.setdefault(e["NetworkInterfaceId"], e)
            inst = (e.get("Attachment") or {}).get("InstanceId")
            if inst:
                ix.instance_enis.setdefault(inst, []).append(e["NetworkInterfaceId"])
        for e in d.get("VpcEndpoints", []) or []:
            ix.endpoints.setdefault(e["VpcEndpointId"], e)
        for pl, cidrs in (d.get("PrefixLists", {}) or {}).items():
            ix.prefix_lists[pl] = list(cidrs)
        for g in d.get("InternetGateways", []) or []:
            ix.igws.setdefault(g["InternetGatewayId"], g)
        for g in d.get("EgressOnlyInternetGateways", []) or []:
            ix.igws.setdefault(g["EgressOnlyInternetGatewayId"], g)
        for i in d.get("Instances", []) or []:
            ix.instances.setdefault(i["InstanceId"], i)
        for g in d.get("SecurityGroups", []) or []:
            ix.sgs.setdefault(g["GroupId"], g)
    return ix


def _attachment_label(att_id: str, ix: _Index) -> str:
    a = ix.attachments.get(att_id, {})
    kind = a.get("ResourceType", "")
    res = a.get("ResourceId", "")
    name = name_tag(a)
    out = att_id
    if kind:
        out += f" ({kind}{' ' + res if res else ''})"
    if name:
        out += f" {name}"
    return out


def _prefixes(dest: str, pl: str, ix: _Index) -> list[tuple[str, str]]:
    """(prefix, prefix list) pairs; a prefix list expands to its entries."""
    if dest:
        net = network(dest)
        return [(str(net) if net else dest, "")]
    if pl:
        entries = ix.prefix_lists.get(pl)
        if entries:
            return [(str(network(e) or e), pl) for e in entries]
        return [(pl, pl)]  # entries not collected: shown, but never matches a lookup
    return []


# ---- VPC routes -----------------------------------------------------------------------------------


# One AWS route becomes one Route per prefix (a managed prefix list expands to its entries). The branch on the target
# key decides what `hop.to` points at: an internet gateway, VGW or VPC endpoint becomes a Gateway; a transit gateway
# or peering becomes the next table when it was collected, else a Gateway saying so; a NAT gateway or an appliance ENI
# continues into the table of the subnet it sits in. A blackhole route keeps its dead target but is a discard.
def _vpc_routes(
    r: dict[str, Any], rtb: dict[str, Any], rd: RegionData, ix: _Index, gateway: Any, snap: Snapshot
) -> list[Route]:
    vpc_id = rtb.get("VpcId", "")
    dev = f"aws:vpc:{vpc_id}"
    dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or ""
    prefixes = _prefixes(dest, r.get("DestinationPrefixListId", ""), ix)
    state = r.get("State", "active")
    origin = r.get("Origin", "")
    hop = NextHop()
    protocol = "propagated" if origin == "EnableVgwRoutePropagation" else "static"
    gw = r.get("GatewayId", "")
    if state == "blackhole":
        # The target is gone (a deleted gateway, attachment or instance): the route drops traffic.
        hop.target = next((str(r[k]) for k in TARGET_KEYS if r.get(k)), "")
        hop.discard = True
    elif gw == "local":
        protocol = "local"
        hop.target = "local"
    elif gw.startswith(("igw-", "eigw-")) or r.get("EgressOnlyInternetGatewayId"):
        gid = gw or r["EgressOnlyInternetGatewayId"]
        kind = "eigw" if gid.startswith("eigw-") else "igw"
        hop.target = gid
        hop.to = gateway(
            f"aws:gw:{gid}",
            name=name_tag(ix.igws.get(gid, {})) or gid,
            kind=kind,
            parent=dev,
            meta={"note": "internet gateway" if kind == "igw" else "egress-only internet gateway"},
        ).id
    elif gw.startswith("vgw-"):
        hop.target = gw
        hop.to = _vgw(gw, vpc_id, ix, gateway, snap).id
    elif gw.startswith("vpce-"):
        ep = ix.endpoints.get(gw, {})
        hop.target = gw
        # A Gateway Load Balancer endpoint hands traffic to the appliances behind it, which send it back to
        # the endpoint; from there the endpoint's own subnet's route table carries it on.
        gwlb = ep.get("VpcEndpointType") == "GatewayLoadBalancer"
        nxt: list[str] = []
        for sid in (ep.get("SubnetIds") or []) if gwlb else []:
            rt = ix.subnet_rtb.get(sid) or ix.main_rtb.get(vpc_id, "")
            if rt and f"aws:rtb:{rt}" not in nxt:
                nxt.append(f"aws:rtb:{rt}")
        hop.to = gateway(
            f"aws:gw:{gw}",
            name=name_tag(ep) or gw,
            kind="gwlb-endpoint" if gwlb else "vpce",
            parent=dev,
            next=nxt,
            meta={
                "type": ep.get("VpcEndpointType", ""),
                "service": ep.get("ServiceName", ""),
                "subnets": ep.get("SubnetIds", []) if gwlb else [],
            },
        ).id
    elif r.get("TransitGatewayId"):
        tgw = r["TransitGatewayId"]
        hop.target = tgw
        att = next(
            (
                a
                for a, v in ix.attachments.items()
                if v.get("ResourceType") == "vpc" and v.get("ResourceId") == vpc_id and v.get("TransitGatewayId") == tgw
            ),
            "",
        )
        rts = sorted(ix.assoc.get(att, set()))
        if rts and any(rt in ix.tgw_rtbs for rt in rts):
            hop.to = f"aws:tgw-rtb:{next(rt for rt in rts if rt in ix.tgw_rtbs)}"
        else:
            hop.to = gateway(
                f"aws:gw:{tgw}:{vpc_id}",
                name=f"{tgw} (association not collected)",
                kind="tgw-attachment",
                parent=dev,
                meta={"tgw": tgw, "attachment": att},
            ).id
    elif r.get("VpcPeeringConnectionId"):
        pcx_id = r["VpcPeeringConnectionId"]
        hop.target = pcx_id
        pcx = ix.pcxs.get(pcx_id, {})
        sides = [(pcx.get("RequesterVpcInfo") or {}).get("VpcId"), (pcx.get("AccepterVpcInfo") or {}).get("VpcId")]
        peer = next((v for v in sides if v and v != vpc_id), "")
        peer_rtb = ix.main_rtb.get(peer, "")
        if peer_rtb:
            hop.to = f"aws:rtb:{peer_rtb}"
        else:
            hop.to = gateway(
                f"aws:gw:{pcx_id}",
                name=name_tag(pcx) or pcx_id,
                kind="pcx",
                parent=dev,
                meta={"peer_vpc": peer or "not collected"},
            ).id
    elif r.get("NatGatewayId"):
        nat_id = r["NatGatewayId"]
        hop.target = nat_id
        nat = ix.nats.get(nat_id, {})
        nat_rtb = ix.subnet_rtb.get(nat.get("SubnetId", "")) or ix.main_rtb.get(nat.get("VpcId", ""), "")
        addrs = [a.get("PrivateIp") for a in nat.get("NatGatewayAddresses", []) if a.get("PrivateIp")]
        public = [a.get("PublicIp") for a in nat.get("NatGatewayAddresses", []) if a.get("PublicIp")]
        hop.to = gateway(
            f"aws:gw:{nat_id}",
            name=name_tag(nat) or nat_id,
            kind="nat",
            parent=dev,
            next=[f"aws:rtb:{nat_rtb}"] if nat_rtb else [],
            meta={
                "subnet": nat.get("SubnetId", ""),
                "private_ips": addrs,
                "public_ips": public,
                "type": nat.get("ConnectivityType", ""),
            },
        ).id
    elif r.get("NetworkInterfaceId") or r.get("InstanceId"):
        eni_id = r.get("NetworkInterfaceId") or (ix.instance_enis.get(r.get("InstanceId", "")) or [""])[0]
        hop.target = eni_id or r.get("InstanceId", "")
        eni = ix.enis.get(eni_id, {})
        ips = [p.get("PrivateIpAddress") for p in eni.get("PrivateIpAddresses", []) if p.get("PrivateIpAddress")]
        ips = ips or ([eni["PrivateIpAddress"]] if eni.get("PrivateIpAddress") else [])
        inst = r.get("InstanceId") or (eni.get("Attachment") or {}).get("InstanceId", "")
        hop.to = gateway(
            f"aws:gw:{hop.target}",
            name=eni.get("Description") or inst or hop.target,
            kind="eni",
            parent=dev,
            match_ips=ips,
            meta={"eni": eni_id, "instance": inst, "private_ips": ips, "subnet": eni.get("SubnetId", "")},
        ).id
    elif r.get("CoreNetworkArn"):
        arn = r["CoreNetworkArn"]
        hop.target = arn
        hop.to = gateway(
            f"aws:gw:{arn.split('/')[-1]}", name="Cloud WAN core network", kind="cloudwan", meta={"arn": arn}
        ).id
    elif r.get("LocalGatewayId") or r.get("CarrierGatewayId"):
        gid = r.get("LocalGatewayId") or r.get("CarrierGatewayId")
        hop.target = gid
        hop.to = gateway(f"aws:gw:{gid}", name=gid, kind="gateway", parent=dev).id
    return [
        Route(
            prefix=p,
            protocol=protocol,
            code=origin,
            next_hops=[hop],
            state=state,
            origin=origin,
            prefix_list=pl,
            note="" if network(p) else "prefix list entries not collected",
        )
        for p, pl in prefixes
    ]


def _vgw(vgw_id: str, vpc_id: str, ix: _Index, gateway: Any, snap: Snapshot) -> Gateway:
    gid = f"aws:gw:{vgw_id}"
    vpcs = [
        a.get("VpcId") for a in (ix.vgws.get(vgw_id, {}).get("VpcAttachments") or []) if a.get("State") == "attached"
    ] or [vpc_id]
    nxt = []
    for v in vpcs:
        rtb = ix.edge_rtb.get(vgw_id) or ix.main_rtb.get(v or "", "")
        if rtb:
            nxt.append(f"aws:rtb:{rtb}")
    g: Gateway = gateway(
        gid,
        name=name_tag(ix.vgws.get(vgw_id, {})) or vgw_id,
        kind="vgw",
        parent=f"aws:vpc:{vpcs[0]}",
        next=nxt,
        pass_through=True,
        meta={"vpcs": vpcs},
    )
    for _vpn_id, vpn in ix.vpns.items():
        if vpn.get("VpnGatewayId") == vgw_id:
            _vpn_ips(vpn, gid, g, ix, snap)
    return g


def _vpn_ips(vpn: dict[str, Any], gid: str, g: Gateway, ix: _Index, snap: Snapshot) -> None:
    """Tie a VPN to the devices at the far end: the customer side's tunnel inside address and public IP."""
    tunnels = []
    for t in (vpn.get("Options") or {}).get("TunnelOptions", []) or []:
        cidr = t.get("TunnelInsideCidr")
        net = network(cidr) if cidr else None
        outside = t.get("OutsideIpAddress", "")
        if net and isinstance(net, ipaddress.IPv4Network):
            hosts = list(net.hosts())
            if len(hosts) >= 2:
                aws_side, cgw_side = str(hosts[0]), str(hosts[1])
                snap.anchors.append(Anchor(ip=aws_side, to=gid, note=f"{vpn['VpnConnectionId']} tunnel {outside}"))
                if cgw_side not in g.match_ips:
                    g.match_ips.append(cgw_side)
        if outside:
            snap.anchors.append(Anchor(ip=outside, to=gid, note=f"{vpn['VpnConnectionId']} outside address"))
        tunnels.append({"outside": outside, "inside": cidr or ""})
    for t in vpn.get("VgwTelemetry", []) or []:
        status = t.get("Status")
        for tun in tunnels:
            if tun["outside"] == t.get("OutsideIpAddress"):
                tun["status"] = status or ""
    cgw = ix.cgws.get(vpn.get("CustomerGatewayId", ""), {})
    if cgw.get("IpAddress") and cgw["IpAddress"] not in g.match_ips:
        g.match_ips.append(cgw["IpAddress"])
    g.meta.setdefault("vpns", []).append(
        {
            "id": vpn.get("VpnConnectionId"),
            "customer_gateway": cgw.get("IpAddress", vpn.get("CustomerGatewayId", "")),
            "tunnels": tunnels,
            "state": vpn.get("State", ""),
        }
    )


# ---- TGW routes -----------------------------------------------------------------------------------


# A TGW route lists attachments; each becomes a next hop. A VPC attachment goes to the route table of its subnets (so an
# ECMP-like list is one hop per distinct table); a VPN or peering attachment is a pass-through Gateway that continues
# into the TGW route tables associated with that attachment, which is how a walk crosses to the far side.
def _tgw_routes(r: dict[str, Any], tgw_id: str, ix: _Index, gateway: Any, snap: Snapshot) -> list[Route]:
    dev = f"aws:tgw:{tgw_id}"
    prefixes = _prefixes(r.get("DestinationCidrBlock", ""), r.get("PrefixListId", ""), ix)
    state = r.get("State", "active")
    kind = r.get("Type", "")
    hops: list[NextHop] = []
    for a in r.get("TransitGatewayAttachments", []) or []:
        att = a.get("TransitGatewayAttachmentId", "")
        rtype = a.get("ResourceType", "") or ix.attachments.get(att, {}).get("ResourceType", "")
        res = a.get("ResourceId", "") or ix.attachments.get(att, {}).get("ResourceId", "")
        if rtype == "vpc":
            sub_ids = ix.vpc_attachments.get(att, {}).get("SubnetIds", []) or []
            rtbs = []
            for s in sub_ids:
                rt = ix.subnet_rtb.get(s) or ix.main_rtb.get(res, "")
                if rt and rt not in rtbs:
                    rtbs.append(rt)
            if not rtbs and ix.main_rtb.get(res):
                rtbs = [ix.main_rtb[res]]
            if rtbs:
                hops.extend(NextHop(target=att, interface=res, to=f"aws:rtb:{rt}") for rt in rtbs)
            else:
                hops.append(
                    NextHop(
                        target=att,
                        interface=res,
                        to=gateway(
                            f"aws:gw:{att}",
                            name=f"{res or att}",
                            kind="vpc-attachment",
                            parent=dev,
                            meta={"vpc": res, "note": "VPC not collected"},
                        ).id,
                    )
                )
        elif rtype == "vpn":
            gid = f"aws:gw:{res or att}"
            nxt = [f"aws:tgw-rtb:{rt}" for rt in sorted(ix.assoc.get(att, set())) if rt in ix.tgw_rtbs]
            g = gateway(
                gid,
                name=name_tag(ix.vpns.get(res, {})) or res or att,
                kind="vpn",
                parent=dev,
                next=nxt,
                pass_through=True,
                meta={"attachment": att},
            )
            if not g.meta.get("vpns") and res in ix.vpns:
                _vpn_ips(ix.vpns[res], gid, g, ix, snap)
            hops.append(NextHop(target=att, interface=res, to=g.id))
        elif rtype in ("peering", "tgw-peering"):
            nxt = [f"aws:tgw-rtb:{rt}" for rt in sorted(ix.assoc.get(att, set())) if rt in ix.tgw_rtbs]
            g = gateway(
                f"aws:gw:{att}",
                name=name_tag(ix.attachments.get(att, {})) or att,
                kind="tgw-peering",
                next=nxt,
                pass_through=True,
                meta={"attachment": att},
            )
            for rt in nxt:
                if rt not in g.next:
                    g.next.append(rt)
            hops.append(NextHop(target=att, to=g.id))
        else:
            label = {"direct-connect-gateway": "dxgw", "connect": "tgw-connect"}.get(rtype, rtype or "attachment")
            g = gateway(
                f"aws:gw:{res or att}",
                name=name_tag(ix.attachments.get(att, {})) or res or att,
                kind=label,
                parent=dev,
                meta={"attachment": att, "type": rtype, "resource": res},
            )
            hops.append(NextHop(target=att, interface=res, to=g.id))
    if state == "blackhole" or not hops:
        hops = [NextHop(discard=True)] if state == "blackhole" else hops
    return [
        Route(
            prefix=p,
            protocol=kind or "static",
            code=kind,
            next_hops=[NextHop(**h.__dict__) for h in hops],
            state=state,
            origin=kind,
            prefix_list=pl,
            note="" if network(p) else "prefix list entries not collected",
        )
        for p, pl in prefixes
    ]


def load_file(path: Path) -> RegionData:
    return load(path.read_text(), source=path.name)
