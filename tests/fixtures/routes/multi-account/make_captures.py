"""Write the captures of a made-up AWS landing zone: five accounts, two regions, two peered transit gateways.

    python make_captures.py [OUT]        (default: captures/ next to this file)

The files are in the format `norn routes collect` writes, one per account and region, with every answer in the
EC2 API's own shape. Nothing here reads AWS: the network is invented, and its ids are derived from names,
so the same files come out every time.

    network   us-east-1  core-use1 transit gateway (prod, nonprod, shared, firewall, edge route tables)
                         egress VPC: NAT gateways and internet gateway in two zones
                         VPN to datacenter 1 (BGP, two tunnels), VPN to the NYC branch (static),
                         Direct Connect gateway to datacenter 2
              us-west-2  core-usw2 transit gateway, peered with core-use1
    security  us-east-1  inspection VPC: gateway load balancer, two firewall instances, GWLB endpoints
    shared-services      shared VPC: domain controllers, Route 53 Resolver, interface endpoints,
              us-east-1  artifact repository behind an NLB, peering to a vendor's VPC
    prod      us-east-1  prod VPC: public NLB, internal ALB, web and API instances, RDS, Lambda, S3 endpoint
              us-west-2  prod-dr VPC
    dev       us-east-1  dev VPC, dual-stack: CI server, EKS nodes, NLB, RDS

Planted for the traces to find (see README.md): dev reaches prod without passing the firewalls; a private
range nobody routes loops between the egress VPC and the firewalls; a stale route to a deleted peering;
a blackholed range; one VPN tunnel down; SSH open to any address on the CI server.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

COLLECTED = "2026-12-08T14:00:00+00:00"
ACCOUNTS = {
    "network": "111122223333",
    "security": "222233334444",
    "shared-services": "333344445555",
    "prod": "444455556666",
    "dev": "555566667777",
}
VENDOR_ACCOUNT = "999988887777"  # not collected: only seen through the peering
S3_PREFIX_LIST = ("pl-63a5400a", ["3.5.0.0/19", "16.182.0.0/16", "18.34.0.0/19", "52.216.0.0/15", "54.231.0.0/16"])


def rid(prefix: str, *parts: str, n: int = 16) -> str:
    """An AWS-style id that depends only on its name: vpc-0a1b2c3d4e5f60718."""
    return f"{prefix}-0{hashlib.sha256('/'.join(parts).encode()).hexdigest()[:n]}"


def tags(name: str, **more: str) -> list[dict[str, str]]:
    return [{"Key": "Name", "Value": name}] + [{"Key": k, "Value": v} for k, v in more.items()]


class Lab:
    def __init__(self) -> None:
        self.files: dict[tuple[str, str], dict[str, Any]] = {}

    def data(self, account: str, region: str) -> dict[str, Any]:
        if (account, region) not in self.files:
            self.files[(account, region)] = {
                k: []
                for k in (
                    "Vpcs",
                    "Subnets",
                    "RouteTables",
                    "TransitGateways",
                    "TransitGatewayAttachments",
                    "TransitGatewayVpcAttachments",
                    "TransitGatewayPeeringAttachments",
                    "VpnConnections",
                    "CustomerGateways",
                    "VpnGateways",
                    "VpcPeeringConnections",
                    "NatGateways",
                    "InternetGateways",
                    "EgressOnlyInternetGateways",
                    "VpcEndpoints",
                    "NetworkInterfaces",
                    "Instances",
                    "SecurityGroups",
                )
            } | {"TransitGatewayRouteTables": {}, "PrefixLists": {}}
        return self.files[(account, region)]

    def write(self, out: Path) -> list[Path]:
        out.mkdir(parents=True, exist_ok=True)
        written = []
        for (account, region), data in sorted(self.files.items()):
            doc = {
                "routeviewer": "aws",
                "account": {"id": ACCOUNTS[account], "name": account},
                "region": region,
                "collected": COLLECTED,
                "data": data,
                "notes": [],
            }
            path = out / f"{account}-{region}.aws.json"
            path.write_text(json.dumps(doc, indent=1) + "\n")
            written.append(path)
        return written


class Vpc:
    def __init__(self, lab: Lab, account: str, region: str, name: str, cidr: str, ipv6: str = "") -> None:
        self.lab, self.account, self.region, self.name, self.cidr, self.ipv6 = lab, account, region, name, cidr, ipv6
        self.d = lab.data(account, region)
        self.owner = ACCOUNTS[account]
        self.id = rid("vpc", account, region, name)
        self.subnets: dict[str, dict[str, Any]] = {}
        self.rts: dict[str, dict[str, Any]] = {}
        self.d["Vpcs"].append(
            {
                "VpcId": self.id,
                "OwnerId": self.owner,
                "CidrBlock": cidr,
                "State": "available",
                "IsDefault": False,
                "CidrBlockAssociationSet": [{"CidrBlock": cidr, "CidrBlockState": {"State": "associated"}}],
                "Ipv6CidrBlockAssociationSet": [{"Ipv6CidrBlock": ipv6, "Ipv6CidrBlockState": {"State": "associated"}}]
                if ipv6
                else [],
                "Tags": tags(name),
            }
        )

    def k(self, *parts: str) -> tuple[str, ...]:
        return (self.account, self.region, self.name, *parts)

    def table(self, name: str, main: bool = False) -> dict[str, Any]:
        rt_id = rid("rtb", *self.k(name))
        routes = [
            {"DestinationCidrBlock": self.cidr, "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"}
        ]
        if self.ipv6:
            routes.append(
                {
                    "DestinationIpv6CidrBlock": self.ipv6,
                    "GatewayId": "local",
                    "Origin": "CreateRouteTable",
                    "State": "active",
                }
            )
        rt = {
            "RouteTableId": rt_id,
            "VpcId": self.id,
            "OwnerId": self.owner,
            "Routes": routes,
            "Associations": [],
            "PropagatingVgws": [],
            "Tags": tags(name),
        }
        if main:
            rt["Associations"].append(
                {
                    "Main": True,
                    "RouteTableId": rt_id,
                    "AssociationState": {"State": "associated"},
                    "RouteTableAssociationId": rid("rtbassoc", *self.k(name, "main")),
                }
            )
        self.rts[name] = rt
        self.d["RouteTables"].append(rt)
        return rt

    def subnet(self, name: str, cidr: str, zone: str, table: str, ipv6: str = "") -> str:
        sid = rid("subnet", *self.k(name))
        self.subnets[name] = {
            "SubnetId": sid,
            "VpcId": self.id,
            "OwnerId": self.owner,
            "CidrBlock": cidr,
            "State": "available",
            "AvailabilityZone": self.region + zone,
            "AvailableIpAddressCount": 200,
            "Ipv6CidrBlockAssociationSet": [{"Ipv6CidrBlock": ipv6, "Ipv6CidrBlockState": {"State": "associated"}}]
            if ipv6
            else [],
            "Tags": tags(name),
        }
        self.d["Subnets"].append(self.subnets[name])
        rt = self.rts[table]
        rt["Associations"].append(
            {
                "Main": False,
                "SubnetId": sid,
                "RouteTableId": rt["RouteTableId"],
                "AssociationState": {"State": "associated"},
                "RouteTableAssociationId": rid("rtbassoc", *self.k(name)),
            }
        )
        return sid

    def route(self, table: str, dest: str, state: str = "active", **target: str) -> None:
        key = (
            "DestinationPrefixListId"
            if dest.startswith("pl-")
            else "DestinationIpv6CidrBlock"
            if ":" in dest
            else "DestinationCidrBlock"
        )
        self.rts[table]["Routes"].append({key: dest, **target, "Origin": "CreateRoute", "State": state})

    # ---- things with addresses ------------------------------------------------------------------------

    def sg(self, name: str, description: str, inbound: list[tuple], outbound: list[tuple] | None = None) -> str:
        gid = rid("sg", *self.k(name))
        self.d["SecurityGroups"].append(
            {
                "GroupId": gid,
                "GroupName": name,
                "Description": description,
                "VpcId": self.id,
                "OwnerId": self.owner,
                "IpPermissions": [_perm(r) for r in inbound],
                "IpPermissionsEgress": [
                    _perm(r) for r in (outbound if outbound is not None else [("-1", None, None, "0.0.0.0/0", "")])
                ],
                "Tags": tags(name),
            }
        )
        return gid

    def eni(
        self,
        subnet: str,
        ip: str,
        *,
        description: str = "",
        itype: str = "interface",
        sgs: tuple = (),
        instance: str = "",
        public: str = "",
        ipv6: str = "",
        requester: str = "",
        key: str = "",
    ) -> str:
        sub = self.subnets[subnet]
        eni_id = rid("eni", *self.k(key or ip))
        e: dict[str, Any] = {
            "NetworkInterfaceId": eni_id,
            "InterfaceType": itype,
            "Description": description,
            "VpcId": self.id,
            "SubnetId": sub["SubnetId"],
            "AvailabilityZone": sub["AvailabilityZone"],
            "PrivateIpAddress": ip,
            "PrivateIpAddresses": [{"PrivateIpAddress": ip, "Association": {"PublicIp": public} if public else {}}],
            "Ipv6Addresses": [{"Ipv6Address": ipv6}] if ipv6 else [],
            "Association": {"PublicIp": public} if public else {},
            "Groups": [{"GroupId": g, "GroupName": _sg_name(self.d, g)} for g in sgs],
            "Attachment": {"InstanceId": instance, "InstanceOwnerId": self.owner} if instance else {},
            "TagSet": [],
        }
        if requester:
            e["RequesterId"] = requester
        self.d["NetworkInterfaces"].append(e)
        return eni_id

    def instance(self, name: str, subnet: str, ip: str, sgs: tuple, itype: str = "m6i.large", ipv6: str = "") -> str:
        inst = rid("i", *self.k(name))
        self.d["Instances"].append(
            {"InstanceId": inst, "InstanceType": itype, "State": {"Name": "running"}, "Tags": tags(name)}
        )
        self.eni(
            subnet,
            ip,
            description="" if not name.startswith("dev-eks") else f"aws-K8S-{inst}",
            sgs=sgs,
            instance=inst,
            ipv6=ipv6,
        )
        return inst

    def load_balancer(self, kind: str, name: str, placements: list[tuple[str, str, str]], sgs: tuple = ()) -> None:
        """kind: net, app or gwy; placements: (subnet, private ip, public ip or "")."""
        lb = f"{kind}/{name}/{hashlib.sha256(name.encode()).hexdigest()[:16]}"
        itype = {"net": "network_load_balancer", "app": "interface", "gwy": "gateway_load_balancer"}[kind]
        for subnet, ip, public in placements:
            self.eni(subnet, ip, description=f"ELB {lb}", itype=itype, sgs=sgs, public=public, requester="amazon-elb")

    def rds(self, subnet: str, ip: str, sgs: tuple) -> None:
        self.eni(subnet, ip, description="RDSNetworkInterface", sgs=sgs, requester="amazon-rds")

    def lambda_eni(self, function: str, subnet: str, ip: str, sgs: tuple) -> None:
        uuid = hashlib.sha256(function.encode() + ip.encode()).hexdigest()
        suffix = f"{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:32]}"
        self.eni(subnet, ip, description=f"AWS Lambda VPC ENI-{function}-{suffix}", itype="lambda", sgs=sgs)

    def igw(self, name: str) -> str:
        gid = rid("igw", *self.k(name))
        self.d["InternetGateways"].append(
            {"InternetGatewayId": gid, "Tags": tags(name), "Attachments": [{"VpcId": self.id, "State": "available"}]}
        )
        return gid

    def eigw(self, name: str) -> str:
        gid = rid("eigw", *self.k(name))
        self.d["EgressOnlyInternetGateways"].append({"EgressOnlyInternetGatewayId": gid, "Tags": tags(name)})
        return gid

    def nat(self, name: str, subnet: str, ip: str, public: str) -> str:
        nat_id = rid("nat", *self.k(name))
        eni = self.eni(
            subnet, ip, description=f"Interface for NAT Gateway {nat_id}", itype="nat_gateway", public=public
        )
        self.d["NatGateways"].append(
            {
                "NatGatewayId": nat_id,
                "VpcId": self.id,
                "SubnetId": self.subnets[subnet]["SubnetId"],
                "State": "available",
                "ConnectivityType": "public",
                "Tags": tags(name),
                "NatGatewayAddresses": [
                    {
                        "AllocationId": rid("eipalloc", *self.k(name)),
                        "NetworkInterfaceId": eni,
                        "PrivateIp": ip,
                        "PublicIp": public,
                        "IsPrimary": True,
                    }
                ],
            }
        )
        return nat_id

    def interface_endpoint(self, service: str, placements: list[tuple[str, str]], sgs: tuple) -> None:
        ep = rid("vpce", *self.k(service), n=16)
        enis = [
            self.eni(
                s, ip, description=f"VPC Endpoint Interface {ep}", itype="vpc_endpoint", sgs=sgs, requester="amazon-aws"
            )
            for s, ip in placements
        ]
        self.d["VpcEndpoints"].append(
            {
                "VpcEndpointId": ep,
                "VpcEndpointType": "Interface",
                "VpcId": self.id,
                "ServiceName": f"com.amazonaws.{self.region}.{service}",
                "State": "available",
                "RouteTableIds": [],
                "SubnetIds": [self.subnets[s]["SubnetId"] for s, _ in placements],
                "NetworkInterfaceIds": enis,
                "Tags": tags(f"{service}-endpoint"),
            }
        )

    def gateway_endpoint(self, service: str, tables: list[str]) -> str:
        ep = rid("vpce", *self.k(service))
        self.d["VpcEndpoints"].append(
            {
                "VpcEndpointId": ep,
                "VpcEndpointType": "Gateway",
                "VpcId": self.id,
                "ServiceName": f"com.amazonaws.{self.region}.{service}",
                "State": "available",
                "RouteTableIds": [self.rts[t]["RouteTableId"] for t in tables],
                "SubnetIds": [],
                "NetworkInterfaceIds": [],
                "Tags": tags(f"{service}-gateway-endpoint"),
            }
        )
        pl, cidrs = S3_PREFIX_LIST
        self.d["PrefixLists"][pl] = cidrs
        for t in tables:
            self.route(t, pl, GatewayId=ep)
        return ep

    def gwlb_endpoint(self, name: str, subnet: str, ip: str, service: str) -> str:
        ep = rid("vpce", *self.k(name))
        eni = self.eni(
            subnet,
            ip,
            description=f"VPC Endpoint Interface {ep}",
            itype="gateway_load_balancer_endpoint",
            requester="amazon-aws",
        )
        self.d["VpcEndpoints"].append(
            {
                "VpcEndpointId": ep,
                "VpcEndpointType": "GatewayLoadBalancer",
                "VpcId": self.id,
                "ServiceName": service,
                "State": "available",
                "RouteTableIds": [],
                "SubnetIds": [self.subnets[subnet]["SubnetId"]],
                "NetworkInterfaceIds": [eni],
                "Tags": tags(name),
            }
        )
        return ep


def _sg_name(d: dict[str, Any], gid: str) -> str:
    return next((g["GroupName"] for g in d["SecurityGroups"] if g["GroupId"] == gid), "")


def _perm(rule: tuple) -> dict[str, Any]:
    """(protocol, from port, to port, source, description) -> an IpPermissions entry."""
    proto, lo, hi, source, desc = rule
    p: dict[str, Any] = {
        "IpProtocol": proto,
        "IpRanges": [],
        "Ipv6Ranges": [],
        "PrefixListIds": [],
        "UserIdGroupPairs": [],
    }
    if lo is not None:
        p["FromPort"], p["ToPort"] = lo, hi
    entry = {"Description": desc} if desc else {}
    if source.startswith("sg-"):
        p["UserIdGroupPairs"].append({"GroupId": source, **entry})
    elif source.startswith("pl-"):
        p["PrefixListIds"].append({"PrefixListId": source, **entry})
    elif ":" in source:
        p["Ipv6Ranges"].append({"CidrIpv6": source, **entry})
    else:
        p["IpRanges"].append({"CidrIp": source, **entry})
    return p


class Tgw:
    def __init__(self, lab: Lab, account: str, region: str, name: str, asn: int) -> None:
        self.lab, self.account, self.region, self.name = lab, account, region, name
        self.d = lab.data(account, region)
        self.owner = ACCOUNTS[account]
        self.id = rid("tgw", account, region, name)
        self.record = {
            "TransitGatewayId": self.id,
            "OwnerId": self.owner,
            "State": "available",
            "Description": name,
            "Options": {
                "AmazonSideAsn": asn,
                "DefaultRouteTableAssociation": "disable",
                "DefaultRouteTablePropagation": "disable",
                "AutoAcceptSharedAttachments": "enable",
                "VpnEcmpSupport": "enable",
                "DnsSupport": "enable",
            },
            "Tags": tags(name),
        }
        self.d["TransitGateways"].append(self.record)
        self.attachments: dict[str, dict[str, Any]] = {}

    def table(self, name: str) -> str:
        rt = rid("tgw-rtb", self.account, self.region, self.name, name)
        self.d["TransitGatewayRouteTables"][rt] = {
            "TransitGatewayId": self.id,
            "Name": name,
            "Routes": [],
            "AdditionalRoutesAvailable": False,
        }
        return rt

    def _attachment(self, name: str, rtype: str, resource: str, resource_owner: str) -> dict[str, Any]:
        att = rid("tgw-attach", self.account, self.region, self.name, name)
        a = {
            "TransitGatewayAttachmentId": att,
            "TransitGatewayId": self.id,
            "TransitGatewayOwnerId": self.owner,
            "ResourceOwnerId": resource_owner,
            "ResourceType": rtype,
            "ResourceId": resource,
            "State": "available",
            "Tags": tags(name),
        }
        self.d["TransitGatewayAttachments"].append(a)
        self.attachments[att] = a
        return a

    def attach_vpc(self, vpc: Vpc, subnets: list[str], name: str, appliance: bool = False) -> str:
        a = self._attachment(name, "vpc", vpc.id, vpc.owner)
        att = a["TransitGatewayAttachmentId"]
        va = {
            "TransitGatewayAttachmentId": att,
            "TransitGatewayId": self.id,
            "VpcId": vpc.id,
            "VpcOwnerId": vpc.owner,
            "State": "available",
            "SubnetIds": [vpc.subnets[s]["SubnetId"] for s in subnets],
            "Options": {"ApplianceModeSupport": "enable" if appliance else "disable", "DnsSupport": "enable"},
            "Tags": tags(name),
        }
        self.d["TransitGatewayVpcAttachments"].append(va)
        if vpc.d is not self.d:  # the spoke account sees the shared gateway and its own attachment
            if not any(t["TransitGatewayId"] == self.id for t in vpc.d["TransitGateways"]):
                vpc.d["TransitGateways"].append(dict(self.record))
            vpc.d["TransitGatewayAttachments"].append({k: v for k, v in a.items()})
            vpc.d["TransitGatewayVpcAttachments"].append(dict(va))
        for s in subnets:
            base = vpc.subnets[s]["CidrBlock"].split("/")[0].rsplit(".", 1)
            vpc.eni(
                s,
                f"{base[0]}.{int(base[1]) + 4}",
                description=f"Network Interface for Transit Gateway Attachment {att}",
                itype="transit_gateway",
                requester="amazon-aws",
            )
        return att

    def attach_vpn(
        self,
        name: str,
        cgw_name: str,
        cgw_ip: str,
        asn: int,
        tunnels: list[tuple[str, str, str, str]],
        static_routes: list[str] = (),
    ) -> str:
        """tunnels: (AWS outside ip, inside cidr, UP/DOWN, status message)."""
        cgw = rid("cgw", self.account, self.region, cgw_name)
        vpn = rid("vpn", self.account, self.region, name)
        self.d["CustomerGateways"].append(
            {
                "CustomerGatewayId": cgw,
                "IpAddress": cgw_ip,
                "BgpAsn": str(asn),
                "Type": "ipsec.1",
                "State": "available",
                "Tags": tags(cgw_name),
            }
        )
        self.d["VpnConnections"].append(
            {
                "VpnConnectionId": vpn,
                "State": "available",
                "Type": "ipsec.1",
                "Category": "VPN",
                "CustomerGatewayId": cgw,
                "TransitGatewayId": self.id,
                "Routes": [
                    {"DestinationCidrBlock": r, "Source": "Static", "State": "available"} for r in static_routes
                ],
                "VgwTelemetry": [
                    {
                        "OutsideIpAddress": o,
                        "Status": st,
                        "StatusMessage": msg,
                        "AcceptedRouteCount": 0 if st == "DOWN" else 2,
                        "LastStatusChange": "2026-12-07T22:41:09+00:00",
                    }
                    for o, _, st, msg in tunnels
                ],
                "Options": {
                    "StaticRoutesOnly": bool(static_routes),
                    "TunnelOptions": [{"OutsideIpAddress": o, "TunnelInsideCidr": c} for o, c, _, _ in tunnels],
                },
                "Tags": tags(name),
            }
        )
        return self._attachment(name, "vpn", vpn, self.owner)["TransitGatewayAttachmentId"]

    def attach_dx(self, name: str) -> str:
        dxgw = "a6f2c41e-9b0d-4c55-8e2a-" + hashlib.sha256(name.encode()).hexdigest()[:12]
        return self._attachment(name, "direct-connect-gateway", dxgw, self.owner)["TransitGatewayAttachmentId"]

    def peer(self, other: Tgw, name: str) -> str:
        att = rid("tgw-attach", "peering", self.id, other.id)
        info = lambda t: {"TransitGatewayId": t.id, "OwnerId": t.owner, "Region": t.region}  # noqa: E731
        pa = {
            "TransitGatewayAttachmentId": att,
            "RequesterTgwInfo": info(self),
            "AccepterTgwInfo": info(other),
            "State": "available",
            "Status": {"Code": "available"},
            "Tags": tags(name),
        }
        for side, far in ((self, other), (other, self)):
            a = {
                "TransitGatewayAttachmentId": att,
                "TransitGatewayId": side.id,
                "TransitGatewayOwnerId": side.owner,
                "ResourceOwnerId": far.owner,
                "ResourceType": "peering",
                "ResourceId": far.id,
                "State": "available",
                "Tags": tags(name),
            }
            side.d["TransitGatewayAttachments"].append(a)
            side.attachments[att] = a
            side.d["TransitGatewayPeeringAttachments"].append(dict(pa))
        return att

    def associate(self, att: str, table: str) -> None:
        self.attachments[att]["Association"] = {"TransitGatewayRouteTableId": table, "State": "associated"}

    def route(self, table: str, cidr: str, att: str = "", kind: str = "static", blackhole: bool = False) -> None:
        r: dict[str, Any] = {
            "DestinationCidrBlock": cidr,
            "Type": kind,
            "State": "blackhole" if blackhole else "active",
        }
        if att:
            a = self.attachments[att]
            r["TransitGatewayAttachments"] = [
                {"TransitGatewayAttachmentId": att, "ResourceId": a["ResourceId"], "ResourceType": a["ResourceType"]}
            ]
        self.d["TransitGatewayRouteTables"][table]["Routes"].append(r)


def build() -> Lab:
    lab = Lab()
    e1, w2 = "us-east-1", "us-west-2"

    # ---- network: the transit gateways, egress, on-premises connections ------------------------------
    core = Tgw(lab, "network", e1, "core-use1", 64512)
    core_w = Tgw(lab, "network", w2, "core-usw2", 64513)
    rt_prod, rt_nonprod, rt_shared = core.table("prod-rt"), core.table("nonprod-rt"), core.table("shared-rt")
    rt_fw, rt_edge = core.table("firewall-rt"), core.table("edge-rt")
    rt_dr, rt_peer = core_w.table("dr-rt"), core_w.table("peer-rt")

    egress = Vpc(lab, "network", e1, "egress", "10.100.0.0/22")
    egress.table("egress-public-rt", main=True)
    egress.table("egress-tgw-rt-a")
    egress.table("egress-tgw-rt-b")
    egress.subnet("egress-public-a", "10.100.0.0/25", "a", "egress-public-rt")
    egress.subnet("egress-public-b", "10.100.0.128/25", "b", "egress-public-rt")
    egress.subnet("egress-tgw-a", "10.100.1.0/28", "a", "egress-tgw-rt-a")
    egress.subnet("egress-tgw-b", "10.100.1.16/28", "b", "egress-tgw-rt-b")
    igw = egress.igw("egress-igw")
    nat_a = egress.nat("egress-nat-a", "egress-public-a", "10.100.0.10", "203.0.113.10")
    nat_b = egress.nat("egress-nat-b", "egress-public-b", "10.100.0.140", "203.0.113.11")
    egress.route("egress-public-rt", "0.0.0.0/0", GatewayId=igw)
    egress.route("egress-public-rt", "10.0.0.0/8", TransitGatewayId=core.id)
    egress.route("egress-tgw-rt-a", "0.0.0.0/0", NatGatewayId=nat_a)
    egress.route("egress-tgw-rt-b", "0.0.0.0/0", NatGatewayId=nat_b)
    att_egress = core.attach_vpc(egress, ["egress-tgw-a", "egress-tgw-b"], "egress")

    att_dc1 = core.attach_vpn(
        "dc1-vpn",
        "dc1-edge-rtr",
        "198.51.100.10",
        65001,
        [
            ("203.0.113.201", "169.254.21.0/30", "UP", "2 BGP ROUTES"),
            ("203.0.113.202", "169.254.21.4/30", "DOWN", "IPSEC IS DOWN"),
        ],
    )
    att_branch = core.attach_vpn(
        "branch-nyc-vpn",
        "branch-nyc-fw",
        "198.51.100.20",
        65020,
        [
            ("203.0.113.203", "169.254.22.0/30", "UP", ""),
            ("203.0.113.204", "169.254.22.4/30", "UP", ""),
        ],
        static_routes=["192.168.50.0/24"],
    )
    att_dx = core.attach_dx("dx-dc2")
    att_peer = core.peer(core_w, "use1-usw2-peering")

    # ---- security: centralized inspection behind a gateway load balancer ----------------------------
    insp = Vpc(lab, "security", e1, "inspection", "10.101.0.0/22")
    insp.table("insp-fw-rt", main=True)
    for t in ("insp-tgw-rt-a", "insp-tgw-rt-b", "insp-gwlbe-rt"):
        insp.table(t)
    insp.subnet("insp-tgw-a", "10.101.0.0/28", "a", "insp-tgw-rt-a")
    insp.subnet("insp-tgw-b", "10.101.0.16/28", "b", "insp-tgw-rt-b")
    insp.subnet("insp-gwlbe-a", "10.101.1.0/28", "a", "insp-gwlbe-rt")
    insp.subnet("insp-gwlbe-b", "10.101.1.16/28", "b", "insp-gwlbe-rt")
    insp.subnet("insp-fw-a", "10.101.2.0/25", "a", "insp-fw-rt")
    insp.subnet("insp-fw-b", "10.101.2.128/25", "b", "insp-fw-rt")
    sg_fw = insp.sg(
        "fw-data",
        "GENEVE from the gateway load balancer",
        [
            ("udp", 6081, 6081, "10.101.2.0/24", "GWLB"),
            ("tcp", 80, 80, "10.101.2.0/24", "GWLB health checks"),
        ],
    )
    sg_fw_mgmt = insp.sg(
        "fw-mgmt",
        "Firewall management",
        [
            ("tcp", 443, 443, "172.16.10.0/24", "NOC"),
            ("tcp", 22, 22, "172.16.10.0/24", "NOC"),
        ],
    )
    insp.load_balancer("gwy", "fw-gwlb", [("insp-fw-a", "10.101.2.10", ""), ("insp-fw-b", "10.101.2.140", "")])
    insp.instance("fw-vm-a", "insp-fw-a", "10.101.2.20", (sg_fw, sg_fw_mgmt), "c6in.xlarge")
    insp.instance("fw-vm-b", "insp-fw-b", "10.101.2.150", (sg_fw, sg_fw_mgmt), "c6in.xlarge")
    svc = "com.amazonaws.vpce.us-east-1." + rid("vpce-svc", "fw-gwlb")
    gwlbe_a = insp.gwlb_endpoint("gwlbe-a", "insp-gwlbe-a", "10.101.1.5", svc)
    gwlbe_b = insp.gwlb_endpoint("gwlbe-b", "insp-gwlbe-b", "10.101.1.20", svc)
    insp.route("insp-tgw-rt-a", "0.0.0.0/0", GatewayId=gwlbe_a)
    insp.route("insp-tgw-rt-b", "0.0.0.0/0", GatewayId=gwlbe_b)
    insp.route("insp-gwlbe-rt", "0.0.0.0/0", TransitGatewayId=core.id)
    att_insp = core.attach_vpc(insp, ["insp-tgw-a", "insp-tgw-b"], "inspection", appliance=True)

    # ---- shared services --------------------------------------------------------------------------
    shared = Vpc(lab, "shared-services", e1, "shared", "10.3.0.0/16")
    shared.table("shared-app-rt", main=True)
    shared.table("shared-tgw-rt")
    for s, c, z in (
        ("shared-app-a", "10.3.1.0/24", "a"),
        ("shared-app-b", "10.3.2.0/24", "b"),
        ("shared-endpoints-a", "10.3.10.0/24", "a"),
        ("shared-endpoints-b", "10.3.11.0/24", "b"),
    ):
        shared.subnet(s, c, z, "shared-app-rt")
    shared.subnet("shared-tgw-a", "10.3.255.0/28", "a", "shared-tgw-rt")
    shared.subnet("shared-tgw-b", "10.3.255.16/28", "b", "shared-tgw-rt")
    corp = [("10.0.0.0/8", "AWS"), ("172.16.0.0/12", "datacenters")]
    sg_ad = shared.sg(
        "ad-domain-controllers",
        "Active Directory",
        [
            (proto, lo, hi, src, d)
            for proto, lo, hi in (
                ("tcp", 53, 53),
                ("udp", 53, 53),
                ("tcp", 88, 88),
                ("udp", 88, 88),
                ("tcp", 389, 389),
                ("tcp", 445, 445),
                ("tcp", 636, 636),
                ("tcp", 3268, 3269),
                ("tcp", 49152, 65535),
            )
            for src, d in corp
        ],
    )
    sg_dns = shared.sg(
        "dns-resolver",
        "Route 53 Resolver inbound",
        [
            ("udp", 53, 53, "10.0.0.0/8", ""),
            ("tcp", 53, 53, "10.0.0.0/8", ""),
            ("udp", 53, 53, "172.16.0.0/12", "datacenters"),
            ("tcp", 53, 53, "172.16.0.0/12", "datacenters"),
            ("udp", 53, 53, "192.168.50.0/24", "NYC branch"),
        ],
    )
    sg_ep = shared.sg("interface-endpoints", "HTTPS to AWS APIs", [("tcp", 443, 443, "10.0.0.0/8", "")])
    sg_art_nlb = shared.sg("artifactory-nlb", "Artifact repository", [("tcp", 443, 443, "10.0.0.0/8", "")])
    sg_art = shared.sg(
        "artifactory",
        "Artifact repository servers",
        [
            ("tcp", 8081, 8081, sg_art_nlb, "from the NLB"),
            ("tcp", 22, 22, "172.16.10.0/24", "NOC"),
        ],
    )
    shared.instance("ad-dc-1", "shared-app-a", "10.3.1.10", (sg_ad,), "m6i.xlarge")
    shared.instance("ad-dc-2", "shared-app-b", "10.3.2.10", (sg_ad,), "m6i.xlarge")
    for s, ip in (("shared-app-a", "10.3.1.53"), ("shared-app-b", "10.3.2.53")):
        shared.eni(
            s,
            ip,
            description="Route 53 Resolver: rslvr-in-" + rid("x", "resolver")[3:20] + ":corp-inbound",
            sgs=(sg_dns,),
            requester="amazon-route53",
        )
    for n, svc_name in enumerate(("ssm", "ssmmessages", "ec2messages", "sts", "logs", "ecr.api", "secretsmanager")):
        shared.interface_endpoint(
            svc_name,
            [("shared-endpoints-a", f"10.3.10.{20 + n}"), ("shared-endpoints-b", f"10.3.11.{20 + n}")],
            (sg_ep,),
        )
    shared.load_balancer(
        "net",
        "artifactory-nlb",
        [("shared-app-a", "10.3.1.100", ""), ("shared-app-b", "10.3.2.100", "")],
        (sg_art_nlb,),
    )
    shared.instance("artifactory-1", "shared-app-a", "10.3.1.101", (sg_art,), "r6i.xlarge")
    pcx_vendor = rid("pcx", "shared", "vendor")
    shared.d["VpcPeeringConnections"].append(
        {
            "VpcPeeringConnectionId": pcx_vendor,
            "Status": {"Code": "active"},
            "Tags": tags("vendor-analytics"),
            "RequesterVpcInfo": {"VpcId": shared.id, "OwnerId": shared.owner, "CidrBlock": "10.3.0.0/16", "Region": e1},
            "AccepterVpcInfo": {
                "VpcId": rid("vpc", "vendor"),
                "OwnerId": VENDOR_ACCOUNT,
                "CidrBlock": "10.200.0.0/16",
                "Region": e1,
            },
        }
    )
    shared.route("shared-app-rt", "0.0.0.0/0", TransitGatewayId=core.id)
    shared.route("shared-app-rt", "10.200.0.0/16", VpcPeeringConnectionId=pcx_vendor)
    att_shared = core.attach_vpc(shared, ["shared-tgw-a", "shared-tgw-b"], "shared-services")

    # ---- prod ---------------------------------------------------------------------------------------
    prod = Vpc(lab, "prod", e1, "prod", "10.10.0.0/16")
    prod.table("prod-app-rt", main=True)
    for t in ("prod-public-rt", "prod-data-rt", "prod-tgw-rt"):
        prod.table(t)
    for s, c, z, t in (
        ("prod-public-a", "10.10.0.0/24", "a", "prod-public-rt"),
        ("prod-public-b", "10.10.1.0/24", "b", "prod-public-rt"),
        ("prod-app-a", "10.10.10.0/24", "a", "prod-app-rt"),
        ("prod-app-b", "10.10.11.0/24", "b", "prod-app-rt"),
        ("prod-data-a", "10.10.20.0/24", "a", "prod-data-rt"),
        ("prod-data-b", "10.10.21.0/24", "b", "prod-data-rt"),
        ("prod-tgw-a", "10.10.255.0/28", "a", "prod-tgw-rt"),
        ("prod-tgw-b", "10.10.255.16/28", "b", "prod-tgw-rt"),
    ):
        prod.subnet(s, c, z, t)
    prod_igw = prod.igw("prod-igw")
    sg_web_nlb = prod.sg("prod-web-nlb", "Public HTTPS", [("tcp", 443, 443, "0.0.0.0/0", "internet")])
    sg_alb = prod.sg(
        "prod-api-alb",
        "Internal API",
        [("tcp", 443, 443, "10.0.0.0/8", ""), ("tcp", 443, 443, "172.16.0.0/12", "datacenters")],
    )
    sg_web = prod.sg("prod-web", "Web servers", [("tcp", 8443, 8443, sg_web_nlb, "from the NLB")])
    sg_api = prod.sg("prod-api", "API servers", [("tcp", 8080, 8080, sg_alb, "from the ALB")])
    sg_db = prod.sg("prod-db", "Orders database", [("tcp", 5432, 5432, sg_api, ""), ("tcp", 5432, 5432, sg_web, "")])
    sg_fn = prod.sg("prod-lambda", "Lambda functions", [])
    prod.load_balancer(
        "net",
        "prod-web-nlb",
        [("prod-public-a", "10.10.0.50", "203.0.113.50"), ("prod-public-b", "10.10.1.50", "203.0.113.51")],
        (sg_web_nlb,),
    )
    prod.load_balancer(
        "app", "prod-api-alb", [("prod-app-a", "10.10.10.10", ""), ("prod-app-b", "10.10.11.10", "")], (sg_alb,)
    )
    for n, (s, ip) in enumerate((("prod-app-a", "10.10.10.21"), ("prod-app-b", "10.10.11.21")), 1):
        prod.instance(f"prod-web-{n}", s, ip, (sg_web,))
    for n, (s, ip) in enumerate(
        (
            ("prod-app-a", "10.10.10.31"),
            ("prod-app-b", "10.10.11.31"),
            ("prod-app-a", "10.10.10.32"),
            ("prod-app-b", "10.10.11.32"),
        ),
        1,
    ):
        prod.instance(f"prod-api-{n}", s, ip, (sg_api,))
    prod.rds("prod-data-a", "10.10.20.50", (sg_db,))
    prod.rds("prod-data-b", "10.10.21.50", (sg_db,))
    prod.lambda_eni("orders-processor", "prod-app-a", "10.10.10.70", (sg_fn,))
    prod.lambda_eni("orders-processor", "prod-app-b", "10.10.11.70", (sg_fn,))
    prod.gateway_endpoint("s3", ["prod-app-rt", "prod-data-rt"])
    prod.route("prod-public-rt", "0.0.0.0/0", GatewayId=prod_igw)
    prod.route("prod-public-rt", "10.0.0.0/8", TransitGatewayId=core.id)
    prod.route("prod-app-rt", "0.0.0.0/0", TransitGatewayId=core.id)
    prod.route("prod-data-rt", "10.0.0.0/8", TransitGatewayId=core.id)
    prod.route(
        "prod-data-rt",
        "172.31.0.0/16",
        state="blackhole",  # a peering deleted last year
        VpcPeeringConnectionId=rid("pcx", "prod", "legacy-billing"),
    )
    att_prod = core.attach_vpc(prod, ["prod-tgw-a", "prod-tgw-b"], "prod")

    dr = Vpc(lab, "prod", w2, "prod-dr", "10.20.0.0/16")
    dr.table("prod-dr-rt", main=True)
    for s, c in (("dr-app-a", "10.20.10.0/24"), ("dr-data-a", "10.20.20.0/24"), ("dr-tgw-a", "10.20.255.0/28")):
        dr.subnet(s, c, "a", "prod-dr-rt")
    sg_dr = dr.sg("prod-dr-api", "API servers (DR)", [("tcp", 8080, 8080, "10.0.0.0/8", "")])
    sg_dr_db = dr.sg("prod-dr-db", "Orders replica", [("tcp", 5432, 5432, sg_dr, "")])
    dr.instance("dr-api-1", "dr-app-a", "10.20.10.31", (sg_dr,))
    dr.rds("dr-data-a", "10.20.20.50", (sg_dr_db,))
    dr.route("prod-dr-rt", "0.0.0.0/0", TransitGatewayId=core_w.id)
    att_dr = core_w.attach_vpc(dr, ["dr-tgw-a"], "prod-dr")

    # ---- dev, dual-stack ----------------------------------------------------------------------------
    dev = Vpc(lab, "dev", e1, "dev", "10.30.0.0/16", ipv6="2600:1f18:3c00:3000::/56")
    dev.table("dev-rt", main=True)
    dev.subnet("dev-app-a", "10.30.10.0/24", "a", "dev-rt", ipv6="2600:1f18:3c00:3010::/64")
    dev.subnet("dev-app-b", "10.30.11.0/24", "b", "dev-rt", ipv6="2600:1f18:3c00:3011::/64")
    dev.subnet("dev-tgw-a", "10.30.255.0/28", "a", "dev-rt")
    dev.subnet("dev-tgw-b", "10.30.255.16/28", "b", "dev-rt")
    eigw = dev.eigw("dev-eigw")
    sg_ci = dev.sg(
        "dev-ci",
        "CI server",
        [("tcp", 8080, 8080, "10.0.0.0/8", ""), ("tcp", 22, 22, "0.0.0.0/0", "temporary - remove")],
    )
    sg_eks = dev.sg("dev-eks-nodes", "EKS worker nodes", [("-1", None, None, "10.30.0.0/16", "cluster")])
    sg_ingress = dev.sg(
        "dev-ingress-nlb", "Ingress", [("tcp", 80, 80, "10.0.0.0/8", ""), ("tcp", 443, 443, "10.0.0.0/8", "")]
    )
    sg_dev_db = dev.sg("dev-db", "Dev database", [("tcp", 5432, 5432, sg_eks, ""), ("tcp", 5432, 5432, sg_ci, "")])
    dev.instance("dev-jenkins", "dev-app-a", "10.30.10.15", (sg_ci,), "m6i.2xlarge", ipv6="2600:1f18:3c00:3010::15")
    for n, (s, ip, v6) in enumerate(
        (
            ("dev-app-a", "10.30.10.40", "2600:1f18:3c00:3010::40"),
            ("dev-app-b", "10.30.11.41", "2600:1f18:3c00:3011::41"),
            ("dev-app-a", "10.30.10.42", "2600:1f18:3c00:3010::42"),
        ),
        1,
    ):
        dev.instance(f"dev-eks-node-{n}", s, ip, (sg_eks,), "m6i.xlarge", ipv6=v6)
    dev.load_balancer(
        "net", "dev-ingress-nlb", [("dev-app-a", "10.30.10.60", ""), ("dev-app-b", "10.30.11.60", "")], (sg_ingress,)
    )
    dev.rds("dev-app-a", "10.30.10.80", (sg_dev_db,))
    dev.route("dev-rt", "0.0.0.0/0", TransitGatewayId=core.id)
    dev.route("dev-rt", "::/0", EgressOnlyInternetGatewayId=eigw)
    att_dev = core.attach_vpc(dev, ["dev-tgw-a", "dev-tgw-b"], "dev")

    # ---- transit gateway route tables -------------------------------------------------------------
    for att, rt in (
        (att_prod, rt_prod),
        (att_dev, rt_nonprod),
        (att_shared, rt_shared),
        (att_insp, rt_fw),
        (att_egress, rt_edge),
        (att_dc1, rt_edge),
        (att_branch, rt_edge),
        (att_dx, rt_edge),
        (att_peer, rt_edge),
    ):
        core.associate(att, rt)
    core_w.associate(att_dr, rt_dr)
    core_w.associate(att_peer, rt_peer)

    # Spokes send everything to inspection...
    for rt in (rt_prod, rt_nonprod, rt_shared):
        core.route(rt, "0.0.0.0/0", att_insp)
    # ...except that someone propagated prod into nonprod-rt: dev reaches prod without the firewalls.
    core.route(rt_nonprod, "10.10.0.0/16", att_prod, kind="propagated")
    # After inspection: everything it can reach.
    for cidr, att in (
        ("10.10.0.0/16", att_prod),
        ("10.30.0.0/16", att_dev),
        ("10.3.0.0/16", att_shared),
        ("10.100.0.0/22", att_egress),
        ("172.16.0.0/16", att_dc1),
        ("172.20.0.0/16", att_dx),
    ):
        core.route(rt_fw, cidr, att, kind="propagated")
    core.route(rt_fw, "192.168.50.0/24", att_branch)
    core.route(rt_fw, "10.20.0.0/16", att_peer)
    core.route(rt_fw, "10.99.0.0/16", blackhole=True)  # the datacenter migrated away from this range
    core.route(rt_fw, "0.0.0.0/0", att_egress)
    # Traffic coming in from the edge (egress return, VPNs, Direct Connect, the other region) is inspected.
    core.route(rt_edge, "10.0.0.0/8", att_insp)
    core.route(rt_edge, "172.16.0.0/12", att_insp)
    core.route(rt_edge, "192.168.0.0/16", att_insp)
    # us-west-2: the DR VPC goes east for everything; the peering brings the DR VPC's routes back.
    core_w.route(rt_dr, "0.0.0.0/0", att_peer)
    core_w.route(rt_peer, "10.20.0.0/16", att_dr, kind="propagated")
    return lab


def main(argv: list[str]) -> None:
    out = Path(argv[0]) if argv else Path(__file__).parent / "captures"
    for path in build().write(out):
        print(f"wrote {path}")


if __name__ == "__main__":
    main(sys.argv[1:])
