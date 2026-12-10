"""AWS EC2 and ELB v2 API simulator for the demo lab: answers the Describe/Get/Search calls norn makes.

Visibility mirrors AWS: VPC-scoped resources (subnets, route tables, NACLs, SGs, ENIs, VPC endpoints, load balancers,
endpoint service configurations) are only visible to their owner account; Transit Gateway resources are shared with
every lab account (RAM); DescribeVpcEndpointServices shows a service to any consumer. Response shapes follow the
EC2 and ELB v2 API references (field names as documented).
"""

from __future__ import annotations

import copy
import ipaddress
from typing import Any

from norn.demo.lab import ACCT_NET, ACCT_PROD, ACCT_SHARED, AWS, REGION
from norn.errors import CredentialError, NornError


class SimAwsError(NornError):
    pass


# AWS Organizations (auto-discovery AD2): the three lab accounts, one active account whose NornReadOnly role does not
# exist yet (AssumeRole fails with AccessDenied) and one suspended account. Names as the lab's inventory gives them.
ACCT_DENIED, ACCT_SUSPENDED = "999900001111", "999900002222"
ORG_ACCOUNTS = [(ACCT_NET, "network", "ACTIVE"), (ACCT_PROD, "app-prod", "ACTIVE"),
                (ACCT_SHARED, "shared-services", "ACTIVE"), (ACCT_DENIED, "sandbox-new", "ACTIVE"),
                (ACCT_SUSPENDED, "retired", "SUSPENDED")]
# DescribeRegions: only us-east-1 has VPCs (describe_vpcs answers empty elsewhere); ap-east-1 is not enabled.
SIM_REGIONS = [("us-east-1", "opt-in-not-required"), ("us-west-2", "opt-in-not-required"),
               ("eu-west-1", "opt-in-not-required"), ("af-south-1", "opted-in"), ("ap-east-1", "not-opted-in")]


def _filters(params: dict[str, Any]) -> dict[str, list[str]]:
    return {f["Name"]: [str(v) for v in f["Values"]] for f in params.get("Filters", [])}


def _get(d: dict[str, Any], path: str) -> list[str]:
    """Values at a dotted path (lists are flattened)."""
    cur: list[Any] = [d]
    for part in path.split("."):
        nxt: list[Any] = []
        for c in cur:
            v = c.get(part) if isinstance(c, dict) else None
            if isinstance(v, list):
                nxt.extend(v)
            elif v is not None:
                nxt.append(v)
        cur = nxt
    return [str(v).lower() if isinstance(v, bool) else str(v) for v in cur]


FILTER_PATHS = {
    "addresses.private-ip-address": "PrivateIpAddresses.PrivateIpAddress",
    "association.public-ip": "Association.PublicIp",
    "attachment.instance-id": "Attachment.InstanceId",
    "attachment.device-index": "Attachment.DeviceIndex",
    "association.subnet-id": "Associations.SubnetId",
    "association.main": "Associations.Main",
    "association.gateway-id": "Associations.GatewayId",
    "vpc-id": "VpcId",
    "service-name": "ServiceName",
    "subnet-id": "SubnetId",
    "transit-gateway-id": "TransitGatewayId",
    "resource-type": "ResourceType",
    "state": "State",
}


def _apply(items: list[dict[str, Any]], params: dict[str, Any], id_key: str | None = None,
           id_param: str | None = None) -> list[dict[str, Any]]:
    out = items
    if id_param and params.get(id_param):
        wanted = set(params[id_param])
        out = [i for i in out if i.get(id_key) in wanted]
        missing = wanted - {i.get(id_key) for i in out}
        if missing:
            raise SimAwsError(f"InvalidID.NotFound: {', '.join(sorted(missing))}")
    for name, values in _filters(params).items():
        path = FILTER_PATHS.get(name)
        if path is None:
            raise SimAwsError(f"filter {name!r} is not simulated")
        out = [i for i in out if set(_get(i, path)) & set(values)]
    return copy.deepcopy(out)


class Backend:
    """The `AwsEnv.backend_override` object: `call(account, region, op, params)` answers one botocore operation (by its
    snake_case name) from the AWS model in lab.py. `AwsEnv` still applies the allowlist (`check_aws_operation`) before the call
    reaches here and audits it after. Only `us-east-1` has data; other regions answer empty, and an unsimulated filter raises."""

    def __init__(self) -> None:
        self.m = AWS

    def _owned(self, kind: str, account: str) -> list[dict[str, Any]]:
        return [r for r in self.m[kind] if r.get("OwnerId") == account]

    def _org(self, op: str) -> dict[str, Any]:
        """Organizations as AWS answers it, e-mail addresses included (AwsEnv's keep-list cuts them)."""
        if op == "describe_organization":
            return {"Organization": {"Id": "o-labexample1", "Arn": f"arn:aws:organizations::{ACCT_NET}:organization/o-labexample1",
                                     "FeatureSet": "ALL", "MasterAccountId": ACCT_NET,
                                     "MasterAccountEmail": "root@acme.example"}}
        return {"Accounts": [{"Id": i, "Arn": f"arn:aws:organizations::{ACCT_NET}:account/o-labexample1/{i}",
                              "Email": f"{n}@acme.example", "Name": n, "Status": st, "State": st}
                             for i, n, st in ORG_ACCOUNTS]}

    def call(self, account: str, region: str, op: str, params: dict[str, Any]) -> dict[str, Any]:
        if op in ("describe_organization", "list_accounts"):
            return self._org(op)
        if account in (ACCT_DENIED, ACCT_SUSPENDED):  # what AwsEnv raises when sts:AssumeRole is refused
            raise CredentialError(f"assume role arn:aws:iam::{account}:role/NornReadOnly failed: AccessDenied "
                                  "(simulated: the role is not deployed here)")
        if op == "describe_regions":
            want = {v for f in params.get("Filters", []) if f["Name"] == "opt-in-status" for v in f["Values"]}
            return {"Regions": [{"RegionName": r, "OptInStatus": st} for r, st in SIM_REGIONS if not want or st in want]}
        if region != REGION:
            return _EMPTY.get(op, {})
        m = self.m
        if op == "describe_network_interfaces":
            return {"NetworkInterfaces": _apply(self._owned("enis", account), params, "NetworkInterfaceId",
                                                "NetworkInterfaceIds")}
        if op == "describe_subnets":
            return {"Subnets": _apply(self._owned("subnets", account), params, "SubnetId", "SubnetIds")}
        if op == "describe_vpcs":
            return {"Vpcs": _apply(self._owned("vpcs", account), params, "VpcId", "VpcIds")}
        if op == "describe_route_tables":
            return {"RouteTables": _apply(self._owned("route_tables", account), params, "RouteTableId", "RouteTableIds")}
        if op == "describe_network_acls":
            return {"NetworkAcls": _apply(self._owned("nacls", account), params, "NetworkAclId", "NetworkAclIds")}
        if op == "describe_security_groups":
            return {"SecurityGroups": _apply(self._owned("security_groups", account), params, "GroupId", "GroupIds")}
        if op == "describe_transit_gateways":
            return {"TransitGateways": _apply(m["tgws"], params, "TransitGatewayId", "TransitGatewayIds")}
        if op == "describe_transit_gateway_attachments":
            return {"TransitGatewayAttachments": _apply(m["tgw_attachments"], params, "TransitGatewayAttachmentId",
                                                        "TransitGatewayAttachmentIds")}
        if op == "describe_transit_gateway_vpc_attachments":
            return {"TransitGatewayVpcAttachments": _apply(m["vpc_attachments"], params, "TransitGatewayAttachmentId",
                                                           "TransitGatewayAttachmentIds")}
        if op == "search_transit_gateway_routes":
            return {"Routes": self._search(params), "AdditionalRoutesAvailable": False}
        if op == "get_managed_prefix_list_entries":
            return {"Entries": []}
        if op == "describe_instances":
            out = [r for r in m["instances"] if r["OwnerId"] == account]
            ids = params.get("InstanceIds")
            if ids:
                out = [{**r, "Instances": [i for i in r["Instances"] if i["InstanceId"] in ids]} for r in out]
                out = [r for r in out if r["Instances"]]
            return {"Reservations": copy.deepcopy(out)}
        if op == "describe_nat_gateways":
            return {"NatGateways": _apply(self._owned("nat_gateways", account), params, "NatGatewayId", "NatGatewayIds")}
        if op == "describe_vpc_endpoints":
            return {"VpcEndpoints": _apply(self._owned("vpc_endpoints", account), params, "VpcEndpointId", "VpcEndpointIds")}
        if op == "describe_vpc_endpoint_services":
            return self._endpoint_services(params)
        if op == "describe_vpc_endpoint_service_configurations":
            cfgs = m["service_configs"].get(account, [])
            return {"ServiceConfigurations": _apply(cfgs, params, "ServiceId", "ServiceIds")}
        if op in _ELB_OPS:
            return self._elb(account, op, params)
        if op == "describe_vpn_connections":
            return {"VpnConnections": _apply(self._owned("vpn_connections", account), params, "VpnConnectionId",
                                             "VpnConnectionIds")}
        if op == "describe_customer_gateways":
            return {"CustomerGateways": _apply(self._owned("customer_gateways", account), params, "CustomerGatewayId",
                                               "CustomerGatewayIds")}
        if op in ("describe_virtual_interfaces", "describe_direct_connect_gateways",
                  "describe_direct_connect_gateway_attachments"):
            return self._direct_connect(account, op, params)
        if op in _EMPTY:
            ids = next((v for k, v in params.items() if k.endswith("Ids")), None)
            if ids:
                raise SimAwsError(f"InvalidID.NotFound: {', '.join(ids)}")
            return _EMPTY[op]
        raise SimAwsError(f"{op} is not simulated in the demo lab")

    def _direct_connect(self, account: str, op: str, params: dict[str, Any]) -> dict[str, Any]:
        """Direct Connect, as the API answers it (BGP keys included): an account sees its own interfaces and gateways;
        gateway attachments are listed for a gateway or an interface the account owns."""
        m = self.m
        if op == "describe_virtual_interfaces":
            rows = [v for v in m["dx_virtual_interfaces"] if v["ownerAccount"] == account
                    and (not params.get("virtualInterfaceId") or v["virtualInterfaceId"] == params["virtualInterfaceId"])]
            return {"virtualInterfaces": copy.deepcopy(rows)}
        if op == "describe_direct_connect_gateways":
            rows = [g for g in m["dx_gateways"] if g["ownerAccount"] == account
                    and (not params.get("directConnectGatewayId")
                         or g["directConnectGatewayId"] == params["directConnectGatewayId"])]
            return {"directConnectGateways": copy.deepcopy(rows)}
        if not params.get("directConnectGatewayId") and not params.get("virtualInterfaceId"):  # as AWS answers it
            raise SimAwsError("DirectConnectClientException: Either a Direct Connect Gateway ID or Virtual Interface ID "
                              "must be set")
        rows = [a for a in m["dx_gateway_attachments"] if a["virtualInterfaceOwnerAccount"] == account
                or any(g["ownerAccount"] == account and g["directConnectGatewayId"] == a["directConnectGatewayId"]
                       for g in m["dx_gateways"])]
        rows = [a for a in rows if (not params.get("directConnectGatewayId")
                                    or a["directConnectGatewayId"] == params["directConnectGatewayId"])
                and (not params.get("virtualInterfaceId") or a["virtualInterfaceId"] == params["virtualInterfaceId"])]
        return {"directConnectGatewayAttachments": copy.deepcopy(rows)}

    def _endpoint_services(self, params: dict[str, Any]) -> dict[str, Any]:
        details = self.m["endpoint_services"]
        names = params.get("ServiceNames")
        if names:
            missing = set(names) - {d["ServiceName"] for d in details}
            if missing:  # real AWS: InvalidServiceName
                raise SimAwsError(f"InvalidServiceName: {', '.join(sorted(missing))}")
            details = [d for d in details if d["ServiceName"] in names]
        return {"ServiceNames": [d["ServiceName"] for d in details], "ServiceDetails": copy.deepcopy(details)}

    def _elb(self, account: str, op: str, params: dict[str, Any]) -> dict[str, Any]:
        """ELB v2 reads. A load balancer and everything under it is visible to its owner account only; an ARN the
        account does not own is "not found", as in AWS."""
        own = self.m["elb"].get(account, {})
        lbs = own.get("load_balancers", [])
        if op == "describe_load_balancers":
            arns, names = params.get("LoadBalancerArns"), params.get("Names")
            out = [lb for lb in lbs if (not arns or lb["LoadBalancerArn"] in arns)
                   and (not names or lb["LoadBalancerName"] in names)]
            if (arns and len(out) != len(set(arns))) or (names and len(out) != len(set(names))):
                raise SimAwsError("LoadBalancerNotFound: One or more load balancers not found")
            return {"LoadBalancers": copy.deepcopy(out)}
        if op == "describe_listeners":
            arn = params.get("LoadBalancerArn")
            if arn and arn not in {lb["LoadBalancerArn"] for lb in lbs}:
                raise SimAwsError(f"LoadBalancerNotFound: {arn}")
            ls = [x for x in own.get("listeners", []) if (not arn or x["LoadBalancerArn"] == arn)
                  and (not params.get("ListenerArns") or x["ListenerArn"] in params["ListenerArns"])]
            return {"Listeners": copy.deepcopy(ls)}
        tgs = own.get("target_groups", [])
        if op == "describe_target_groups":
            arns, lb = params.get("TargetGroupArns"), params.get("LoadBalancerArn")
            out = [t for t in tgs if (not arns or t["TargetGroupArn"] in arns) and (not lb or lb in t["LoadBalancerArns"])]
            if arns and len(out) != len(set(arns)):
                raise SimAwsError("TargetGroupNotFound: One or more target groups not found")
            return {"TargetGroups": copy.deepcopy(out)}
        if op == "describe_load_balancer_attributes":
            arn = params["LoadBalancerArn"]
            if arn not in own.get("lb_attributes", {}):
                raise SimAwsError(f"LoadBalancerNotFound: {arn}")
            return {"Attributes": copy.deepcopy(own["lb_attributes"][arn])}
        arn = params["TargetGroupArn"]
        if arn not in {t["TargetGroupArn"] for t in tgs}:
            raise SimAwsError(f"TargetGroupNotFound: {arn}")
        if op == "describe_target_group_attributes":
            return {"Attributes": copy.deepcopy(own["tg_attributes"][arn])}
        health = own["target_health"].get(arn, [])
        wanted = {(t["Id"], t.get("Port")) for t in params.get("Targets", [])}
        return {"TargetHealthDescriptions": copy.deepcopy([h for h in health if not wanted or (h["Target"]["Id"], h["Target"].get("Port")) in wanted])}

    def _search(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        routes = self.m["tgw_routes"].get(params["TransitGatewayRouteTableId"])
        if routes is None:
            raise SimAwsError(f"InvalidRouteTableID.NotFound: {params['TransitGatewayRouteTableId']}")
        f = _filters(params)
        target = (f.get("route-search.longest-prefix-match") or f.get("route-search.supernet-of-match") or [None])[0]
        if target is None:
            return copy.deepcopy(routes)
        # As real AWS answers (checked 2026-11-14): longest-prefix-match takes a bare address and finds nothing
        # for a CIDR such as 10.0.20.113/32; supernet-of-match takes a CIDR and finds nothing for a bare address.
        # Both answer the wrong form with an empty list, not an error.
        if ("route-search.longest-prefix-match" in f) == ("/" in target):
            return []
        addr = ipaddress.ip_network(target, strict=False).network_address
        hits = [r for r in routes if addr in ipaddress.ip_network(r["DestinationCidrBlock"])]
        if "route-search.longest-prefix-match" in f and hits:
            hits = [max(hits, key=lambda r: ipaddress.ip_network(r["DestinationCidrBlock"]).prefixlen)]
        return copy.deepcopy(hits)


_ELB_OPS = frozenset({"describe_load_balancers", "describe_listeners", "describe_target_groups", "describe_target_health",
                     "describe_target_group_attributes", "describe_load_balancer_attributes"})

_EMPTY = {
    "describe_network_interfaces": {"NetworkInterfaces": []}, "describe_subnets": {"Subnets": []},
    "describe_vpcs": {"Vpcs": []}, "describe_route_tables": {"RouteTables": []},
    "describe_network_acls": {"NetworkAcls": []}, "describe_security_groups": {"SecurityGroups": []},
    "describe_nat_gateways": {"NatGateways": []}, "describe_instances": {"Reservations": []}, "describe_vpc_endpoints": {"VpcEndpoints": []},
    "describe_vpc_peering_connections": {"VpcPeeringConnections": []}, "describe_vpn_gateways": {"VpnGateways": []},
    "describe_transit_gateway_peering_attachments": {"TransitGatewayPeeringAttachments": []},
    "describe_vpc_endpoint_service_configurations": {"ServiceConfigurations": []},
    "describe_vpc_endpoint_services": {"ServiceNames": [], "ServiceDetails": []},
    "describe_load_balancers": {"LoadBalancers": []}, "describe_listeners": {"Listeners": []},
    "describe_target_groups": {"TargetGroups": []},
    "describe_vpn_connections": {"VpnConnections": []}, "describe_customer_gateways": {"CustomerGateways": []},
    "describe_virtual_interfaces": {"virtualInterfaces": []}, "describe_direct_connect_gateways": {"directConnectGateways": []},
    "describe_direct_connect_gateway_attachments": {"directConnectGatewayAttachments": []},
}


def backend(env: Any) -> Backend:
    return Backend()
