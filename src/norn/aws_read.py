"""One reader for the AWS Describe calls that more than one feature makes: the web UI's AWS map (D22) and
`norn routes collect` (D25). Each asks for the parts it needs and makes its own extra calls on top (the map its
load balancer and PrivateLink reads, routes its TGW route searches and prefix list entries).

Every call goes through `AwsEnv.call` (allowlist, audit, deadline, cache, VPN keep-list). A call that fails is
recorded, never turned into an empty answer the caller cannot tell apart from "none": `Reading.errors` holds
(service:Operation, reason) for each, and `Reading.failed(op)` says whether one did.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from norn.drivers.aws import AwsEnv

#: (part, answer key, operation), in the order they are read. "core" is always read.
CALLS: tuple[tuple[str, str, str], ...] = (
    ("core", "Vpcs", "describe_vpcs"),
    ("core", "Subnets", "describe_subnets"),
    ("core", "NetworkInterfaces", "describe_network_interfaces"),
    ("security_groups", "SecurityGroups", "describe_security_groups"),
    ("core", "RouteTables", "describe_route_tables"),
    ("core", "NatGateways", "describe_nat_gateways"),
    ("core", "VpcEndpoints", "describe_vpc_endpoints"),
    ("core", "TransitGateways", "describe_transit_gateways"),
    ("core", "TransitGatewayAttachments", "describe_transit_gateway_attachments"),
    ("core", "TransitGatewayVpcAttachments", "describe_transit_gateway_vpc_attachments"),
    ("peering", "TransitGatewayPeeringAttachments", "describe_transit_gateway_peering_attachments"),
    ("peering", "VpcPeeringConnections", "describe_vpc_peering_connections"),
    ("vpn", "VpnConnections", "describe_vpn_connections"),
    ("vpn", "CustomerGateways", "describe_customer_gateways"),
    ("vpn", "VpnGateways", "describe_vpn_gateways"),
    ("instances", "Reservations", "describe_instances"),
)
PARTS = frozenset(p for p, _, _ in CALLS)

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")  # controls, and the JS line separators


def clean(value: Any, limit: int = 120) -> str:
    """Text from AWS made safe to carry: control characters become a space, and the length is capped."""
    text = _CTRL.sub(" ", str(value if value is not None else "")).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def reason(exc: BaseException) -> str:
    """A failed call's error, short and clean: "AccessDenied: User ... is not authorized"."""
    code = getattr(exc, "response", {}).get("Error", {}).get("Code", "") if hasattr(exc, "response") else ""
    msg = clean(exc, 200)
    return clean(f"{code}: {msg}" if code and code not in msg else msg or type(exc).__name__, 200)


def op_label(op: str, service: str = "ec2") -> str:
    """describe_route_tables -> ec2:DescribeRouteTables"""
    return f"{service}:{''.join(p.title() for p in op.split('_'))}"


@dataclass
class Reading:
    acct: str
    region: str
    data: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # EC2 answer key -> items
    errors: list[tuple[str, str]] = field(default_factory=list)  # (service:Operation, reason)

    def failed(self, op: str, service: str = "ec2") -> bool:
        return any(label == op_label(op, service) for label, _ in self.errors)

    def get(self, op: str, key: str, env: AwsEnv, service: str = "ec2", **params: Any) -> list[dict[str, Any]]:
        """One more call, recorded like the others: what a caller reads beyond the shared parts."""
        try:
            return list(env.call(self.acct, self.region, op, service=service, **params).get(key, []) or [])
        except Exception as exc:  # noqa: BLE001 - recorded and shown, never fatal here
            self.errors.append((op_label(op, service), reason(exc)))
            return []


def read(env: AwsEnv, acct: str, region: str, parts: tuple[str, ...] | set[str] = ()) -> Reading:
    """Read "core" plus `parts` for one account and region.

    Instances are cut to InstanceId, State.Name and the Name tag before anything keeps them (D22)."""
    unknown = set(parts) - PARTS
    if unknown:
        raise ValueError(f"unknown parts: {sorted(unknown)}")
    wanted = {"core", *parts}
    r = Reading(acct, region)
    for part, key, op in CALLS:
        if part not in wanted:
            continue
        items = r.get(op, key, env)
        if key == "Reservations":
            r.data["Instances"] = [
                {"InstanceId": i.get("InstanceId"), "State": {"Name": (i.get("State") or {}).get("Name")},
                 "Tags": [t for t in i.get("Tags") or [] if t.get("Key") == "Name"]}
                for res in items for i in res.get("Instances", []) or []
            ]
        else:
            r.data[key] = items
    return r
