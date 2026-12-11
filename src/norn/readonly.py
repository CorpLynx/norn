"""Read-only enforcement.

Every request norn sends goes through one of these checks. They are a second
line of defence: the credentials you give norn should also be read-only
(see README "Least-privilege credentials").
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from defusedxml import ElementTree as SafeET

from norn import audit
from norn.errors import ReadOnlyViolation

# --- Cisco ---------------------------------------------------------------------
# ALLOWLIST of full-word commands (IOS accepts abbreviations such as `show run`, so a deny list or a
# "starts with show" rule cannot work). Every word is matched exactly, case-sensitively, single-spaced;
# arguments are only an IPv4 address or a safe_token-style name. Pipes, ';', '?', newlines and anything
# else cannot match. Keep in step with what drivers/cisco_iosxe.py sends and the web console QUICK list.
_TOK = r"[A-Za-z0-9._:/\-]{1,128}"
_IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
_CISCO_ALLOWED = tuple(re.compile(p) for p in (
    rf"show ip route(?: vrf {_TOK})?(?: {_IPV4})?",
    rf"show ip cef(?: vrf {_TOK})? {_IPV4}",
    rf"show ip arp(?: vrf {_TOK})?(?: {_IPV4})?",
    # Why-is-there-no-route evidence (drivers/cisco_routing.py): one host lookup or the neighbor summary, never the
    # full BGP table, never `show ip bgp neighbors`. VRF forms use the vpnv4 table.
    rf"show ip bgp {_IPV4}",
    r"show ip bgp summary",
    rf"show ip bgp vpnv4 vrf {_TOK} {_IPV4}",
    rf"show ip bgp vpnv4 vrf {_TOK} summary",
    rf"show ip static route(?: vrf {_TOK})?",
    r"show ip interface brief",
    rf"show ip interface {_TOK}",
    rf"show ip access-lists(?: {_TOK})?",
    r"show ip nat statistics",  # interface roles only (Inside/Outside interfaces); never `show ip nat translations`
    r"show zone security",
    r"show ip inspect interfaces",
    r"show interfaces description",
    r"show version",
    r"show vrf",
))
_CISCO_MAX = 400


def check_cisco_command(command: str) -> str:
    """Return `command` if it matches an allowlist pattern exactly, else raise ReadOnlyViolation. Called by the Cisco
    client for every command and by the web console; there is no other way to reach the device."""
    ok = (isinstance(command, str) and len(command) <= _CISCO_MAX and command.isascii()
          and any(p.fullmatch(command) for p in _CISCO_ALLOWED))
    if ok:
        try:
            for ip in re.findall(_IPV4, command):
                ipaddress.ip_address(ip)
        except ValueError:
            ok = False
    if not ok:
        raise ReadOnlyViolation(f"refusing to send Cisco command that is not on the read-only allowlist: {command!r}")
    return command


# Topology crawler (docs/discovery-spec.md 6.1, D18). A SEPARATE list: only DiscoveryCiscoClient checks it, so a trace
# or console command can never use it. Same matching rules as above (full words, exact, single-spaced).
_CISCO_DISCOVERY = tuple(re.compile(p) for p in (
    r"show version",                    # B1
    r"show vrf",                        # B2
    r"show ip interface brief",         # B3
    r"show interfaces Tunnel[0-9]{1,10}",  # B6
    r"show crypto session",             # B7: peers and status, not keys
    # Auto-discovery (docs/autodiscovery-spec.md 13.1, D29, approved 2026-12-09). Neighbours are leads only; the
    # crawler logs in to one only inside discovery.scope.login_prefixes.
    r"show cdp neighbors detail",       # G1
    r"show lldp neighbors detail",      # G2
    r"show inventory",                  # G3: chassis serial when `show version` has none
    r"show standby brief",              # G4: HSRP active router, the gateway of a shared subnet
    r"show vrrp brief",                 # G5
))


def check_cisco_discovery_command(command: str) -> str:
    ok = (isinstance(command, str) and len(command) <= _CISCO_MAX and command.isascii()
          and any(p.fullmatch(command) for p in _CISCO_DISCOVERY))
    if not ok:
        raise ReadOnlyViolation(f"refusing to send Cisco command that is not on the discovery allowlist: {command!r}")
    return command


def safe_token(value: str, what: str = "value") -> str:
    """Validate a token (ACL name, VRF, interface) before putting it in a command."""
    if not re.fullmatch(r"[A-Za-z0-9._:/\-]{1,128}", value or ""):
        raise ReadOnlyViolation(f"unsafe {what} {value!r}")
    return value


# --- PAN-OS --------------------------------------------------------------------
_PANOS_OP_ROOTS = ("show", "test")
# <test> is active (it can start tunnels or send credentials to AAA), so only these children are allowed.
_PANOS_TEST_CHILDREN = ("security-policy-match", "nat-policy-match", "routing", "advanced-routing")
_PANOS_TEST_ROUTING = ("fib-lookup",)


# Strict: path segments with an optional [@name='..'] / [@uuid='..'] predicate, under devices/shared/panorama.
# No '..', '|', '*', '//', 'or', functions or other predicates, so it can never reach /config/mgt-config.
_PANOS_XPATH = re.compile(
    r"/config/(?:devices|shared|panorama)"
    r"(?:/[A-Za-z0-9_][A-Za-z0-9_.:\-]*(?:\[@(?:name|uuid)='[A-Za-z0-9 _.:\-]{1,128}'\])?)+"
)


def check_panos_request(params: dict[str, str], panorama: bool = False) -> dict[str, str]:
    """Validate the query parameters of one PAN-OS XML API request (type, cmd, action, xpath, target, vsys) and return
    them, or raise ReadOnlyViolation. `panorama=True` means the request goes to Panorama itself, where `<test>` is
    refused unless it carries `target=<serial>`."""
    req_type = params.get("type")
    if req_type == "op":
        cmd = params.get("cmd", "").lstrip()
        try:
            root = SafeET.fromstring(cmd)  # raises on multi-root or malformed XML
        except Exception as exc:
            raise ReadOnlyViolation("PAN-OS op cmd is not a single well-formed XML element") from exc
        if root.tag not in _PANOS_OP_ROOTS:
            raise ReadOnlyViolation("PAN-OS op commands must be <show> or <test>")
        if root.tag == "test":
            child = next(iter(root), None)
            if len(root) != 1 or child.tag not in _PANOS_TEST_CHILDREN:
                raise ReadOnlyViolation("PAN-OS <test> may only contain " + ", ".join(_PANOS_TEST_CHILDREN))
            if child.tag.endswith("routing") and any(c.tag not in _PANOS_TEST_ROUTING for c in child):
                raise ReadOnlyViolation("PAN-OS <test><routing> may only contain fib-lookup")
        if panorama and root.tag == "test" and "target" not in params:
            raise ReadOnlyViolation("<test> on Panorama itself is not allowed; send it with target=<serial>")
        if "action" in params or "xpath" in params:
            raise ReadOnlyViolation("PAN-OS op requests take no action/xpath")
    elif req_type == "config":
        if params.get("action") not in ("get", "show"):
            raise ReadOnlyViolation("PAN-OS config requests must use action=get or action=show")
        if not _PANOS_XPATH.fullmatch(params.get("xpath", "")):
            raise ReadOnlyViolation("PAN-OS config xpath must be under /config/devices, /config/shared or /config/panorama")
    else:
        raise ReadOnlyViolation(f"PAN-OS API type {req_type!r} is not allowed")
    allowed = {"type", "cmd", "action", "xpath", "target", "vsys"}
    extra = set(params) - allowed
    if extra:
        raise ReadOnlyViolation(f"PAN-OS request parameter(s) not allowed: {', '.join(sorted(extra))}")
    # `target` makes Panorama proxy the request to a managed firewall; it must be a plain serial.
    if "target" in params and not re.fullmatch(r"[A-Za-z0-9]{1,32}", params["target"]):
        raise ReadOnlyViolation(f"invalid Panorama target {params['target']!r}")
    return params


# Topology crawler (docs/discovery-spec.md 6.2): exact op trees, checked IN ADDITION to check_panos_request. No <test>,
# no type=config. C11 is for Panorama itself only; the others go to a firewall (direct, or Panorama with target=).
_PANOS_DISCOVERY_FIREWALL = frozenset({
    "<show><system><info></info></system></show>",   # C1
    "<show><interface>all</interface></show>",       # C2
    "<show><vpn><flow></flow></vpn></show>",          # C4
})
_PANOS_DISCOVERY_PANORAMA = frozenset({"<show><devices><all></all></devices></show>"})  # C11


def check_panos_discovery_request(params: dict[str, str], panorama: bool) -> dict[str, str]:
    """`panorama` = the request is for Panorama itself (no target=)."""
    allowed = _PANOS_DISCOVERY_PANORAMA if panorama else _PANOS_DISCOVERY_FIREWALL
    if params.get("type") != "op" or params.get("cmd") not in allowed or set(params) - {"type", "cmd", "target", "vsys"}:
        raise ReadOnlyViolation(f"refusing PAN-OS request that is not on the discovery allowlist: {params.get('cmd')!r}")
    if panorama and "target" in params:
        raise ReadOnlyViolation("show devices all is a Panorama request; it takes no target")
    return params


# --- Strata Cloud Manager -----------------------------------------------------
def check_http_method(method: str) -> None:
    if method.upper() != "GET":
        raise ReadOnlyViolation(f"HTTP {method} is not allowed against Strata Cloud Manager")


# Exact GET paths (docs/discovery-spec.md 6.4). D1: what drivers/prisma.py reads for policy evaluation.
_SCM_ENDPOINTS = frozenset({
    "/config/security/v1/security-rules",
    "/config/objects/v1/addresses", "/config/objects/v1/address-groups", "/config/objects/v1/services",
    "/config/objects/v1/service-groups", "/config/objects/v1/application-groups",
    "/config/objects/v1/application-filters",
    # D2 to D5: the topology crawler (IKE gateway answers pass a keep-list that drops the pre-shared key).
    "/config/deployment/v1/service-connections", "/config/deployment/v1/remote-networks",
    "/config/network/v1/ike-gateways", "/config/network/v1/ipsec-tunnels",
})


def check_scm_endpoint(path: str) -> str:
    if path not in _SCM_ENDPOINTS:
        raise ReadOnlyViolation(f"refusing Strata Cloud Manager GET {path!r} (not on the endpoint allowlist)")
    return path


# --- AWS -----------------------------------------------------------------------
# Exact (service, operation) allowlist: what drivers/aws.py and the demo simulator call. Keep in
# step with iam/norn-readonly-policy.json. Never add Reachability/Network Access Analyzer.
_AWS_ALLOWED = frozenset(
    [("sts", "AssumeRole")]
    + [("ec2", op) for op in (
        "DescribeNetworkInterfaces", "DescribeSubnets", "DescribeVpcs", "DescribeRouteTables",
        "DescribeNetworkAcls", "DescribeSecurityGroups", "GetManagedPrefixListEntries",
        "DescribeTransitGateways", "DescribeTransitGatewayAttachments",
        "DescribeTransitGatewayVpcAttachments", "DescribeTransitGatewayPeeringAttachments",
        "SearchTransitGatewayRoutes", "DescribeVpcEndpoints", "DescribeNatGateways",
        "DescribeVpcPeeringConnections", "DescribeVpnGateways",
        "DescribeVpcEndpointServices", "DescribeVpcEndpointServiceConfigurations",  # PrivateLink (D21)
        "DescribeInstances",  # the web map: each instance's Name tag and state only (D22)
        # Topology crawler A1/A2. DescribeVpnConnections returns pre-shared keys: AwsEnv.call passes every answer
        # through discovery.observe.aws.keep_fields before the cache, evidence or audit sees it.
        "DescribeVpnConnections", "DescribeCustomerGateways",
        "DescribeRegions",  # G6: auto-discovery, the regions of each account (D29)
    )]
    # Elastic Load Balancing v2: botocore names this service "elbv2" (service_model.service_name); the IAM prefix
    # is "elasticloadbalancing". The guard uses the first, iam/norn-readonly-policy.json the second (D21).
    + [("elbv2", op) for op in (
        "DescribeLoadBalancers", "DescribeListeners", "DescribeTargetGroups", "DescribeTargetHealth",
        "DescribeTargetGroupAttributes", "DescribeLoadBalancerAttributes",
    )]
    # Direct Connect, auto-discovery G7-G9 (D29). DescribeVirtualInterfaces returns BGP keys (`authKey`,
    # `bgpPeers[].authKey`, `customerRouterConfig`): AwsEnv.call cuts it to discovery.observe.aws.KEEP first.
    + [("directconnect", op) for op in (
        "DescribeVirtualInterfaces", "DescribeDirectConnectGateways", "DescribeDirectConnectGatewayAttachments",
    )]
)
# botocore service name -> IAM action prefix, for the services where they differ
AWS_IAM_PREFIX = {"elbv2": "elasticloadbalancing"}


def aws_operation_allowed(service: str, operation: str) -> bool:
    return (service, operation) in _AWS_ALLOWED


def check_aws_operation(service: str, operation: str) -> None:
    if not aws_operation_allowed(service, operation):
        raise ReadOnlyViolation(f"refusing AWS API call {service}:{operation} (not in the read-only allowlist)")


def _aws_before_call(model: Any = None, **_: Any) -> None:
    """botocore `before-call` hook: runs before the request is signed or sent, so a refused call never leaves the
    process. The refusal is audited here too, because this hook is the last line of defence for AWS."""
    service = getattr(getattr(model, "service_model", None), "service_name", "")
    try:
        check_aws_operation(service, getattr(model, "name", ""))
    except ReadOnlyViolation as exc:
        audit.refused(exc, "aws", "aws", f"{service}:{getattr(model, 'name', '')}")
        raise


def _events(session: Any) -> Any:
    """The botocore event emitter of a boto3 or botocore session."""
    return session.events if hasattr(session, "events") else session._session.get_component("event_emitter")


def install_aws_guard(session: Any) -> Any:
    """Register a botocore hook that blocks any non read-only API operation.

    Works for boto3.Session and botocore.session.Session objects. Every per-account session gets this one.
    """
    _events(session).register("before-call.*.*", _aws_before_call, unique_id="norn-readonly-guard")
    return session


# The base session only: the call botocore itself makes to turn a web identity token into the credentials Norn starts
# from (EKS IRSA and any AWS_WEB_IDENTITY_TOKEN_FILE setup). Never allowed on a per-account session (D26).
_AWS_BASE_IDENTITY = frozenset([("sts", "AssumeRoleWithWebIdentity")])


def _aws_before_call_base(model: Any = None, **_: Any) -> None:
    service = getattr(getattr(model, "service_model", None), "service_name", "")
    if (service, getattr(model, "name", "")) not in _AWS_BASE_IDENTITY:
        _aws_before_call(model=model)


def _aws_base_identity_done(http_response: Any = None, **_: Any) -> None:
    ok = 200 <= getattr(http_response, "status_code", 0) < 300
    audit.log("aws", "base", "sts.AssumeRoleWithWebIdentity", "ok" if ok else "error")  # never the token or params


def _aws_base_identity_failed(**_: Any) -> None:
    audit.log("aws", "base", "sts.AssumeRoleWithWebIdentity", "error")


def install_aws_base_guard(session: Any) -> Any:
    """The guard for the base session, the credentials Norn starts from: the read-only allowlist, plus the
    web-identity exchange botocore makes to resolve those credentials (D26), which is audited like any request."""
    events = _events(session)
    events.register("before-call.*.*", _aws_before_call_base, unique_id="norn-readonly-base-guard")
    events.register("after-call.sts.AssumeRoleWithWebIdentity", _aws_base_identity_done,
                    unique_id="norn-base-identity-audit")
    events.register("after-call-error.sts.AssumeRoleWithWebIdentity", _aws_base_identity_failed,
                    unique_id="norn-base-identity-audit-error")
    return session


# AWS Organizations, auto-discovery G10-G11 (docs/autodiscovery-spec.md 6.1, D29 decision C). Only the session made
# from the NornOrgReader role may call these, and that session may call nothing else: install_aws_org_guard is its
# only guard. They are never on _AWS_ALLOWED, so no NornReadOnly session can call them. ListAccounts returns each
# account's email address: AwsEnv.call cuts it to discovery.observe.aws.KEEP first.
_AWS_ORG_ALLOWED = frozenset([("organizations", "ListAccounts"), ("organizations", "DescribeOrganization")])


def check_aws_org_operation(service: str, operation: str) -> None:
    if (service, operation) not in _AWS_ORG_ALLOWED:
        raise ReadOnlyViolation(f"refusing AWS API call {service}:{operation} on the Organizations session")


def _aws_before_call_org(model: Any = None, **_: Any) -> None:
    service = getattr(getattr(model, "service_model", None), "service_name", "")
    try:
        check_aws_org_operation(service, getattr(model, "name", ""))
    except ReadOnlyViolation as exc:
        audit.refused(exc, "aws", "organizations", f"{service}:{getattr(model, 'name', '')}")
        raise


def install_aws_org_guard(session: Any) -> Any:
    """The guard for the NornOrgReader session: Organizations ListAccounts and DescribeOrganization, nothing else."""
    _events(session).register("before-call.*.*", _aws_before_call_org, unique_id="norn-org-guard")
    return session
