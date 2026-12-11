"""AWS: ENIs, security groups, NACLs, VPC route tables, Transit Gateways, GWLB endpoints,
NAT gateways, VPC peering, PrivateLink interface endpoints and Network Load Balancers. Multi-account via sts:AssumeRole. Exact read-only allowlist (readonly.py).
"""

from __future__ import annotations

import contextvars
import ipaddress
import json
import os
import re
import socket
import threading
import warnings
from importlib import resources
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from norn import audit
from norn.errors import CredentialError, Deadline, DeviceError, NornError, ReadOnlyViolation
from norn.inventory import AwsAccount, Inventory
from norn.models import Evidence, Flow, Hop, Outcome, Status
from norn.netutil import DEFAULT_EPHEMERAL_PORT, protocol_number
from norn.discovery.observe.aws import keep_fields
from norn.discovery.view import Unusable, declared_only, found_status_and_details
from norn.readonly import (check_aws_operation, check_aws_org_operation, install_aws_base_guard,
                           install_aws_guard, install_aws_org_guard)
from norn.steps import AwsAt, DeviceAt, PrismaAt, StepResult, ipv6_unknown

MAX_AWS_STEPS = 40  # route-lookup recursion guard for _route_from_subnet loops (NAT / GWLB / appliance re-entry)
ASSUME_DURATION = 900  # seconds; the shortest STS allows. Expired sessions are re-assumed once.
_SESSION_POLICY_NAME = "norn-readonly-policy.json"  # packaged in norn/data
_ORG_POLICY_NAME = "norn-org-reader-policy.json"  # packaged in norn/data: the NornOrgReader session policy
_SESSION_POLICY_MAX = 2048  # STS limit on the packed inline session policy (characters)


def session_name() -> str:
    """norn-<actor> (Norn Central) or norn-<user>-<host> for CloudTrail attribution: [\\w+=,.@-], at most 64 chars."""
    who = audit.current_actor()
    if who and who.get("actor"):
        return re.sub(r"[^\w+=,.@-]", "-", f"norn-{who['actor']}")[:64]
    try:
        user = os.environ.get("USER") or os.getlogin()
    except OSError:
        user = "user"
    name = re.sub(r"[^\w+=,.@-]", "-", f"norn-{user}-{socket.gethostname().split('.')[0]}")
    return name[:64]


def boto_config() -> Any:
    """Bounded waits for every boto3 client: a dead endpoint costs seconds, not the default 60 s x retries."""
    from botocore.config import Config

    return Config(connect_timeout=5, read_timeout=20, retries={"mode": "standard", "max_attempts": 3})


class AmbiguousEni(NornError):
    """Several ENIs own the same IP (overlapping address space across accounts/VPCs)."""


def session_policy(name: str = _SESSION_POLICY_NAME) -> str | None:
    """The read-only IAM policy as a compact inline session policy. Fails closed: if it cannot be
    loaded or exceeds the STS limit, raise CredentialError (no AssumeRole without it) unless the env
    NORN_ALLOW_NO_SESSION_POLICY=1 is set, which warns and returns None."""
    try:
        doc = json.dumps(json.loads(resources.files("norn.data").joinpath(name).read_text()),
                         separators=(",", ":"))
        problem = (f"session policy exceeds the {_SESSION_POLICY_MAX}-character STS limit"
                   if len(doc) > _SESSION_POLICY_MAX else "")
    except (OSError, ValueError, ModuleNotFoundError):
        doc, problem = "", "session policy file norn/data/" + name + " could not be loaded"
    if not problem:
        return doc
    if os.environ.get("NORN_ALLOW_NO_SESSION_POLICY") == "1":
        warnings.warn(f"{problem}: AssumeRole without a session policy (NORN_ALLOW_NO_SESSION_POLICY=1)",
                      stacklevel=2)
        return None
    raise CredentialError(f"{problem}; refusing to AssumeRole without it "
                          "(set NORN_ALLOW_NO_SESSION_POLICY=1 to accept the role's full permissions)")


# ==== sessions ======================================================================
class AwsEnv:
    """Everything the walker needs from AWS: sessions per account (AssumeRole), cached read-only calls with audit
    and evidence, and ENI / subnet / route-table lookups. All calls go through `call()`, which applies the exact
    (service, operation) allowlist whether the answer comes from boto3 or from the simulation backend (D3)."""

    # Simulation seam (used by the demo lab and tests): a factory returning an object with
    # .call(account_id, region, op, params) -> dict. When set, boto3 is never used.
    backend_override: Any = None
    deadline: Deadline | None = None  # overall trace budget, set by the engine

    def __init__(self, inv: Inventory):
        self.inv = inv
        self._sessions: dict[str, Any] = {}
        self._clients: dict[tuple[str, str, str], Any] = {}
        self._org_sessions: dict[str, Any] = {}  # NornOrgReader sessions by role ARN (discovery, org_call)
        # find_eni searches accounts from a thread pool: without this, two threads could assume the same role twice.
        self._lock = threading.RLock()
        self._cache: dict[str, Any] = {}
        self.evidence: list[Evidence] = []
        self._backend = AwsEnv.backend_override(self) if AwsEnv.backend_override else None
        if self._backend is None:
            import boto3  # lazy: slow import

            self._boto3 = boto3
            # The base identity may come from a web identity token (EKS IRSA): its guard allows that one exchange (D26).
            self.base = install_aws_base_guard(boto3.Session())

    def close(self) -> None:
        """Close the botocore clients this object created and drop cached sessions. Idempotent, never raises.
        A backend_override is owned by whoever installed it and is left alone. The env stays usable:
        sessions and clients are recreated on demand."""
        clients, self._clients = self._clients, {}
        self._sessions, self._org_sessions = {}, {}
        if self._backend is not None:
            return
        for c in clients.values():
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass

    # ---- credentials -------------------------------------------------------------
    def account(self, name_or_id: str | None) -> AwsAccount:
        if not name_or_id:
            raise NornError("AWS account not specified")
        acct = self.inv.account(str(name_or_id))
        if not acct:
            raise NornError(f"AWS account {name_or_id} is not in the inventory (aws.accounts)")
        return acct

    def session(self, account_id: str) -> Any:
        """The boto3 session for an inventory account: AssumeRole with the packaged read-only policy as an inline
        session policy (so the session is read-only even if the role is not), else a named profile, else the base
        identity. Every session gets the botocore before-call guard. The AssumeRole call is audited: it is the one
        call that mints credentials."""
        with self._lock:
            if account_id not in self._sessions:
                self._sessions[account_id] = self._new_session(account_id)
            return self._sessions[account_id]

    def _new_session(self, account_id: str) -> Any:
        acct = self.account(account_id)
        if acct.role_arn:
            params = {"RoleArn": acct.role_arn, "RoleSessionName": session_name(), "DurationSeconds": ASSUME_DURATION}
            policy = session_policy()
            if policy:
                params["Policy"] = policy
            if acct.external_id_env:
                ext = os.environ.get(acct.external_id_env)
                if not ext:
                    raise CredentialError(f"environment variable {acct.external_id_env} (external id) is not set")
                params["ExternalId"] = ext
            # What the audit trail may hold: never the external id's value or the policy text.
            request = "sts.AssumeRole " + json.dumps({
                "RoleArn": acct.role_arn, "RoleSessionName": params["RoleSessionName"],
                "DurationSeconds": ASSUME_DURATION, "ExternalId": "set" if "ExternalId" in params else "none",
                "Policy": "norn read-only session policy" if policy else "none"})
            try:
                creds = self.base.client("sts", config=boto_config()).assume_role(**params)["Credentials"]
            except ReadOnlyViolation as exc:
                audit.refused(exc, "aws", account_id, request)
                raise
            except Exception as exc:
                audit.log("aws", account_id, request, "error")
                raise CredentialError(f"assume role {acct.role_arn} failed: {exc}") from None
            audit.log("aws", account_id, request, "ok")
            sess = self._boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                                       aws_secret_access_key=creds["SecretAccessKey"],
                                       aws_session_token=creds["SessionToken"])
        elif acct.profile:
            sess = self._boto3.Session(profile_name=acct.profile)
        else:
            sess = self.base
        if sess is not self.base:  # the base already has its own guard; the strict one would refuse its web identity
            install_aws_guard(sess)
        return sess

    def _org_session(self, role_arn: str, external_id_env: str | None) -> Any:
        """The NornOrgReader session (auto-discovery, decision C): AssumeRole from the base session with the packaged
        org-reader policy as the inline session policy (fails closed, like session_policy()), and the Organizations
        guard, which allows nothing else. Audited like _new_session; never the external id or the policy text."""
        with self._lock:
            if role_arn in self._org_sessions:
                return self._org_sessions[role_arn]
            params: dict[str, Any] = {"RoleArn": role_arn, "RoleSessionName": session_name(),
                                      "DurationSeconds": ASSUME_DURATION}
            policy = session_policy(_ORG_POLICY_NAME)
            if policy:
                params["Policy"] = policy
            if external_id_env:
                ext = os.environ.get(external_id_env)
                if not ext:
                    raise CredentialError(f"environment variable {external_id_env} (external id) is not set")
                params["ExternalId"] = ext
            request = "sts.AssumeRole " + json.dumps({
                "RoleArn": role_arn, "RoleSessionName": params["RoleSessionName"], "DurationSeconds": ASSUME_DURATION,
                "ExternalId": "set" if "ExternalId" in params else "none",
                "Policy": "norn org-reader session policy" if policy else "none"})
            try:
                creds = self.base.client("sts", config=boto_config()).assume_role(**params)["Credentials"]
            except ReadOnlyViolation as exc:
                audit.refused(exc, "aws", "organizations", request)
                raise
            except Exception as exc:
                audit.log("aws", "organizations", request, "error")
                raise CredentialError(f"assume role {role_arn} failed: {exc}") from None
            audit.log("aws", "organizations", request, "ok")
            sess = install_aws_org_guard(self._boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                                                             aws_secret_access_key=creds["SecretAccessKey"],
                                                             aws_session_token=creds["SessionToken"]))
            self._org_sessions[role_arn] = sess
            return sess

    def org_call(self, role_arn: str, op: str, external_id_env: str | None = None, **params: Any) -> dict[str, Any]:
        """One AWS Organizations read through the NornOrgReader role (`organizations:ListAccounts`, `DescribeOrganization`
        only). Same path as call(): cache, deadline, guard, keep-list (cuts the e-mail addresses before the cache,
        evidence or audit), then _record. Paginated operations are merged."""
        key = json.dumps(["org", role_arn, op, params], sort_keys=True, default=str)
        if key in self._cache:
            return self._cache[key]
        if self.deadline:
            self.deadline.check()
        management = role_arn.split(":")[4] if role_arn.count(":") >= 5 else "organizations"
        try:
            api_name = "".join(part.title() for part in op.split("_"))
            if self._backend is not None:
                check_aws_org_operation("organizations", api_name)
                result = self._backend.call(management, "us-east-1", op, dict(params))
            else:
                result = self._org_boto_call(role_arn, external_id_env, op, params)
            result = keep_fields("organizations", api_name, result)
        except ReadOnlyViolation as exc:
            audit.refused(exc, "aws", "organizations", f"organizations.{op}")
            raise
        except Exception:
            audit.log("aws", "organizations", f"organizations.{op} {json.dumps(params, default=str)}", "error")
            raise
        return self._record(key, management, "us-east-1", "organizations", op, params, result)

    def _org_boto_call(self, role_arn: str, external_id_env: str | None, op: str, params: dict[str, Any],
                       _retry: bool = True) -> dict[str, Any]:
        client = self._org_session(role_arn, external_id_env).client("organizations", region_name="us-east-1",
                                                                     config=boto_config())
        try:
            if client.can_paginate(op):
                result: dict[str, Any] = {}
                for page in client.get_paginator(op).paginate(**params):
                    for k, v in page.items():
                        if isinstance(v, list):
                            result.setdefault(k, []).extend(v)
                        elif k != "ResponseMetadata":
                            result.setdefault(k, v)
            else:
                result = getattr(client, op)(**params)
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if not (_retry and code in ("ExpiredToken", "ExpiredTokenException")):
                raise
            with self._lock:
                self._org_sessions.pop(role_arn, None)
            return self._org_boto_call(role_arn, external_id_env, op, params, _retry=False)
        result.pop("ResponseMetadata", None)
        return result

    def client(self, account_id: str, region: str, service: str = "ec2") -> Any:
        key = (account_id, region, service)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self.session(account_id).client(service, region_name=region,
                                                                     config=boto_config())
            return self._clients[key]

    def call(self, account_id: str, region: str, op: str, service: str = "ec2", **params: Any) -> dict[str, Any]:
        """One read-only API call. `op` is the snake_case boto3 method; the allowlist is checked on its PascalCase API
        name. Order: cache, deadline/cancel check, call (guarded), keep-list filter for secret-bearing answers, then
        cache + audit + evidence (_record). Paginated operations are merged into one answer."""
        key = json.dumps([account_id, region, service, op, params], sort_keys=True, default=str)
        if key in self._cache:
            return self._cache[key]
        if self.deadline:
            self.deadline.check()
        try:
            api_name = "".join(part.title() for part in op.split("_"))
            if self._backend is not None:
                check_aws_operation(service, api_name)  # same rule as the botocore hook
                result = self._backend.call(account_id, region, op, dict(params))
            else:
                result = self._boto_call(account_id, region, op, service, params)
            # Secret-bearing answers (VPN pre-shared keys) are cut to a keep-list before the cache, evidence or audit.
            result = keep_fields(service, api_name, result)
        except ReadOnlyViolation as exc:
            audit.refused(exc, "aws", account_id, f"{service}.{op}")
            raise
        except Exception:
            audit.log("aws", account_id, f"{service}.{op} {json.dumps(params, default=str)}", "error")
            raise
        return self._record(key, account_id, region, service, op, params, result)

    def _boto_call(self, account_id: str, region: str, op: str, service: str, params: dict[str, Any],
                   _retry: bool = True) -> dict[str, Any]:
        try:
            return self._boto_call_once(account_id, region, op, service, params)
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if not (_retry and code in ("ExpiredToken", "ExpiredTokenException")):
                raise
        # Session credentials expired: drop this account's session and clients, re-assume once.
        with self._lock:
            self._sessions.pop(account_id, None)
            self._clients = {k: v for k, v in self._clients.items() if k[0] != account_id}
        return self._boto_call(account_id, region, op, service, params, _retry=False)

    def _boto_call_once(self, account_id: str, region: str, op: str, service: str,
                        params: dict[str, Any]) -> dict[str, Any]:
        client = self.client(account_id, region, service)
        # Merge every page of list-valued keys so callers never see a silently truncated answer.
        if client.can_paginate(op):
            result: dict[str, Any] = {}
            for page in client.get_paginator(op).paginate(**params):
                for k, v in page.items():
                    if isinstance(v, list):
                        result.setdefault(k, []).extend(v)
        else:
            result = getattr(client, op)(**params)
        result.pop("ResponseMetadata", None)
        return result

    def _record(self, key: str, account_id: str, region: str, service: str, op: str, params: dict[str, Any],
                result: dict[str, Any]) -> dict[str, Any]:
        self._cache[key] = result
        audit.log("aws", account_id, f"{service}.{op} {json.dumps(params, default=str)}", "ok")
        acct = self.inv.account(account_id)
        label = f"{acct.name if acct else account_id}/{region}"
        # Evidence keeps the first 1500 characters of the answer (AGENTS.md rule 9); the cached result is complete.
        self.evidence.append(Evidence(label, f"{service}.{op} {json.dumps(params, default=str)}",
                                      json.dumps(result, default=str)[:1500]))
        return result

    def targets(self) -> list[tuple[str, str]]:
        return [(a.account_id, r) for a in self.inv.aws_accounts for r in a.regions]

    # ---- lookups -------------------------------------------------------------------
    def find_eni(self, ip: str, only: list[tuple[str, str]] | None = None,
                 vpc_id: str | None = None) -> tuple[str, str, dict[str, Any]] | None:
        """Find the ENI that owns a private (or public) IP across all inventory accounts/regions.

        `vpc_id` narrows the search when the caller knows the VPC: private ranges overlap across accounts
        and VPCs. If several different ENIs still own the IP this raises AmbiguousEni (listing them)
        instead of picking one."""
        # An IP may be a private address or an Elastic IP / public address (hence the two filters below). The search
        # fans out over every (account, region) because the inventory does not say where an address lives.
        targets = only or self.targets()
        vpc = [{"Name": "vpc-id", "Values": [vpc_id]}] if vpc_id else []

        def probe(t: tuple[str, str]) -> list[tuple[str, str, dict[str, Any]]]:
            acct, region = t
            seen: dict[str, dict[str, Any]] = {}
            for flt in ("addresses.private-ip-address", "association.public-ip"):
                for eni in self.call(acct, region, "describe_network_interfaces",
                                     Filters=[{"Name": flt, "Values": [ip]}, *vpc]).get("NetworkInterfaces", []):
                    seen.setdefault(eni["NetworkInterfaceId"], eni)  # same ENI via both filters counts once
            return [(acct, region, eni) for eni in seen.values()]

        if len(targets) == 1:
            hits = [probe(targets[0])]
        else:
            # each worker runs in a copy of this thread's context, so audit labels (mode, direction) carry over
            ctxs = [contextvars.copy_context() for _ in targets]
            with ThreadPoolExecutor(max_workers=min(16, len(targets) or 1)) as pool:
                hits = list(pool.map(lambda pair: pair[0].run(probe, pair[1]), zip(ctxs, targets, strict=True)))
        found: dict[tuple[str, str], tuple[str, str, dict[str, Any]]] = {}
        for hit in (h for hs in hits for h in hs):  # the same ENI seen from two accounts (shared subnets) counts once
            found.setdefault((hit[1], hit[2]["NetworkInterfaceId"]), hit)
        if len(found) > 1:
            where = "; ".join(f"{e['NetworkInterfaceId']} ({a}/{r}, {e.get('VpcId')})" for a, r, e in found.values())
            raise AmbiguousEni(f"{ip} is owned by {len(found)} ENIs (overlapping address space): {where}. "
                               "Narrow it with --start-at or the inventory; norn will not pick one")
        return next(iter(found.values()), None)

    def eni(self, acct: str, region: str, eni_id: str) -> dict[str, Any]:
        return self.call(acct, region, "describe_network_interfaces",
                         NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]

    def subnet(self, acct: str, region: str, subnet_id: str) -> dict[str, Any]:
        return self.call(acct, region, "describe_subnets", SubnetIds=[subnet_id])["Subnets"][0]

    def route_table(self, acct: str, region: str, subnet_id: str, vpc_id: str) -> dict[str, Any]:
        """The table that governs a subnet: its explicit association, else the VPC's main table (AWS semantics)."""
        explicit = self.call(acct, region, "describe_route_tables",
                             Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]).get("RouteTables", [])
        if explicit:
            return explicit[0]
        main = self.call(acct, region, "describe_route_tables",
                         Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                                  {"Name": "association.main", "Values": ["true"]}]).get("RouteTables", [])
        if not main:
            raise NornError(f"no route table found for {subnet_id}")
        return main[0]

    def nacl(self, acct: str, region: str, subnet_id: str) -> dict[str, Any] | None:
        """The subnet's network ACL (every subnet has exactly one; None only if AWS returns none)."""
        acls = self.call(acct, region, "describe_network_acls",
                         Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]).get("NetworkAcls", [])
        return acls[0] if acls else None

    def security_groups(self, acct: str, region: str, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        return self.call(acct, region, "describe_security_groups", GroupIds=sorted(ids)).get("SecurityGroups", [])

    def prefix_list(self, acct: str, region: str, pl_id: str) -> list[str]:
        try:
            entries = self.call(acct, region, "get_managed_prefix_list_entries", PrefixListId=pl_id).get("Entries", [])
        except NornError:  # read-only refusal, deadline, cancel, credentials: never swallowed
            raise
        except Exception as exc:  # noqa: BLE001
            # A prefix list that could not be read is not an empty one: "no entries" would be a confident no-match.
            raise DeviceError(f"prefix list {pl_id} could not be read ({type(exc).__name__}: {exc}); "
                              "its entries are unknown, so rules and routes using it cannot be judged") from None
        return [e["Cidr"] for e in entries]

    def tgw_owner(self, acct: str, region: str, tgw_id: str) -> str:
        tgws = self.call(acct, region, "describe_transit_gateways", TransitGatewayIds=[tgw_id]).get("TransitGateways", [])
        if not tgws:
            raise NornError(f"{tgw_id} not visible from account {acct}")
        return tgws[0]["OwnerId"]

    def search_tgw_routes(self, acct: str, region: str, rtb: str, ip: str) -> dict[str, Any] | None:
        """The TGW route the table would use for `ip` (longest prefix), or None if it has none.

        Real AWS (checked 2026-11-14) wants different value forms per filter, and answers the wrong form
        with an empty list, not an error: `longest-prefix-match` takes a bare address (`10.0.20.113/32`
        finds nothing) and `supernet-of-match` takes a CIDR (`10.0.20.113` finds nothing). An empty answer
        must therefore be confirmed with the other filter before it can mean "no route" (D20).
        """
        host = f"{ip}/32" if ipaddress.ip_address(ip).version == 4 else f"{ip}/128"
        routes: list[dict[str, Any]] = []
        try:
            routes = self.call(acct, region, "search_transit_gateway_routes", TransitGatewayRouteTableId=rtb,
                               Filters=[{"Name": "route-search.longest-prefix-match", "Values": [ip]}]).get("Routes", [])
        except NornError:  # read-only refusal, deadline, cancel, credentials: never swallowed
            raise
        except Exception:  # noqa: BLE001 - an API error for this filter: the supernet search below decides
            routes = []
        if not routes:
            # Every route that contains the address; the longest is picked below.
            routes = self.call(acct, region, "search_transit_gateway_routes", TransitGatewayRouteTableId=rtb,
                               Filters=[{"Name": "route-search.supernet-of-match", "Values": [host]}]).get("Routes", [])
        candidates = []
        for r in routes:
            cidr = r.get("DestinationCidrBlock")
            if cidr and ipaddress.ip_address(ip) in ipaddress.ip_network(cidr):
                candidates.append((ipaddress.ip_network(cidr).prefixlen, r))
            elif r.get("PrefixListId") and not cidr:
                candidates.append((0, r))
        if not candidates:
            return None
        return max(candidates, key=lambda c: c[0])[1]


# ==== pure evaluators ======================================================================
def _proto_matches(rule_proto: str, flow_proto: int) -> bool:
    if rule_proto in ("-1", "all"):
        return True
    try:
        return protocol_number(rule_proto) == flow_proto
    except ValueError:
        return False


def _port_matches(flow_proto: int, port: int | None, lo: int | None, hi: int | None) -> bool:
    if flow_proto == 1:  # ICMP: FromPort = type, ToPort = code; norn models echo-request (8)
        return lo in (None, -1) or lo == 8
    if flow_proto not in (6, 17):
        return True
    if lo is None or lo == -1:
        return True
    if port is None:
        return lo == 0 and (hi or 0) >= 65535
    return lo <= port <= (hi if hi is not None else lo)


@dataclass
class Decision:
    allowed: bool
    detail: str
    uncertain: bool = False  # not allowed on what was verified, but a rule could allow it (never a confident deny)


def evaluate_sg(env: AwsEnv, acct: str, region: str, groups: list[dict[str, Any]], *, egress: bool,
                peer_ip: str, peer_sgs: set[str], flow: Flow, own_vpc: str | None = None,
                peer_vpc: str | None = None, crossed_pcx: frozenset[str] = frozenset()) -> Decision:
    """First allowing rule wins. A rule that references a security group is honoured by AWS only inside one VPC or
    across an active peering connection (here: one this walk crossed); anything else is UNCERTAIN, never a match."""
    proto = protocol_number(flow.protocol)
    port = flow.dst_port
    addr = ipaddress.ip_address(peer_ip)
    unsure: list[str] = []
    for sg in groups:
        perms = sg.get("IpPermissionsEgress" if egress else "IpPermissions", [])
        for perm in perms:
            if not _proto_matches(str(perm.get("IpProtocol")), proto):
                continue
            if not _port_matches(proto, port, perm.get("FromPort"), perm.get("ToPort")):
                continue
            ranges = [r["CidrIp"] for r in perm.get("IpRanges", [])] + [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]
            for cidr in ranges:
                net = ipaddress.ip_network(cidr)
                if net.version == addr.version and addr in net:
                    return Decision(True, f"{sg['GroupId']} ({sg.get('GroupName')}) {'egress' if egress else 'ingress'} "
                                          f"{perm.get('IpProtocol')} {perm.get('FromPort', 'all')}-{perm.get('ToPort', 'all')} {cidr}")
            for pl in perm.get("PrefixListIds", []):
                for cidr in env.prefix_list(acct, region, pl["PrefixListId"]):
                    if addr in ipaddress.ip_network(cidr):
                        return Decision(True, f"{sg['GroupId']} prefix list {pl['PrefixListId']} ({cidr})")
            for pair in perm.get("UserIdGroupPairs", []):
                if pair.get("GroupId") not in peer_sgs:
                    continue
                if own_vpc and peer_vpc and own_vpc == peer_vpc:
                    return Decision(True, f"{sg['GroupId']} references {pair['GroupId']}")
                pcx = pair.get("VpcPeeringConnectionId")
                if pcx and pcx in crossed_pcx and pair.get("PeeringStatus", "active") == "active":
                    return Decision(True, f"{sg['GroupId']} references {pair['GroupId']} across peering {pcx}")
                unsure.append(f"{sg['GroupId']} references {pair['GroupId']} but the peer ENI is in "
                              f"{peer_vpc or 'an unknown VPC'}, not {own_vpc or 'the rule owner VPC'}: AWS honours a "
                              "security-group reference only within a VPC, over an active peering connection, or over a "
                              "Transit Gateway with security-group referencing enabled; not verified")
    if unsure:
        return Decision(False, "; ".join(unsure), uncertain=True)
    ids = ", ".join(g["GroupId"] for g in groups)
    return Decision(False, f"no {'egress' if egress else 'ingress'} rule in {ids} allows "
                           f"{flow.protocol}/{port or 'any'} {'to' if egress else 'from'} {peer_ip}")


def evaluate_nacl(nacl: dict[str, Any], *, egress: bool, peer_ip: str, protocol: str, port: int | None,
                  reply: bool = False) -> Decision:
    """Network ACL evaluation: entries of one direction in rule-number order, first match wins (allow or deny). Unlike
    security groups, a NACL has deny rules and is stateless, so the return flow is checked separately by the caller.
    Rule 32767 is the built-in `*` deny; no match is an implicit deny."""
    proto = protocol_number(protocol)
    addr = ipaddress.ip_address(peer_ip)
    entries = sorted((e for e in nacl.get("Entries", []) if e.get("Egress") == egress), key=lambda e: e["RuleNumber"])
    for e in entries:
        cidr = e.get("CidrBlock") or e.get("Ipv6CidrBlock")
        if not cidr:
            continue
        net = ipaddress.ip_network(cidr)
        if net.version != addr.version or addr not in net:
            continue
        if not _proto_matches(str(e.get("Protocol")), proto):
            continue
        pr = e.get("PortRange")
        if proto in (6, 17) and pr and not _port_matches(proto, port, pr.get("From"), pr.get("To")):
            continue
        if proto == 1 and e.get("IcmpTypeCode") and e["IcmpTypeCode"].get("Type") not in (-1, 0 if reply else 8, None):  # echo-reply on a return flow
            continue
        rule = "*" if e["RuleNumber"] == 32767 else e["RuleNumber"]
        return Decision(e["RuleAction"] == "allow", f"{nacl['NetworkAclId']} {'out' if egress else 'in'} rule {rule} "
                                                    f"{e['RuleAction']} {cidr}")
    return Decision(False, f"{nacl['NetworkAclId']} {'out' if egress else 'in'}: implicit deny")


def lookup_route(env: AwsEnv, acct: str, region: str, rtb: dict[str, Any], ip: str) -> dict[str, Any] | None:
    """Longest-prefix match of `ip` over a VPC route table, including routes whose destination is a managed prefix
    list (each of its CIDRs competes on its own prefix length). The `local` route is just the VPC CIDR with target
    `local`, so it wins over broader routes by length. Ties on length keep the first route listed. The result carries
    `_matched`, the CIDR that matched. State (active / blackhole) is left to the caller."""
    addr = ipaddress.ip_address(ip)
    best: tuple[int, dict[str, Any]] | None = None
    for r in rtb.get("Routes", []):
        cidrs = []
        if r.get("DestinationCidrBlock"):
            cidrs = [r["DestinationCidrBlock"]]
        elif r.get("DestinationIpv6CidrBlock"):
            cidrs = [r["DestinationIpv6CidrBlock"]]
        elif r.get("DestinationPrefixListId"):
            cidrs = env.prefix_list(acct, region, r["DestinationPrefixListId"])
        for c in cidrs:
            net = ipaddress.ip_network(c)
            if net.version == addr.version and addr in net and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, dict(r, _matched=c))
    return best[1] if best else None


def route_target(route: dict[str, Any]) -> tuple[str, str]:
    """(kind, id) of a route's target. A route has exactly one target key; `GatewayId` is overloaded (local, igw-,
    vgw-, and sometimes vpce-), so it is told apart by prefix. Unknown kinds return "unknown" and become UNKNOWN hops."""
    for key in ("TransitGatewayId", "NatGatewayId", "VpcPeeringConnectionId", "NetworkInterfaceId", "InstanceId",
                "VpcEndpointId", "LocalGatewayId", "CarrierGatewayId", "CoreNetworkArn", "EgressOnlyInternetGatewayId"):
        if route.get(key):
            return key, route[key]
    gw = route.get("GatewayId", "")
    if gw == "local":
        return "local", "local"
    if gw.startswith("vpce-"):
        return "VpcEndpointId", gw
    if gw.startswith("igw-"):
        return "InternetGatewayId", gw
    if gw.startswith("vgw-"):
        return "VpnGatewayId", gw
    return "unknown", gw or "?"


_VPCE_ID = re.compile(r"\bvpce-[0-9a-f]+\b")
_NLB_DESC = re.compile(r"ELB net/([^/\s]+)/([0-9a-f]+)$")


def special_eni(eni: dict[str, Any]) -> str | None:
    """"endpoint" for an interface VPC endpoint ENI, "nlb" for a Network Load Balancer node ENI, else None.
    Gateway load balancer endpoints share the endpoint description but have their own interface type: not touched."""
    itype, desc = eni.get("InterfaceType"), eni.get("Description") or ""
    if itype == "vpc_endpoint" or (itype in (None, "interface") and desc.startswith("VPC Endpoint Interface")):
        return "endpoint"
    if itype == "network_load_balancer" or (itype in (None, "interface") and _NLB_DESC.match(desc)):
        return "nlb"
    return None


def _arn_name(arn: str) -> str:
    """The name inside a target group / load balancer ARN (...:targetgroup/<name>/<id>)."""
    parts = arn.split("/")
    return parts[1] if len(parts) >= 3 else arn


# ==== walker ======================================================================================
class AwsWalker:
    """Walks a flow through AWS until it is delivered, blocked, leaves AWS, or reaches a firewall.

    One AwsWalker serves one `walk()` call, which is one AWS stretch of a trace: from an ENI, a subnet, a TGW
    attachment or a VGW, through route tables, NACLs, security groups, TGWs, NAT, endpoints and load balancers, until
    something ends it. The result is hops plus an outcome, or a `next` position outside AWS (an inventory device, a
    Prisma service connection, or a GWLB firewall that resumes in AWS afterwards). The flow can be rewritten on the
    way (NAT gateway SNAT, NLB DNAT)."""

    # Components that live at region level, outside any VPC (for map grouping).
    REGIONAL = {"tgw", "tgw-route-table", "exit"}

    def __init__(self, env: AwsEnv, inv: Inventory, check_return: bool = True, view: Any = None,
                 stateful_replies: dict[str, int] | None = None):
        self.env, self.inv, self.check_return = env, inv, check_return
        # Return trace only: ENI -> forward hop whose security-group PASS makes this reply allowed (symmetry.py).
        self.stateful_replies = stateful_replies or {}
        self._crossed_pcx: set[str] = set()  # peering connections this walk crossed (honours SG references)
        self._nat_public: dict[tuple[str, str], str | None] = {}  # (vpc, NAT private ip) -> its public IP
        self._sg_uncertain = False
        self.view = view if view is not None else declared_only(inv)
        self.tagged = view is not None and inv.topology is not None
        self._mark = 0
        self._region: str | None = None  # where the walk currently is; used for hop locations
        self._vpc: str | None = None
        self._tgw_entries: set[tuple[str, str, str]] = set()  # (attachment, src, dst) VPC entries from a TGW
        self._lb_seen: set[str] = set()  # NLB ARNs entered during this walk (a target can be another NLB: loop guard)

    def _at(self, region: str | None, vpc: str | None) -> None:
        self._region, self._vpc = region, vpc

    # ---- hop helpers --------------------------------------------------------------------------
    # Evidence is attributed to the hop that follows the calls: `_mark` is the evidence index where the previous hop
    # ended, so each hop carries only the API calls made since then.
    def _hop(self, acct: str, component: str, node: str, status: Status, summary: str, *,
             vpc: str | None = None, **kw: Any) -> Hop:
        a = self.inv.account(acct)
        kw.setdefault("details", [])
        kw["details"] = [f"account {a.name if a else acct} ({acct})"] + kw["details"]
        evidence = self.env.evidence[self._mark:]
        self._mark = len(self.env.evidence)
        location = {"cloud": "aws", "account": acct, "account_name": a.name if a else acct}
        if self._region:
            location["region"] = self._region
        vpc = vpc or (None if component in self.REGIONAL else self._vpc)
        if vpc:
            location["vpc"] = vpc
        return Hop(domain="aws", node=node, component=component, status=status, summary=summary,
                   evidence=list(evidence), location=location, **kw)

    def _cross(self, acct: str, region: str, flow: Flow, from_subnet: str | None, to_subnet: str | None,
               hops: list[Hop], warnings: list[str], *, leaving_vpc: bool = False) -> bool:
        """NACL checks when traffic moves between subnets. Returns False if blocked.

        Leaving a subnet checks its outbound rules against the destination; entering one checks its inbound rules
        against the source. Traffic that stays in one subnet never crosses a NACL. `leaving_vpc` is the TGW case: an
        attachment placed in the source's own subnet still has its inbound rules applied (AWS TGW NACL docs). When the
        forward check passes, the return direction is checked with the source port (or the assumed ephemeral port) and
        a failure there is a WARN, not a BLOCK, because Norn does not know the real reply port."""
        if from_subnet and to_subnet and from_subnet == to_subnet and not leaving_vpc:
            return True
        checks = []
        if from_subnet:
            checks.append((from_subnet, True, flow.dst))
        if to_subnet and to_subnet != from_subnet:
            checks.append((to_subnet, False, flow.src))
        if leaving_vpc and from_subnet and to_subnet == from_subnet:
            checks.append((from_subnet, False, flow.src))  # same-subnet TGW attachment case (AWS docs)
        for subnet_id, egress, peer in checks:
            nacl = self.env.nacl(acct, region, subnet_id)
            if not nacl:
                continue
            nacl_vpc = nacl.get("VpcId")
            d = evaluate_nacl(nacl, egress=egress, peer_ip=peer, protocol=flow.protocol, port=flow.dst_port,
                              reply=flow.reply)
            details = [f"subnet {subnet_id}"]
            status = Status.PASS if d.allowed else Status.BLOCK
            if d.allowed and self.check_return and protocol_number(flow.protocol) in (6, 17):
                rport = flow.src_port or DEFAULT_EPHEMERAL_PORT
                r = evaluate_nacl(nacl, egress=not egress, peer_ip=peer, protocol=flow.protocol, port=rport)
                if not r.allowed:
                    status = Status.WARN
                    msg = f"return traffic (port {rport}) blocked by {r.detail}"
                    details.append(msg)
                    warnings.append(f"{nacl['NetworkAclId']}: {msg}")
            direction = "outbound" if egress else "inbound"
            hops.append(self._hop(acct, "nacl", nacl["NetworkAclId"], status,
                                  f"{subnet_id} {direction} {'allowed' if d.allowed else 'DENIED'}",
                                  details=details, policy=d.detail.split(" ", 1)[1], vpc=nacl_vpc))
            if not d.allowed:
                return False
        return True

    def _sg_check(self, acct: str, region: str, eni: dict[str, Any], flow: Flow, *, egress: bool,
                  peer_eni: dict[str, Any] | None, hops: list[Hop]) -> bool:
        """Security-group check on one ENI, one direction; appends a hop and returns True when allowed. An uncertain
        verdict (an unverifiable group reference) returns False with an UNKNOWN hop; walk() turns that into INCOMPLETE."""
        sg_ids = [g["GroupId"] for g in eni.get("Groups", [])]
        if not sg_ids:
            return True
        forward_hop = self.stateful_replies.get(eni["NetworkInterfaceId"])
        if forward_hop is not None:
            # The reply of a request these groups allowed: security groups are stateful, so AWS lets it through
            # whatever the rules say (D16, amended). Recorded, not evaluated as a new session.
            peer_ip = flow.dst if egress else flow.src
            hops.append(self._hop(acct, "security-group", ",".join(sg_ids), Status.PASS,
                                  f"{'egress' if egress else 'ingress'} allowed {'to' if egress else 'from'} {peer_ip}: "
                                  f"reply of the forward flow (security groups are stateful)",
                                  ingress=None if egress else eni["NetworkInterfaceId"],
                                  egress=eni["NetworkInterfaceId"] if egress else None,
                                  policy=f"stateful reply (forward hop {forward_hop} allowed the request)",
                                  vpc=eni.get("VpcId")))
            return True
        groups = self.env.security_groups(acct, region, sg_ids)
        peer_sgs = {g["GroupId"] for g in (peer_eni or {}).get("Groups", [])}
        peer_ip = flow.dst if egress else flow.src
        d = evaluate_sg(self.env, acct, region, groups, egress=egress, peer_ip=peer_ip, peer_sgs=peer_sgs, flow=flow,
                        own_vpc=eni.get("VpcId"), peer_vpc=(peer_eni or {}).get("VpcId"),
                        crossed_pcx=frozenset(self._crossed_pcx))
        direction = "egress" if egress else "ingress"
        status = Status.PASS if d.allowed else Status.UNKNOWN if d.uncertain else Status.BLOCK
        if d.uncertain:
            self._sg_uncertain = True
        hops.append(self._hop(acct, "security-group", ",".join(sg_ids), status,
                              f"{direction} {'allowed' if d.allowed else 'UNCERTAIN' if d.uncertain else 'DENIED'} "
                              f"{'to' if egress else 'from'} {peer_ip}",
                              ingress=None if egress else eni["NetworkInterfaceId"],
                              egress=eni["NetworkInterfaceId"] if egress else None, policy=d.detail,
                              vpc=eni.get("VpcId")))
        return d.allowed

    def _same_region(self, acct: str, region: str) -> list[tuple[str, str]]:
        return [(acct, region)] + [t for t in self.env.targets() if t[1] == region and t[0] != acct]

    def _peer_eni(self, ip: str, acct: str, region: str) -> dict[str, Any] | None:
        """ENI of the other end, used only for security-group-reference rules (same region only)."""
        if self.inv.network_for(ip) or self.inv.prisma_location(ip):
            return None  # the inventory places this IP on-prem / in Prisma Access
        hit = self.env.find_eni(ip, only=self._same_region(acct, region))
        return hit[2] if hit else None

    # ---- entry points -----------------------------------------------------------------------------
    def walk(self, at: AwsAt, flow: Flow) -> StepResult:
        """Entry point from the engine. Resets per-walk state, runs `_walk`, and downgrades a BLOCK that rests only on an
        unverified security-group reference to INCOMPLETE."""
        v6 = ipv6_unknown(flow, "aws", at.resource_id or at.ip or "aws", "vpc")  # SG/NACL/route code reads IPv4 CIDRs only
        if v6:
            return v6
        hops: list[Hop] = []
        warnings: list[str] = []
        self._mark = len(self.env.evidence)
        self._lb_seen = set()
        self._sg_uncertain = False
        result = self._walk(at, flow, hops, warnings)
        if (self._sg_uncertain and result.outcome is Outcome.BLOCKED and hops and hops[-1].status is Status.UNKNOWN
                and hops[-1].component == "security-group"):
            # the last hop is a security group whose verdict rests on an unverified cross-VPC reference: not a block
            result.outcome = Outcome.INCOMPLETE
            result.reason = f"security group could not be judged: {hops[-1].policy}"
        result.warnings = warnings + result.warnings
        return result

    def _walk(self, at: AwsAt, flow: Flow, hops: list[Hop], warnings: list[str]) -> StepResult:
        acct, region = at.account, at.region
        self._at(region, None)
        if at.kind == "source_eni":
            eni = self.env.eni(acct, region, at.resource_id)
            self._at(region, eni.get("VpcId"))
            peer = self._peer_eni(flow.dst, acct, region)
            if not self._sg_check(acct, region, eni, flow, egress=True, peer_eni=peer, hops=hops):
                return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"security group on {eni['NetworkInterfaceId']} blocks egress")
            return self._route_from_subnet(acct, region, eni["VpcId"], eni["SubnetId"], flow, hops, warnings)
        # appliance_egress: the engine comes back here after a VM-Series forwarded the flow out of an interface; the ENI
        # is found by that interface's IP. The firewall's ENI must have source/dest check off, else AWS drops the flow.
        if at.kind == "appliance_egress":
            hit = self.env.find_eni(at.ip, only=[(acct, region)] if acct and region else None)
            if not hit:
                return StepResult(hops, flow, outcome=Outcome.INCOMPLETE,
                                  reason=f"firewall egress IP {at.ip} not found on any ENI")
            acct, region, eni = hit
            self._at(region, eni.get("VpcId"))
            if eni.get("SourceDestCheck", True):
                hops.append(self._hop(acct, "eni", eni["NetworkInterfaceId"], Status.BLOCK,
                                      "source/destination check is enabled on firewall ENI; AWS drops forwarded traffic"))
                return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="source/dest check enabled on firewall ENI")
            peer = self._peer_eni(flow.dst, acct, region)
            if not self._sg_check(acct, region, eni, flow, egress=True, peer_eni=peer, hops=hops):
                return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="security group on firewall egress ENI blocks")
            return self._route_from_subnet(acct, region, eni["VpcId"], eni["SubnetId"], flow, hops, warnings)
        if at.kind == "subnet":
            subnet = self.env.subnet(acct, region, at.resource_id)
            return self._route_from_subnet(acct, region, subnet["VpcId"], subnet["SubnetId"], flow, hops, warnings,
                                           note=at.note)
        if at.kind in ("tgw_attachment", "vgw"):
            account = self.env.account(acct)
            region = region or account.regions[0]
            self._at(region, None)
            if at.kind == "vgw":
                return self._from_vgw(account.account_id, region, at.resource_id, flow, hops, warnings)
            return self._tgw_from_attachment(account.account_id, region, at.resource_id, flow, hops, warnings, az_id=None)
        raise NornError(f"unknown AWS position {at.kind}")

    # ---- VPC routing -------------------------------------------------------------------------------
    def _route_from_subnet(self, acct: str, region: str, vpc_id: str, subnet_id: str, flow: Flow, hops: list[Hop],
                           warnings: list[str], note: str | None = None, steps: int = 0) -> StepResult:
        # `steps` counts NAT / GWLB re-entries; the TGW paths have their own loop guards (_tgw_entries, depth).
        if steps > MAX_AWS_STEPS:
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason="AWS routing loop suspected")
        self._at(region, vpc_id)
        subnet = self.env.subnet(acct, region, subnet_id)
        rtb = self.env.route_table(acct, region, subnet_id, vpc_id)
        route = lookup_route(self.env, acct, region, rtb, flow.dst)
        rtb_id = rtb["RouteTableId"]
        if route is None:
            hops.append(self._hop(acct, "route-table", rtb_id, Status.BLOCK, f"no route to {flow.dst}",
                                  details=[f"subnet {subnet_id} ({vpc_id})"]))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"{rtb_id} has no route to {flow.dst}")
        kind, target = route_target(route)
        summary = f"{route['_matched']} -> {target}"
        details = [f"subnet {subnet_id} ({vpc_id}, {subnet.get('AvailabilityZone')})"] + ([note] if note else [])
        if route.get("State") == "blackhole":
            hops.append(self._hop(acct, "route-table", rtb_id, Status.BLOCK, summary + " (blackhole)", details=details))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"{rtb_id} route {route['_matched']} is a blackhole")
        hops.append(self._hop(acct, "route-table", rtb_id, Status.INFO, summary, details=details))
        # AvailabilityZoneId (not the zone name) is used for TGW attachment subnets: names are shuffled per account,
        # ids are the same everywhere, which matters when the TGW is in another account.
        az_id = subnet.get("AvailabilityZoneId")

        if kind == "local":
            return self._deliver_local(acct, region, vpc_id, subnet_id, flow, hops, warnings)
        if kind == "TransitGatewayId":
            return self._to_tgw(acct, region, vpc_id, subnet_id, az_id, target, flow, hops, warnings)
        if kind == "InternetGatewayId":
            if not self._cross(acct, region, flow, subnet_id, None, hops, warnings):
                return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks traffic to the internet gateway")
            return self._exit_igw(acct, region, vpc_id, target, flow, hops)
        if kind == "NatGatewayId":
            return self._via_nat(acct, region, vpc_id, subnet_id, target, flow, hops, warnings, steps)
        if kind == "VpcEndpointId":
            return self._via_endpoint(acct, region, vpc_id, subnet_id, target, flow, hops, warnings, steps)
        if kind in ("NetworkInterfaceId", "InstanceId"):
            return self._to_appliance(acct, region, subnet_id, kind, target, flow, hops, warnings)
        if kind == "VpcPeeringConnectionId":
            return self._via_peering(acct, region, subnet_id, target, flow, hops, warnings)
        if kind == "VpnGatewayId":
            if not self._cross(acct, region, flow, subnet_id, None, hops, warnings):
                return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks traffic to the VGW")
            return self._leave_via(target, acct, region, flow, hops, f"virtual private gateway {target}")
        hops.append(self._hop(acct, "route-table", rtb_id, Status.UNKNOWN, f"target type {kind} is not supported yet"))
        return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=f"unsupported route target {target}")

    def _exit_igw(self, acct: str, region: str, vpc_id: str, igw: str, flow: Flow, hops: list[Hop]) -> StepResult:
        """An internet gateway delivers only to a public destination, and only for a source with a public IPv4 / EIP."""
        def stop(status: Status, text: str, outcome: Outcome) -> StepResult:
            hops.append(self._hop(acct, "internet-gateway", igw, status, text))
            return StepResult(hops, flow, outcome=outcome, reason=text)

        if not self.inv.outside_known_networks(flow.dst):
            return stop(Status.UNKNOWN, f"{igw} does not route {flow.dst}: it is not a public address outside the "
                        "inventory's networks (a known internal network or a non-global address), so reaching it through "
                        "an internet gateway is not possible; the real path is unknown", Outcome.INCOMPLETE)
        public: str | None
        if (vpc_id, flow.src) in self._nat_public:
            public = self._nat_public[(vpc_id, flow.src)]
            who = f"NAT gateway address {flow.src}"
        else:
            try:
                hit = self.env.find_eni(flow.src, only=[(acct, region)], vpc_id=vpc_id)
            except AmbiguousEni as exc:
                return stop(Status.UNKNOWN, f"cannot tell which ENI owns source {flow.src} for {igw}: {exc}",
                            Outcome.INCOMPLETE)
            if not hit:
                return stop(Status.UNKNOWN, f"no ENI in {vpc_id} owns source {flow.src}, so whether it has a public IPv4 "
                            f"address for {igw} is unknown", Outcome.INCOMPLETE)
            eni = hit[2]
            public = None
            for pa in eni.get("PrivateIpAddresses") or []:
                if pa.get("PrivateIpAddress") == flow.src:
                    public = (pa.get("Association") or {}).get("PublicIp")
            if not public and flow.src == eni.get("PrivateIpAddress"):
                public = (eni.get("Association") or {}).get("PublicIp")
            if not public and flow.src == (eni.get("Association") or {}).get("PublicIp"):
                public = flow.src
            who = f"{eni['NetworkInterfaceId']} ({flow.src})"
        if not public:
            return stop(Status.BLOCK, f"{who} has no public IPv4 address or Elastic IP: AWS drops traffic from a "
                        f"private-only address at the internet gateway {igw}", Outcome.BLOCKED)
        hops.append(self._hop(acct, "internet-gateway", igw, Status.INFO,
                              f"leaves AWS to the internet via {igw} (source {flow.src} has public IP {public})"))
        return StepResult(hops, flow, outcome=Outcome.EXITED, reason=f"egresses to the internet via {igw}")

    def _deliver_local(self, acct: str, region: str, vpc_id: str, from_subnet: str | None, flow: Flow,
                       hops: list[Hop], warnings: list[str], *, preserved_via: dict[str, Any] | None = None) -> StepResult:
        # Same account first, then other accounts in the region (shared VPC subnets via RAM). The VPC id narrows the
        # search because private ranges overlap across VPCs; several matches still raise AmbiguousEni.
        hit = self.env.find_eni(flow.dst, only=self._same_region(acct, region), vpc_id=vpc_id)
        if not hit:
            hops.append(self._hop(acct, "vpc", vpc_id, Status.UNKNOWN, f"no ENI in {vpc_id} owns {flow.dst}"))
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=f"{flow.dst} is in {vpc_id} but no ENI has it")
        dacct, dregion, eni = hit
        self._at(dregion, eni.get("VpcId"))
        if not self._cross(dacct, dregion, flow, from_subnet, eni["SubnetId"], hops, warnings):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks delivery to destination subnet")
        src_eni = self._peer_eni(flow.src, dacct, dregion)
        if preserved_via is not None and eni.get("Groups") and eni["NetworkInterfaceId"] not in self.stateful_replies:
            verdict = self._sg_ingress_preserved_nlb(dacct, dregion, eni, flow, src_eni, preserved_via, hops)
            if verdict is None:
                return StepResult(hops, flow, outcome=Outcome.INCOMPLETE,
                                  reason=f"security group on {eni['NetworkInterfaceId']}: only the NLB node address would be allowed")
            if not verdict:
                return StepResult(hops, flow, outcome=Outcome.BLOCKED,
                                  reason=f"security group on {eni['NetworkInterfaceId']} blocks ingress")
        elif not self._sg_check(dacct, dregion, eni, flow, egress=False, peer_eni=src_eni, hops=hops):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"security group on {eni['NetworkInterfaceId']} blocks ingress")
        kind = special_eni(eni)
        if kind == "endpoint":
            return self._at_interface_endpoint(dacct, dregion, eni, flow, hops, warnings)
        if kind == "nlb":
            return self._at_nlb_eni(dacct, dregion, eni, flow, hops, warnings)
        desc = eni.get("Description") or eni.get("InterfaceType") or ""
        owner = eni.get("Attachment", {}).get("InstanceId") or desc
        hops.append(self._hop(dacct, "eni", eni["NetworkInterfaceId"], Status.PASS,
                              f"delivered to {flow.dst} ({owner})", ingress=eni["NetworkInterfaceId"]))
        return StepResult(hops, flow, outcome=Outcome.REACHABLE, reason=f"delivered to {eni['NetworkInterfaceId']} ({owner})")

    # ---- Transit Gateway ------------------------------------------------------------------------------
    def _to_tgw(self, acct: str, region: str, vpc_id: str, subnet_id: str, az_id: str | None, tgw_id: str,
                flow: Flow, hops: list[Hop], warnings: list[str]) -> StepResult:
        atts = self.env.call(acct, region, "describe_transit_gateway_vpc_attachments",
                             Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                                      {"Name": "transit-gateway-id", "Values": [tgw_id]},
                                      {"Name": "state", "Values": ["available"]}]).get("TransitGatewayVpcAttachments", [])
        if not atts:
            hops.append(self._hop(acct, "tgw", tgw_id, Status.BLOCK, f"{vpc_id} has no available attachment to {tgw_id}"))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"{vpc_id} is not attached to {tgw_id}")
        # Traffic enters the TGW through the attachment subnet in the source's AZ; its NACL is checked next.
        att = atts[0]
        tgw_subnet = self._subnet_in_az(acct, region, att.get("SubnetIds", []), az_id)
        if tgw_subnet is None:
            hops.append(self._hop(acct, "tgw", tgw_id, Status.BLOCK,
                                  f"attachment {att['TransitGatewayAttachmentId']} has no subnet in this AZ ({az_id})"))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="TGW attachment has no subnet in source AZ")
        if not self._cross(acct, region, flow, subnet_id, tgw_subnet, hops, warnings, leaving_vpc=True):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks traffic toward the TGW attachment")
        # The TGW route tables are read from the TGW owner's account, which is often not the VPC's account.
        owner = self.env.tgw_owner(acct, region, tgw_id)
        if not self.inv.account(owner):
            hops.append(self._hop(acct, "tgw", tgw_id, Status.UNKNOWN, f"TGW owner account {owner} is not in the inventory"))
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=f"add TGW owner account {owner} to aws.accounts")
        return self._tgw_from_attachment(owner, region, att["TransitGatewayAttachmentId"], flow, hops, warnings, az_id)

    def _subnet_in_az(self, acct: str, region: str, subnet_ids: list[str], az_id: str | None) -> str | None:
        if not subnet_ids:
            return None
        if not az_id:
            return subnet_ids[0]
        for sid in subnet_ids:
            if self.env.subnet(acct, region, sid).get("AvailabilityZoneId") == az_id:
                return sid
        return None

    def _tgw_from_attachment(self, owner: str, region: str, attachment_id: str, flow: Flow, hops: list[Hop],
                             warnings: list[str], az_id: str | None, depth: int = 0) -> StepResult:
        if depth > 5:
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason="TGW peering loop suspected")
        self._at(region, None)
        att = self.env.call(owner, region, "describe_transit_gateway_attachments",
                            TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayAttachments"][0]
        tgw_id = att["TransitGatewayId"]
        rtb = (att.get("Association") or {}).get("TransitGatewayRouteTableId")
        if not rtb:
            hops.append(self._hop(owner, "tgw", tgw_id, Status.BLOCK,
                                  f"attachment {attachment_id} is not associated with a TGW route table"))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"{attachment_id} has no TGW route table association")
        # The route table is the one the INGRESS attachment is associated with (its routes include propagated ones).
        route = self.env.search_tgw_routes(owner, region, rtb, flow.dst)
        details = [f"tgw {tgw_id}, ingress attachment {attachment_id} ({att.get('ResourceType')} {att.get('ResourceId')})"]
        if route is None:
            hops.append(self._hop(owner, "tgw-route-table", rtb, Status.BLOCK, f"no route to {flow.dst}", details=details))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"TGW route table {rtb} has no route to {flow.dst}")
        dest = route.get("DestinationCidrBlock") or route.get("PrefixListId")
        if route.get("State") == "blackhole":
            hops.append(self._hop(owner, "tgw-route-table", rtb, Status.BLOCK, f"{dest} is a blackhole", details=details))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"TGW route {dest} in {rtb} is a blackhole")
        targets = route.get("TransitGatewayAttachments", [])
        if not targets:
            hops.append(self._hop(owner, "tgw-route-table", rtb, Status.UNKNOWN, f"{dest} has no attachment", details=details))
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason="TGW route has no attachment")
        nxt = targets[0]
        if len(targets) > 1:
            details.append("ECMP: " + ", ".join(t["TransitGatewayAttachmentId"] for t in targets) + "; following the first")
        hop = self._hop(owner, "tgw-route-table", rtb, Status.INFO,
                        f"{dest} -> {nxt['TransitGatewayAttachmentId']} ({nxt.get('ResourceType')} {nxt.get('ResourceId')}) "
                        f"[{route.get('Type')}]", details=details,
                        ingress=attachment_id, egress=nxt["TransitGatewayAttachmentId"])
        # The route table depends on the attachment traffic enters from, so the two directions of one flow normally use
        # different tables; symmetry.py compares the TGW and its attachments instead.
        hop.location["tgw"] = tgw_id
        hops.append(hop)
        # Next attachment type: vpc (enter that VPC), peering (switch to the peer TGW), anything else (vpn, direct-connect
        # gateway, connect) leaves AWS and is followed through an inventory link (_leave_via).
        rtype = nxt.get("ResourceType")
        nxt_id = nxt["TransitGatewayAttachmentId"]
        if rtype == "vpc":
            return self._enter_vpc_from_tgw(owner, region, nxt_id, flow, hops, warnings, az_id)
        if rtype == "peering":
            return self._via_tgw_peering(owner, region, tgw_id, nxt_id, flow, hops, warnings, az_id, depth)
        return self._leave_via(nxt_id, owner, region, flow, hops, f"TGW {rtype} attachment {nxt_id}")

    def _enter_vpc_from_tgw(self, owner: str, region: str, att_id: str, flow: Flow, hops: list[Hop],
                            warnings: list[str], az_id: str | None) -> StepResult:
        key = (att_id, flow.src, flow.dst)
        if key in self._tgw_entries:  # TGW -> VPC -> TGW -> same VPC attachment: would recurse forever
            hops.append(self._hop(owner, "tgw", att_id, Status.UNKNOWN,
                                  f"forwarding loop: traffic re-enters VPC attachment {att_id}"))
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE,
                              reason=f"AWS forwarding loop between a TGW and the VPC behind {att_id}")
        self._tgw_entries.add(key)
        vatt = self.env.call(owner, region, "describe_transit_gateway_vpc_attachments",
                             TransitGatewayAttachmentIds=[att_id])["TransitGatewayVpcAttachments"][0]
        vpc_owner = vatt.get("VpcOwnerId", owner)
        if not self.inv.account(vpc_owner):
            hops.append(self._hop(owner, "tgw", att_id, Status.UNKNOWN, f"VPC owner account {vpc_owner} is not in the inventory"))
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=f"add account {vpc_owner} to aws.accounts")
        subnet = self._subnet_in_az(vpc_owner, region, vatt.get("SubnetIds", []), az_id)
        if subnet is None:
            subnet = vatt["SubnetIds"][0]
            warnings.append(f"{att_id}: no attachment subnet in source AZ {az_id}; used {subnet}")
        if (vatt.get("Options") or {}).get("ApplianceModeSupport") == "enable":
            hops[-1].details.append("appliance mode enabled on destination attachment")
        return self._route_from_subnet(vpc_owner, region, vatt["VpcId"], subnet, flow, hops, warnings,
                                       note=f"arrived from TGW attachment {att_id}")

    def _via_tgw_peering(self, owner: str, region: str, tgw_id: str, att_id: str, flow: Flow, hops: list[Hop],
                         warnings: list[str], az_id: str | None, depth: int) -> StepResult:
        peer = self.env.call(owner, region, "describe_transit_gateway_peering_attachments",
                             TransitGatewayAttachmentIds=[att_id])["TransitGatewayPeeringAttachments"][0]
        sides = [peer.get("RequesterTgwInfo", {}), peer.get("AccepterTgwInfo", {})]
        other = next((s for s in sides if s.get("TransitGatewayId") != tgw_id), None)
        if not other or not self.inv.account(other.get("OwnerId", "")):
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE,
                              reason=f"peer TGW of {att_id} ({other}) is not in an inventory account")
        return self._tgw_from_attachment(other["OwnerId"], other["Region"], att_id, flow, hops, warnings, None, depth + 1)

    # ---- other targets ------------------------------------------------------------------------------
    def _via_nat(self, acct: str, region: str, vpc_id: str, subnet_id: str, nat_id: str, flow: Flow,
                 hops: list[Hop], warnings: list[str], steps: int) -> StepResult:
        nat = self.env.call(acct, region, "describe_nat_gateways", NatGatewayIds=[nat_id])["NatGateways"][0]
        if not self._cross(acct, region, flow, subnet_id, nat["SubnetId"], hops, warnings):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks traffic to the NAT gateway")
        # SNAT to the NAT gateway's private address. Its public IP is remembered so the internet gateway check later
        # knows this source is allowed out, and the walk continues from the NAT gateway's own subnet.
        addr = (nat.get("NatGatewayAddresses") or [{}])[0]
        new_src = addr.get("PrivateIp") or flow.src
        self._nat_public[(vpc_id, new_src)] = addr.get("PublicIp")
        status = Status.INFO if nat.get("State") == "available" else Status.BLOCK
        hops.append(self._hop(acct, "nat-gateway", nat_id, status,
                              f"SNAT {flow.src} -> {new_src}" + (f" (public {addr['PublicIp']})" if addr.get("PublicIp") else ""),
                              nat=f"SNAT -> {new_src}", details=[f"state {nat.get('State')}, {nat.get('ConnectivityType')}"]))
        if status == Status.BLOCK:
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"{nat_id} is {nat.get('State')}")
        return self._route_from_subnet(acct, region, vpc_id, nat["SubnetId"], flow.with_changes(src=new_src), hops,
                                       warnings, note=f"after NAT gateway {nat_id}", steps=steps + 1)

    def _via_endpoint(self, acct: str, region: str, vpc_id: str, subnet_id: str, vpce: str, flow: Flow,
                      hops: list[Hop], warnings: list[str], steps: int) -> StepResult:
        ep = self.env.call(acct, region, "describe_vpc_endpoints", VpcEndpointIds=[vpce])["VpcEndpoints"][0]
        if ep.get("VpcEndpointType") != "GatewayLoadBalancer":
            hops.append(self._hop(acct, "vpc-endpoint", vpce, Status.INFO, f"to AWS service {ep.get('ServiceName')}"))
            return StepResult(hops, flow, outcome=Outcome.EXITED, reason=f"goes to {ep.get('ServiceName')} via {vpce}")
        # A GWLB endpoint sits in one subnet. The flow goes to the firewall fleet behind it; if an inventory device lists
        # this endpoint the engine hands over to panos.step in inline mode, then the walk resumes at `resume` (this
        # subnet) with the original flow, because the GWLB returns the packet unchanged (GENEVE encapsulated).
        ep_subnet = (ep.get("SubnetIds") or [None])[0]
        if not self._cross(acct, region, flow, subnet_id, ep_subnet, hops, warnings):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks traffic to the GWLB endpoint")
        resume = AwsAt(kind="subnet", account=acct, region=region, resource_id=ep_subnet,
                       note=f"returned from GWLB endpoint {vpce}")
        device = self.inv.device_for_aws(gwlb_endpoint=vpce)
        if device is None:
            hops.append(self._hop(acct, "gwlb-endpoint", vpce, Status.UNKNOWN,
                                  f"inspected by firewalls behind {ep.get('ServiceName')}; no inventory device lists "
                                  f"{vpce} in aws.gwlb_endpoints, so policy was not checked"))
            warnings.append(f"firewall policy behind {vpce} was not checked")
            return self._route_from_subnet(acct, region, vpc_id, ep_subnet, flow, hops, warnings,
                                           note=resume.note, steps=steps + 1)
        hops.append(self._hop(acct, "gwlb-endpoint", vpce, Status.INFO, f"to GWLB -> {device.name}"))
        return StepResult(hops, flow, next=DeviceAt(device=device.name, gwlb_endpoint=vpce, resume=resume))

    def _to_appliance(self, acct: str, region: str, subnet_id: str, kind: str, target: str, flow: Flow,
                      hops: list[Hop], warnings: list[str]) -> StepResult:
        """A route points at an ENI or instance (a routed firewall). Checks NACLs, source/dest check (enabled means AWS
        drops forwarded traffic) and the ingress security group, then maps the instance to an inventory device; the
        engine runs that device and later re-enters AWS at its egress interface (`appliance_egress`)."""
        if kind == "InstanceId":
            # A route to an instance means its primary ENI (device index 0).
            enis = self.env.call(acct, region, "describe_network_interfaces",
                                 Filters=[{"Name": "attachment.instance-id", "Values": [target]},
                                          {"Name": "attachment.device-index", "Values": ["0"]}]).get("NetworkInterfaces", [])
            if not enis:
                return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=f"no ENI found for {target}")
            eni = enis[0]
        else:
            eni = self.env.eni(acct, region, target)
        instance_id = (eni.get("Attachment") or {}).get("InstanceId")
        ip = eni.get("PrivateIpAddress")
        if not self._cross(acct, region, flow, subnet_id, eni["SubnetId"], hops, warnings):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks traffic to the appliance ENI")
        if eni.get("SourceDestCheck", True):
            hops.append(self._hop(acct, "eni", eni["NetworkInterfaceId"], Status.BLOCK,
                                  "route points at an ENI with source/destination check enabled; AWS drops the traffic"))
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="source/dest check enabled on appliance ENI")
        src_eni = self._peer_eni(flow.src, acct, region)
        if not self._sg_check(acct, region, eni, flow, egress=False, peer_eni=src_eni, hops=hops):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="security group on appliance ENI blocks ingress")
        device = self.inv.device_for_aws(instance_id=instance_id, ip=ip)
        if device is None:
            hops.append(self._hop(acct, "eni", eni["NetworkInterfaceId"], Status.UNKNOWN,
                                  f"appliance {instance_id or eni['NetworkInterfaceId']} ({ip}) is not in the inventory"))
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE,
                              reason=f"route goes to appliance {instance_id or target}; add it to the inventory with aws.instance_id")
        return StepResult(hops, flow, next=DeviceAt(device=device.name, arrival_ip=ip))

    # ---- PrivateLink and Network Load Balancers (D21) -------------------------------------------------
    # A trace that ends at an interface endpoint ENI or an NLB node ENI keeps going: endpoint -> endpoint service
    # (owner account) -> NLB -> listener -> target group -> target -> target ENI. Every read goes through AwsEnv.call.
    def _stop(self, acct: str, component: str, node: str, status: Status, summary: str, hops: list[Hop], flow: Flow,
              outcome: Outcome, reason: str, **kw: Any) -> StepResult:
        hops.append(self._hop(acct, component, node, status, summary, **kw))
        return StepResult(hops, flow, outcome=outcome, reason=reason)

    def _elb(self, acct: str, region: str, op: str, **params: Any) -> dict[str, Any]:
        return self.env.call(acct, region, op, service="elbv2", **params)

    def _attributes(self, acct: str, region: str, op: str, **params: Any) -> dict[str, str]:
        return {a["Key"]: a["Value"] for a in self._elb(acct, region, op, **params).get("Attributes", [])}

    def _at_interface_endpoint(self, acct: str, region: str, eni: dict[str, Any], flow: Flow, hops: list[Hop],
                               warnings: list[str]) -> StepResult:
        """The flow was delivered to an interface endpoint ENI (its security group has passed): follow it to the
        endpoint service, its owner account and the NLB behind it."""
        eni_id = eni["NetworkInterfaceId"]

        def unknown(node: str, why: str) -> StepResult:
            return self._stop(acct, "interface-endpoint", node, Status.UNKNOWN, why, hops, flow, Outcome.INCOMPLETE,
                              why, ingress=eni_id)

        found = _VPCE_ID.search(eni.get("Description") or "")
        if not found:
            return unknown(eni_id, f"{eni_id} is an endpoint ENI but its description names no VPC endpoint, "
                                   "so the endpoint service cannot be found")
        vpce = found.group(0)
        eps = self.env.call(acct, region, "describe_vpc_endpoints", VpcEndpointIds=[vpce]).get("VpcEndpoints", [])
        if not eps:
            return unknown(vpce, f"{vpce} is not visible in account {acct}")
        ep = eps[0]
        svc_name = ep.get("ServiceName") or ""
        if ep.get("VpcEndpointType") != "Interface":
            return unknown(vpce, f"{vpce} is a {ep.get('VpcEndpointType')} endpoint; only interface endpoints are followed")
        if eni_id not in (ep.get("NetworkInterfaceIds") or []):
            return unknown(vpce, f"{vpce} does not list {eni_id} among its network interfaces")
        state = ep.get("State")
        if state in ("pendingAcceptance", "rejected", "failed", "expired", "deleting", "deleted"):
            return self._stop(acct, "interface-endpoint", vpce, Status.BLOCK, f"endpoint is {state}", hops, flow,
                              Outcome.BLOCKED, f"{vpce} is {state}", ingress=eni_id, egress=svc_name)
        if state != "available":
            return unknown(vpce, f"{vpce} is {state or 'in an unknown state'}")
        if ep.get("ServiceRegion") and ep["ServiceRegion"] != region:
            return unknown(vpce, f"{svc_name} is in {ep['ServiceRegion']}; cross-region PrivateLink is not followed")

        svcs = self.env.call(acct, region, "describe_vpc_endpoint_services", ServiceNames=[svc_name]).get("ServiceDetails", [])
        if not svcs:
            return unknown(vpce, f"endpoint service {svc_name} is not visible, so its owner is unknown")
        svc = svcs[0]
        owner, sid = str(svc.get("Owner") or ""), svc.get("ServiceId")
        types = {t.get("ServiceType") for t in svc.get("ServiceType", [])}
        details = [f"endpoint {vpce} in {ep.get('VpcId')}, service {svc_name}" + (f" ({sid})" if sid else "")]
        kw: dict[str, Any] = {"ingress": eni_id, "egress": svc_name}
        if not owner.isdigit():  # "amazon": an AWS service. Nothing of the customer's lies behind the endpoint.
            hops.append(self._hop(acct, "interface-endpoint", vpce, Status.INFO,
                                  f"to AWS service {svc_name} (owner {owner or '?'})", details=details, **kw))
            return StepResult(hops, flow, outcome=Outcome.REACHABLE,
                              reason=f"delivered to the interface endpoint {vpce} for {svc_name} (an AWS-owned service)")
        owner_acct = self.inv.account(owner)
        details.append(f"service owner {owner_acct.name if owner_acct else owner} ({owner})")
        if "GatewayLoadBalancer" in types or "Interface" not in types:
            return self._stop(acct, "interface-endpoint", vpce, Status.UNKNOWN,
                              f"{svc_name} is not an NLB-backed endpoint service (type {sorted(t for t in types if t) or '?'}); "
                              "gateway load balancer services are not followed from here", hops, flow, Outcome.INCOMPLETE,
                              f"endpoint service {svc_name} is not backed by an NLB", details=details, **kw)
        if owner_acct is None:
            return self._stop(acct, "interface-endpoint", vpce, Status.UNKNOWN,
                              f"endpoint service {svc_name} is owned by account {owner}, which is not in the inventory",
                              hops, flow, Outcome.INCOMPLETE, f"add service owner account {owner} to aws.accounts",
                              details=details, **kw)
        cfgs = (self.env.call(owner, region, "describe_vpc_endpoint_service_configurations",
                              ServiceIds=[sid]).get("ServiceConfigurations", []) if sid else [])
        if not cfgs:
            return self._stop(acct, "interface-endpoint", vpce, Status.UNKNOWN,
                              f"account {owner} returned no configuration for {svc_name}", hops, flow,
                              Outcome.INCOMPLETE, f"endpoint service configuration of {svc_name} is not readable",
                              details=details, **kw)
        cfg = cfgs[0]
        if cfg.get("ServiceState") != "Available":
            return self._stop(acct, "interface-endpoint", vpce, Status.BLOCK, f"service is {cfg.get('ServiceState')}",
                              hops, flow, Outcome.BLOCKED, f"{svc_name} is {cfg.get('ServiceState')}", details=details, **kw)
        nlbs = cfg.get("NetworkLoadBalancerArns") or []
        if not nlbs:
            why = ("gateway load balancer services are not followed" if cfg.get("GatewayLoadBalancerArns")
                   else "the service lists no network load balancer")
            return self._stop(acct, "interface-endpoint", vpce, Status.UNKNOWN, f"{svc_name}: {why}", hops, flow,
                              Outcome.INCOMPLETE, f"{svc_name}: {why}", details=details, **kw)
        status = Status.INFO
        if len(nlbs) > 1:
            status = Status.WARN
            details.append("several NLBs back this service: " + ", ".join(a.split("/")[-2] for a in nlbs)
                           + "; following the first")
            warnings.append(f"{svc_name} is backed by {len(nlbs)} NLBs; norn followed {nlbs[0].split('/')[-2]}")
        hops.append(self._hop(acct, "interface-endpoint", vpce, status,
                              f"{vpce} -> {svc_name} (PrivateLink, owner {owner_acct.name})", details=details, **kw))
        found_lbs = self._elb(owner, region, "describe_load_balancers", LoadBalancerArns=[nlbs[0]]).get("LoadBalancers", [])
        if not found_lbs:
            return self._stop(owner, "nlb", nlbs[0], Status.UNKNOWN, f"{nlbs[0]} is not visible in account {owner}",
                              hops, flow, Outcome.INCOMPLETE, f"NLB {nlbs[0]} of {svc_name} is not readable")
        return self._enter_nlb(owner, region, found_lbs[0], flow, hops, warnings, endpoint_eni=eni)

    def _at_nlb_eni(self, acct: str, region: str, eni: dict[str, Any], flow: Flow, hops: list[Hop],
                    warnings: list[str]) -> StepResult:
        """The flow was delivered to an NLB node ENI (its security groups, if any, have passed): normal client-IP rules."""
        m = _NLB_DESC.match(eni.get("Description") or "")
        lbs = self._elb(acct, region, "describe_load_balancers", Names=[m.group(1)]).get("LoadBalancers", []) if m else []
        lb = next((x for x in lbs if x["LoadBalancerArn"].endswith(f"/{m.group(1)}/{m.group(2)}")), None) if m else None
        if lb is None:
            return self._stop(acct, "nlb", eni["NetworkInterfaceId"], Status.UNKNOWN,
                              f"{eni['NetworkInterfaceId']} looks like an NLB node but the load balancer cannot be read",
                              hops, flow, Outcome.INCOMPLETE, "NLB behind this ENI is not readable",
                              ingress=eni["NetworkInterfaceId"])
        return self._enter_nlb(acct, region, lb, flow, hops, warnings, node_eni=eni)

    def _enter_nlb(self, owner: str, region: str, lb: dict[str, Any], flow: Flow, hops: list[Hop], warnings: list[str],
                   *, node_eni: dict[str, Any] | None = None, endpoint_eni: dict[str, Any] | None = None) -> StepResult:
        """At an NLB: pick the node, find the listener for the flow's protocol and port, follow its target group.
        `endpoint_eni` is set for PrivateLink traffic (the node then comes from the endpoint's AZ)."""
        arn, name = lb["LoadBalancerArn"], lb.get("LoadBalancerName") or lb["LoadBalancerArn"]
        self._at(region, lb.get("VpcId"))

        def stop(status: Status, summary: str, outcome: Outcome, reason: str, **kw: Any) -> StepResult:
            return self._stop(owner, "nlb", name, status, summary, hops, flow, outcome, reason, **kw)

        def unknown(why: str, **kw: Any) -> StepResult:
            return stop(Status.UNKNOWN, why, Outcome.INCOMPLETE, why, **kw)

        if arn in self._lb_seen:
            return unknown(f"forwarding loop: traffic re-enters NLB {name}")
        self._lb_seen.add(arn)
        if lb.get("Type") != "network":
            return unknown(f"{name} is a {lb.get('Type')} load balancer; only network load balancers are followed")
        code = (lb.get("State") or {}).get("Code")
        if code != "active":
            return unknown(f"NLB {name} is {code or 'in an unknown state'}")
        warn: list[str] = []
        info: list[str] = []
        zones = lb.get("AvailabilityZones") or []
        if node_eni is None:
            ep_az = (endpoint_eni or {}).get("AvailabilityZone")
            zone = next((z for z in zones if z.get("ZoneName") == ep_az), None)
            if zone is None and zones:
                zone = zones[0]
                warn.append(f"the NLB has no subnet in the endpoint's zone {ep_az}; used its node in {zone.get('ZoneName')}")
            # Live AWS leaves LoadBalancerAddresses empty for an internal NLB without static private IPs, so the
            # node is its ENI in that zone's subnet (description "ELB net/<name>/<id>"), found by subnet.
            node_eni = None
            addr = next((a.get("PrivateIPv4Address") for a in (zone or {}).get("LoadBalancerAddresses", [])
                         if a.get("PrivateIPv4Address")), None)
            if addr:
                hit = self.env.find_eni(addr, only=[(owner, region)], vpc_id=lb.get("VpcId"))
                node_eni = hit[2] if hit else None
            elif zone and zone.get("SubnetId"):
                enis = self.env.call(owner, region, "describe_network_interfaces",
                                     Filters=[{"Name": "subnet-id", "Values": [zone["SubnetId"]]}]).get("NetworkInterfaces", [])
                mine = [e for e in enis if _NLB_DESC.match(e.get("Description") or "")
                        and _NLB_DESC.match(e["Description"]).group(1) == name]
                node_eni = mine[0] if len(mine) == 1 else None
            if node_eni is None:
                return unknown(f"the node of NLB {name} in the endpoint's zone could not be found as an ENI")
        node_id, node_ip = node_eni["NetworkInterfaceId"], node_eni.get("PrivateIpAddress")
        if endpoint_eni is not None:
            vpce = _VPCE_ID.search(endpoint_eni.get("Description") or "")
            info.append(f"reached through interface endpoint {vpce.group(0) if vpce else endpoint_eni['NetworkInterfaceId']}"
                        f" (PrivateLink) on node {node_ip}")
            if node_eni.get("Groups"):
                enforce = lb.get("EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic")
                if enforce == "off":
                    info.append("security group inbound rules are not enforced for PrivateLink traffic "
                                "(EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic=off)")
                elif enforce == "on":
                    if node_id in self.stateful_replies:
                        ok = self._sg_check(owner, region, node_eni, flow.with_changes(
                            src=endpoint_eni.get("PrivateIpAddress") or flow.src, dst=node_ip or flow.dst),
                            egress=False, peer_eni=endpoint_eni, hops=hops)
                        if not ok:
                            return StepResult(hops, flow, outcome=Outcome.BLOCKED,
                                              reason=f"security group on NLB node {node_id} blocks ingress")
                    else:
                        res = self._sg_privatelink_inbound(owner, region, node_eni, endpoint_eni, flow, name, hops)
                        if res is not None:
                            return res
                else:
                    return unknown(f"NLB {name} has security groups but does not report whether it enforces inbound "
                                   "rules on PrivateLink traffic")
            info.append("NACLs on the NLB subnet are not evaluated for the client-to-NLB leg of PrivateLink traffic "
                        "(the address they see is not documented)")

        # listener
        pnum = protocol_number(flow.protocol)
        if pnum not in (6, 17):
            return unknown(f"NLB listeners carry TCP and UDP; {flow.protocol} is not evaluated", ingress=node_id)
        if not flow.dst_port:
            return unknown("no destination port given, so the NLB listener cannot be chosen", ingress=node_id)
        pname = "tcp" if pnum == 6 else "udp"
        wanted = {"TCP", "TLS", "TCP_UDP", "TCP_QUIC"} if pnum == 6 else {"UDP", "TCP_UDP", "QUIC", "TCP_QUIC"}
        listeners = self._elb(owner, region, "describe_listeners", LoadBalancerArn=arn).get("Listeners", [])
        match = [x for x in listeners if x.get("Port") == flow.dst_port and x.get("Protocol") in wanted]
        if not match:
            have = ", ".join(sorted(f"{x.get('Protocol')}/{x.get('Port')}" for x in listeners)) or "none"
            return stop(Status.BLOCK, f"no listener on {pname}/{flow.dst_port}", Outcome.BLOCKED,
                        f"NLB {name} has no listener on {pname}/{flow.dst_port}", ingress=node_id,
                        details=info + [f"listeners: {have}"])
        lis = match[0]
        if len(match) > 1:
            warn.append(f"{len(match)} listeners match {pname}/{flow.dst_port}; following the first")
        actions = lis.get("DefaultActions") or []
        fwd = next((a for a in sorted(actions, key=lambda a: a.get("Order", 1)) if a.get("Type") == "forward"), None)
        if fwd is None or len(actions) != 1:
            return unknown(f"the {lis.get('Protocol')}/{lis.get('Port')} listener's action is not a single forward",
                           ingress=node_id, details=info)
        refs = (fwd.get("ForwardConfig") or {}).get("TargetGroups") or (
            [{"TargetGroupArn": fwd["TargetGroupArn"], "Weight": 1}] if fwd.get("TargetGroupArn") else [])
        live = [r for r in refs if r.get("Weight", 1) != 0]
        if not live:
            return unknown("the listener forwards to no target group with weight above 0", ingress=node_id, details=info)
        tg_arn = live[0]["TargetGroupArn"]
        tg_name = _arn_name(tg_arn)
        if len(refs) > 1:
            warn.append("weighted target groups: "
                        + ", ".join(f"{_arn_name(r['TargetGroupArn'])} (weight {r.get('Weight', 1)})" for r in refs)
                        + f"; following {tg_name}")
        hops.append(self._hop(owner, "nlb", name, Status.WARN if warn else Status.INFO,
                              f"listener {lis.get('Protocol')}/{lis.get('Port')} -> target group {tg_name}",
                              ingress=node_id, egress=tg_name, policy=f"listener {lis.get('Protocol')}:{lis.get('Port')} forward",
                              details=info + warn))
        warnings.extend(f"{name}: {w}" for w in warn)
        return self._at_target_group(owner, region, lb, node_eni, tg_arn, flow, hops, warnings,
                                     privatelink=endpoint_eni is not None)

    def _sg_privatelink_inbound(self, acct: str, region: str, node_eni: dict[str, Any], endpoint_eni: dict[str, Any],
                                flow: Flow, name: str, hops: list[Hop]) -> StepResult | None:
        """Inbound security group rules of an NLB for PrivateLink traffic. Live (D21, 2026-11-15): a rule that allows
        only the consumer VPC CIDR let the traffic in; a rule that allows only the provider VPC CIDR (where the NLB
        nodes are) did not. So the rules see a consumer-side address, never the NLB node's. Whether that is the endpoint
        ENI's address or the client's was not told apart (both were in the consumer CIDR), so both are judged: allowed
        by both is PASS, denied by both is BLOCK (only when the client is in the endpoint's own VPC, the only case
        measured), anything else is UNKNOWN. Returns None to continue."""
        node_id = node_eni["NetworkInterfaceId"]
        ep_ip = endpoint_eni.get("PrivateIpAddress") or flow.src
        client = self._peer_eni(flow.src, acct, region)
        same_vpc = bool(client) and client.get("VpcId") == endpoint_eni.get("VpcId")
        groups = self.env.security_groups(acct, region, [g["GroupId"] for g in node_eni.get("Groups", [])])
        sg_ids = ",".join(g["GroupId"] for g in groups)
        to_node = flow.with_changes(dst=node_eni.get("PrivateIpAddress") or flow.dst)
        d_ep = evaluate_sg(self.env, acct, region, groups, egress=False, peer_ip=ep_ip,
                           peer_sgs={g["GroupId"] for g in endpoint_eni.get("Groups", [])}, flow=to_node,
                           own_vpc=node_eni.get("VpcId"), peer_vpc=endpoint_eni.get("VpcId"),
                           crossed_pcx=frozenset(self._crossed_pcx))
        d_cl = evaluate_sg(self.env, acct, region, groups, egress=False, peer_ip=flow.src,
                           peer_sgs={g["GroupId"] for g in (client or {}).get("Groups", [])}, flow=to_node,
                           own_vpc=node_eni.get("VpcId"), peer_vpc=(client or {}).get("VpcId"),
                           crossed_pcx=frozenset(self._crossed_pcx))
        both_allow = d_ep.allowed and d_cl.allowed
        both_deny = not (d_ep.allowed or d_cl.allowed or d_ep.uncertain or d_cl.uncertain)
        status = Status.PASS if both_allow else Status.BLOCK if (both_deny and same_vpc) else Status.UNKNOWN
        what = ("allowed" if both_allow else "DENIED" if both_deny else "judged differently")
        hop = self._hop(acct, "security-group", sg_ids, status,
                        f"ingress {what} from the endpoint address {ep_ip} / client {flow.src} (PrivateLink)",
                        ingress=node_eni["NetworkInterfaceId"],
                        policy=f"endpoint address: {d_ep.detail}; client address: {d_cl.detail}", vpc=node_eni.get("VpcId"),
                        details=["live probe: the NLB's inbound rules saw a consumer-side address (a rule for the consumer "
                                 "CIDR allowed the traffic, a rule for the provider CIDR did not); endpoint-ENI address vs "
                                 "client address not told apart, so both are judged"])
        hops.append(hop)
        if status is Status.PASS:
            return None
        if status is Status.BLOCK:
            return StepResult(hops, flow, outcome=Outcome.BLOCKED,
                              reason=f"security group on NLB node {node_id} blocks ingress of PrivateLink traffic "
                                     f"(neither the endpoint address {ep_ip} nor the client {flow.src} is allowed)")
        return StepResult(hops, flow, outcome=Outcome.INCOMPLETE,
                          reason=f"security group of NLB {name} judges the endpoint address {ep_ip} and the client "
                                 f"{flow.src} differently"
                                 + ("" if same_vpc else ", and the client is not in the endpoint's VPC (only that case was measured)"))

    def _sg_ingress_preserved_nlb(self, acct: str, region: str, eni: dict[str, Any], flow: Flow,
                                  client_eni: dict[str, Any] | None, node_eni: dict[str, Any], hops: list[Hop]) -> bool | None:
        """Target ingress when an NLB with security groups forwards with the client address preserved. Live (D21): the
        target saw the client's address, yet a rule that references the NLB's security group allowed the traffic. So a
        rule is judged on the client's address (as before) and also by reference to the NLB's groups (proven). A rule that
        only the NLB node's address would match (a CIDR) is not proven either way: UNKNOWN. Returns True/False, or None
        for UNKNOWN (the hop is recorded as UNKNOWN)."""
        sg_ids = [g["GroupId"] for g in eni.get("Groups", [])]
        groups = self.env.security_groups(acct, region, sg_ids)
        node_sgs = {g["GroupId"] for g in node_eni.get("Groups", [])}
        client_sgs = {g["GroupId"] for g in (client_eni or {}).get("Groups", [])}
        own = eni.get("VpcId")
        d = evaluate_sg(self.env, acct, region, groups, egress=False, peer_ip=flow.src, peer_sgs=client_sgs, flow=flow,
                        own_vpc=own, peer_vpc=(client_eni or {}).get("VpcId"), crossed_pcx=frozenset(self._crossed_pcx))
        note = None
        if not d.allowed:
            d2 = evaluate_sg(self.env, acct, region, groups, egress=False, peer_ip=flow.src, peer_sgs=node_sgs,
                             flow=flow, own_vpc=own, peer_vpc=node_eni.get("VpcId"),
                             crossed_pcx=frozenset(self._crossed_pcx))
            if d2.allowed:
                d, note = d2, ("allowed by a rule that references the NLB's security group: live, the NLB's group is "
                               "honoured although the target sees the client address")
        status = Status.PASS if d.allowed else Status.UNKNOWN if d.uncertain else Status.BLOCK
        if not d.allowed:
            d3 = evaluate_sg(self.env, acct, region, groups, egress=False, peer_ip=node_eni.get("PrivateIpAddress") or flow.src,
                             peer_sgs=node_sgs, flow=flow, own_vpc=own, peer_vpc=node_eni.get("VpcId"),
                             crossed_pcx=frozenset(self._crossed_pcx))
            if d3.allowed:
                status, note = Status.UNKNOWN, (f"only the NLB node address {node_eni.get('PrivateIpAddress')} would be "
                                                f"allowed ({d3.detail}); not known whether AWS judges that or the client address")
        hops.append(self._hop(acct, "security-group", ",".join(sg_ids), status,
                              f"ingress {'allowed' if d.allowed else 'DENIED' if status is Status.BLOCK else 'UNCERTAIN'} "
                              f"from {flow.src}" + (" (client address preserved by the NLB)"),
                              ingress=eni["NetworkInterfaceId"], policy=d.detail, vpc=eni.get("VpcId"),
                              details=[note] if note else []))
        return None if status is Status.UNKNOWN else d.allowed

    def _at_target_group(self, owner: str, region: str, lb: dict[str, Any], node_eni: dict[str, Any], tg_arn: str,
                         flow: Flow, hops: list[Hop], warnings: list[str], *, privatelink: bool) -> StepResult:
        """Pick the target, rewrite the flow (destination NAT to the target, source NAT to the NLB node unless the client
        address is preserved) and deliver it to the target ENI."""
        name = lb.get("LoadBalancerName") or lb["LoadBalancerArn"]
        tg_name = _arn_name(tg_arn)
        node_id, node_ip = node_eni["NetworkInterfaceId"], node_eni["PrivateIpAddress"]

        def unknown(why: str, **kw: Any) -> StepResult:
            return self._stop(owner, "target-group", tg_name, Status.UNKNOWN, why, hops, flow, Outcome.INCOMPLETE, why,
                              ingress=node_id, **kw)

        tgs = self._elb(owner, region, "describe_target_groups", TargetGroupArns=[tg_arn]).get("TargetGroups", [])
        if not tgs:
            return unknown(f"target group {tg_arn} is not readable")
        tg = tgs[0]
        ttype = tg.get("TargetType")
        if ttype not in ("instance", "ip"):
            return unknown(f"{tg_name} has target type {ttype}; only instance and ip targets are followed")
        attrs = self._attributes(owner, region, "describe_target_group_attributes", TargetGroupArn=tg_arn)
        preserve = attrs.get("preserve_client_ip.enabled")
        if preserve not in ("true", "false"):
            return unknown(f"{tg_name} does not report preserve_client_ip.enabled, so the source address the target "
                           "sees is unknown")
        descs = self._elb(owner, region, "describe_target_health", TargetGroupArn=tg_arn).get("TargetHealthDescriptions", [])
        if not descs:
            return self._stop(owner, "target-group", tg_name, Status.BLOCK, "no registered targets", hops, flow,
                              Outcome.BLOCKED, f"target group {tg_name} has no registered targets", ingress=node_id)

        def state(d: dict[str, Any]) -> str:
            return (d.get("TargetHealth") or {}).get("State", "?")

        def label(d: dict[str, Any]) -> str:
            t = d["Target"]
            return f"{t['Id']}:{t.get('Port') or tg.get('Port')} {state(d)}"

        warn: list[str] = []
        info: list[str] = []
        healthy = [d for d in descs if state(d) == "healthy"]
        chosen = (healthy or descs)[0]
        if len(descs) > 1:
            warn.append(f"{len(descs)} targets: " + ", ".join(label(d) for d in descs)
                        + f"; following {chosen['Target']['Id']}")
        if not healthy:
            warn.append("no healthy target: the NLB fails open and sends to all targets "
                        "(" + ", ".join(label(d) for d in descs) + ")")
        tid = chosen["Target"]["Id"]
        tport = chosen["Target"].get("Port") or tg.get("Port")
        taz = chosen["Target"].get("AvailabilityZone")
        target_eni: dict[str, Any] | None = None
        if ttype == "instance":
            enis = self.env.call(owner, region, "describe_network_interfaces",
                                 Filters=[{"Name": "attachment.instance-id", "Values": [tid]},
                                          {"Name": "attachment.device-index", "Values": ["0"]}]).get("NetworkInterfaces", [])
            if not enis:
                return unknown(f"no primary network interface found for instance {tid}")
            target_eni = enis[0]
            tip, taz = target_eni.get("PrivateIpAddress"), taz or target_eni.get("AvailabilityZone")
        else:
            tip = tid
            if taz == "all":
                return unknown(f"ip target {tid} is outside the VPC (availability zone 'all'); not followed")
        try:
            if ipaddress.ip_address(str(tip)).version != 4:
                raise ValueError(tip)
        except ValueError:
            return unknown(f"target address {tip} of {tg_name} is not an IPv4 address; IPv6 is not evaluated")
        if not tport:
            return unknown(f"neither the target {tid} nor {tg_name} gives a port")

        # NAT order at an NLB: destination NAT to the target and port always; source NAT to the node address unless the
        # target group preserves the client IP. PrivateLink never preserves it, whatever the attribute says (D21).
        keep = preserve == "true" and not privatelink
        new_flow = flow.with_changes(src=flow.src if keep else node_ip, dst=str(tip), dst_port=int(tport),
                                     src_port=flow.src_port if keep else None)
        nat = f"DNAT {flow.dst}:{flow.dst_port} -> {tip}:{tport}; " + (
            "client address preserved" if keep else f"SNAT {flow.src} -> {node_ip}")
        info.append(f"target type {ttype}, preserve_client_ip.enabled={preserve}")
        if privatelink:
            info.append("PrivateLink traffic: the target sees the NLB node address, not the client; AWS does not "
                        "preserve the client address through an endpoint, whatever the target group attribute says "
                        "(confirmed live, D21)")
        cz = attrs.get("load_balancing.cross_zone.enabled")
        if cz not in ("true", "false"):  # use_load_balancer_configuration: the NLB's own setting decides
            cz = self._attributes(owner, region, "describe_load_balancer_attributes",
                                  LoadBalancerArn=lb["LoadBalancerArn"]).get("load_balancing.cross_zone.enabled")
        node_az = node_eni.get("AvailabilityZone")
        if cz != "true" and taz and node_az and taz != node_az:
            lb_zones = {z.get("ZoneName") for z in lb.get("AvailabilityZones") or []}
            warn.append(f"cross-zone load balancing is {'off' if cz == 'false' else 'not readable'}: the NLB node in "
                        f"{node_az} sends only to targets in its own zone, but {tid} is in {taz}"
                        + ("" if taz in lb_zones else f" (the NLB has no subnet in {taz})"))
        target_id = target_eni["NetworkInterfaceId"] if target_eni else tid
        hops.append(self._hop(owner, "target-group", tg_name, Status.WARN if warn else Status.INFO,
                              f"{tg_name} -> {tid}:{tport} ({state(chosen)})", ingress=node_id, egress=target_id,
                              policy=f"target health {state(chosen)}", nat=nat, details=info + warn))
        warnings.extend(f"{tg_name}: {w}" for w in warn)

        vpc_id = tg.get("VpcId") or lb["VpcId"]
        self._at(region, vpc_id)
        peer = target_eni or self._peer_eni(new_flow.dst, owner, region)
        if not self._sg_check(owner, region, node_eni, new_flow, egress=True, peer_eni=peer, hops=hops):
            return StepResult(hops, new_flow, outcome=Outcome.BLOCKED,
                              reason=f"security group on NLB node {node_id} blocks egress to the target")
        res = self._deliver_local(owner, region, vpc_id, node_eni["SubnetId"], new_flow, hops, warnings,
                                  preserved_via=node_eni if keep and node_eni.get("Groups") else None)
        if res.outcome == Outcome.REACHABLE:
            res.reason += f" via NLB {name} ({'PrivateLink' if privatelink else 'direct'})"
        return res

    def _via_peering(self, acct: str, region: str, subnet_id: str, pcx_id: str, flow: Flow, hops: list[Hop],
                     warnings: list[str]) -> StepResult:
        """Cross an active VPC peering and deliver in the peer VPC. Peering is not transitive and the peer's own route
        table is not consulted for the delivery (the destination must be in the peer VPC); the crossing is remembered so
        security-group references across it are honoured (see evaluate_sg)."""
        pcx = self.env.call(acct, region, "describe_vpc_peering_connections",
                            VpcPeeringConnectionIds=[pcx_id])["VpcPeeringConnections"][0]
        status = (pcx.get("Status") or {}).get("Code")
        here_vpc = self.env.subnet(acct, region, subnet_id)["VpcId"]
        sides = [pcx.get("RequesterVpcInfo", {}), pcx.get("AccepterVpcInfo", {})]
        other = next((s for s in sides if s.get("VpcId") != here_vpc), {})
        hops.append(self._hop(acct, "vpc-peering", pcx_id, Status.INFO if status == "active" else Status.BLOCK,
                              f"to {other.get('VpcId')} ({other.get('OwnerId')}, {other.get('Region')}) [{status}]"))
        if status != "active":
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"{pcx_id} is {status}")
        if not self._cross(acct, region, flow, subnet_id, None, hops, warnings):
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason="NACL blocks traffic to the peering connection")
        self._crossed_pcx.add(pcx_id)
        if not self.inv.account(other.get("OwnerId", "")):
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=f"peer account {other.get('OwnerId')} not in inventory")
        return self._deliver_local(other["OwnerId"], other["Region"], other["VpcId"], None, flow, hops, warnings)

    def _from_vgw(self, acct: str, region: str, vgw_id: str, flow: Flow, hops: list[Hop],
                  warnings: list[str]) -> StepResult:
        vgw = self.env.call(acct, region, "describe_vpn_gateways", VpnGatewayIds=[vgw_id])["VpnGateways"][0]
        vpcs = [a["VpcId"] for a in vgw.get("VpcAttachments", []) if a.get("State") == "attached"]
        if not vpcs:
            return StepResult(hops, flow, outcome=Outcome.BLOCKED, reason=f"{vgw_id} is not attached to a VPC")
        self._at(region, vpcs[0])
        # A gateway (edge) route table attached to the VGW does ingress routing: it can steer traffic arriving from
        # on-prem to a firewall or GWLB endpoint before it reaches the VPC. Without one, or with a `local` route, the
        # traffic is delivered inside the attached VPC.
        edge = self.env.call(acct, region, "describe_route_tables",
                             Filters=[{"Name": "association.gateway-id", "Values": [vgw_id]}]).get("RouteTables", [])
        if edge:
            route = lookup_route(self.env, acct, region, edge[0], flow.dst)
            if route and route_target(route)[0] != "local":
                kind, target = route_target(route)
                hops.append(self._hop(acct, "route-table", edge[0]["RouteTableId"], Status.INFO,
                                      f"ingress routing: {route['_matched']} -> {target}"))
                if kind in ("NetworkInterfaceId", "InstanceId"):
                    return self._to_appliance(acct, region, None, kind, target, flow, hops, warnings)  # type: ignore[arg-type]
                if kind == "VpcEndpointId":
                    return self._via_endpoint(acct, region, vpcs[0], None, target, flow, hops, warnings, 0)  # type: ignore[arg-type]
        hops.append(self._hop(acct, "vgw", vgw_id, Status.INFO, f"from on-prem into {vpcs[0]}"))
        return self._deliver_local(acct, region, vpcs[0], None, flow, hops, warnings)

    def _leave_via(self, resource_id: str, acct: str, region: str, flow: Flow, hops: list[Hop], label: str) -> StepResult:
        """The flow leaves AWS through a VGW or a TGW VPN / Direct Connect / Connect attachment. What is on the other
        side only comes from the inventory's links (declared, plus learned ones when enabled, D18); no link means EXITED
        for a public destination and INCOMPLETE for an internal one (D24). Norn reads no VPN tunnel state here."""
        hit = self.view.from_aws(resource_id)
        if isinstance(hit, Unusable):  # never guess which device is behind it
            hops.append(self._hop(acct, "exit", resource_id, Status.UNKNOWN, f"leaves AWS via {label}: {hit.reason}",
                                  details=[f"candidate: {lk.name} [{lk.origin}]" for lk in hit.candidates[:10]]))
            return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=f"leaves AWS via {label}: {hit.reason}")
        if not hit:
            if not self.inv.outside_known_networks(flow.dst):
                why = (f"leaves AWS via {label}, but {flow.dst} is not a public address outside the inventory's networks "
                       "(a known internal network or a non-global address) and no inventory link says what is behind "
                       "this exit; add a link in the inventory to follow it")
                hops.append(self._hop(acct, "exit", resource_id, Status.UNKNOWN, why))
                return StepResult(hops, flow, outcome=Outcome.INCOMPLETE, reason=why)
            hops.append(self._hop(acct, "exit", resource_id, Status.INFO, f"leaves AWS via {label}"))
            return StepResult(hops, flow, outcome=Outcome.EXITED,
                              reason=f"leaves AWS via {label}; add a link in the inventory to follow it")
        lk, there = hit.link, hit.far_end
        status, details = found_status_and_details(hit, self.tagged)
        summary = f"leaves AWS via {label} -> {there.label()} (link {lk.name})"
        h = self._hop(acct, "exit", resource_id, status, f"{summary} {hit.tag()}" if self.tagged else summary,
                      details=details)
        if self.tagged:
            h.link = hit.link_field()
        hops.append(h)
        if there.device:
            return StepResult(hops, flow, next=DeviceAt(device=there.device, arrival_interface=there.interface,
                                                        arrival_ip=there.next_hop))
        if there.prisma_service_connection:
            return StepResult(hops, flow, next=PrismaAt(entry="service_connection", name=there.prisma_service_connection))
        return StepResult(hops, flow, outcome=Outcome.EXITED, reason=f"leaves AWS via {label} to {there.label()}")
