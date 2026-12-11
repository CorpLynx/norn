"""Source: AWS accounts and regions (AD2; docs/autodiscovery-spec.md 6.1 and decision 13.C).

Which accounts exist: AWS Organizations through the separate NornOrgReader role (`discovery.aws.organization_role_arn`;
subject `aws-org`), or, with no org role or when the org read failed, the owners of the Transit Gateway attachments in the
network accounts (subjects `aws:<account>/<region>`), plus every declared account. Each account is then probed with its
own NornReadOnly role: `ec2:DescribeRegions`, then `ec2:DescribeVpcs` per region (subject `aws:<account>`). A role that
cannot be assumed is an `account` fact with access `no_access` and a candidate that says where to deploy the StackSet;
it is never an error for the run.

A failed query is never evidence of absence. An account is marked missing only by a listing that answered in full: the
estate needs a supporter that answered, so when the org (or the fallback) listing answered without an account the previous
estate knew, that account's own subject `aws:<id>` answers, empty. A probe that failed, an org read that failed (the
fallback subjects then cover nothing) or a list cut by `limits.max_accounts` marks nothing missing. Nothing inside a
VPC is stored except its id and CIDRs (the `vpc` facts, so AWS subnets stay out of learned networks).
"""

from __future__ import annotations

import contextvars
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import Any

from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.model import clean_text, digest
from norn.discovery.sources import RunContext
from norn.errors import CredentialError
from norn.inventory import AwsAccount

DEFAULT_REGION = "us-east-1"
_ACCOUNT_ID = re.compile(r"\d{12}")
_ENABLED = {"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}
_DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthFailure", "UnauthorizedAccess"}
_DEAD_ATTACHMENT = ("deleted", "deleting", "failed", "rejected", "rejecting")
_CAP_KEY = "aws-accounts:cap"


def _denied(exc: BaseException) -> bool:
    """True when the role cannot be used here: sts:AssumeRole refused (CredentialError), or an AccessDenied-type answer."""
    if isinstance(exc, CredentialError):
        return "is not set" not in str(exc)  # a missing external-id variable is our configuration, not a refusal
    return getattr(exc, "response", {}).get("Error", {}).get("Code", "") in _DENIED


def _safe(exc: BaseException) -> str:
    return clean_text(f"{type(exc).__name__}: {exc}", 300)


def _obs(fact: Fact) -> Observed:
    return Observed(fact, digest({"kind": fact.kind, "key": fact.key, "data": dict(fact.data)}))


def _listed_regions(ctx: RunContext) -> list[str] | None:
    r = ctx.policy.aws.regions
    return list(r) if isinstance(r, (list, tuple)) else None


def _network_accounts(ctx: RunContext) -> list[str]:
    aws = ctx.policy.aws
    ids = [*aws.network_accounts, *([aws.base_account_id] if aws.base_account_id else [])]
    return [i for i in dict.fromkeys(ids) if i not in ctx.policy.ignore]


@dataclass
class _Acct:
    id: str
    source: str                          # organizations | tgw | declared
    name: str | None = None              # the organization's name, when it gave one
    declared: AwsAccount | None = None
    role_arn: str = ""
    external_id_env: str | None = None


@dataclass
class _Probe:
    access: str                          # ok | no_access
    regions: list[str] = field(default_factory=list)
    vpcs: list[dict[str, Any]] = field(default_factory=list)


class AwsAccountsSource:
    name = "aws_accounts"

    def plan(self, ctx: RunContext) -> list[str]:
        aws = ctx.policy.aws
        listed = _listed_regions(ctx)
        where = ", ".join(listed) if listed else "every enabled region"
        lines: list[str] = []
        if aws.organization_role_arn:
            lines += [f"aws-org: sts.AssumeRole {aws.organization_role_arn} (session policy norn-org-reader-policy)",
                      "aws-org: organizations.DescribeOrganization", "aws-org: organizations.ListAccounts"]
        nets = _network_accounts(ctx)
        note = " (only if the organization read fails)" if aws.organization_role_arn else ""
        lines += [f"tgw:{n}/<region>: ec2.DescribeTransitGatewayAttachments in {where}{note}" for n in nets]
        who = [a.account_id for a in ctx.inv.aws_accounts if a.account_id not in ctx.policy.ignore]
        who.append("<each ACTIVE organization account>" if aws.organization_role_arn
                   else "<each Transit Gateway attachment owner>" if nets else "")
        for acct in dict.fromkeys(w for w in who if w):
            lines += [f"aws:{acct}: sts.AssumeRole role {aws.role_name}, ec2.DescribeRegions in "
                      f"{listed[0] if listed else DEFAULT_REGION}", f"aws:{acct}: ec2.DescribeVpcs in {where}"]
        return lines

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        try:
            return _Run(ctx).go()
        except Exception as exc:  # noqa: BLE001 - never an exception out of run(): the source is one failed subject
            return [SubjectResult("aws-accounts", False, error=_safe(exc))]


class _Run:
    def __init__(self, ctx: RunContext):
        from norn.drivers.aws import AwsEnv

        self.ctx = ctx
        self.aws = ctx.policy.aws
        self.cap = ctx.policy.limits.max_accounts
        self.truncated = 0
        self.accounts: dict[str, _Acct] = {}
        self.probes: dict[str, _Probe | BaseException] = {}
        self.results: list[SubjectResult] = []
        self.tgw: list[tuple[str, bool, str | None, list[str]]] = []   # subject, answered, error, ids it saw
        self.env = AwsEnv(replace(ctx.inv, aws_accounts=list(ctx.inv.aws_accounts)))
        self.env.deadline = ctx.deadline
        for a in ctx.inv.aws_accounts:
            if a.account_id not in ctx.policy.ignore:
                self.accounts[a.account_id] = _Acct(a.account_id, "declared", declared=a, role_arn=a.role_arn or "",
                                                    external_id_env=a.external_id_env)

    # ---- helpers -------------------------------------------------------------------------------------------------
    def _map(self, fn: Callable[[Any], Any], items: list) -> list:
        """fn over items, at most limits.aws_concurrency at a time, each in a copy of this thread's context (audit
        labels carry over). An exception becomes that item's result, so one failure never stops the others."""
        def safe(item: Any) -> Any:
            try:
                return fn(item)
            except Exception as exc:  # noqa: BLE001
                return exc
        if not items:
            return []
        ctxs = [contextvars.copy_context() for _ in items]
        workers = max(1, min(self.ctx.policy.limits.aws_concurrency, len(items)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(lambda pair: pair[0].run(safe, pair[1]), zip(ctxs, items, strict=True)))

    def _add(self, acct_id: str, source: str, name: str | None = None) -> None:
        if acct_id in self.accounts or acct_id in self.ctx.policy.ignore or not _ACCOUNT_ID.fullmatch(acct_id):
            return
        if len(self.accounts) >= self.cap:
            self.truncated += 1
            return
        self.accounts[acct_id] = _Acct(acct_id, source, name)

    # ---- the run -------------------------------------------------------------------------------------------------
    def go(self) -> list[SubjectResult]:
        org_ok, org_listed, authoritative = False, [], False
        if self.aws.organization_role_arn:
            org_ok, org_listed = self._org()
            authoritative = org_ok
        if not org_ok:
            authoritative = self._fallback() and not self.aws.organization_role_arn
        self._probe_all()
        self.env.close()
        return self._results(org_ok, org_listed, authoritative)

    def _org(self) -> tuple[bool, list[str]]:
        """DescribeOrganization and ListAccounts through the NornOrgReader session. (answered, ACTIVE ids in order)"""
        arn, ext = self.aws.organization_role_arn, self.aws.external_id_env
        try:
            self.env.org_call(arn, "describe_organization", ext)
            listing = self.env.org_call(arn, "list_accounts", ext)
        except Exception as exc:  # noqa: BLE001
            self.results.append(SubjectResult("aws-org", False, error=_safe(exc)))
            return False, []
        listed: list[str] = []
        for a in listing.get("Accounts", []):
            if not isinstance(a, dict):
                continue
            acct_id = str(a.get("Id") or "")
            status = a.get("State") if "State" in a else a.get("Status")
            if status != "ACTIVE" or not _ACCOUNT_ID.fullmatch(acct_id) or acct_id in self.ctx.policy.ignore:
                continue
            listed.append(acct_id)
            name = clean_text(a.get("Name"), 128) or None
            if acct_id in self.accounts:
                self.accounts[acct_id].name = name
            else:
                self._add(acct_id, "organizations", name)
        return True, listed

    def _fallback(self) -> bool:
        """The owners of Transit Gateway attachments in the network accounts (and the TGW owners themselves). True when
        every network account was listed in every region and nothing was cut by max_accounts."""
        nets = _network_accounts(self.ctx)
        for net in nets:
            self._add(net, "tgw")
        self._probe_all()
        tasks = [(n, r) for n in nets if isinstance(self.probes.get(n), _Probe)
                 for r in self.probes[n].regions]  # type: ignore[union-attr]
        complete = bool(nets) and all(isinstance(self.probes.get(n), _Probe) and self.probes[n].access == "ok"  # type: ignore[union-attr]
                                      and self.probes[n].regions for n in nets)  # type: ignore[union-attr]
        for (net, region), res in zip(tasks, self._map(lambda t: self._attachments(*t), tasks), strict=True):
            subject = f"tgw:{net}/{region}"
            if isinstance(res, BaseException):
                complete = False
                self.tgw.append((subject, False, _safe(res), []))
                continue
            for owner in res:
                self._add(owner, "tgw")
            self.tgw.append((subject, True, None, res))
        return complete and not self.truncated

    def _attachments(self, net: str, region: str) -> list[str]:
        owners = [net]
        for a in self.env.call(net, region, "describe_transit_gateway_attachments").get("TransitGatewayAttachments", []):
            if isinstance(a, dict) and a.get("State") not in _DEAD_ATTACHMENT:
                owners += [str(a.get("ResourceOwnerId") or ""), str(a.get("TransitGatewayOwnerId") or "")]
        return [o for o in dict.fromkeys(owners) if _ACCOUNT_ID.fullmatch(o)]

    # ---- probing -------------------------------------------------------------------------------------------------
    def _probe_all(self) -> None:
        todo = [a for a in self.accounts.values() if a.id not in self.probes]
        for a in todo:
            if a.declared is None:
                a.role_arn = f"arn:aws:iam::{a.id}:role/{self.aws.role_name}"
                a.external_id_env = self.aws.external_id_env
                self.env.inv.aws_accounts.append(AwsAccount(a.id, a.id, [DEFAULT_REGION], role_arn=a.role_arn,
                                                            external_id_env=a.external_id_env))
            elif not a.role_arn:
                a.role_arn = f"arn:aws:iam::{a.id}:role/{self.aws.role_name}"
        for a, res in zip(todo, self._map(self._probe, todo), strict=True):
            self.probes[a.id] = res

    def _probe(self, acct: _Acct) -> _Probe:
        listed = _listed_regions(self.ctx)
        try:
            answer = self.env.call(acct.id, listed[0] if listed else DEFAULT_REGION, "describe_regions",
                                   Filters=[_ENABLED])
        except Exception as exc:  # noqa: BLE001
            if _denied(exc):
                return _Probe("no_access")
            raise
        enabled = sorted(str(r["RegionName"]) for r in answer.get("Regions", [])
                         if isinstance(r, dict) and r.get("RegionName"))
        scan = listed if listed is not None else enabled
        vpcs: list[dict[str, Any]] = []
        regions: list[str] = []
        for region, res in zip(scan, self._map(lambda r: self._vpcs(acct.id, r), list(scan)), strict=True):
            if isinstance(res, BaseException):
                if not _denied(res):
                    raise res
                res = []  # a region this role cannot read (an SCP, or not enabled) has no VPC Norn can use
            vpcs += res
            if res or listed is not None:  # auto keeps regions with a VPC; a list is kept as given
                regions.append(region)
        return _Probe("ok", regions, vpcs)

    def _vpcs(self, acct_id: str, region: str) -> list[dict[str, Any]]:
        out = []
        for v in self.env.call(acct_id, region, "describe_vpcs").get("Vpcs", []):
            if not isinstance(v, dict) or not v.get("VpcId"):
                continue
            assoc = [a.get("CidrBlock") for a in v.get("CidrBlockAssociationSet") or []
                     if isinstance(a, dict) and (a.get("CidrBlockState") or {}).get("State") == "associated"]
            out.append({"vpc_id": str(v["VpcId"]), "account_id": acct_id, "region": region,
                        "cidrs": [c for c in dict.fromkeys([v.get("CidrBlock"), *assoc]) if isinstance(c, str) and c]})
        return out

    # ---- facts and subjects --------------------------------------------------------------------------------------
    def _results(self, org_ok: bool, org_listed: list[str], authoritative: bool) -> list[SubjectResult]:
        out = self.results
        facts: dict[str, Fact] = {}
        for acct in self.accounts.values():
            probe = self.probes[acct.id]
            if not isinstance(probe, _Probe):
                out.append(SubjectResult(f"aws:{acct.id}", False, error=_safe(probe)))
                continue
            name = acct.name or (acct.declared.name if acct.declared else None) or acct.id
            fact = Fact("account", acct.id, {
                "account_id": acct.id, "name": name, "role_arn": acct.role_arn,
                "regions": probe.regions if probe.access == "ok" else [], "access": probe.access,
                "source": acct.source})
            facts[acct.id] = fact
            seen = [_obs(fact)]
            covers = ["account", "candidate"]
            if probe.access == "ok":
                covers.append("vpc")
                seen += [_obs(Fact("vpc", v["vpc_id"], v)) for v in probe.vpcs]
            else:  # the VPCs it had before are not evidence of absence, so "vpc" is not covered
                seen.append(_obs(Fact("candidate", f"account:{acct.id}", {
                    "what": acct.id, "seen_by": "aws_accounts",
                    "note": "seen, no access: deploy the NornReadOnly StackSet here"})))
            out.append(SubjectResult(f"aws:{acct.id}", True, tuple(seen), tuple(covers)))
        capped = bool(self.truncated)
        if org_ok:
            seen = [_obs(facts[i]) if i in facts else self._carry(i) for i in org_listed]
            out.append(SubjectResult("aws-org", True, tuple(o for o in seen if o), () if capped else ("account",)))
        else:
            # Fallback subjects name the accounts they saw. They speak for "account" only when no org role is
            # configured: after an org failure they must not mark organization-learned accounts missing.
            speak = ("account",) if not self.aws.organization_role_arn else ()
            for subject, answered, error, ids in self.tgw:
                out.append(SubjectResult(subject, answered, tuple(_obs(facts[i]) for i in ids if i in facts),
                                         speak if answered and not capped else (), error))
        prev_cap = self.ctx.previous and ("candidate", _CAP_KEY) in self.ctx.previous.entities
        if capped or prev_cap:
            note = (f"{self.truncated} account(s) not probed: limits.max_accounts is {self.cap}; raise it or add "
                    "them to discovery.ignore")
            cap = [_obs(Fact("candidate", _CAP_KEY, {"what": "aws accounts", "seen_by": "aws_accounts",
                                                      "note": note}))] if capped else []
            out.append(SubjectResult("aws-accounts", True, tuple(cap), ("candidate",)))
        if authoritative and not capped:
            out += self._dropped(org_ok)
        return out

    def _carry(self, acct_id: str) -> Observed | None:
        """A listed account whose probe failed keeps the fact it had: never guessed, never marked missing."""
        prev = self.ctx.previous.entities.get(("account", acct_id)) if self.ctx.previous else None
        return _obs(prev.fact) if prev is not None and prev.state in ("active", "stale", "missing") else None

    def _dropped(self, via_org: bool) -> list[SubjectResult]:
        """The listing answered in full and lacks an account the previous estate knew from the same kind of listing:
        that account's own subject answers, empty, so the estate can mark it missing."""
        if self.ctx.previous is None:
            return []
        sources = ("organizations", "tgw", "declared") if via_org else ("tgw", "declared")
        return [SubjectResult(f"aws:{key}", True, (), ("account", "candidate", "vpc"))
                for (kind, key), ent in sorted(self.ctx.previous.entities.items())
                if kind == "account" and key not in self.accounts and ent.state in ("active", "stale", "missing")
                and ent.fact.data.get("source") in sources]


SOURCE = AwsAccountsSource()
