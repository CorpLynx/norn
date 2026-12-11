"""discovery/sources/aws_accounts.py and the NornOrgReader session (AD2): accounts from Organizations or Transit Gateway
owners, probed with their own role; on the demo lab's simulator. Never contacts AWS."""

import json
import threading
from pathlib import Path

import pytest
import yaml

from norn.demo import lab, sim_aws
from norn.discovery.estate import resolve
from norn.discovery.policy import parse_discovery
from norn.discovery.run import run_discovery
from norn.discovery.sources import RunContext
from norn.discovery.sources.aws_accounts import SOURCE
from norn.drivers import aws
from norn.drivers.aws import AwsEnv
from norn.errors import Deadline, ReadOnlyViolation
from norn.inventory import AwsAccount, Inventory, load_inventory

ORG_ROLE = f"arn:aws:iam::{lab.ACCT_NET}:role/NornOrgReader"
DENIED, SUSPENDED = sim_aws.ACCT_DENIED, sim_aws.ACCT_SUSPENDED
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    lab.install()
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "estate.json"))
    monkeypatch.setenv("NORN_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(AwsEnv, "backend_override", sim_aws.backend)
    return tmp_path / "audit.log"


def _ctx(aws_cfg=None, declared=(), previous=None, limits=None, ignore=(), now=1000.0):
    cfg = {"aws": {"role_name": "NornReadOnly", "regions": [lab.REGION], **(aws_cfg or {})}}
    if limits:
        cfg["limits"] = limits
    if ignore:
        cfg["ignore"] = list(ignore)
    inv = Inventory(path=None, devices={}, networks=[], aws_accounts=list(declared), links=[], prisma=None)
    return RunContext(inv=inv, policy=parse_discovery(cfg), previous=previous, run_id="r", now=now, deadline=Deadline(60))


def _org(**kw):
    return _ctx({"organization_role_arn": ORG_ROLE, **kw.pop("aws", {})}, **kw)


def _tgw(**kw):
    return _ctx({"base_account_id": lab.ACCT_NET, "network_accounts": [lab.ACCT_NET], **kw.pop("aws", {})}, **kw)


def _by_subject(res):
    return {r.subject: r for r in res}


def _accounts(res):
    out = {}
    for r in res:
        for o in r.observed:
            if o.fact.kind == "account":
                out[o.fact.key] = o.fact.data
    return out


def _kinds(result, kind):
    return {o.fact.key: o.fact.data for o in result.observed if o.fact.kind == kind}


# ---- the org path ----------------------------------------------------------------------------------------------------
def test_org_path_on_the_lab():
    res = SOURCE.run(_org())
    by = _by_subject(res)
    assert all(r.answered for r in res)
    assert by["aws-org"].covers == ("account",)
    accts = _accounts(res)
    assert set(accts) == {lab.ACCT_NET, lab.ACCT_PROD, lab.ACCT_SHARED, DENIED}  # the SUSPENDED one is skipped
    for acct_id, name in ((lab.ACCT_NET, "network"), (lab.ACCT_PROD, "app-prod"), (lab.ACCT_SHARED, "shared-services")):
        d = accts[acct_id]
        assert (d["name"], d["access"], list(d["regions"]), d["source"]) == (name, "ok", [lab.REGION], "organizations")
        assert d["role_arn"] == f"arn:aws:iam::{acct_id}:role/NornReadOnly" and d["account_id"] == acct_id
    assert SUSPENDED not in accts and f"aws:{SUSPENDED}" not in by
    denied = accts[DENIED]
    assert (denied["access"], list(denied["regions"]), denied["name"]) == ("no_access", [], "sandbox-new")
    cand = _kinds(by[f"aws:{DENIED}"], "candidate")
    assert list(cand) == [f"account:{DENIED}"] and "deploy the NornReadOnly StackSet" in cand[f"account:{DENIED}"]["note"]
    assert by[f"aws:{DENIED}"].answered and "vpc" not in by[f"aws:{DENIED}"].covers
    assert by[f"aws:{lab.ACCT_NET}"].covers == ("account", "candidate", "vpc")


def test_vpc_facts_come_from_describe_vpcs():
    by = _by_subject(SOURCE.run(_org()))
    vpcs = _kinds(by[f"aws:{lab.ACCT_PROD}"], "vpc")
    assert {k: {f: list(v) if isinstance(v, tuple) else v for f, v in d.items()} for k, d in vpcs.items()} == {
        lab.VPC_PROD: {"vpc_id": lab.VPC_PROD, "account_id": lab.ACCT_PROD, "region": lab.REGION,
                       "cidrs": ["10.20.0.0/16"]}}


def test_associated_cidrs_only(monkeypatch):
    class B:
        def call(self, account, region, op, params):
            if op == "describe_regions":
                return {"Regions": [{"RegionName": "us-east-1"}]}
            return {"Vpcs": [{"VpcId": "vpc-0123456789abcdef0", "CidrBlock": "10.1.0.0/16", "CidrBlockAssociationSet": [
                {"CidrBlock": "10.1.0.0/16", "CidrBlockState": {"State": "associated"}},
                {"CidrBlock": "10.2.0.0/16", "CidrBlockState": {"State": "associated"}},
                {"CidrBlock": "10.3.0.0/16", "CidrBlockState": {"State": "disassociating"}}]}]}
    monkeypatch.setattr(AwsEnv, "backend_override", staticmethod(lambda env: B()))
    decl = AwsAccount("x", "123456789012", ["us-east-1"], role_arn="arn:aws:iam::123456789012:role/Mine")
    res = SOURCE.run(_ctx(declared=[decl]))
    assert _kinds(res[0], "vpc")["vpc-0123456789abcdef0"]["cidrs"] == ("10.1.0.0/16", "10.2.0.0/16")
    d = _accounts(res)["123456789012"]
    assert d["source"] == "declared" and d["role_arn"] == "arn:aws:iam::123456789012:role/Mine" and d["name"] == "x"


def test_org_answers_pass_the_keep_list_before_the_cache_and_audit(env):
    sentinel = "acme.example"
    captured = {}
    orig = AwsEnv.org_call

    def spy(self, *a, **k):
        out = orig(self, *a, **k)
        captured["cache"] = json.dumps(self._cache, default=str)
        captured["evidence"] = json.dumps([e.__dict__ for e in self.evidence], default=str)
        return out
    AwsEnv.org_call = spy
    try:
        SOURCE.run(_org())
    finally:
        AwsEnv.org_call = orig
    assert "app-prod" in captured["cache"] and sentinel not in captured["cache"] and "Arn" not in captured["cache"]
    assert sentinel not in captured["evidence"]
    assert sentinel not in env.read_text() and "organizations.list_accounts" in env.read_text()


# ---- the org session (drivers/aws.py) ---------------------------------------------------------------------------------
class _Sts:
    def __init__(self):
        self.calls = []

    def assume_role(self, **kw):
        self.calls.append(kw)
        return {"Credentials": {"AccessKeyId": "AKIA", "SecretAccessKey": "SECRET-SENTINEL", "SessionToken": "TOKEN"}}


class _Base:
    def __init__(self):
        self.sts = _Sts()

    def client(self, name, **kw):
        assert name == "sts"
        return self.sts


class _Boto3:
    @staticmethod
    def Session(**kw):
        import boto3
        return boto3.Session(**kw, region_name="us-east-1")


def _real_env():
    e = object.__new__(AwsEnv)
    e.inv = Inventory(path=None, devices={}, networks=[], aws_accounts=[], links=[], prisma=None)
    e._sessions, e._clients, e._org_sessions, e._cache, e.evidence = {}, {}, {}, {}, []
    e._lock, e._backend, e.deadline = threading.RLock(), None, None
    e._boto3, e.base = _Boto3, _Base()
    return e


def test_org_session_assumes_with_org_policy_and_has_only_the_org_guard(monkeypatch, env):
    monkeypatch.setenv("EXT", "external-id-sentinel-123")
    e = _real_env()
    sess = e._org_session(ORG_ROLE, "EXT")
    kw = e.base.sts.calls[0]
    assert kw["RoleArn"] == ORG_ROLE and kw["ExternalId"] == "external-id-sentinel-123" and kw["DurationSeconds"] == 900
    assert "organizations:ListAccounts" in kw["Policy"] and "ec2:" not in kw["Policy"]
    assert e._org_session(ORG_ROLE, "EXT") is sess and len(e.base.sts.calls) == 1
    # the Organizations guard: an EC2 read the normal guard allows is refused here, before anything is sent
    with pytest.raises(ReadOnlyViolation):
        sess.client("ec2", region_name="us-east-1").describe_vpcs()
    with pytest.raises(ReadOnlyViolation):
        sess.client("organizations", region_name="us-east-1").create_account(Email="a@b.example", AccountName="x")
    log = env.read_text()
    rec = [json.loads(line) for line in log.splitlines() if "sts.AssumeRole" in line]
    assert len(rec) == 1 and rec[0]["status"] == "ok"
    assert "external-id-sentinel-123" not in log and "SECRET-SENTINEL" not in log and "organizations:ListAccounts" not in log
    req = json.loads(rec[0]["request"].split(" ", 1)[1])
    assert req["ExternalId"] == "set" and req["Policy"] == "norn org-reader session policy" and req["RoleArn"] == ORG_ROLE


def test_org_session_fails_closed_without_the_policy(monkeypatch):
    def boom(name=aws._SESSION_POLICY_NAME):
        raise aws.CredentialError("no policy")
    monkeypatch.setattr(aws, "session_policy", boom)
    e = _real_env()
    with pytest.raises(aws.CredentialError):
        e._org_session(ORG_ROLE, None)
    assert e.base.sts.calls == []
    monkeypatch.undo()
    monkeypatch.setattr(aws.resources, "files", lambda _pkg: (_ for _ in ()).throw(OSError("gone")))
    with pytest.raises(aws.CredentialError):
        _real_env()._org_session(ORG_ROLE, None)
    monkeypatch.setenv("NORN_ALLOW_NO_SESSION_POLICY", "1")
    e2 = _real_env()
    with pytest.warns(UserWarning):
        e2._org_session(ORG_ROLE, None)
    assert "Policy" not in e2.base.sts.calls[0]


def test_missing_external_id_variable_refuses(monkeypatch):
    monkeypatch.delenv("EXT", raising=False)
    with pytest.raises(aws.CredentialError, match="EXT"):
        _real_env()._org_session(ORG_ROLE, "EXT")


def test_org_call_paginates_and_cuts_emails(monkeypatch, env):
    pages = [{"Accounts": [{"Id": "111122223333", "Name": "a", "Email": "a@secret.example", "Status": "ACTIVE"}],
              "NextToken": "t", "ResponseMetadata": {}},
             {"Accounts": [{"Id": "444455556666", "Name": "b", "Email": "b@secret.example", "Status": "ACTIVE"}]}]

    class Client:
        def can_paginate(self, op):
            return op == "list_accounts"

        def get_paginator(self, op):
            return type("P", (), {"paginate": staticmethod(lambda **k: iter(pages))})

    e = _real_env()
    monkeypatch.setattr(e, "_org_session", lambda *a: type("S", (), {"client": staticmethod(lambda *a, **k: Client())})())
    got = e.org_call(ORG_ROLE, "list_accounts")
    assert [a["Id"] for a in got["Accounts"]] == ["111122223333", "444455556666"]
    assert "secret.example" not in json.dumps(got) + json.dumps(e._cache) + json.dumps([x.__dict__ for x in e.evidence], default=str)
    assert "secret.example" not in env.read_text()


def test_backend_org_call_is_checked_with_the_org_allowlist(monkeypatch):
    class B:
        def call(self, *a):
            raise AssertionError("must not be reached")
    monkeypatch.setattr(AwsEnv, "backend_override", staticmethod(lambda env: B()))
    e = AwsEnv(Inventory(path=None, devices={}, networks=[], aws_accounts=[], links=[], prisma=None))
    with pytest.raises(ReadOnlyViolation):
        e.org_call(ORG_ROLE, "create_account")
    with pytest.raises(ReadOnlyViolation):
        e.org_call(ORG_ROLE, "describe_vpcs")


# ---- fallback --------------------------------------------------------------------------------------------------------
def test_fallback_through_tgw_owners_when_no_org_role():
    res = SOURCE.run(_tgw())
    by = _by_subject(res)
    assert all(r.answered for r in res)
    assert set(_accounts(res)) == {lab.ACCT_NET, lab.ACCT_PROD, lab.ACCT_SHARED}
    assert {d["source"] for d in _accounts(res).values()} == {"tgw"}
    sub = by[f"tgw:{lab.ACCT_NET}/{lab.REGION}"]
    assert sub.covers == ("account",) and set(_kinds(sub, "account")) == {lab.ACCT_NET, lab.ACCT_PROD, lab.ACCT_SHARED}
    assert "aws-org" not in by


def test_org_failure_uses_the_fallback_and_marks_nothing_missing(monkeypatch):
    first = SOURCE.run(_org())
    est1 = resolve(None, first, _org().policy, 1000.0, "r1")
    assert est1.entities[("account", DENIED)].fact.data["source"] == "organizations"

    def fail(self, *a, **k):
        raise aws.CredentialError("assume role failed: AccessDenied")
    monkeypatch.setattr(AwsEnv, "org_call", fail)
    ctx = _org(aws={"base_account_id": lab.ACCT_NET, "network_accounts": [lab.ACCT_NET]}, previous=est1, now=2000.0)
    res = SOURCE.run(ctx)
    by = _by_subject(res)
    assert not by["aws-org"].answered and "AccessDenied" in by["aws-org"].error
    tgw = by[f"tgw:{lab.ACCT_NET}/{lab.REGION}"]
    assert tgw.answered and tgw.covers == ()  # an org failure's fallback speaks for no kind
    assert DENIED not in _accounts(res)       # the fallback cannot see it, and says nothing about it
    est2 = resolve(est1, res, ctx.policy, 2000.0, "r2")
    assert est2.entities[("account", DENIED)].state == "active"
    assert est2.entities[("account", lab.ACCT_PROD)].state == "active"


def test_account_dropped_from_the_organization_goes_missing_then_gone():
    est1 = resolve(None, SOURCE.run(_org()), _org().policy, 1000.0, "r1")
    cap = list(sim_aws.ORG_ACCOUNTS)
    try:
        sim_aws.ORG_ACCOUNTS[:] = [a for a in cap if a[0] != lab.ACCT_SHARED]
        ctx = _org(previous=est1, now=2000.0)
        res = SOURCE.run(ctx)
        est2 = resolve(est1, res, ctx.policy, 2000.0, "r2")
    finally:
        sim_aws.ORG_ACCOUNTS[:] = cap
    assert est2.entities[("account", lab.ACCT_SHARED)].state == "missing"
    assert est2.entities[("account", lab.ACCT_PROD)].state == "active"
    assert est2.entities[("vpc", lab.VPC_SHARED)].state == "missing"


def test_a_failed_probe_is_unanswered_and_keeps_the_previous_fact(monkeypatch):
    est1 = resolve(None, SOURCE.run(_org()), _org().policy, 1000.0, "r1")
    orig = sim_aws.Backend.call

    def flaky(self, account, region, op, params):
        if account == lab.ACCT_PROD and op == "describe_regions":
            raise TimeoutError("read timeout")
        return orig(self, account, region, op, params)
    monkeypatch.setattr(sim_aws.Backend, "call", flaky)
    ctx = _org(previous=est1, now=2000.0)
    res = SOURCE.run(ctx)
    by = _by_subject(res)
    assert not by[f"aws:{lab.ACCT_PROD}"].answered and "TimeoutError" in by[f"aws:{lab.ACCT_PROD}"].error
    est2 = resolve(est1, res, ctx.policy, 2000.0, "r2")
    assert est2.entities[("account", lab.ACCT_PROD)].state == "active"
    assert est2.entities[("vpc", lab.VPC_PROD)].state == "active"


# ---- regions, cap, ignore, declared -----------------------------------------------------------------------------------
def test_regions_auto_keeps_only_regions_with_a_vpc_and_a_list_is_kept_as_given():
    auto = _accounts(SOURCE.run(_org(aws={"regions": "auto"})))
    assert list(auto[lab.ACCT_PROD]["regions"]) == ["us-east-1"]  # opt-in "not-opted-in" and empty regions are gone
    listed = _accounts(SOURCE.run(_org(aws={"regions": ["us-east-1", "eu-west-1"]})))
    assert list(listed[lab.ACCT_PROD]["regions"]) == ["us-east-1", "eu-west-1"]


def test_auto_asks_for_enabled_regions_only(monkeypatch):
    seen = []
    orig = sim_aws.Backend.call

    def spy(self, account, region, op, params):
        seen.append((op, region, json.dumps(params)))
        return orig(self, account, region, op, params)
    monkeypatch.setattr(sim_aws.Backend, "call", spy)
    SOURCE.run(_org(aws={"regions": "auto"}))
    vpc_regions = {r for op, r, _ in seen if op == "describe_vpcs"}
    assert vpc_regions == {"us-east-1", "us-west-2", "eu-west-1", "af-south-1"}  # not ap-east-1
    assert any("opt-in-status" in p for op, _, p in seen if op == "describe_regions")


def test_max_accounts_cap_is_reported_not_silent():
    ctx = _org(limits={"max_accounts": 2})
    res = SOURCE.run(ctx)
    by = _by_subject(res)
    assert len([s for s in by if s.startswith("aws:")]) == 2
    assert by["aws-org"].covers == ()  # a cut list marks nothing missing
    cap = _kinds(by["aws-accounts"], "candidate")["aws-accounts:cap"]
    assert "max_accounts is 2" in cap["note"] and "2 account(s) not probed" in cap["note"]
    assert len(by["aws-org"].observed) == 2  # the unprobed third has no earlier fact to carry
    est = resolve(None, res, ctx.policy, 1000.0, "r")
    assert ("candidate", "aws-accounts:cap") in est.entities


def test_ignored_accounts_are_neither_probed_nor_reported():
    res = SOURCE.run(_org(ignore=[lab.ACCT_SHARED]))
    assert lab.ACCT_SHARED not in _accounts(res) and f"aws:{lab.ACCT_SHARED}" not in _by_subject(res)
    ctx = _tgw(ignore=[lab.ACCT_PROD])
    assert lab.ACCT_PROD not in _accounts(SOURCE.run(ctx))


def test_declared_accounts_are_probed_too_and_keep_their_role():
    decl = AwsAccount("mine", "123456789012", ["us-east-1"], role_arn="arn:aws:iam::123456789012:role/Custom")
    res = SOURCE.run(_org(declared=[decl]))
    d = _accounts(res)["123456789012"]
    assert (d["source"], d["role_arn"], d["access"]) == ("declared", "arn:aws:iam::123456789012:role/Custom", "ok")
    nope = AwsAccount("nope", DENIED, ["us-east-1"], role_arn=f"arn:aws:iam::{DENIED}:role/Custom")
    assert _accounts(SOURCE.run(_ctx(declared=[nope])))[DENIED]["access"] == "no_access"
    org_named = AwsAccount("old-name", lab.ACCT_PROD, ["us-east-1"], role_arn=f"arn:aws:iam::{lab.ACCT_PROD}:role/X")
    d2 = _accounts(SOURCE.run(_org(declared=[org_named])))[lab.ACCT_PROD]
    assert d2["name"] == "app-prod" and d2["source"] == "declared"  # the organization's name wins over the declared one


def test_run_never_raises_and_deadline_is_a_failed_subject():
    ctx = _org()
    ctx.deadline = Deadline(0.0)
    import time
    time.sleep(0.01)
    res = SOURCE.run(ctx)
    assert res and all(not r.answered for r in res)


# ---- plan ------------------------------------------------------------------------------------------------------------
def test_plan_lines():
    lines = SOURCE.plan(_org())
    assert lines[0].startswith("aws-org: sts.AssumeRole " + ORG_ROLE)
    assert "aws-org: organizations.ListAccounts" in lines and "aws-org: organizations.DescribeOrganization" in lines
    assert any("ec2.DescribeRegions in us-east-1" in x for x in lines) and any("ec2.DescribeVpcs" in x for x in lines)
    fb = SOURCE.plan(_tgw())
    assert f"tgw:{lab.ACCT_NET}/<region>: ec2.DescribeTransitGatewayAttachments in us-east-1" in fb
    assert not any(x.startswith("aws-org") for x in fb)
    assert SOURCE.plan(_ctx()) == []


# ---- through run_discovery on the lab seed ---------------------------------------------------------------------------
def test_run_discovery_gives_the_effective_inventory_the_lab_accounts(tmp_path):
    seed = lab.SEED_INVENTORY.replace("    role_name: NornReadOnly\n",
                                      f"    role_name: NornReadOnly\n    organization_role_arn: {ORG_ROLE}\n")
    assert "organization_role_arn" in seed
    p = tmp_path / "seed.yaml"
    p.write_text(seed)
    inv = load_inventory(p, declared_only=True)
    summary = run_discovery(inv, only=["aws_accounts"])
    assert summary.unanswered == {}
    eff = load_inventory(p)
    got = {a.account_id: (a.name, list(a.regions), a.role_arn) for a in eff.aws_accounts}
    assert got == {
        lab.ACCT_NET: ("network", ["us-east-1"], f"arn:aws:iam::{lab.ACCT_NET}:role/NornReadOnly"),
        lab.ACCT_PROD: ("app-prod", ["us-east-1"], f"arn:aws:iam::{lab.ACCT_PROD}:role/NornReadOnly"),
        lab.ACCT_SHARED: ("shared-services", ["us-east-1"], f"arn:aws:iam::{lab.ACCT_SHARED}:role/NornReadOnly")}
    dry = run_discovery(inv, only=["aws_accounts"], dry_run=True)
    assert any("organizations.ListAccounts" in r["Request"] for r in dry.plan)


# ---- the CloudFormation template -------------------------------------------------------------------------------------
def test_org_reader_template_matches_the_org_reader_policy():
    want = json.loads((ROOT / "iam" / "norn-org-reader-policy.json").read_text())["Statement"]
    packaged = json.loads((ROOT / "src" / "norn" / "data" / "norn-org-reader-policy.json").read_text())["Statement"]
    tpl = yaml.safe_load((ROOT / "deploy" / "iam" / "org-reader-role.yaml").read_text())
    role = tpl["Resources"]["NornOrgReaderRole"]["Properties"]
    assert role["RoleName"] == "NornOrgReader"
    stmts = role["Policies"][0]["PolicyDocument"]["Statement"]
    assert sorted(a for s in stmts for a in s["Action"]) == sorted(a for s in want for a in s["Action"])
    assert sorted(a for s in packaged for a in s["Action"]) == sorted(a for s in want for a in s["Action"])
    trust = role["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Principal"] == {"AWS": {"Ref": "HubRoleArn"}} and trust["Action"] == "sts:AssumeRole"
    assert trust["Condition"]["StringEquals"]["sts:ExternalId"] == {"Ref": "ExternalId"}
    assert tpl["Parameters"]["ExternalId"]["NoEcho"] is True
