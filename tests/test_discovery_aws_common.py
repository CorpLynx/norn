"""discovery/sources/aws_common.py: the accounts a run looks in, and the one AwsEnv the AWS sources share."""

from norn.discovery.estate import Fact, Observed, SubjectResult, resolve
from norn.discovery.policy import parse_discovery
from norn.discovery.sources import RunContext
from norn.discovery.sources.aws_common import aws_env, run_accounts
from norn.errors import Deadline
from norn.inventory import AwsAccount, Inventory


def _acct(acct_id, access="ok", regions=("us-east-1",), name=None):
    return Fact("account", acct_id, {"account_id": acct_id, "name": name or f"a{acct_id[-1]}",
                                     "role_arn": f"arn:aws:iam::{acct_id}:role/NornReadOnly",
                                     "regions": list(regions), "access": access, "source": "organizations"})


def _ctx(declared=(), found=None, previous=None, regions="auto"):
    pol = parse_discovery({"aws": {"external_id_env": "NORN_AWS_EXTERNAL_ID", "regions": regions}})
    inv = Inventory(path=None, devices={}, networks=[], aws_accounts=list(declared), links=[], prisma=None)
    ctx = RunContext(inv=inv, policy=pol, previous=previous, run_id="r", now=1000.0, deadline=Deadline(60))
    if found is not None:
        ctx.found["account"] = list(found)
    return ctx


def test_declared_win_and_only_usable_learned_accounts_are_added():
    declared = AwsAccount(name="network", account_id="111111111111", regions=["us-east-1"], role_arn="arn:declared")
    ctx = _ctx([declared], [_acct("111111111111", name="other"), _acct("222222222222"),
                            _acct("333333333333", access="no_access"), _acct("444444444444", regions=())])
    got = run_accounts(ctx)
    assert [(a.account_id, a.name, a.role_arn) for a in got] == [
        ("111111111111", "network", "arn:declared"),
        ("222222222222", "a2", "arn:aws:iam::222222222222:role/NornReadOnly")]
    assert got[1].external_id_env == "NORN_AWS_EXTERNAL_ID"


def test_listed_regions_fill_in_and_previous_estate_stands_in_when_the_source_did_not_run():
    assert run_accounts(_ctx(found=[_acct("444444444444", regions=())], regions=["eu-west-1"]))[0].regions == ["eu-west-1"]
    prev = resolve(None, [SubjectResult("aws-org", True, (Observed(_acct("555555555555"), "d"),), ("account",))],
                   parse_discovery({}), 990.0, "r0")
    assert [a.account_id for a in run_accounts(_ctx(previous=prev))] == ["555555555555"]
    assert run_accounts(_ctx(found=[], previous=prev)) == []  # the source ran and found none: no stand-in


def test_one_env_per_run_knows_the_learned_accounts():
    ctx = _ctx(found=[_acct("222222222222")])
    env = aws_env(ctx)
    assert aws_env(ctx) is env and env.deadline is ctx.deadline
    assert env.account("222222222222").role_arn.endswith(":role/NornReadOnly")
