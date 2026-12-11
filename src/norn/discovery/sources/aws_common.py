"""What the AWS sources share in one run (docs/autodiscovery-spec.md 6.1, 6.2): the accounts to look in, and one
`AwsEnv` that can assume a role in each of them.

The accounts are the declared ones plus those the `aws_accounts` source reported this run with `access: ok`. When that
source did not run (`--only`), the usable accounts of the previous estate stand in. A declared account always wins over
a learned one with the same id. Nothing here contacts AWS: the AwsEnv assumes a role only when a source makes a call.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from norn.discovery.estate import usable
from norn.inventory import AwsAccount

if TYPE_CHECKING:
    from norn.discovery.sources import RunContext
    from norn.drivers.aws import AwsEnv


def _learned_accounts(ctx: RunContext) -> list[dict]:
    facts = ctx.found.get("account")
    if facts is None and ctx.previous is not None:
        facts = [e.fact for e in usable(ctx.previous, "account", ctx.policy, ctx.now)]
    return [dict(f.data) for f in facts or ()]


def run_accounts(ctx: RunContext) -> list[AwsAccount]:
    """Declared accounts, then learned accounts with access ok and at least one region, sorted by account id."""
    out = list(ctx.inv.aws_accounts)
    have = {a.account_id for a in out}
    default_regions = list(ctx.policy.aws.regions) if isinstance(ctx.policy.aws.regions, (list, tuple)) else []
    for d in sorted(_learned_accounts(ctx), key=lambda d: str(d.get("account_id"))):
        acct_id = str(d.get("account_id") or "")
        if not acct_id or acct_id in have or d.get("access") != "ok" or not d.get("role_arn"):
            continue
        regions = list(d.get("regions") or default_regions)
        if not regions:
            continue  # an account with no known region cannot be walked; never guess one
        out.append(AwsAccount(name=str(d.get("name") or acct_id), account_id=acct_id, regions=regions,
                              role_arn=str(d["role_arn"]), external_id_env=ctx.policy.aws.external_id_env))
        have.add(acct_id)
    return out


def aws_env(ctx: RunContext) -> AwsEnv:
    """One AwsEnv for the whole run (cached in ctx.shared), bounded by the run's deadline."""
    env = ctx.shared.get("aws_env")
    if env is None:
        from norn.drivers.aws import AwsEnv

        env = AwsEnv(replace(ctx.inv, aws_accounts=run_accounts(ctx)))
        env.deadline = ctx.deadline
        ctx.shared["aws_env"] = env
    return env
