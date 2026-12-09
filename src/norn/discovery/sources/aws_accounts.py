"""Source: AWS accounts and regions (AD2). A stub until its work package fills it in (docs/autodiscovery-spec.md 16.4, 17)."""

from __future__ import annotations

from norn.discovery.estate import SubjectResult
from norn.discovery.sources import RunContext


class AwsAccountsSource:
    name = "aws_accounts"

    def plan(self, ctx: RunContext) -> list[str]:
        return []

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        return []


SOURCE = AwsAccountsSource()
