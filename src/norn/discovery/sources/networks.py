"""Source: networks from connected routes (AD3). A stub until its work package fills it in (docs/autodiscovery-spec.md 16.4, 17)."""

from __future__ import annotations

from norn.discovery.estate import SubjectResult
from norn.discovery.sources import RunContext


class NetworksSource:
    name = "networks"

    def plan(self, ctx: RunContext) -> list[str]:
        return []

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        return []


SOURCE = NetworksSource()
