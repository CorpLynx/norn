"""Discovery sources (docs/autodiscovery-spec.md 16.4). One module per source, each with a class and a module-level
`SOURCE` instance; `ORDER` is the order a run asks them in. Sources are looked up by name (`default_sources`), so a test
can pass its own dict of fakes to `run_discovery(sources=...)`.

A source never raises for one subject's failure: it returns a `SubjectResult(answered=False, error=...)` for that subject.
(`run_discovery` still turns an exception that escapes `run()` into an unanswered subject, so a bug never ends the run.)
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Any, Protocol

from norn.discovery.estate import Estate, Fact, SubjectResult
from norn.discovery.policy import DiscoveryPolicy
from norn.errors import Deadline
from norn.inventory import Inventory

# aws_appliances before networks: a subnet on an AWS appliance is never a learned network (spec 6.5 rule 5).
ORDER = ("panorama", "aws_accounts", "prisma", "panos", "cisco", "aws_appliances", "networks", "links")

# `norn discover run --only X`: X is a group of sources (or one source's own name).
GROUPS: dict[str, tuple[str, ...]] = {
    "aws": ("aws_accounts", "aws_appliances"),
    "panos": ("panorama", "panos"),
    "cisco": ("cisco",),
    "prisma": ("prisma",),
    "links": ("links",),
    "networks": ("networks",),
}


@dataclass
class RunContext:
    inv: Inventory                      # the declared inventory
    policy: DiscoveryPolicy
    previous: Estate | None
    run_id: str
    now: float
    deadline: Deadline
    found: dict[str, list[Fact]] = field(default_factory=dict)  # facts reported so far this run, by kind
    leads: list[Fact] = field(default_factory=list)             # open leads (previous estate and traces)
    shared: dict[str, Any] = field(default_factory=dict)        # per-run objects sources share (aws_common.aws_env)


class Source(Protocol):
    name: str

    def plan(self, ctx: RunContext) -> list[str]:
        """For --dry-run: one line per request this source would send."""

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        """Ask the systems; never raises for a subject's failure."""


def default_sources() -> dict[str, Source]:
    return {name: importlib.import_module(f"norn.discovery.sources.{name}").SOURCE for name in ORDER}


def expand_only(only: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None) -> list[str]:
    """The source names selected by `only` (group names or source names), in ORDER. None selects all of them."""
    if not only:
        return list(ORDER)
    wanted: set[str] = set()
    for item in only:
        if item in GROUPS:
            wanted.update(GROUPS[item])
        elif item in ORDER:
            wanted.add(item)
        else:
            raise ValueError(f"unknown source {item!r}; choose from {', '.join(sorted({*GROUPS, *ORDER}))}")
    return [n for n in ORDER if n in wanted]
