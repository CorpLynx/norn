"""Source: links, from the D18 crawl run over the inventory as this run knows it (AD5; docs/autodiscovery-spec.md 6.6, 16.4, 17).

The crawl is `discovery.crawl.Crawler`, unchanged in how it works: its limits (`discovery.links.crawl`), budgets, cooldowns,
authentication handling and audit; its joins (device tunnel to AWS VPN, Prisma service connection or another device; Direct
Connect virtual interface to a router); and its store, `topology.json`, which stays the link store traces read through
`TopologyView`. What changes is what it crawls: `run_inventory(ctx)`, so the firewalls Panorama reported and the routers
the Cisco walk found are crawled too, with the AWS accounts of this run (`run_accounts`) and the run's one `AwsEnv`.

Each link the crawl found this run is also reported as a `link` fact (key = the D18 link id), so the estate shows link
drift and the Estate page lists them. The fact holds the stored link as a JSON-safe dict without its volatile parts (times,
run ids, digests: a fact that changed on every run would be drift on every run). One result per crawl subject, named
`links:<subject>` (`links:fw-dc1`, `links:aws:network/us-east-1`, `links:aws-dx:network/us-east-1`, ...), covering `link`:

- a subject that answered reports the links its observations are part of (a link seen from two subjects is reported by both);
- a subject that failed is unanswered, so nothing it supports goes missing (the store keeps its links as they were);
- a subject the crawl skipped (a device crawled less than `cooldown` ago) is not in the results at all.

Each candidate the crawl recorded (a tunnel peer or customer gateway address that no inventory device owns) is reported as a
`candidate` fact (key `peer:<subject>|<address>`) by the subject that saw it, when that subject answered, so the Estate page
lists it; one that stops being seen moves towards missing like any fact.

A link the store marked absent this run is not reported, so the estate marks it missing on the same evidence the store uses.
"""

from __future__ import annotations

import time
from dataclasses import replace
from typing import Any

from norn.discovery.crawl import CrawlResult, Crawler
from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.links import end_to_dict, link_to_dict
from norn.discovery.model import clean_text, digest
from norn.discovery.plan import plan as crawl_plan
from norn.discovery.sources import RunContext
from norn.discovery.sources.aws_common import aws_env, run_accounts
from norn.discovery.sources.run_inventory import run_inventory
from norn.inventory import Inventory, Link

PREFIX = "links:"
COVERS = ("link", "candidate")
SLEEP = time.sleep  # the crawl's pause between commands on a device; a test replaces it


def _inventory(ctx: RunContext) -> Inventory:
    """The inventory the crawl runs on: declared plus learned, with the AWS accounts exactly as the AWS sources use them."""
    return replace(run_inventory(ctx), aws_accounts=run_accounts(ctx))


def link_data(link: Link, inv: Inventory) -> dict[str, Any]:
    """The stored link as a JSON-safe dict, without what changes on every run (interface names in the platform's form)."""
    d = link_to_dict(link)
    for side in ("a", "b"):
        end = getattr(link, side)
        dev = inv.devices.get(end.device or "")
        d[side] = end_to_dict(end, dev.platform if dev else None)
    for k in ("provenance", "first_seen", "last_confirmed", "absent_since"):
        d.pop(k, None)
    d["sources"] = sorted({p.source for p in link.provenance})
    d["subjects"] = sorted({p.subject for p in link.provenance})
    return d


def link_facts(result: CrawlResult, run_id: str, inv: Inventory) -> dict[str, list[Observed]]:
    """Per crawl subject, the facts of the links it took part in this run (provenance carrying this run's id)."""
    by_subject: dict[str, list[Observed]] = {}
    for lk in result.state.links:
        if lk.origin == "declared" or lk.absent_since is not None or not lk.id:
            continue
        data = link_data(lk, inv)
        fact = Observed(Fact("link", lk.id, data), digest(data))
        for subject in sorted({p.subject for p in lk.provenance if p.run_id == run_id}):
            by_subject.setdefault(subject, []).append(fact)
    return by_subject


def candidate_facts(result: CrawlResult) -> dict[str, list[Observed]]:
    """Per crawl subject that answered this run, the candidates it saw (a neighbour address that is no inventory object)."""
    by_subject: dict[str, list[Observed]] = {}
    for c in result.state.candidates:
        if c.seen_by not in result.run.subjects_ok:
            continue
        data = {"what": clean_text(c.address, 128), "seen_by": c.seen_by, "note": clean_text(c.note, 300),
                "source": "links"}
        by_subject.setdefault(c.seen_by, []).append(
            Observed(Fact("candidate", f"peer:{c.seen_by}|{c.address}", data), digest(data)))
    return by_subject


class LinksSource:
    name = "links"

    def plan(self, ctx: RunContext) -> list[str]:
        return [f"{p.subject}: {p.request} [{p.guard_id}]" for p in crawl_plan(_inventory(ctx), directconnect=True)]

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        inv = _inventory(ctx)
        env = aws_env(ctx) if inv.aws_accounts else None
        crawler = Crawler(inv, deadline=ctx.deadline, aws_env=env, audit_mode=None, directconnect=True,
                          sleep=lambda s: SLEEP(s))
        result = crawler.run()
        facts = link_facts(result, crawler.run_id, inv)
        cands = candidate_facts(result)
        out = [SubjectResult(PREFIX + subject, True, tuple(facts.get(subject, ())) + tuple(cands.get(subject, ())),
                             COVERS)
               for subject in sorted(result.run.subjects_ok)]
        out += [SubjectResult(PREFIX + subject, False, covers=COVERS, error=clean_text(why, 300))
                for subject, why in sorted(result.run.subjects_failed.items())]
        return out


SOURCE = LinksSource()
