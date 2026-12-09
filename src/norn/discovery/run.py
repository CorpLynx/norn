"""One discovery run (docs/autodiscovery-spec.md section 7, steps 1 and 7 to 10; the sources do steps 2 to 6).

Lock, run id, audit mode `discover`, each source in ORDER, resolve, diff, save, summary. A source that raises becomes an
unanswered subject: its entities are kept as they were (a failure is never evidence of absence) and the run goes on.
Exit code: 0 when every subject answered, 4 when one did not; any other failure is an exception (the CLI exits 1).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from norn import audit
from norn.discovery.effective import effective_inventory
from norn.discovery import leads as leads_store
from norn.discovery.estate import Estate, Fact, Observed, SubjectResult, add_review, resolve, thaw, usable
from norn.discovery.estate_store import estate_path, load_estate, run_lock, save_estate
from norn.discovery.model import clean_text
from norn.discovery.sources import RunContext, Source, default_sources, expand_only
from norn.errors import Deadline, InventoryError, NornError
from norn.inventory import Inventory


@dataclass
class RunSummary:
    run_id: str
    dry_run: bool = False
    sources: list[str] = field(default_factory=list)
    subjects: int = 0
    answered: int = 0
    unanswered: dict[str, str] = field(default_factory=dict)  # subject -> why
    added: int = 0
    changed: int = 0
    missing: int = 0
    gone: int = 0
    back: int = 0
    review: list[dict[str, Any]] = field(default_factory=list)
    plan: list[dict[str, str]] = field(default_factory=list)  # dry run: {"Source", "Request"}
    estate: str = ""
    generation: int = 0

    @property
    def exit_code(self) -> int:
        return 4 if self.unanswered else 0

    def to_dict(self) -> dict[str, Any]:
        return {"Run": self.run_id, "Sources": self.sources, "Subjects": self.subjects, "Answered": self.answered,
                "Unanswered": self.unanswered, "Added": self.added, "Changed": self.changed, "Missing": self.missing,
                "Gone": self.gone, "Back": self.back, "Review": len(self.review), "Generation": self.generation,
                "Estate": self.estate}


def _context(inv: Inventory, previous: Estate | None, run_id: str, now: float) -> RunContext:
    policy = inv.discovery
    assert policy is not None
    leads = _open_leads(inv, previous)
    return RunContext(inv=inv, policy=policy, previous=previous, run_id=run_id, now=now,
                      deadline=Deadline(policy.limits.timeout), leads=leads)


def _open_leads(inv: Inventory, previous: Estate | None) -> list[Fact]:
    """Leads traces left in leads.json, plus the usable ones of the previous estate (if the file was lost), without
    repeats and without any address a known device owns."""
    found: dict[str, Fact] = {f.key: f for f in leads_store.open_leads()}
    if previous:
        for ent in usable(previous, "lead"):
            found.setdefault(ent.fact.key, ent.fact)
    return [f for f in found.values() if not inv.device_by_address(f.key)]


def _owned_addresses(inv: Inventory, ctx: RunContext) -> set[str]:
    """Addresses a known device owns after this run: the previous estate's and this run's address and device facts."""
    owned: set[str] = set()
    facts = [e.fact for e in (usable(ctx.previous, "address") + usable(ctx.previous, "device"))] if ctx.previous else []
    facts += ctx.found.get("address", []) + ctx.found.get("device", [])
    for f in facts:
        for value in (f.data.get("ip"), f.data.get("mgmt")):
            if isinstance(value, str):
                owned.add(value)
    for lead in ctx.leads:
        try:
            if inv.device_by_address(lead.key):
                owned.add(lead.key)
        except Exception:  # noqa: BLE001
            pass
    return owned


def _leads_subject(ctx: RunContext, inv: Inventory) -> SubjectResult | None:
    """Drop the leads that became owned, then report the ones still open as `lead` facts (the `leads` subject covers
    the kind, so a lead that left the file turns missing and then gone, like any other fact). None when there is nothing to say: no lead anywhere (the subject count stays as it was)."""
    if not ctx.leads and not (ctx.previous and ctx.previous.of_kind("lead")):
        return None
    try:
        leads_store.resolve_owned(_owned_addresses(inv, ctx))
        observed = tuple(Observed(f, hashlib.sha256(json.dumps(thaw(f.data), sort_keys=True).encode()).hexdigest())
                         for f in leads_store.open_leads())
        return SubjectResult("leads", True, observed, covers=("lead",))
    except Exception as exc:  # noqa: BLE001 - leads are an aid; a failure here must not lose the run
        return SubjectResult("leads", False, error=clean_text(f"{type(exc).__name__}: {exc}", 300))


def run_discovery(inv: Inventory, *, only: Any = None, dry_run: bool = False,
                  sources: Mapping[str, Source] | None = None) -> RunSummary:
    """Run discovery once against the declared inventory `inv` (load it with declared_only=True). `only` selects source
    groups or names (see sources.expand_only); `sources` replaces the real sources by name (tests). With `dry_run` every
    selected source's plan() lines are returned and nothing is sent or written."""
    if inv.discovery is None:
        raise InventoryError(f"{inv.path} has no `discovery:` section; add one (see the seed form in "
                             "docs/autodiscovery-spec.md section 10) before running discovery")
    table = dict(sources) if sources is not None else default_sources()
    names = [n for n in expand_only(only) if n in table]
    run_id = secrets.token_hex(16)
    now = time.time()

    if dry_run:
        ctx = _context(inv, load_estate(), run_id, now)
        summary = RunSummary(run_id, dry_run=True, sources=names)
        for name in names:
            summary.plan += [{"Source": name, "Request": str(line)} for line in table[name].plan(ctx)]
        return summary

    with run_lock(), audit.mode("discover"):
        previous = load_estate()
        ctx = _context(inv, previous, run_id, now)
        audit.log("discover", "-", f"begin run={run_id} sources={','.join(names)} "
                  f"timeout={ctx.deadline.seconds:g} previous_generation={previous.generation if previous else 0}", "ok")
        results: list[SubjectResult] = []
        for name in names:
            try:
                ctx.deadline.check()
                got = list(table[name].run(ctx))
            except Exception as exc:  # noqa: BLE001 - a source that fails is an unanswered subject, never a crash
                got = [SubjectResult(subject=name, answered=False,
                                     error=clean_text(f"{type(exc).__name__}: {exc}", 300))]
            for res in got:
                if res.answered:
                    for obs in res.observed:  # one fact per key; a later report (panos after panorama) replaces it
                        facts = ctx.found.setdefault(obs.fact.kind, [])
                        at = next((i for i, f in enumerate(facts) if f.key == obs.fact.key), None)
                        if at is None:
                            facts.append(obs.fact)
                        else:
                            facts[at] = obs.fact
            results += got
        lead_result = _leads_subject(ctx, inv)
        if lead_result is not None:
            results.append(lead_result)
        estate = _finish(inv, previous, results, now, run_id)
        summary = _summary(run_id, names, results, estate)
        audit.log("discover", "-", f"end run={run_id} subjects={summary.subjects} answered={summary.answered} "
                  f"added={summary.added} changed={summary.changed} missing={summary.missing} gone={summary.gone}",
                  "ok")
    return summary


def _finish(inv: Inventory, previous: Estate | None, results: list[SubjectResult], now: float,
            run_id: str) -> Estate:
    assert inv.discovery is not None
    estate = resolve(previous, results, inv.discovery, now, run_id)
    try:
        add_review(estate, effective_inventory(inv, estate).disagreements)
    except NornError as exc:  # the estate is still worth saving; the person is told why the comparison failed
        add_review(estate, [{"kind": "inventory", "key": "effective",
                             "why": clean_text(f"could not build the effective inventory: {exc}", 300)}])
    save_estate(estate)
    return estate


def _summary(run_id: str, names: list[str], results: list[SubjectResult], estate: Estate) -> RunSummary:
    rec = estate.drift[-1]
    return RunSummary(
        run_id=run_id, sources=names, subjects=len(results), answered=sum(1 for r in results if r.answered),
        unanswered={r.subject: r.error or "no answer" for r in results if not r.answered},
        added=len(rec["added"]), changed=len(rec["changed"]), missing=len(rec["missing"]), gone=len(rec["gone"]),
        back=len(rec["back"]), review=list(rec["review"]), estate=str(estate_path()), generation=estate.generation)
