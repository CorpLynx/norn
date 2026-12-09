"""The inventory as a run knows it so far: the declared inventory, plus the previous estate, plus every fact the
sources before this one reported (docs/autodiscovery-spec.md 16.4). Sources that need Device objects for learned
devices (the route tables of `networks`, the tunnel crawl of `links`) use this, so a learned router gets its name,
the platform's default credentials and, in pin-on-first-use mode, the pinned host keys exactly as a trace would.

The interim estate is built with a subject that covers no kind, so nothing in it goes missing or gone, and an entity a
failed subject did not confirm this run is still there (as it would be for a trace). Never saved.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from norn.discovery.effective import effective_inventory
from norn.discovery.estate import Observed, SubjectResult, resolve

if TYPE_CHECKING:
    from norn.discovery.sources import RunContext
    from norn.inventory import Inventory


def run_inventory(ctx: RunContext) -> Inventory:
    """Cached per run until another fact arrives (ctx.found grows only between sources)."""
    facts = [f for kind in sorted(ctx.found) for f in ctx.found[kind]]
    stamp = (len(facts), tuple(sorted((f.kind, f.key) for f in facts)))
    cached = ctx.shared.get("run_inventory")
    if cached is not None and cached[0] == stamp:
        return cached[1]
    interim = resolve(ctx.previous, [SubjectResult("run:found", True, tuple(Observed(f, "") for f in facts), ())],
                      ctx.policy, ctx.now, ctx.run_id)
    inv = effective_inventory(ctx.inv, interim, now=ctx.now)
    ctx.shared["run_inventory"] = (stamp, inv)
    return inv
