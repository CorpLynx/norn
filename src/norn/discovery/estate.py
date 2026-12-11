"""The estate: what discovery has learned, with provenance and state (docs/autodiscovery-spec.md sections 5, 8, 16.1, 16.2).

Pure code: `resolve` folds one run's subject results into the previous estate, `diff` compares two generations, `usable`
selects what reaches the effective inventory. Nothing here sends a request or touches a file (estate_store.py does that).

A fact is immutable and JSON-safe (`freeze`). An entity is a fact plus its state. The state rules, in order:

* reported by a subject that answered this run: `active`;
* not reported, and every subject that supported it answered this run without it (for a kind it `covers`):
  missing_runs grows by one, state `missing` until missing_runs reaches the policy value, then `gone`;
* a subject that did not answer changes nothing for its entities;
* not confirmed for links.ttl_fresh: `stale`; not confirmed for unconfirmed_days: `expired`;
* `gone` and `expired` entities are dropped gone_days after they entered that state.
"""

from __future__ import annotations

import json
import math
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from norn.discovery.policy import DiscoveryPolicy

KINDS = ("device", "address", "network", "account", "appliance", "link", "prisma", "vpc", "hostkey", "candidate", "lead")
STATES = ("active", "stale", "missing", "gone", "expired")
KEEP_DRIFT = 50
MAX_DEPTH = 8
DAY = 86400.0


def freeze(value: Any, _depth: int = 0) -> Any:
    """JSON-safe, immutable copy: dict -> MappingProxyType, list/tuple -> tuple. Anything that is not JSON (bytes, sets,
    objects, non-finite floats, non-string keys) is a ValueError."""
    if _depth > MAX_DEPTH:
        raise ValueError("fact data is nested too deeply")
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("fact data holds a non-finite number")
        return value
    if isinstance(value, Mapping):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("fact data keys must be strings")
            out[k] = freeze(v, _depth + 1)
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        return tuple(freeze(v, _depth + 1) for v in value)
    raise ValueError(f"fact data holds a value that is not JSON: {type(value).__name__}")


def thaw(value: Any) -> Any:
    """The mutable JSON form of a frozen value."""
    if isinstance(value, Mapping):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw(v) for v in value]
    return value


@dataclass(frozen=True)
class Fact:
    kind: str
    key: str
    data: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or not isinstance(self.key, str) or not self.key:
            raise ValueError("a fact needs a kind and a key")
        object.__setattr__(self, "data", freeze(dict(self.data)))

    @property
    def id(self) -> tuple[str, str]:
        return (self.kind, self.key)


@dataclass(frozen=True)
class Observed:
    fact: Fact
    digest: str  # sha256 hex of the parsed fragment the fact came from (D18: no raw output is kept)


@dataclass(frozen=True)
class SubjectResult:
    subject: str
    answered: bool
    observed: tuple[Observed, ...] = ()
    covers: tuple[str, ...] = ()
    error: str | None = None


@dataclass
class Entity:
    fact: Fact
    state: str
    support: dict[str, float]
    first_seen: float
    last_confirmed: float
    missing_runs: int
    changed_gen: int
    state_at: float = 0.0  # when `state` last changed (gone and expired entities are dropped gone_days after this)


@dataclass
class Estate:
    generation: int
    run_id: str
    at: float
    entities: dict[tuple[str, str], Entity]
    drift: list[dict]

    def of_kind(self, kind: str) -> list[Entity]:
        return [e for k, e in sorted(self.entities.items()) if k[0] == kind]


def state_now(ent: Entity, policy: DiscoveryPolicy | None, now: float | None = None) -> str:
    """The entity's state as of `now`, not as of the run that saved it. The estate is read for hours after a run, so
    an active fact that has not been confirmed for `policy.fresh_for(kind)` reads as stale, and one not confirmed for
    `unconfirmed_days` as expired (unusable), even before the next run says so."""
    if policy is None or ent.state not in ("active", "stale"):
        return ent.state
    age = (time.time() if now is None else now) - ent.last_confirmed
    if age >= policy.unconfirmed_days * DAY:
        return "expired"
    if age >= policy.fresh_for(ent.fact.kind):
        return "stale"
    return ent.state


def usable(estate: Estate, kind: str, policy: DiscoveryPolicy | None = None, now: float | None = None) -> list[Entity]:
    """Active and stale entities of a kind, in key order: what reaches the effective inventory. With a policy, each
    entity's state is taken as of `now` (state_now)."""
    return [e for e in estate.of_kind(kind) if state_now(e, policy, now) in ("active", "stale")]


# ---- resolve ---------------------------------------------------------------------------------------------------
def resolve(previous: Estate | None, results: list[SubjectResult], policy: DiscoveryPolicy, now: float,
            run_id: str) -> Estate:
    """The new generation: the previous estate plus this run's results. Pure; `previous` is not modified."""
    generation = (previous.generation if previous else 0) + 1
    entities: dict[tuple[str, str], Entity] = {}
    if previous:
        for k, e in previous.entities.items():
            entities[k] = Entity(e.fact, e.state, dict(e.support), e.first_seen, e.last_confirmed, e.missing_runs,
                                 e.changed_gen, e.state_at)
    answered = {r.subject: r for r in results if r.answered}

    reported: dict[tuple[str, str], tuple[Fact, set[str]]] = {}
    for r in results:
        if not r.answered:
            continue
        for obs in r.observed:
            fact, subjects = reported.setdefault(obs.fact.id, (obs.fact, set()))
            subjects.add(r.subject)
            reported[obs.fact.id] = (obs.fact, subjects)  # the later report of a fact wins

    for k, (fact, subjects) in reported.items():
        ent = entities.get(k)
        if ent is None:
            entities[k] = Entity(fact, "active", {s: now for s in subjects}, now, now, 0, generation, now)
            continue
        if ent.fact != fact or ent.state not in ("active", "stale"):
            ent.changed_gen = generation
        ent.fact = fact
        for s in subjects:
            ent.support[s] = now
        ent.last_confirmed, ent.missing_runs = now, 0
        if ent.state != "active":
            ent.state, ent.state_at = "active", now

    for k, ent in entities.items():
        if k in reported:
            continue
        supporters = list(ent.support)
        if supporters and all(s in answered and k[0] in answered[s].covers for s in supporters):
            ent.missing_runs += 1
            new = "gone" if ent.missing_runs >= policy.missing_runs else "missing"
            if ent.state != new:
                ent.state, ent.state_at = new, now

    for k, ent in list(entities.items()):
        if ent.state != "gone" and k not in reported:
            age = now - ent.last_confirmed
            if age >= policy.unconfirmed_days * DAY:
                if ent.state != "expired":
                    ent.state, ent.state_at = "expired", now
            elif ent.state in ("active", "stale"):
                new = "stale" if age >= policy.fresh_for(k[0]) else "active"
                if ent.state != new:
                    ent.state, ent.state_at = new, now
        if ent.state in ("gone", "expired") and now - ent.state_at >= policy.gone_days * DAY:
            del entities[k]

    current = Estate(generation, run_id, now, entities, list(previous.drift) if previous else [])
    current.drift = (current.drift + [diff(previous, current)])[-KEEP_DRIFT:]
    return current


# ---- diff ------------------------------------------------------------------------------------------------------
def _item(kind: str, key: str, **extra: Any) -> dict[str, Any]:
    return {"kind": kind, "key": key, **extra}


def _changed_fields(a: Fact, b: Fact) -> list[str]:
    return sorted(f for f in set(a.data) | set(b.data) if a.data.get(f) != b.data.get(f))


def diff(previous: Estate | None, current: Estate) -> dict:
    """The drift record of one run: run_id, at, added, changed, missing, gone, back, review. Pure.

    added: entities not in the previous generation. changed: fact data differs. missing and gone: entities that entered
    that state this run (gone also lists expired ones, with their state). back: entities that were missing, gone or
    expired and are active or stale again. review: what needs a person (host keys that are new or changed, an account
    that lost access, an appliance mapping that became ambiguous); `add_review` appends more."""
    old = previous.entities if previous else {}
    added, changed, missing, gone, back, review = [], [], [], [], [], []
    for k, ent in sorted(current.entities.items()):
        kind, key = k
        before = old.get(k)
        if before is None:
            added.append(_item(kind, key))
            if kind == "hostkey":
                review.append(_item(kind, key, why=f"new host key pinned for {ent.fact.data.get('address', key)}"))
            elif kind == "candidate" and key.startswith("appliance:"):
                review.append(_item(kind, key, why="appliance mapping is ambiguous (more than one AWS instance matches); left on-prem"))
            continue
        if before.fact != ent.fact:
            fields = _changed_fields(before.fact, ent.fact)
            changed.append(_item(kind, key, fields=fields))
            if kind == "hostkey":
                review.append(_item(kind, key, why=f"host key changed for {ent.fact.data.get('address', key)}"))
            elif kind == "account" and ent.fact.data.get("access") == "no_access" and before.fact.data.get("access") != "no_access":
                review.append(_item(kind, key, why="account lost access (role can no longer be assumed)"))
        if before.state != ent.state:
            if ent.state == "missing":
                missing.append(_item(kind, key))
            elif ent.state in ("gone", "expired"):
                gone.append(_item(kind, key, state=ent.state))
            elif before.state in ("missing", "gone", "expired"):
                back.append(_item(kind, key))
    return {"run_id": current.run_id, "at": current.at, "added": added, "changed": changed, "missing": missing,
            "gone": gone, "back": back, "review": review}


def add_review(estate: Estate, items: list[dict[str, Any]]) -> None:
    """Add items that need a person (for example declared-vs-learned disagreements from effective.py) to the latest
    drift record. Each item is {"kind", "key", "why"}."""
    if not estate.drift or not items:
        return
    seen = {(i.get("kind"), i.get("key"), i.get("why")) for i in estate.drift[-1]["review"]}
    for it in items:
        if (it.get("kind"), it.get("key"), it.get("why")) not in seen:
            estate.drift[-1]["review"].append(dict(it))


# ---- JSON ------------------------------------------------------------------------------------------------------
SCHEMA = 1
MAX_ENTITIES = 200_000


class EstateError(ValueError):
    pass


def estate_to_dict(estate: Estate) -> dict[str, Any]:
    ents = []
    for (kind, key), e in sorted(estate.entities.items()):
        ents.append({"kind": kind, "key": key, "data": thaw(e.fact.data), "state": e.state, "support": dict(e.support),
                     "first_seen": e.first_seen, "last_confirmed": e.last_confirmed, "missing_runs": e.missing_runs,
                     "changed_gen": e.changed_gen, "state_at": e.state_at})
    return {"schema": SCHEMA, "generation": estate.generation, "run_id": estate.run_id, "at": estate.at,
            "entities": ents, "drift": estate.drift[-KEEP_DRIFT:]}


def _num(raw: Any, name: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
        raise EstateError(f"{name} must be a number")
    return float(raw)


def _int(raw: Any, name: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise EstateError(f"{name} must be a non-negative integer")
    return raw


def _text(raw: Any, name: str, cap: int = 1024) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > cap or any(ord(c) < 32 for c in raw):
        raise EstateError(f"{name} must be a short plain string")
    return raw


def estate_from_dict(raw: Any) -> Estate:
    """Validate a decoded estate document. Raises EstateError (a ValueError) on any problem; nothing is partly used."""
    if not isinstance(raw, dict):
        raise EstateError("the estate must be a JSON object")
    unknown = set(raw) - {"schema", "generation", "run_id", "at", "entities", "drift"}
    if unknown:
        raise EstateError(f"unknown key(s) {', '.join(sorted(map(str, unknown))[:5])}")
    if raw.get("schema") != SCHEMA or isinstance(raw.get("schema"), bool):
        raise EstateError(f"schema must be {SCHEMA}")
    ents, drift = raw.get("entities"), raw.get("drift", [])
    if not isinstance(ents, list) or not isinstance(drift, list) or len(ents) > MAX_ENTITIES or len(drift) > KEEP_DRIFT:
        raise EstateError("entities and drift must be lists of a sane size")
    entities: dict[tuple[str, str], Entity] = {}
    for item in ents:
        if not isinstance(item, dict) or set(item) - {"kind", "key", "data", "state", "support", "first_seen",
                                                      "last_confirmed", "missing_runs", "changed_gen", "state_at"}:
            raise EstateError("bad entity")
        kind, key = _text(item.get("kind"), "kind", 32), _text(item.get("key"), "key", 512)
        if kind not in KINDS:
            raise EstateError(f"unknown kind {kind!r}")
        if item.get("state") not in STATES:
            raise EstateError(f"unknown state {item.get('state')!r}")
        data, support = item.get("data"), item.get("support")
        if not isinstance(data, dict) or not isinstance(support, dict) or len(support) > 1000:
            raise EstateError("entity data and support must be objects")
        try:
            fact = Fact(kind, key, data)
        except ValueError as exc:
            raise EstateError(str(exc)) from None
        if (kind, key) in entities:
            raise EstateError(f"duplicate entity {kind}:{key}")
        entities[(kind, key)] = Entity(
            fact, item["state"], {_text(s, "support subject", 256): _num(t, "support time") for s, t in support.items()},
            _num(item.get("first_seen"), "first_seen"), _num(item.get("last_confirmed"), "last_confirmed"),
            _int(item.get("missing_runs"), "missing_runs"), _int(item.get("changed_gen"), "changed_gen"),
            _num(item.get("state_at", 0.0), "state_at"))
    records = []
    for rec in drift:
        if not isinstance(rec, dict) or set(rec) != {"run_id", "at", "added", "changed", "missing", "gone", "back", "review"}:
            raise EstateError("bad drift record")
        if not all(isinstance(rec[k], list) for k in ("added", "changed", "missing", "gone", "back", "review")):
            raise EstateError("drift record lists must be lists")
        _text(rec["run_id"], "drift run_id", 128)
        _num(rec["at"], "drift at")
        json.dumps(rec)  # JSON-safe by construction (it came from json.loads); this also bounds recursion errors
        records.append(rec)
    return Estate(_int(raw.get("generation"), "generation"), _text(raw.get("run_id"), "run_id", 128),
                  _num(raw.get("at"), "at"), entities, records)
