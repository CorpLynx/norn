"""Two implementations of routing must not drift apart: Norn's engine (drivers/*, live per flow) and the route walk
(norn/routes/lookup.py, over captures). For every demo preset whose forward trace is REACHABLE or EXITED, a walk from
where the trace starts must pass the same routers, firewalls and AWS route tables, in the same order, and end the
same way (docs/routes-spec.md, M4)."""

import json

import pytest
from click.testing import CliRunner

from norn import cli
from norn.demo import PRESETS
from norn.routes.build import build_snapshot
from norn.routes.lookup import hosts_at, trace

PLACES = ("router", "firewall", "route-table", "tgw-route-table")
CASES = [p for p in PRESETS if p["expect"] in ("REACHABLE", "EXITED") and ":" not in p["flow"]["dst"]]


@pytest.fixture(scope="module")
def snap(demo_captures):
    return build_snapshot([demo_captures])


def _engine(flow):
    args = ["--demo", "-o", "json", "trace", "run", "-s", flow["src"], "-d", flow["dst"], "-p", str(flow["port"]),
            "--protocol", flow["protocol"]]
    for k in ("application", "user", "start_at"):
        if flow.get(k):
            args += [f"--{k.replace('_', '-')}", flow[k]]
    res = CliRunner().invoke(cli.cli, args)
    assert res.exit_code == 0, res.output
    return json.loads(res.output)


def _start(snap, flow, hops):
    """Where the walk starts: the source host's subnet table, else the first router or firewall the trace asked."""
    owned = [h for h in hosts_at(snap, flow["src"]) if h.table]
    if owned:
        return owned[0].table
    first = next(h["node"] for h in hops if h["component"] in ("router", "firewall"))
    devices = {d.id: d.name for d in snap.devices}
    tables = [t for t in snap.tables if devices[t.device] == first]
    return next((t.id for t in tables if t.name == "default"), tables[0].id)


def _walk_places(snap, path):
    devices = {d.id: d for d in snap.devices}
    tables = {t.id: t for t in snap.tables}
    out = []
    for s in path.steps:
        t = tables.get(s.node)
        if t is None:
            continue
        out.append(s.node.split(":")[-1] if devices[t.device].platform == "aws" else devices[t.device].name)
    return out


def test_there_are_cases():
    assert len(CASES) >= 8


@pytest.mark.parametrize("preset", CASES, ids=[p["id"] for p in CASES])
def test_walk_follows_the_engine(snap, preset):
    flow = preset["flow"]
    result = _engine(flow)
    assert result["Outcome"] == preset["expect"]
    hops = result["Hops"]
    want = [h["node"] for h in hops if h["component"] in PLACES]
    walks = trace(snap, flow["dst"], _start(snap, flow, hops))
    got = [(_walk_places(snap, p), p.result) for p in walks]
    expected_end = "local" if preset["expect"] == "REACHABLE" else "leaves"
    assert (want, expected_end) in got, f"engine: {want}\nwalks: {got}"
