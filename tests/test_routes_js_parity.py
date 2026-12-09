"""The page's routing.js must answer like lookup.py: same best routes, same traces."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from norn.routes.build import build_snapshot
from norn.routes.lookup import lookup_all, trace

ROUTING_JS = Path(__file__).parents[1] / "src" / "norn" / "routes" / "static" / "routing.js"
NODE = shutil.which("node")

RUNNER = r"""
const R = require(process.env.ROUTING_JS);
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
const m = R.prepare(input.snap);
const out = input.cases.map(([ip, start]) => {
  const p = R.parseIP(ip);
  if (!start) return R.lookupAll(m, p).map((x) => [x.table, x.routes.map((r) => r.prefix)]);
  return R.trace(m, ip, start).map((t) => [t.result, t.steps.map((s) => s.node), t.detail]);
});
process.stdout.write(JSON.stringify(out));
"""


IPS = {
    "route_fixtures": [
        "10.20.1.50",
        "10.1.10.25",
        "8.8.8.8",
        "10.1.2.20",
        "192.168.1.1",
        "10.40.1.1",
        "172.20.3.3",
        "10.30.0.1",
        "2001:db8:20::5",
        "169.254.10.1",
    ],
    "demo": ["10.20.1.50", "10.1.10.25", "8.8.8.8", "10.1.2.20", "192.168.1.1", "10.40.1.1", "172.20.3.3", "10.30.0.1"],
    "multi": [
        "10.30.10.80",
        "10.10.20.50",
        "10.20.10.31",
        "10.77.1.1",
        "172.31.4.4",
        "8.8.8.8",
        "172.16.10.5",
        "10.200.1.1",
        "52.216.10.10",
        "2001:4860:4860::8888",
        "10.99.0.9",
        "10.3.1.10",
    ],
}


def _cases(snap, source):
    ips = IPS[source]
    cases = [[ip, None] for ip in ips]
    for t in snap.tables:
        cases += [[ip, t.id] for ip in ips[:8]]
    return cases


def _python(snap, cases):
    out = []
    for ip, start in cases:
        if start is None:
            out.append([[h["table"], [r.prefix for r in h["routes"]]] for h in lookup_all(snap, ip)])
        else:
            out.append([[p.result, [s.node for s in p.steps], p.detail] for p in trace(snap, ip, start)])
    return out


@pytest.mark.skipif(NODE is None, reason="node is not installed")
@pytest.mark.parametrize("source", ["route_fixtures", "demo", "multi"])
def test_same_answers(source, route_fixtures, request):
    if source == "multi":
        path = Path(__file__).parent / "fixtures" / "routes" / "multi-account" / "captures"
    else:
        path = route_fixtures if source == "route_fixtures" else request.getfixturevalue("demo_captures")
    snap = build_snapshot([path])
    cases = _cases(snap, source)
    payload = json.dumps({"snap": snap.to_dict(), "cases": cases})
    env = {**os.environ, "ROUTING_JS": str(ROUTING_JS)}
    js = subprocess.run([NODE, "-e", RUNNER], input=payload, capture_output=True, text=True, env=env, timeout=60)
    assert js.returncode == 0, js.stderr
    got = json.loads(js.stdout)
    want = _python(snap, cases)
    for case, a, b in zip(cases, got, want, strict=True):
        # lookup_all ties are ordered by table id in both; compare as given
        assert a == b, case


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_address_formatting_matches_python():
    import ipaddress

    texts = ["10.0.0.1", "2001:DB8::1", "::", "::1", "2001:db8:0:0:1:0:0:1", "fe80::1%Gi1", "1:0:0:2:0:0:0:3"]
    script = (
        f"const R=require({json.dumps(str(ROUTING_JS))});"
        f"console.log(JSON.stringify({json.dumps(texts)}.map(t=>R.formatIP(R.parseIP(t)))))"
    )
    got = json.loads(subprocess.run([NODE, "-e", script], capture_output=True, text=True, check=True).stdout)
    assert got == [str(ipaddress.ip_address(t.split("%")[0])) for t in texts]
