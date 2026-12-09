"""`norn routes` keeps its distance from `norn trace run` (docs/routes-spec.md section 5, D25), and its page keeps
Norn's rules: no storage, no status colours, nothing loaded from the network, Python 3.10."""

import ast
import json
import re
from pathlib import Path

import pytest

from norn.routes import lookup
from norn.routes.build import build_snapshot
from norn.routes.render import render

ROUTES = Path(__file__).parents[1] / "src" / "norn" / "routes"
MULTI = Path(__file__).parent / "fixtures" / "routes" / "multi-account" / "captures"
VERDICT_WORDS = {"pass", "block", "blocked", "warn", "unknown", "reachable", "exited", "incomplete", "delivered",
                 "allowed", "denied"}


@pytest.fixture(scope="module")
def multi():
    return build_snapshot([MULTI])


def test_walk_outcomes_are_not_verdicts(multi):
    assert not {o.lower() for o in lookup.OUTCOMES} & VERDICT_WORDS
    seen = set()
    for t in multi.tables:
        for ip in ("10.30.10.80", "10.10.20.50", "8.8.8.8", "10.77.1.1", "172.31.4.4", "203.0.113.9", "10.99.0.9"):
            seen |= {p.result for p in lookup.trace(multi, ip, t.id)}
    assert seen and seen <= set(lookup.OUTCOMES)
    js = (ROUTES / "static" / "routing.js").read_text()
    assert set(re.findall(r'result: (?:[^"]*\? )?"([a-z-]+)"', js)) <= set(lookup.OUTCOMES)


def test_page_never_uses_storage_or_the_network(route_fixtures):
    page = render(build_snapshot([route_fixtures]))
    own = "".join((ROUTES / "static" / n).read_text() for n in ("app.js", "graph.js", "routing.js", "theme.js"))
    for api in ("localStorage", "sessionStorage", "indexedDB", "document.cookie", "fetch(", "XMLHttpRequest",
                "WebSocket"):
        assert api not in own, api
    assert not re.search(r"<(script|link|img|iframe)[^>]+(src|href)=", page)
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert "default-src 'none'" in csp and "connect-src" not in csp and "unsafe-inline" not in csp.split("script-src")[1]


def test_page_uses_no_status_colours():
    """Green, red, amber, violet and teal are verdicts in Norn's UI (design guide); a walk is not a verdict."""
    # The warn text colour (#8a5a00 / #fbbf24) is used once, on purpose: for a state a device reports as bad
    # (a VPN tunnel DOWN), which is a warning in Norn's own terms. Fills and every other status hue stay out.
    status = {"#157a43", "#c62828", "#f5b700", "#d9971c", "#6d3fc0", "#0b7285", "#4ade80", "#ff8f87", "#c4a8ff",
              "#1e8e4e", "#cf3030", "#e0a526", "#b392f0", "#8a3fb0", "#0b8a8a", "#4fd1c5"}
    text = "".join((ROUTES / "static" / n).read_text().lower() for n in ("app.css", "theme.js", "graph.js", "app.js"))
    assert not {c for c in status if c in text}


def test_walk_says_what_it_is_not_and_how_to_ask(multi):
    from norn.routes.report import walk

    jenkins = next(h for h in multi.hosts if h.name == "dev-jenkins")
    data = walk(multi, "10.10.20.50", jenkins.table, jenkins.ips)
    assert data["Ask"] == "norn trace run -s 10.30.10.15 -d 10.10.20.50 -p PORT"
    assert "does not evaluate ACLs, firewall policy, NAT, security groups or NACLs" in data["Note"]
    v6 = walk(multi, "2001:4860:4860::8888", jenkins.table, jenkins.ips)
    assert v6["Ask"].startswith("norn trace run -s 2600:1f18:3c00:3010::15 ") and "IPv6" in v6["Note"]


def test_captures_are_never_read_by_the_engine():
    """Routes snapshots never feed a trace: nothing outside norn.routes (and the CLI) imports it."""
    src = Path(__file__).parents[1] / "src" / "norn"
    for path in src.rglob("*.py"):
        if "routes" in path.parts or path.name == "cli.py":
            continue
        assert "norn.routes" not in path.read_text() and "from .routes" not in path.read_text(), path


def test_collection_times(tmp_path):
    """A page is as old as its oldest table; a capture with no time gets none."""
    from norn.routes.parsers import load

    old, new = "2026-12-01T08:00:00+00:00", "2026-12-08T14:00:00+00:00"
    for name, when in (("a-us-east-1.aws.json", old), ("b-us-east-1.aws.json", new)):
        doc = json.loads((MULTI / "dev-us-east-1.aws.json").read_text()) if name.startswith("a") else \
            json.loads((MULTI / "prod-us-east-1.aws.json").read_text())
        doc["collected"] = when
        (tmp_path / name).write_text(json.dumps(doc))
    (tmp_path / "r1.iosxe.txt").write_text("!! device: r1\n!! command: show ip route\n"
                                           "C        10.9.9.0/24 is directly connected, GigabitEthernet1\n")
    snap = load([tmp_path])
    assert snap.generated == old
    times = {s["file"]: s.get("collected") for s in snap.sources}
    assert times == {"a-us-east-1.aws.json": old, "b-us-east-1.aws.json": new, "r1.iosxe.txt": None}
    assert not next(d for d in snap.devices if d.name == "r1").meta.get("collected")


def test_iosxe_capture_time_is_read_not_parsed_as_output():
    from norn.routes.parsers import iosxe

    text = ("!! device: r1\n!! collected: 2026-12-08T14:00:00+00:00\n!! command: show ip route\n"
            "C        10.9.9.0/24 is directly connected, GigabitEthernet1\n")
    snap = iosxe.parse(text)
    assert [r.prefix for t in snap.tables for r in t.routes] == ["10.9.9.0/24"]


def test_python_310_syntax_and_apis():
    """Norn supports Python 3.10: no 3.11+ syntax, and no datetime.UTC."""
    for path in ROUTES.rglob("*.py"):
        text = path.read_text()
        ast.parse(text, filename=str(path), feature_version=(3, 10))
        assert "import UTC" not in text and "datetime.UTC" not in text, path
