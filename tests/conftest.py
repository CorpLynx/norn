import os
import tempfile

import pytest

# Module/session-scoped fixtures run before the per-test fixture below, so set a safe default at import.
os.environ["NORN_AUDIT_LOG"] = os.path.join(tempfile.mkdtemp(prefix="norn-audit-"), "audit.log")


@pytest.fixture(autouse=True)
def _audit_log_in_tmp(tmp_path, monkeypatch):
    """Nothing in the suite may write to the real ~/.local/state/norn/audit.log."""
    monkeypatch.setenv("NORN_AUDIT_LOG", str(tmp_path / "audit" / "audit.log"))
    # leads.json and the estate live in the cache directory: a trace on a discovery inventory must not touch the real one
    if "NORN_CACHE_DIR" not in os.environ and "NORN_ESTATE" not in os.environ:
        monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache-default"))


# --- norn routes -------------------------------------------------------------------------------------------------
ROUTE_FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "routes")


@pytest.fixture
def route_fixtures():
    """Small hand-written captures: one AWS region, two PAN-OS firewalls, one IOS-XE router."""
    from pathlib import Path

    return Path(ROUTE_FIXTURES) / "basic"


@pytest.fixture(scope="session")
def demo_captures(tmp_path_factory):
    """Route captures of the demo lab, collected through Norn's real clients and guards (once per run)."""
    from norn.routes.collect import collect

    out = tmp_path_factory.mktemp("routes-demo")
    results = collect(None, out, demo=True, log=lambda _m: None)
    assert results and not [r for r in results if r.error], results
    return out
