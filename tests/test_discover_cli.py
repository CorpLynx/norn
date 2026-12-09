"""run_discovery and the `norn discover` commands (docs/autodiscovery-spec.md sections 7, 11), with fake sources."""

import json
import os
import stat
import textwrap
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from norn import cli
from norn.discovery import run as run_mod
from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.estate_store import load_estate, run_lock
from norn.discovery.run import run_discovery
from norn.discovery.sources import ORDER, RunContext, default_sources, expand_only
from norn.errors import DeviceError, InventoryError
from norn.inventory import load_inventory

SEED = """
defaults:
  cisco_iosxe: {username_env: NORN_CISCO_USERNAME, password_env: NORN_CISCO_PASSWORD}
  panos: {api_key_env: NORN_PANOS_API_KEY}
panorama: {host: panorama.example.com, api_key_env: NORN_PANORAMA_API_KEY}
discovery:
  scope: {login_prefixes: [10.255.0.0/16]}
"""


@pytest.fixture(autouse=True)
def _paths(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "estate.json"))
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("NORN_AUDIT_LOG", str(tmp_path / "audit.log"))


@pytest.fixture
def inv_path(tmp_path):
    p = tmp_path / "inventory.yaml"
    p.write_text(SEED)
    return p


def fw(serial="0001", host="fw-a", **data):
    return Fact("device", f"panos:{serial}", {"platform": "panos", "hostname": host, "serial": serial,
                                              "mgmt": "10.255.1.1", "via": "panorama", **data})


class Fake:
    """A source with canned results; run_discovery looks sources up by name, so this stands in for a real one."""

    def __init__(self, name, results=None, plan=("GET something",), raises=None):
        self.name, self.results, self._plan, self.raises, self.calls = name, results or [], list(plan), raises, 0

    def plan(self, ctx):
        return list(self._plan)

    def run(self, ctx):
        self.calls += 1
        if self.raises:
            raise self.raises
        return list(self.results)


def answered(subject, *facts, covers=("device",)):
    return SubjectResult(subject, True, tuple(Observed(f, "digest") for f in facts), covers)


def stubs(**fakes):
    table = default_sources()
    table.update(fakes)
    return table


def audit_lines(tmp_path):
    p = tmp_path / "audit.log"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


# ---- sources ---------------------------------------------------------------------------------------------------------
def test_stub_sources_exist_in_order_and_do_nothing(inv_path):
    assert ORDER == ("panorama", "aws_accounts", "prisma", "panos", "cisco", "networks", "aws_appliances", "links")
    table = default_sources()
    assert list(table) == list(ORDER) and all(table[n].name == n for n in ORDER)
    inv = load_inventory(inv_path, declared_only=True)
    ctx = RunContext(inv, inv.discovery, None, "r", 0.0, None)  # type: ignore[arg-type]
    assert all(s.plan(ctx) == [] and s.run(ctx) == [] for s in table.values())


def test_only_groups():
    assert expand_only(None) == list(ORDER)
    assert expand_only(["aws"]) == ["aws_accounts", "aws_appliances"]
    assert expand_only(["panos"]) == ["panorama", "panos"]
    assert expand_only(["links", "cisco"]) == ["cisco", "links"]
    assert expand_only(["networks"]) == ["networks"] and expand_only(["prisma"]) == ["prisma"]
    with pytest.raises(ValueError):
        expand_only(["nonsense"])


# ---- run_discovery ---------------------------------------------------------------------------------------------------
def test_run_saves_estate_and_exits_zero(inv_path, tmp_path):
    inv = load_inventory(inv_path, declared_only=True)
    s = run_discovery(inv, sources=stubs(panorama=Fake("panorama", [answered("panorama", fw())])))
    assert (s.exit_code, s.subjects, s.answered, s.added, s.unanswered) == (0, 1, 1, 1, {})
    assert len(s.run_id) == 32 and s.generation == 1
    est = load_estate()
    assert est is not None and est.run_id == s.run_id and ("device", "panos:0001") in est.entities
    assert stat.S_IMODE(os.stat(tmp_path / "estate.json").st_mode) == 0o600
    assert list(load_inventory(inv_path).devices) == ["fw-a"]  # traces now see it


def test_unanswered_subject_keeps_what_was_known_and_exits_four(inv_path):
    inv = load_inventory(inv_path, declared_only=True)
    run_discovery(inv, sources=stubs(panorama=Fake("panorama", [answered("panorama", fw())])))
    down = Fake("panorama", [SubjectResult("panorama", False, error="HTTP 503")])
    s = run_discovery(inv, sources=stubs(panorama=down))
    assert (s.exit_code, s.answered, s.subjects, s.unanswered) == (4, 0, 1, {"panorama": "HTTP 503"})
    ent = load_estate().entities[("device", "panos:0001")]
    assert ent.state == "active" and ent.missing_runs == 0 and s.missing == 0


def test_raising_source_becomes_an_unanswered_subject(inv_path):
    inv = load_inventory(inv_path, declared_only=True)
    run_discovery(inv, sources=stubs(panorama=Fake("panorama", [answered("panorama", fw())])))
    boom = Fake("panorama", raises=RuntimeError("bad parse\x1b[31m"))
    after = Fake("aws_accounts", [answered("aws-org", covers=("account",))])
    s = run_discovery(inv, sources=stubs(panorama=boom, aws_accounts=after))
    assert s.exit_code == 4 and after.calls == 1  # the run went on
    assert "RuntimeError: bad parse" in s.unanswered["panorama"] and "\x1b" not in s.unanswered["panorama"]
    assert load_estate().entities[("device", "panos:0001")].state == "active"
    assert load_estate().generation == 2


def test_a_source_that_answers_without_a_fact_marks_it_missing_then_gone(inv_path):
    inv = load_inventory(inv_path, declared_only=True)
    run_discovery(inv, sources=stubs(panorama=Fake("panorama", [answered("panorama", fw())])))
    empty = Fake("panorama", [answered("panorama")])
    s1 = run_discovery(inv, sources=stubs(panorama=empty))
    assert s1.missing == 1 and list(load_inventory(inv_path).devices) == []
    s2 = run_discovery(inv, sources=stubs(panorama=empty))
    assert s2.gone == 1


def test_only_filters_sources(inv_path):
    inv = load_inventory(inv_path, declared_only=True)
    pano, acct = Fake("panorama"), Fake("aws_accounts")
    run_discovery(inv, only=["aws"], sources=stubs(panorama=pano, aws_accounts=acct))
    assert (pano.calls, acct.calls) == (0, 1)


def test_deadline_is_enforced(inv_path, monkeypatch):
    inv = load_inventory(inv_path, declared_only=True)
    monkeypatch.setattr(run_mod, "Deadline", lambda seconds: type("D", (), {"seconds": seconds, "check": lambda self: (_ for _ in ()).throw(
        __import__("norn.errors", fromlist=["DeadlineExceeded"]).DeadlineExceeded("late"))})())
    src = Fake("panorama")
    s = run_discovery(inv, only=["panos"], sources=stubs(panorama=src))
    assert src.calls == 0 and s.exit_code == 4 and "DeadlineExceeded" in s.unanswered["panorama"]


def test_audit_begin_and_end_lines(inv_path, tmp_path):
    inv = load_inventory(inv_path, declared_only=True)
    s = run_discovery(inv, sources=stubs(panorama=Fake("panorama", [answered("panorama", fw())])))
    recs = [r for r in audit_lines(tmp_path) if r["kind"] == "discover"]
    assert [r["mode"] for r in recs] == ["discover", "discover"]
    assert recs[0]["request"].startswith(f"begin run={s.run_id}")
    assert recs[1]["request"] == (f"end run={s.run_id} subjects=1 answered=1 added=1 changed=0 missing=0 gone=0")
    assert all(r["device"] == "-" and r["status"] == "ok" for r in recs)


def test_disagreements_go_into_review(tmp_path):
    p = tmp_path / "inv.yaml"
    p.write_text(SEED + textwrap.dedent("""
        devices: [{name: fw-decl, platform: panos, serial: "0001", aws: {account: "111122223333", region: us-east-1}}]
    """))
    inv = load_inventory(p, declared_only=True)
    app = Fact("appliance", "panos:0001", {"device": "panos:0001", "account_id": "111122223333", "region": "eu-west-1",
                                           "instance_id": "i-1", "gwlb_endpoints": [], "gwlb_zone": None})
    s = run_discovery(inv, sources=stubs(panorama=Fake("panorama", [answered("panorama", fw(), app, covers=("device", "appliance"))])))
    assert any("aws.region us-east-1, learned eu-west-1" in r["why"] for r in s.review)
    assert load_estate().drift[-1]["review"] == s.review


def test_dry_run_prints_plan_and_writes_nothing(inv_path, tmp_path):
    inv = load_inventory(inv_path, declared_only=True)
    src = Fake("panorama", [answered("panorama", fw())], plan=["GET /api show devices all", "GET /api other"])
    s = run_discovery(inv, dry_run=True, sources=stubs(panorama=src))
    assert src.calls == 0 and s.dry_run
    assert s.plan == [{"Source": "panorama", "Request": "GET /api show devices all"},
                      {"Source": "panorama", "Request": "GET /api other"}]
    assert not (tmp_path / "estate.json").exists() and not (tmp_path / "estate.json.lock").exists()
    assert audit_lines(tmp_path) == []


def test_run_lock_held_is_a_device_error(inv_path):
    inv = load_inventory(inv_path, declared_only=True)
    with run_lock(), pytest.raises(DeviceError, match="another discovery run"):
        run_discovery(inv, sources=stubs())


def test_run_needs_a_discovery_section(tmp_path):
    p = tmp_path / "plain.yaml"
    p.write_text("devices: [{name: r1, platform: cisco_iosxe, host: 10.0.0.1}]\n")
    with pytest.raises(InventoryError, match="no `discovery:` section"):
        run_discovery(load_inventory(p))


# ---- CLI -------------------------------------------------------------------------------------------------------------
def invoke(inv_path, *args, input=None):  # noqa: A002
    return CliRunner().invoke(cli.cli, cli.hoist_global_options(["-i", str(inv_path), *args]), input=input)


def jout(res):
    assert res.exception is None or isinstance(res.exception, SystemExit), res.exception
    return json.loads(res.stdout)


@pytest.fixture
def fakes(monkeypatch):
    holder = {"table": stubs(panorama=Fake("panorama", [answered("panorama", fw(), fw("0002", "fw-b"))]))}
    monkeypatch.setattr(run_mod, "default_sources", lambda: holder["table"])
    return holder


def test_cli_run_show_diff_export_clear(inv_path, tmp_path, fakes):
    res = invoke(inv_path, "-o", "json", "discover", "run")
    assert res.exit_code == 0, res.output
    out = jout(res)
    assert (out["Added"], out["Subjects"], out["Answered"], out["Unanswered"]) == (2, 1, 1, {})

    shown = jout(invoke(inv_path, "-o", "json", "discover", "show"))
    assert [r["Key"] for r in shown] == ["panos:0001", "panos:0002"] and shown[0]["State"] == "active"
    assert shown[0]["Sources"] == ["panorama"] and shown[0]["Data"]["hostname"] == "fw-a"
    only = jout(invoke(inv_path, "-o", "json", "discover", "show", "--entity", "devices"))
    assert len(only) == 2
    assert jout(invoke(inv_path, "-o", "json", "discover", "show", "--entity", "networks")) == []

    rec = jout(invoke(inv_path, "-o", "json", "discover", "diff"))
    assert [a["key"] for a in rec["added"]] == ["panos:0001", "panos:0002"]
    table = invoke(inv_path, "discover", "diff")
    assert table.exit_code == 0 and "panos:0001" in table.stdout

    exp = invoke(inv_path, "discover", "export")
    doc = yaml.safe_load(exp.stdout)
    assert [d["name"] for d in doc["devices"]] == ["fw-a", "fw-b"] and exp.exit_code == 0
    assert jout(invoke(inv_path, "-o", "json", "discover", "export"))["devices"][0]["serial"] == "0001"
    assert inv_path.read_text() == SEED  # never written

    assert invoke(inv_path, "discover", "clear", input="n\n").exit_code != 0
    assert (tmp_path / "estate.json").exists()
    cleared = invoke(inv_path, "-o", "json", "discover", "clear", "--yes")
    assert jout(cleared)["Deleted"] is True and not (tmp_path / "estate.json").exists()
    assert jout(invoke(inv_path, "-o", "json", "discover", "clear", "--yes"))["Deleted"] is False


def test_cli_clear_confirms(inv_path, fakes, tmp_path):
    invoke(inv_path, "discover", "run")
    res = invoke(inv_path, "discover", "clear", input="y\n")
    assert res.exit_code == 0 and not (tmp_path / "estate.json").exists()


def test_cli_diff_run_n_back(inv_path, fakes):
    invoke(inv_path, "discover", "run")
    fakes["table"] = stubs(panorama=Fake("panorama", [answered("panorama", fw())]))
    invoke(inv_path, "discover", "run")
    last = jout(invoke(inv_path, "-o", "json", "discover", "diff"))
    first = jout(invoke(inv_path, "-o", "json", "discover", "diff", "--run", "2"))
    assert len(first["added"]) == 2 and last["added"] == [] and [m["key"] for m in last["missing"]] == ["panos:0002"]
    assert jout(invoke(inv_path, "-o", "json", "discover", "diff", "--run", "9")) == []


def test_cli_run_exit_four_and_messages(inv_path, fakes):
    fakes["table"] = stubs(panorama=Fake("panorama", [SubjectResult("panorama", False, error="HTTP 503")]))
    res = invoke(inv_path, "-o", "json", "discover", "run")
    assert res.exit_code == 4 and jout(res)["Unanswered"] == {"panorama": "HTTP 503"}


def test_cli_dry_run_and_only(inv_path, fakes, tmp_path):
    fakes["table"] = stubs(panorama=Fake("panorama", plan=["GET a"]), aws_accounts=Fake("aws_accounts", plan=["GET b"]))
    rows = jout(invoke(inv_path, "-o", "json", "discover", "run", "--dry-run"))
    assert rows == [{"Source": "panorama", "Request": "GET a"}, {"Source": "aws_accounts", "Request": "GET b"}]
    rows = jout(invoke(inv_path, "-o", "json", "discover", "run", "--dry-run", "--only", "aws"))
    assert rows == [{"Source": "aws_accounts", "Request": "GET b"}]
    assert not (tmp_path / "estate.json").exists()
    assert invoke(inv_path, "discover", "run", "--only", "bogus").exit_code == 2


def test_cli_run_without_discovery_section_fails_clearly(tmp_path):
    p = tmp_path / "plain.yaml"
    p.write_text("devices: [{name: r1, platform: cisco_iosxe, host: 10.0.0.1}]\n")
    res = invoke(p, "discover", "run")
    assert res.exit_code == 1 and "no `discovery:` section" in str(res.exception)


def test_cli_show_without_estate(inv_path):
    res = invoke(inv_path, "-o", "json", "discover", "show")
    assert res.exit_code == 0 and jout(res) == []


def test_cli_discover_run_compares_against_declared_not_effective(inv_path, fakes):
    invoke(inv_path, "discover", "run")
    # a second run must still see an inventory with no devices (the effective one has fw-a): nothing is "declared" by it
    assert load_inventory(inv_path, declared_only=True).devices == {}
    res = invoke(inv_path, "-o", "json", "discover", "run")
    assert jout(res)["Review"] == 0


def test_declared_only_flags_on_trace_run_and_serve(inv_path, fakes, monkeypatch):
    invoke(inv_path, "discover", "run")
    seen = []
    from norn import engine

    def fake_trace(self, flow, start_at=None):
        seen.append((list(self.inv.devices), self.view.use_learned))
        raise SystemExit(0)

    monkeypatch.setattr(engine.Tracer, "trace", fake_trace)
    for flag in ([], ["--declared-only"], ["--no-learned"]):
        invoke(inv_path, "trace", "run", "-s", "10.0.0.1", "-d", "10.0.0.2", "-p", "22", *flag)
    assert seen[0][0] == ["fw-a", "fw-b"]
    assert seen[1][0] == [] and seen[2][0] == [] and seen[1][1] is False and seen[2][1] is False
    assert "--no-learned" not in invoke(inv_path, "trace", "run", "--help").stdout
    assert "--declared-only" in invoke(inv_path, "trace", "run", "--help").stdout
    assert "--declared-only" in invoke(inv_path, "serve", "--help").stdout

    served = []
    import norn.web.server as server
    monkeypatch.setattr(server, "serve", lambda inv, **kw: served.append(list(inv.devices)))
    invoke(inv_path, "serve", "--no-open", "--no-aws-map")
    invoke(inv_path, "serve", "--no-open", "--no-aws-map", "--declared-only")
    assert served == [["fw-a", "fw-b"], []]


# ---- the lab seed ----------------------------------------------------------------------------------------------------
def test_lab_seed_inventory_loads(tmp_path):
    from norn.demo import lab

    p = tmp_path / "seed.yaml"
    p.write_text(lab.SEED_INVENTORY)
    inv = load_inventory(p)
    d = inv.discovery
    assert inv.devices == {} and inv.networks == [] and inv.aws_accounts == []
    assert inv.panorama and inv.panorama.host == lab.PANORAMA["host"]
    assert d.scope.login_prefixes == ("10.255.0.0/16",) and d.cisco.seeds == ("10.255.0.1",)
    assert d.cisco.host_keys == "pin_on_first_use" and d.prisma is True
    assert (d.aws.base_account_id, d.aws.network_accounts, d.aws.role_name, d.aws.regions) == (
        lab.ACCT_NET, (lab.ACCT_NET,), "NornReadOnly", (lab.REGION,))
    assert inv.prisma.mobile_user_pools == ["100.64.0.0/16"] and inv.prisma.remote_networks == []
    assert [lk.name for lk in inv.links] == ["dc1-internet"]
    assert Path(lab.__file__).exists() and "dc1-aws-vpn" not in lab.SEED_INVENTORY and "core-rtr1" not in lab.SEED_INVENTORY.split("links:")[0]
