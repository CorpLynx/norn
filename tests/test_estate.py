"""Estate model, state rules, drift, the store and the run lock, DiscoveryPolicy (docs/autodiscovery-spec.md 5, 16)."""

import os
import warnings

import pytest

from norn.discovery import estate as E
from norn.discovery.estate import Fact, Observed, SubjectResult, add_review, diff, resolve, usable
from norn.discovery.estate_store import MAX_BYTES, estate_path, load_estate, run_lock, save_estate
from norn.discovery.policy import DiscoveryPolicy, parse_discovery
from norn.errors import DeviceError, InventoryError

HOUR, DAY = 3600.0, 86400.0
POLICY = DiscoveryPolicy()  # missing_runs 2, unconfirmed 14 d, gone 30 d, ttl_fresh 3600


def fact(kind="device", key="panos:1", **data):
    return Fact(kind, key, data or {"hostname": "fw"})


def ok(subject, *facts, covers=("device",)):
    return SubjectResult(subject, True, tuple(Observed(f, "d") for f in facts), covers)


def bad(subject):
    return SubjectResult(subject, False, error="boom")


def run(prev, results, now, policy=POLICY, rid="r"):
    return resolve(prev, results, policy, now, rid)


# ---- facts -----------------------------------------------------------------------------------------------------------
def test_fact_data_is_frozen_and_json_safe():
    f = Fact("device", "panos:1", {"a": [1, 2], "b": {"c": None}})
    assert f.data["a"] == (1, 2)
    with pytest.raises(TypeError):
        f.data["x"] = 1  # type: ignore[index]
    assert E.thaw(f.data) == {"a": [1, 2], "b": {"c": None}}
    for bad_value in ({"s": {1}}, {"b": b"x"}, {"f": float("nan")}, {1: "x"}):
        with pytest.raises(ValueError):
            Fact("device", "k", bad_value)  # type: ignore[arg-type]
    assert Fact("device", "k", {"a": [1]}) == Fact("device", "k", {"a": (1,)})


# ---- state transitions -----------------------------------------------------------------------------------------------
def test_reported_is_active_and_new_entity_is_added():
    e1 = run(None, [ok("panorama", fact())], 1000)
    ent = e1.entities[("device", "panos:1")]
    assert (ent.state, ent.first_seen, ent.last_confirmed, ent.missing_runs, ent.changed_gen) == ("active", 1000, 1000, 0, 1)
    assert ent.support == {"panorama": 1000}
    assert e1.generation == 1 and e1.drift[-1]["added"] == [{"kind": "device", "key": "panos:1"}]


def test_unchanged_fact_keeps_changed_gen_changed_fact_bumps_it():
    e1 = run(None, [ok("p", fact())], 1000)
    e2 = run(e1, [ok("p", fact())], 1100)
    assert e2.entities[("device", "panos:1")].changed_gen == 1 and e2.drift[-1]["changed"] == []
    e3 = run(e2, [ok("p", fact(hostname="fw2"))], 1200)
    assert e3.entities[("device", "panos:1")].changed_gen == 3
    assert e3.drift[-1]["changed"] == [{"kind": "device", "key": "panos:1", "fields": ["hostname"]}]


def test_previous_estate_is_not_modified():
    e1 = run(None, [ok("p", fact())], 1000)
    run(e1, [ok("p")], 1100)
    assert e1.entities[("device", "panos:1")].state == "active" and e1.entities[("device", "panos:1")].missing_runs == 0


def test_stale_after_ttl_fresh_and_active_again_when_confirmed():
    e1 = run(None, [ok("p", fact())], 0)
    # stale after two schedule intervals (6 h by default): one missed run is not stale
    assert run(e1, [bad("p")], 11 * HOUR).entities[("device", "panos:1")].state == "active"
    e2 = run(e1, [bad("p")], 13 * HOUR)  # source down: nothing says it is gone, but it is not fresh any more
    assert e2.entities[("device", "panos:1")].state == "stale"
    assert [e.fact.key for e in usable(e2, "device")] == ["panos:1"]
    e3 = run(e2, [ok("p", fact())], 14 * HOUR)
    assert e3.entities[("device", "panos:1")].state == "active"


def test_links_keep_ttl_fresh_and_schedule_sets_stale_after():
    e1 = run(None, [ok("p", fact("link", "abc", a=1), covers=("link",))], 0)
    assert run(e1, [bad("p")], 2 * HOUR).entities[("link", "abc")].state == "stale"  # links.ttl_fresh 3600
    hourly = parse_discovery({"schedule": "1h"})
    assert hourly.stale_after == 2 * HOUR
    assert run(e1, [bad("p")], 3 * HOUR, policy=hourly).entities[("link", "abc")].state == "stale"
    e2 = run(None, [ok("p", fact())], 0, policy=hourly)
    assert run(e2, [bad("p")], 3 * HOUR, policy=hourly).entities[("device", "panos:1")].state == "stale"


def test_state_is_read_as_of_now_not_as_of_the_run():
    """The estate is read for hours after a run: usable() and state_now() age it without another run."""
    e1 = run(None, [ok("p", fact())], 0)
    ent = e1.entities[("device", "panos:1")]
    assert E.state_now(ent, POLICY, 11 * HOUR) == "active"
    assert E.state_now(ent, POLICY, 13 * HOUR) == "stale"
    assert E.state_now(ent, POLICY, 15 * DAY) == "expired"
    assert E.state_now(ent, None, 15 * DAY) == "active"  # no policy: the saved state
    assert [e.fact.key for e in usable(e1, "device", POLICY, 13 * HOUR)] == ["panos:1"]
    assert usable(e1, "device", POLICY, 15 * DAY) == []


def test_missing_then_gone_after_missing_runs():
    e1 = run(None, [ok("p", fact())], 0)
    e2 = run(e1, [ok("p")], 10)
    ent = e2.entities[("device", "panos:1")]
    assert (ent.state, ent.missing_runs) == ("missing", 1)
    assert e2.drift[-1]["missing"] == [{"kind": "device", "key": "panos:1"}]
    assert usable(e2, "device") == []
    e3 = run(e2, [ok("p")], 20)
    assert e3.entities[("device", "panos:1")].state == "gone" and e3.entities[("device", "panos:1")].missing_runs == 2
    assert e3.drift[-1]["gone"] == [{"kind": "device", "key": "panos:1", "state": "gone"}]


def test_failed_subject_changes_nothing():
    e1 = run(None, [ok("p", fact())], 0)
    e2 = run(e1, [bad("p")], 10)
    e3 = run(e2, [bad("p")], 20)
    ent = e3.entities[("device", "panos:1")]
    assert (ent.state, ent.missing_runs, ent.last_confirmed) == ("active", 0, 0)
    assert e3.drift[-1] == {**e3.drift[-1], "added": [], "changed": [], "missing": [], "gone": [], "back": []}


def test_subject_not_in_results_changes_nothing():
    e1 = run(None, [ok("p", fact())], 0)
    e2 = run(e1, [ok("other", covers=("address",))], 10)
    assert e2.entities[("device", "panos:1")].missing_runs == 0


def test_kind_not_in_covers_is_untouched():
    e1 = run(None, [ok("p", fact(), covers=("device",))], 0)
    e2 = run(e1, [ok("p", covers=("address",))], 10)  # p answered, but speaks for addresses only
    ent = e2.entities[("device", "panos:1")]
    assert (ent.state, ent.missing_runs) == ("active", 0)


def test_missing_needs_every_supporter_to_answer_without_it():
    both = [ok("a", fact()), ok("b", fact())]
    e1 = run(None, both, 0)
    assert e1.entities[("device", "panos:1")].support == {"a": 0, "b": 0}
    e2 = run(e1, [ok("a"), bad("b")], 10)  # b did not answer: it may still know the device
    assert e2.entities[("device", "panos:1")].missing_runs == 0
    e3 = run(e2, [ok("a"), ok("b")], 20)
    assert e3.entities[("device", "panos:1")].state == "missing"


def test_back_from_missing_and_from_gone():
    e1 = run(None, [ok("p", fact())], 0)
    e2 = run(run(e1, [ok("p")], 10), [ok("p")], 20)
    assert e2.entities[("device", "panos:1")].state == "gone"
    e3 = run(e2, [ok("p", fact())], 30)
    ent = e3.entities[("device", "panos:1")]
    assert (ent.state, ent.missing_runs) == ("active", 0)
    assert e3.drift[-1]["back"] == [{"kind": "device", "key": "panos:1"}]


def test_expired_when_unconfirmed_for_unconfirmed_days():
    e1 = run(None, [ok("p", fact())], 0)
    e2 = run(e1, [bad("p")], 15 * DAY)
    assert e2.entities[("device", "panos:1")].state == "expired"
    assert e2.drift[-1]["gone"] == [{"kind": "device", "key": "panos:1", "state": "expired"}]
    assert usable(e2, "device") == []


def test_gone_and_expired_dropped_after_gone_days():
    e1 = run(None, [ok("p", fact()), ok("q", fact("address", "1.1.1.1@x"), covers=("address",))], 0)
    e2 = run(e1, [ok("p"), bad("q")], 10)
    e3 = run(e2, [ok("p")], 20)  # device gone at 20; address q failed: expired at 15 days
    assert e3.entities[("device", "panos:1")].state == "gone"
    e4 = run(e3, [ok("p"), bad("q")], 16 * DAY)
    assert e4.entities[("address", "1.1.1.1@x")].state == "expired"
    e5 = run(e4, [ok("p"), bad("q")], 20 + 31 * DAY)
    assert ("device", "panos:1") not in e5.entities
    e6 = run(e5, [bad("q")], 16 * DAY + 31 * DAY)
    assert ("address", "1.1.1.1@x") not in e6.entities


def test_missing_runs_policy_value():
    pol = parse_discovery({"missing_runs": 3})
    e = run(None, [ok("p", fact())], 0, pol)
    for n in range(1, 3):
        e = run(e, [ok("p")], n * 10, pol)
        assert e.entities[("device", "panos:1")].state == "missing"
    e = run(e, [ok("p")], 40, pol)
    assert e.entities[("device", "panos:1")].state == "gone"


# ---- diff ------------------------------------------------------------------------------------------------------------
def test_diff_contents_and_review_for_hostkeys():
    hk1 = fact("hostkey", "10.255.0.1", address="10.255.0.1", fingerprint="SHA256:a")
    hk2 = fact("hostkey", "10.255.0.1", address="10.255.0.1", fingerprint="SHA256:b")
    e1 = run(None, [ok("cisco:10.255.0.1", hk1, covers=("hostkey",))], 0)
    assert [r["kind"] for r in e1.drift[-1]["review"]] == ["hostkey"] and "new host key" in e1.drift[-1]["review"][0]["why"]
    e2 = run(e1, [ok("cisco:10.255.0.1", hk1, covers=("hostkey",))], 10)
    assert e2.drift[-1]["review"] == []
    e3 = run(e2, [ok("cisco:10.255.0.1", hk2, covers=("hostkey",))], 20)
    assert "changed" in e3.drift[-1]["review"][0]["why"] and e3.drift[-1]["changed"][0]["fields"] == ["fingerprint"]
    assert set(e3.drift[-1]) == {"run_id", "at", "added", "changed", "missing", "gone", "back", "review"}


def test_diff_review_for_account_losing_access_and_ambiguous_appliance():
    acct = lambda access: fact("account", "111122223333", access=access, account_id="111122223333")  # noqa: E731
    e1 = run(None, [ok("aws-org", acct("ok"), covers=("account",))], 0)
    e2 = run(e1, [ok("aws-org", acct("no_access"), covers=("account",))], 10)
    assert "lost access" in e2.drift[-1]["review"][0]["why"]
    cand = fact("candidate", "appliance:panos:9", what="x", seen_by="y", note="2 matches")
    e3 = run(e2, [ok("aws:x", cand, covers=("candidate",))], 20)
    assert "ambiguous" in e3.drift[-1]["review"][0]["why"]


def test_add_review_appends_once_to_the_latest_record():
    e = run(None, [ok("p", fact())], 0)
    item = {"kind": "device", "key": "panos:1", "why": "declared x, learned y"}
    add_review(e, [item])
    add_review(e, [item])
    assert e.drift[-1]["review"] == [item]


def test_diff_function_is_pure_and_matches_resolve():
    e1 = run(None, [ok("p", fact())], 0)
    e2 = run(e1, [ok("p", fact(), ), ok("p2", fact("address", "1.1.1.1@x"), covers=("address",))], 10)
    assert diff(e1, e2) == e2.drift[-1]


def test_drift_capped_at_50():
    e = None
    for n in range(60):
        e = run(e, [ok("p", fact(n=n))], n * 10, rid=f"r{n}")
    assert len(e.drift) == 50 and e.drift[-1]["run_id"] == "r59" and e.drift[0]["run_id"] == "r10"


# ---- store -----------------------------------------------------------------------------------------------------------
@pytest.fixture
def estate_file(tmp_path, monkeypatch):
    p = tmp_path / "cache" / "estate.json"
    monkeypatch.setenv("NORN_ESTATE", str(p))
    return p


def sample():
    e = run(None, [ok("p", fact(), fact("address", "10.0.0.1@panos:1", ip="10.0.0.1", prefix_len=24))], 100)
    return run(e, [ok("p", fact())], 200, rid="second")


def test_estate_path_env_and_default(monkeypatch, tmp_path):
    monkeypatch.delenv("NORN_ESTATE", raising=False)
    monkeypatch.setenv("NORN_CACHE_DIR", str(tmp_path))
    assert estate_path() == tmp_path / "estate.json"
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "x.json"))
    assert estate_path() == tmp_path / "x.json"


def test_round_trip_and_permissions(estate_file):
    e = sample()
    save_estate(e)
    assert oct(estate_file.stat().st_mode & 0o777) == "0o600"
    back = load_estate()
    assert back is not None and back.generation == e.generation and back.run_id == "second"
    assert back.entities == e.entities and back.drift == e.drift
    assert list(estate_file.parent.glob(".*tmp")) == []
    assert load_estate(estate_file.with_name("missing.json")) is None


def test_load_missing_is_silent(estate_file):
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert load_estate() is None


def test_load_refuses_symlink(estate_file, tmp_path):
    save_estate(sample())
    link = tmp_path / "link.json"
    link.symlink_to(estate_file)
    with pytest.warns(UserWarning, match="symlink"):
        assert load_estate(link) is None


def test_load_refuses_oversize_and_garbage(estate_file):
    estate_file.parent.mkdir(parents=True)
    estate_file.write_bytes(b"x" * (MAX_BYTES + 1))
    with pytest.warns(UserWarning, match="larger than"):
        assert load_estate() is None
    estate_file.write_text("{not json")
    with pytest.warns(UserWarning, match="invalid"):
        assert load_estate() is None


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(schema=2),
    lambda d: d.update(extra=1),
    lambda d: d["entities"][0].update(state="weird"),
    lambda d: d["entities"][0].update(kind="nonsense"),
    lambda d: d["entities"][0].update(data=[1]),
    lambda d: d["entities"].append(dict(d["entities"][0])),
    lambda d: d["drift"][0].update(added="x"),
    lambda d: d.update(generation=-1),
])
def test_load_refuses_bad_schema(estate_file, mutate):
    import json

    save_estate(sample())
    doc = json.loads(estate_file.read_text())
    mutate(doc)
    estate_file.write_text(json.dumps(doc))
    with pytest.warns(UserWarning, match="ignoring it"):
        assert load_estate() is None


def test_save_replaces_a_symlink_without_writing_through_it(estate_file, tmp_path):
    estate_file.parent.mkdir(parents=True)
    victim = tmp_path / "victim"
    victim.write_text("keep")
    estate_file.symlink_to(victim)
    save_estate(sample())
    assert victim.read_text() == "keep" and not estate_file.is_symlink() and load_estate() is not None


def test_save_refuses_symlinked_directory(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "dir").symlink_to(real)
    with pytest.raises(DeviceError, match="symlink"):
        save_estate(sample(), tmp_path / "dir" / "estate.json")


def test_save_refuses_oversize(estate_file, monkeypatch):
    monkeypatch.setattr("norn.discovery.estate_store.MAX_BYTES", 100)
    with pytest.raises(DeviceError, match="larger"):
        save_estate(sample())
    assert not estate_file.exists()


def test_run_lock_is_exclusive(estate_file):
    with run_lock():
        assert os.path.exists(str(estate_file) + ".lock")
        with pytest.raises(DeviceError, match="another discovery run"):
            with run_lock():
                pass
    with run_lock():  # released
        pass


# ---- DiscoveryPolicy -------------------------------------------------------------------------------------------------
def test_policy_defaults():
    p = parse_discovery({})
    assert (p.cisco.max_depth, p.cisco.host_keys, p.missing_runs, p.gone_days, p.unconfirmed_days, p.schedule) == (
        3, "known_hosts", 2, 30, 14, "6h")
    assert (p.limits.timeout, p.limits.max_devices, p.limits.device_sessions, p.limits.aws_concurrency,
            p.limits.max_accounts) == (1800, 500, 4, 8, 300)
    assert p.aws.regions == "auto" and p.aws.role_name == "NornReadOnly" and p.links.ttl_fresh == 3600 and not p.prisma
    assert parse_discovery(None) is None


def test_policy_full_form_parses():
    p = parse_discovery({
        "scope": {"login_prefixes": ["10.255.0.0/16"], "exclude": ["10.255.9.0/24"]},
        "cisco": {"seeds": ["10.255.0.1"], "max_depth": 2, "host_keys": "pin_on_first_use"},
        "aws": {"base_account_id": "111111111111", "organization_role_arn": "arn:aws:iam::999999999999:role/NornOrgReader",
                "network_accounts": ["111111111111"], "role_name": "NornReadOnly", "external_id_env": "NORN_X",
                "regions": ["us-east-1"]},
        "prisma": True, "schedule": "30m", "missing_runs": 3, "gone_days": 7, "unconfirmed_days": 5,
        "ignore": ["10.255.7.7", "001801000099"], "limits": {"timeout": 60, "max_devices": 5},
        "links": {"use_learned": False, "ttl_fresh": 100, "ttl_max": 200}})
    assert p.scope.login_prefixes == ("10.255.0.0/16",) and p.aws.regions == ("us-east-1",) and p.prisma
    assert p.links.use_learned is False and p.links.ttl_fresh == 100 and p.limits.timeout == 60
    assert p.ignore == ("10.255.7.7", "001801000099") and p.schedule_seconds == 1800


@pytest.mark.parametrize("raw, msg", [
    ({"bogus": 1}, "unknown key"),
    ([], "must be a mapping"),
    ({"scope": {"login_prefixes": ["nope"]}}, "not a prefix"),
    ({"scope": {"login_prefixes": "10.0.0.0/8"}}, "must be a list"),
    ({"cisco": {"seeds": ["300.1.1.1"]}}, "not an IP"),
    ({"cisco": {"host_keys": "yolo"}}, "host_keys"),
    ({"cisco": {"max_depth": 99}}, "between"),
    ({"cisco": {"max_depth": True}}, "integer"),
    ({"aws": {"base_account_id": "123"}}, "12-digit"),
    ({"aws": {"organization_role_arn": "x"}}, "role ARN"),
    ({"aws": {"regions": []}}, "regions"),
    ({"aws": {"regions": ["not a region"]}}, "regions"),
    ({"aws": {"external_id_env": "bad name"}}, "environment variable"),
    ({"prisma": "yes"}, "true or false"),
    ({"schedule": "soon"}, "schedule"),
    ({"schedule": "1s"}, "schedule"),
    ({"missing_runs": 0}, "between"),
    ({"gone_days": 1.5}, "integer"),
    ({"ignore": [["x"]]}, "ignore"),
    ({"ignore": ["a b"]}, "ignore"),
    ({"limits": {"timeout": 1}}, "between"),
    ({"limits": {"nope": 1}}, "unknown key"),
    ({"links": {"ttl_fresh": 500, "ttl_max": 100}}, "ttl_fresh"),
])
def test_policy_errors_are_clear(raw, msg):
    with pytest.raises(InventoryError, match=msg):
        parse_discovery(raw)


def test_may_login():
    p = parse_discovery({"scope": {"login_prefixes": ["10.255.0.0/16", "fd00::/64"], "exclude": ["10.255.9.0/24"]},
                         "ignore": ["10.255.7.7", "10.255.200.0/24", "fd00::bad"]})
    assert p.may_login("10.255.0.1") and p.may_login("fd00::1")
    assert not p.may_login("10.254.0.1")          # outside
    assert not p.may_login("10.255.9.5")          # excluded
    assert not p.may_login("10.255.7.7")          # ignored address
    assert not p.may_login("10.255.200.9")        # ignored prefix
    assert not p.may_login("fd00::bad")           # IPv6 ignored
    assert not p.may_login("fd01::1")             # IPv6 outside
    assert not p.may_login("not-an-ip") and not p.may_login("")
    assert not parse_discovery({}).may_login("10.255.0.1")  # no scope declared: nobody
