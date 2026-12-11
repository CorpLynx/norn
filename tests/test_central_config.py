import copy
import dataclasses
import os
import stat

import pytest
import yaml

from norn.errors import CredentialError
from norn_central import config as cc
from norn_central.config import ConfigError, check_schedule_kinds, load_config

GOOD = {
    "public_url": "https://norn.example.internal",
    "port": 8765,
    "inventory": "/etc/norn/inventory.yaml",
    "auth": {
        "mode": "proxy-oidc",
        "issuer": "https://login.example.internal/tid/v2.0",
        "audience": "client-id",
        "jwks_url": "https://login.example.internal/tid/keys",
        "tenant_id": "tid",
        "role_map": {"norn.viewer": "viewer", "norn.operator": "operator", "norn.admin": "admin"},
    },
    "console_operators": True,
    "limits": {"traces_per_user": 3},
    "device_slots": {"ssh": 2, "panos": 16},
    "schedules": [
        {"name": "routes", "kind": "routes.collect", "at": "02:00"},
        {"name": "aws-map", "kind": "aws.map", "every": "6h"},
        {"name": "topology", "kind": "topology.crawl", "every": "1d", "enabled": False},
    ],
}


class FakeInv:
    path = "/etc/norn/inventory.yaml"

    def __init__(self, aws=False):
        self.aws_accounts = [object()] if aws else []


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A writable data dir and a stubbed inventory loader; returns a function writing and loading a config."""
    state = {"aws": False, "policy_error": False, "inv_error": None}

    def fake_load(path=None):
        if state["inv_error"]:
            raise state["inv_error"]
        return FakeInv(state["aws"])

    def fake_policy():
        if state["policy_error"]:
            raise CredentialError("no session policy")
        return "{}"

    monkeypatch.setattr("norn.inventory.load_inventory", fake_load)
    monkeypatch.setattr("norn.drivers.aws.session_policy", fake_policy)
    data = tmp_path / "data"

    def run(mutate=None, *, demo=False, data_dir=data):
        raw = copy.deepcopy(GOOD)
        raw["data_dir"] = str(data_dir)
        if mutate:
            mutate(raw)
        path = tmp_path / "central.yaml"
        path.write_text(yaml.safe_dump(raw))
        return load_config(path, demo=demo)

    run.state, run.data = state, data
    return run


def problems(env, mutate=None, **kw):
    with pytest.raises(ConfigError) as e:
        env(mutate, **kw)
    return e.value.problems


def has(probs, text):
    return any(text in p for p in probs)


def test_good_config(env):
    cfg = env()
    assert cfg.public_url == "https://norn.example.internal"
    assert cfg.auth_mode == "proxy-oidc" and cfg.oidc.tenant_id == "tid"
    assert cfg.oidc.id_claims == ("oid", "sub") and cfg.oidc.roles_claim == "roles"
    assert cfg.console_operators and cfg.limits.traces_per_user == 3 and cfg.limits.queue_max == 50
    assert cfg.device_slots == {"ssh": 2, "panos": 16}
    assert [s.name for s in cfg.schedules] == ["routes", "aws-map", "topology"]
    assert cfg.schedules[1].every_seconds == 6 * 3600 and not cfg.schedules[2].enabled
    assert stat.S_IMODE(os.stat(env.data).st_mode) == 0o700


def test_frozen(env):
    with pytest.raises(dataclasses.FrozenInstanceError):
        env().port = 1


def test_demo_builtin(monkeypatch, tmp_path):
    monkeypatch.setenv("NORN_CENTRAL_DATA", str(tmp_path / "d"))
    cfg = load_config(None, demo=True)
    assert cfg.public_url == "http://127.0.0.1:8765" and cfg.auth_mode == "dev"
    assert [(u.name, u.role) for u in cfg.dev_users] == [("alice", "operator"), ("bob", "viewer"), ("root", "admin")]
    assert str(cfg.data_dir) == str(tmp_path / "d")
    assert cfg.limits == cc.Limits()
    assert [(s.name, s.enabled) for s in cfg.schedules] == [("routes", True), ("aws-map", True), ("topology", False)]


def test_no_path_without_demo():
    with pytest.raises(ConfigError):
        load_config(None, demo=False)


def test_demo_default_data_dir(monkeypatch):
    monkeypatch.delenv("NORN_CENTRAL_DATA", raising=False)
    assert str(cc.default_data_dir()).endswith(".local/state/norn-central-demo")


def test_all_problems_collected(env):
    def bad(raw):
        raw["public_url"] = "http://x.example"
        raw["device_slots"] = {"ssh": 0}
        raw["schedules"] = [{"name": "a", "kind": "k", "every": "5m"}]
    probs = problems(env, bad)
    assert len(probs) >= 3


def test_invalid_yaml_and_missing_file(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("a: [unclosed")
    with pytest.raises(ConfigError):
        load_config(p, demo=False)
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yaml", demo=False)
    p.write_text("- a\n- b\n")
    with pytest.raises(ConfigError):
        load_config(p, demo=False)


def test_python_objects_in_yaml_refused(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("a: !!python/object/apply:os.system ['true']\n")
    with pytest.raises(ConfigError):
        load_config(p, demo=False)


@pytest.mark.parametrize("url", ["http://norn.example.internal", "https://norn.example.internal/app",
                                 "https://", "norn.example.internal", "https://u:p@norn.example.internal"])
def test_public_url_checks(env, url):
    assert has(problems(env, lambda r: r.update(public_url=url)), "public_url")


def test_dev_public_url_rules(env):
    def dev(raw, url="http://127.0.0.1:8765"):
        raw["public_url"] = url
        raw["auth"] = {"mode": "dev", "dev_users": [{"name": "a", "role": "viewer"}]}
    assert env(dev, demo=True).auth_mode == "dev"
    assert has(problems(env, lambda r: dev(r, "http://127.0.0.1:9999"), demo=True), "public_url")
    assert has(problems(env, lambda r: dev(r, "http://example.com:8765"), demo=True), "public_url")


@pytest.mark.parametrize("key,val,text", [
    ("issuer", "http://login.example.internal/", "issuer"),
    ("jwks_url", "http://login.example.internal/keys", "jwks_url"),
    ("jwks_url", "https://other.example.internal/keys", "same host"),
])
def test_oidc_url_checks(env, key, val, text):
    assert has(problems(env, lambda r: r["auth"].update({key: val})), text)


@pytest.mark.parametrize("role_map", [{}, None, {"x": "root"}, {"x": "Admin"}, ["viewer"]])
def test_role_map_checks(env, role_map):
    def mut(r):
        r["auth"]["role_map"] = role_map
    assert has(problems(env, mut), "role_map")


def test_dev_users_not_allowed_in_oidc_mode(env):
    def mut(r):
        r["auth"]["dev_users"] = [{"name": "a", "role": "admin"}]
    assert has(problems(env, mut), "dev_users")


def test_oidc_requires_audience(env):
    def mut(r):
        del r["auth"]["audience"]
    assert has(problems(env, mut), "audience")


def test_dev_mode_needs_demo(env):
    def mut(r):
        r["public_url"] = "http://127.0.0.1:8765"
        r["auth"] = {"mode": "dev", "dev_users": [{"name": "a", "role": "viewer"}]}
    assert has(problems(env, mut, demo=False), "--demo")


@pytest.mark.parametrize("users", [None, [], [{"name": "a", "role": "root"}], [{"name": "", "role": "admin"}],
                                   [{"name": "a", "role": "admin"}, {"name": "a", "role": "viewer"}]])
def test_dev_users_checks(env, users):
    def mut(r):
        r["public_url"] = "http://127.0.0.1:8765"
        r["auth"] = {"mode": "dev", "dev_users": users}
    assert has(problems(env, mut, demo=True), "dev")


def test_unknown_auth_mode(env):
    assert has(problems(env, lambda r: r["auth"].update(mode="header")), "auth.mode")


def test_data_dir_symlink_refused(env, tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    assert has(problems(env, data_dir=link), "symlink")


def test_data_dir_group_or_other_access_refused(env, tmp_path):
    d = tmp_path / "open"
    d.mkdir()
    os.chmod(d, 0o750)
    assert has(problems(env, data_dir=d), "0700")
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o750                  # never loosened or silently fixed


def test_data_dir_existing_0700_ok(env, tmp_path):
    d = tmp_path / "ok"
    d.mkdir()
    os.chmod(d, 0o700)
    assert env(data_dir=d).data_dir == d


def test_data_dir_created_0700_despite_umask(env, tmp_path):
    old = os.umask(0)
    try:
        d = tmp_path / "newdir"
        env(data_dir=d)
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


def test_data_dir_not_a_directory(env, tmp_path):
    f = tmp_path / "file"
    f.write_text("x")
    assert has(problems(env, data_dir=f), "not a directory")


def test_data_dir_wrong_owner(env, tmp_path, monkeypatch):
    d = tmp_path / "mine"
    d.mkdir(mode=0o700)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(d).st_uid + 1)
    assert has(problems(env, data_dir=d), "not owned")


def test_data_dir_required(env):
    assert has(problems(env, lambda r: r.pop("data_dir")), "data_dir")


def test_inventory_must_load(env):
    from norn.errors import InventoryError
    env.state["inv_error"] = InventoryError("inventory file not found: x")
    assert has(problems(env), "inventory")


def test_inventory_skipped_with_demo(env):
    from norn.errors import InventoryError
    env.state["inv_error"] = InventoryError("boom")

    def mut(r):
        r["public_url"] = "http://127.0.0.1:8765"
        r["auth"] = {"mode": "dev", "dev_users": [{"name": "a", "role": "viewer"}]}
    assert env(mut, demo=True).inventory is None


def test_aws_inventory_needs_session_policy(env):
    env.state["aws"] = True
    assert env().auth_mode == "proxy-oidc"
    env.state["policy_error"] = True
    assert has(problems(env), "session policy")


def test_policy_not_checked_without_aws_accounts(env):
    env.state["policy_error"] = True
    assert env().auth_mode == "proxy-oidc"


@pytest.mark.parametrize("sched,text", [
    ({"name": "a", "kind": "k", "every": "10m"}, "at least 15m"),
    ({"name": "a", "kind": "k", "every": "6"}, "every"),
    ({"name": "a", "kind": "k", "every": "1w"}, "every"),
    ({"name": "a", "kind": "k", "every": 5}, "every"),
    ({"name": "a", "kind": "k", "at": "25:00"}, "HH:MM"),
    ({"name": "a", "kind": "k", "at": "2:00"}, "HH:MM"),
    ({"name": "a", "kind": "k"}, "exactly one"),
    ({"name": "a", "kind": "k", "at": "02:00", "every": "1h"}, "exactly one"),
    ({"kind": "k", "at": "02:00"}, "name"),
    ({"name": "a", "at": "02:00"}, "kind"),
    ({"name": "a", "kind": "k", "at": "02:00", "enabled": "no"}, "enabled"),
])
def test_schedule_checks(env, sched, text):
    assert has(problems(env, lambda r: r.update(schedules=[sched])), text)


def test_schedule_every_boundary(env):
    cfg = env(lambda r: r.update(schedules=[{"name": "a", "kind": "k", "every": "15m"}]))
    assert cfg.schedules[0].every_seconds == 900


def test_schedule_kinds_checked_later(env):
    cfg = env(lambda r: r.update(schedules=[{"name": "a", "kind": "nope.kind", "at": "01:00"}]))
    assert check_schedule_kinds(cfg, {"routes.collect"}) == ["schedule 'a': unknown job kind 'nope.kind'"]
    assert check_schedule_kinds(cfg, {"nope.kind"}) == []


@pytest.mark.parametrize("slots", [{"ssh": 0}, {"ssh": 17}, {"ssh": "2"}, {"ssh": True}, [1]])
def test_device_slots_checks(env, slots):
    assert has(problems(env, lambda r: r.update(device_slots=slots)), "device_slots")


def test_limits_checks(env):
    assert has(problems(env, lambda r: r.update(limits={"queue_max": 0})), "limits.queue_max")
    assert has(problems(env, lambda r: r.update(limits={"bogus": 1})), "limits.bogus")


def test_other_scalar_checks(env):
    assert has(problems(env, lambda r: r.update(console_operators="yes")), "console_operators")
    assert has(problems(env, lambda r: r.update(retention_days=0)), "retention_days")
    assert has(problems(env, lambda r: r.update(port=70000)), "port")
