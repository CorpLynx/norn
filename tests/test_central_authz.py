import ast
from pathlib import Path

import pytest

from norn_central import authz
from norn_central.authn import SYSTEM, Identity
from norn_central.config import demo_config

VIEWER = Identity("oidc:v", "v", "viewer")
OPERATOR = Identity("oidc:o", "o", "operator")
ADMIN = Identity("oidc:a", "a", "admin")

# action -> (viewer, operator, admin) without console_operators
TABLE = {
    "page": (1, 1, 1), "me": (1, 1, 1), "kinds.list": (1, 1, 1),
    "trace.view": (1, 1, 1), "trace.share": (1, 1, 1),
    "trace.run": (0, 1, 1), "trace.cancel": (0, 1, 1),
    "map.evidence": (0, 1, 1),
    "console": (0, 0, 1),
    "job.view": (1, 1, 1), "job.cancel": (1, 1, 1), "job.share": (1, 1, 1),
    "routes.view": (1, 1, 1), "routes.lookup": (1, 1, 1), "routes.diff": (1, 1, 1),
    "routes.collect": (0, 1, 1), "estate.view": (1, 1, 1),
    "admin.audit": (0, 0, 1), "admin.schedules": (0, 0, 1), "admin.config": (0, 0, 1), "admin.topology": (0, 0, 1),
}


@pytest.mark.parametrize("action", sorted(TABLE))
def test_permission_table(action):
    cfg = demo_config()
    got = tuple(int(authz.allowed(i, action, cfg)) for i in (VIEWER, OPERATOR, ADMIN))
    assert got == TABLE[action]


def test_console_follows_config():
    import dataclasses
    cfg = dataclasses.replace(demo_config(), console_operators=True)
    assert [authz.allowed(i, "console", cfg) for i in (VIEWER, OPERATOR, ADMIN)] == [False, True, True]


@pytest.mark.parametrize("action", ["", "nope", "job.run", "admin", "trace", "Admin.audit", "trace.delete", None])
def test_unlisted_actions_denied(action):
    cfg = demo_config()
    assert not any(authz.allowed(i, action or "", cfg) for i in (VIEWER, OPERATOR, ADMIN))


def test_any_admin_action_is_admin_only():
    cfg = demo_config()
    assert authz.allowed(ADMIN, "admin.anything", cfg)
    assert not authz.allowed(OPERATOR, "admin.anything", cfg)


def test_unknown_role_gets_nothing():
    odd = Identity("oidc:x", "x", "superuser")
    cfg = demo_config()
    assert authz.permissions(odd, cfg) == []
    assert not authz.may_run(odd, "viewer")
    assert not authz.can_see(odd, "oidc:x", True)
    assert not authz.can_change(odd, "oidc:x")


def test_may_run_by_kind_role():
    assert [authz.may_run(i, "operator") for i in (VIEWER, OPERATOR, ADMIN)] == [False, True, True]
    assert [authz.may_run(i, "admin") for i in (VIEWER, OPERATOR, ADMIN)] == [False, False, True]
    assert [authz.may_run(i, "viewer") for i in (VIEWER, OPERATOR, ADMIN)] == [True, True, True]
    assert not authz.may_run(ADMIN, "root")


def test_visibility_owner_shared_admin():
    assert authz.can_see(OPERATOR, "oidc:o", False)
    assert not authz.can_see(OPERATOR, "oidc:v", False)
    assert authz.can_see(OPERATOR, "oidc:v", True)
    assert authz.can_see(ADMIN, "oidc:v", False)
    assert authz.can_see(VIEWER, SYSTEM.id, True)
    assert not authz.can_see(VIEWER, SYSTEM.id, False)


def test_change_owner_or_admin_only():
    assert authz.can_change(VIEWER, "oidc:v")
    assert not authz.can_change(VIEWER, "oidc:o")
    assert authz.can_change(ADMIN, "oidc:o")
    assert not authz.can_change(OPERATOR, SYSTEM.id)


def test_permissions_lists_held_actions():
    cfg = demo_config()
    assert "trace.run" not in authz.permissions(VIEWER, cfg)
    assert "page" in authz.permissions(VIEWER, cfg)
    assert set(authz.permissions(ADMIN, cfg)) == set(TABLE)
    assert "console" not in authz.permissions(OPERATOR, cfg)


def test_every_central_file_parses_as_python_310():
    root = Path(__file__).resolve().parent.parent / "src" / "norn_central"
    files = sorted(root.rglob("*.py"))
    assert files
    for f in files:
        ast.parse(f.read_text(), filename=str(f), feature_version=(3, 10))
