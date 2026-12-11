"""What a role may do (docs/central-spec.md 6.3). The table is data; anything not in it is denied."""
from __future__ import annotations

ROLES = ("viewer", "operator", "admin")

# action -> lowest role. "console" is operator only when cfg.console_operators; admin otherwise.
MIN_ROLE = {
    "page": "viewer", "me": "viewer", "kinds.list": "viewer",
    "trace.view": "viewer", "trace.share": "viewer",
    "trace.run": "operator", "trace.cancel": "operator",
    "map.evidence": "operator",
    "console": "admin",
    "job.view": "viewer", "job.cancel": "viewer", "job.share": "viewer",
    "routes.view": "viewer", "routes.lookup": "viewer", "routes.diff": "viewer",
    "routes.collect": "operator",
    "estate.view": "viewer",
    "admin.audit": "admin", "admin.schedules": "admin", "admin.config": "admin", "admin.topology": "admin",
}


def _rank(role) -> int:
    return ROLES.index(role) if role in ROLES else -1


def _role(identity) -> str | None:
    role = getattr(identity, "role", None)
    return role if role in ROLES else None


def _min_role(action: str, cfg) -> str | None:
    """The lowest role for an action, or None for an unknown one (deny by default, C5). Any `admin.*` is admin."""
    if action == "console":
        return "operator" if getattr(cfg, "console_operators", False) else "admin"
    if action.startswith("admin.") and len(action) > len("admin."):
        return "admin"
    return MIN_ROLE.get(action)


def allowed(identity, action: str, cfg) -> bool:
    """True when the role may do the action at all. Ownership is a separate question (can_see, can_change).
    `job.run` depends on the kind: use may_run."""
    need = _min_role(action, cfg)
    return need is not None and _rank(_role(identity)) >= _rank(need)


def may_run(identity, kind_role: str) -> bool:
    return kind_role in ROLES and _rank(_role(identity)) >= _rank(kind_role)


def can_see(identity, owner_id: str, shared: bool) -> bool:
    """Ownership (C6): the owner, anyone when it is shared, and admins. The caller audits an admin's read of a
    private item (`admin_read`)."""
    role = _role(identity)
    if role is None:
        return False
    return role == "admin" or bool(shared) or getattr(identity, "id", None) == owner_id


def can_change(identity, owner_id: str) -> bool:
    """Sharing and cancelling: the owner or an admin."""
    role = _role(identity)
    if role is None:
        return False
    return role == "admin" or getattr(identity, "id", None) == owner_id


def permissions(identity, cfg) -> list[str]:
    """The actions this identity may take, for `/api/me` and the bootstrap, so pages hide what would be refused."""
    return sorted(a for a in MIN_ROLE if allowed(identity, a, cfg))
