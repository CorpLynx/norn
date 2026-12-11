"""Norn Central configuration (central.yaml). Every problem is collected, then reported together; all fail closed."""
from __future__ import annotations

import ipaddress
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from .authz import ROLES

DEV_URL = "http://127.0.0.1"
MIN_EVERY_SECONDS = 15 * 60
_UNITS = {"m": 60, "h": 3600, "d": 86400}
_EVERY_RE = re.compile(r"^(\d{1,5})([mhd])$")
_AT_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


class ConfigError(Exception):
    """Every problem found in central.yaml (or the users file), so an operator fixes them in one pass."""

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


@dataclass(frozen=True)
class DevUser:
    name: str
    role: str


@dataclass(frozen=True)
class Limits:
    traces_per_user: int = 2
    traces_total: int = 6
    jobs_per_user: int = 3
    jobs_running: int = 4
    queue_max: int = 50


@dataclass(frozen=True)
class Schedule:
    name: str
    kind: str
    at: str | None = None            # "HH:MM", daily, UTC
    every: str | None = None         # "<n>m|h|d"
    enabled: bool = True

    @property
    def every_seconds(self) -> int | None:
        m = _EVERY_RE.match(self.every or "")
        return int(m.group(1)) * _UNITS[m.group(2)] if m else None


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    audience: str
    jwks_url: str
    tenant_id: str | None = None
    roles_claim: str = "roles"
    role_map: dict = field(default_factory=dict)          # token role value -> viewer | operator | admin
    id_claims: tuple = ("oid", "sub")
    name_claims: tuple = ("preferred_username", "name", "email")


@dataclass(frozen=True)
class CentralConfig:
    """The whole validated configuration. Built only by `load_config` or `demo_config`; never edited afterwards.

    `auth_mode` decides who proves identity: "proxy-oidc" (signed token from the sidecar), "local" (name and password
    checked here, spec 16) or "dev" (a named demo user, `--demo` only). Fields after `listen` belong to local mode."""

    public_url: str
    port: int
    data_dir: Path
    inventory: Path | None
    auth_mode: str                                        # "proxy-oidc" | "dev" | "local"
    oidc: OidcConfig | None = None
    dev_users: tuple = ()
    console_operators: bool = False
    limits: Limits = field(default_factory=Limits)
    device_slots: dict = field(default_factory=lambda: {"ssh": 2, "panos": 4})
    retention_days: int = 30
    routes_keep: int = 30
    schedules: tuple = ()
    listen: str = "127.0.0.1"                             # anything else only in local mode (spec 16.2)
    trusted_proxies: tuple = ()                           # CIDR strings whose X-Forwarded-For is believed
    users_file: Path | None = None
    session_hours: int = 12
    idle_minutes: int = 60


def default_schedules() -> tuple:
    return (
        Schedule("routes", "routes.collect", at="02:00"),
        Schedule("aws-map", "aws.map", every="6h"),
        Schedule("topology", "topology.crawl", every="1d", enabled=False),
    )


def default_data_dir() -> Path:
    env = os.environ.get("NORN_CENTRAL_DATA")
    return Path(env).expanduser() if env else Path("~/.local/state/norn-central-demo").expanduser()


def demo_config() -> CentralConfig:
    """The built-in config for `norn-central --demo`: loopback, dev sign-in, three fixed users, the demo lab."""
    return CentralConfig(
        public_url="http://127.0.0.1:8765", port=8765, data_dir=default_data_dir(), inventory=None,
        auth_mode="dev",
        dev_users=(DevUser("alice", "operator"), DevUser("bob", "viewer"), DevUser("root", "admin")),
        schedules=default_schedules(),
    )


def check_schedule_kinds(cfg: CentralConfig, known: set[str]) -> list[str]:
    """Problems for schedules whose kind is not a known job kind (the server calls this once kinds exist)."""
    return [f"schedule {s.name!r}: unknown job kind {s.kind!r}" for s in cfg.schedules if s.kind not in known]


def load_config(path: Path | str | None, *, demo: bool) -> CentralConfig:
    """Read and check central.yaml. Raises ConfigError listing every problem; never returns a half-valid config.

    Note the side effects of a successful check: `data_dir` is created (0700) if missing, and in local mode the users
    file is parsed too. With `path` None only `--demo` is allowed."""
    if path is None:
        if demo:
            return demo_config()
        raise ConfigError(["no config file given (pass --config); only --demo runs without one"])
    path = Path(path).expanduser()
    try:
        raw = yaml.safe_load(path.read_text())
    except OSError as exc:
        raise ConfigError([f"{path}: cannot read: {exc.strerror or exc}"]) from None
    except yaml.YAMLError:
        raise ConfigError([f"{path}: invalid YAML"]) from None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError([f"{path}: top level must be a mapping"])
    # Each _check helper appends to `problems` and carries on, so one run reports everything that is wrong.
    problems: list[str] = []
    cfg = _build(raw, demo, problems)
    if problems or cfg is None:
        raise ConfigError(problems or ["invalid configuration"])
    return cfg


def _int(value: Any, name: str, lo: int, hi: int | None, problems: list[str]) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo or (hi is not None and value > hi):
        rng = f"{lo}..{hi}" if hi is not None else f">= {lo}"
        problems.append(f"{name} must be an integer {rng}")
        return None
    return value


def _strs(value: Any, name: str, problems: list[str]) -> tuple:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        problems.append(f"{name} must be a non-empty list of strings")
        return ()
    return tuple(value)


def _build(raw: dict, demo: bool, problems: list[str]) -> CentralConfig | None:
    port = raw.get("port", 8765)
    port = _int(port, "port", 1, 65535, problems) or 8765
    auth = raw.get("auth")
    if not isinstance(auth, dict):
        problems.append("auth must be a mapping with a mode")
        auth = {}
    mode = auth.get("mode")
    # C3: `listen` may leave 127.0.0.1 only in local mode; the public_url rules also depend on mode and listen.
    listen = _listen(raw.get("listen", "127.0.0.1"), mode, problems)
    proxies = _proxies(raw.get("trusted_proxies"), problems)
    public_url = raw.get("public_url")
    _check_public_url(public_url, mode, port, problems, listen)
    oidc, dev_users = None, ()
    local: dict = {}
    if mode == "proxy-oidc":
        oidc = _oidc(auth, problems)
    elif mode == "dev":
        if not demo:
            problems.append("auth.mode dev is only allowed with --demo")
        dev_users = _dev_users(auth.get("dev_users"), problems)
    elif mode == "local":
        local = _local(auth, problems)
    else:
        problems.append("auth.mode must be proxy-oidc, dev or local")

    data_dir = _data_dir(raw.get("data_dir"), demo, problems)
    inventory = _inventory(raw.get("inventory"), demo, problems)
    limits = _limits(raw.get("limits"), problems)
    slots = _slots(raw.get("device_slots"), problems)
    retention = _opt_int(raw, "retention_days", 30, 1, problems)
    keep = _opt_int(raw, "routes_keep", 30, 1, problems)
    console = raw.get("console_operators", False)
    if not isinstance(console, bool):
        problems.append("console_operators must be true or false")
        console = False
    schedules = _schedules(raw.get("schedules"), problems)
    if problems:
        return None
    return CentralConfig(
        public_url=public_url.rstrip("/"), port=port, data_dir=data_dir, inventory=inventory, auth_mode=mode,
        oidc=oidc, dev_users=dev_users, console_operators=console, limits=limits, device_slots=slots,
        retention_days=retention, routes_keep=keep, schedules=schedules, listen=listen, trusted_proxies=proxies,
        **local)


def _opt_int(raw: dict, key: str, default: int, lo: int, problems: list[str]) -> int:
    if key not in raw:
        return default
    v = _int(raw[key], key, lo, None, problems)
    return default if v is None else v


def _listen(value: Any, mode: Any, problems: list[str]) -> str:
    if not isinstance(value, str):
        problems.append("listen must be an IPv4 address")
        return "127.0.0.1"
    if mode != "local":
        if value != "127.0.0.1":
            problems.append("listen must be 127.0.0.1 unless auth.mode is local")
        return "127.0.0.1"
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        problems.append("listen must be an IPv4 address")
        return "127.0.0.1"
    return value


def _proxies(value: Any, problems: list[str]) -> tuple:
    if value is None:
        return ()
    if not isinstance(value, list):
        problems.append("trusted_proxies must be a list of CIDR blocks")
        return ()
    out = []
    for item in value:
        try:
            out.append(str(ipaddress.ip_network(item, strict=False)))
        except (ValueError, TypeError):
            problems.append("trusted_proxies entries must be CIDR blocks such as 10.60.0.0/16")
    return tuple(out)


def _local(auth: dict, problems: list[str]) -> dict:
    """Local sign-in: the users file is read and checked here too, so check-config reports everything at once."""
    from .sessions import load_users
    out: dict[str, Any] = {}
    unknown = set(auth) - {"mode", "users_file", "session_hours", "idle_minutes"}
    if unknown:
        problems.append(f"auth: unknown keys for local mode: {sorted(str(k) for k in unknown)}")
    hours = _int(auth.get("session_hours", 12), "auth.session_hours", 1, 24, problems)
    idle = _int(auth.get("idle_minutes", 60), "auth.idle_minutes", 5, 480, problems)
    path = auth.get("users_file")
    if not isinstance(path, str) or not path:
        problems.append("auth.users_file is required in local mode")
    else:
        out["users_file"] = Path(path).expanduser()
        problems.extend(load_users(out["users_file"])[1])
    if hours is not None:
        out["session_hours"] = hours
    if idle is not None:
        out["idle_minutes"] = idle
    return out


def _check_public_url(url: Any, mode: Any, port: int, problems: list[str], listen: str = "127.0.0.1") -> None:
    if not isinstance(url, str) or not url:
        problems.append("public_url is required")
        return
    try:
        parts = urlsplit(url)
        host, uport = parts.hostname, parts.port
    except ValueError:
        problems.append("public_url is not a valid URL")
        return
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        problems.append("public_url must have no path, query or credentials")
    if parts.scheme == "https" and host:
        return
    if mode == "dev" and parts.scheme == "http" and host == "127.0.0.1" and uport == port:
        return
    if mode == "local" and parts.scheme == "http" and host == "127.0.0.1" and uport == port and listen == "127.0.0.1":
        return
    if mode in ("dev", "local"):
        problems.append(f"public_url must be https, or http://127.0.0.1:{port} in {mode} mode"
                        + (" with listen 127.0.0.1" if mode == "local" else ""))
    else:
        problems.append("public_url must be https")


def _oidc(auth: dict, problems: list[str]) -> OidcConfig | None:
    n = len(problems)
    if auth.get("dev_users") is not None:
        problems.append("auth.dev_users must not be set in proxy-oidc mode")
    urls: dict[str, Any] = {}
    for key in ("issuer", "jwks_url"):
        v = auth.get(key)
        parts = urlsplit(v) if isinstance(v, str) else None
        if parts is None or parts.scheme != "https" or not parts.hostname:
            problems.append(f"auth.{key} must be an https URL")
        else:
            urls[key] = parts
    if len(urls) == 2 and urls["issuer"].hostname != urls["jwks_url"].hostname:
        problems.append("auth.jwks_url must be on the same host as auth.issuer")
    audience = auth.get("audience")
    if not isinstance(audience, str) or not audience:
        problems.append("auth.audience is required")
    tenant = auth.get("tenant_id")
    if tenant is not None and (not isinstance(tenant, str) or not tenant):
        problems.append("auth.tenant_id must be a non-empty string")
    claim = auth.get("roles_claim", "roles")
    if not isinstance(claim, str) or not claim:
        problems.append("auth.roles_claim must be a string")
    rmap = auth.get("role_map")
    if not isinstance(rmap, dict) or not rmap:
        problems.append("auth.role_map must be a non-empty mapping")
    elif not all(isinstance(k, str) and v in ROLES for k, v in rmap.items()):
        problems.append("auth.role_map may only map to viewer, operator or admin")
    ids = _strs(auth.get("id_claims", ["oid", "sub"]), "auth.id_claims", problems)
    names = _strs(auth.get("name_claims", ["preferred_username", "name", "email"]), "auth.name_claims", problems)
    if len(problems) > n:
        return None
    return OidcConfig(issuer=auth["issuer"], audience=audience, jwks_url=auth["jwks_url"], tenant_id=tenant,
                      roles_claim=claim, role_map=dict(rmap), id_claims=ids, name_claims=names)


def _dev_users(raw: Any, problems: list[str]) -> tuple:
    if not isinstance(raw, list) or not raw:
        problems.append("auth.dev_users needs at least one user in dev mode")
        return ()
    users, seen = [], set()
    for item in raw:
        name = item.get("name") if isinstance(item, dict) else None
        role = item.get("role") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name or role not in ROLES:
            problems.append("each dev user needs a name and a role of viewer, operator or admin")
        elif name in seen:
            problems.append(f"dev user {name!r} is listed twice")
        else:
            seen.add(name)
            users.append(DevUser(name, role))
    return tuple(users)


def _limits(raw: Any, problems: list[str]) -> Limits:
    if raw is None:
        return Limits()
    if not isinstance(raw, dict):
        problems.append("limits must be a mapping")
        return Limits()
    base = Limits().__dict__
    out = {}
    for key, value in raw.items():
        if key not in base:
            problems.append(f"limits.{key} is not a known limit")
            continue
        v = _int(value, f"limits.{key}", 1, None, problems)
        if v is not None:
            out[key] = v
    return Limits(**{**base, **out})


def _slots(raw: Any, problems: list[str]) -> dict:
    default = {"ssh": 2, "panos": 4}
    if raw is None:
        return default
    if not isinstance(raw, dict):
        problems.append("device_slots must be a mapping")
        return default
    out = {}
    for key, value in raw.items():
        v = _int(value, f"device_slots.{key}", 1, 16, problems)
        if v is not None and isinstance(key, str):
            out[key] = v
    return {**default, **out}


def _schedules(raw: Any, problems: list[str]) -> tuple:
    if raw is None:
        return default_schedules()
    if not isinstance(raw, list):
        problems.append("schedules must be a list")
        return ()
    out, seen = [], set()
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            problems.append(f"schedules[{i}] must be a mapping")
            continue
        name, kind, at, every = item.get("name"), item.get("kind"), item.get("at"), item.get("every")
        label = f"schedule {name!r}" if isinstance(name, str) and name else f"schedules[{i}]"
        n = len(problems)
        if not isinstance(name, str) or not name:
            problems.append(f"{label}: name is required")
        elif name in seen:
            problems.append(f"{label}: duplicate name")
        seen.add(name)
        if not isinstance(kind, str) or not kind:
            problems.append(f"{label}: kind is required")
        if (at is None) == (every is None):
            problems.append(f"{label}: give exactly one of at or every")
        if at is not None and (not isinstance(at, str) or not _AT_RE.match(at)):
            problems.append(f"{label}: at must be HH:MM")
        if every is not None:
            m = _EVERY_RE.match(every) if isinstance(every, str) else None
            if not m:
                problems.append(f"{label}: every must be <n>m, <n>h or <n>d")
            elif int(m.group(1)) * _UNITS[m.group(2)] < MIN_EVERY_SECONDS:
                problems.append(f"{label}: every must be at least 15m")
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            problems.append(f"{label}: enabled must be true or false")
        if len(problems) == n:
            out.append(Schedule(name, kind, at=at, every=every, enabled=enabled))
    return tuple(out)


def _data_dir(value: Any, demo: bool, problems: list[str]) -> Path:
    if value is None and demo:
        value = str(default_data_dir())
    if not isinstance(value, str) or not value:
        problems.append("data_dir is required")
        return Path()
    path = Path(value).expanduser()
    # lstat, not stat: a symlink is refused rather than followed (C9). A missing directory is created 0700.
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            os.mkdir(path, 0o700)
            os.chmod(path, 0o700)                  # the umask may have narrowed or the mode ignored it
        except OSError as exc:
            problems.append(f"data_dir {path} cannot be created: {exc.strerror or exc}")
        return path
    except OSError as exc:
        problems.append(f"data_dir {path} cannot be checked: {exc.strerror or exc}")
        return path
    if stat.S_ISLNK(st.st_mode):
        problems.append(f"data_dir {path} is a symlink; refusing to follow it")
    elif not stat.S_ISDIR(st.st_mode):
        problems.append(f"data_dir {path} is not a directory")
    elif st.st_uid != os.geteuid():
        problems.append(f"data_dir {path} is not owned by the user running Norn Central")
    elif st.st_mode & 0o077:
        problems.append(f"data_dir {path} is accessible to group or others (mode {stat.S_IMODE(st.st_mode):04o}); "
                        "it must be 0700")
    return path


def _inventory(value: Any, demo: bool, problems: list[str]) -> Path | None:
    if demo:
        return None
    from norn.errors import CredentialError, NornError
    from norn.inventory import load_inventory
    if value is not None and (not isinstance(value, str) or not value):
        problems.append("inventory must be a path")
        return None
    path = Path(value).expanduser() if value else None
    try:
        inv = load_inventory(path)
    except NornError as exc:
        problems.append(f"inventory: {exc}")
        return path
    except Exception as exc:                       # a malformed file must not leave a traceback
        problems.append(f"inventory: {type(exc).__name__}: {exc}")
        return path
    # Norn's own check: with AWS accounts configured, the session policy must load or startup fails closed.
    if inv.aws_accounts:
        try:
            from norn.drivers.aws import session_policy
            session_policy()
        except CredentialError as exc:
            problems.append(f"aws session policy: {exc}")
    return Path(inv.path) if getattr(inv, "path", None) else path
