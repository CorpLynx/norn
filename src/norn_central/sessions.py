"""Name-and-password sign-in: users file, scrypt, guessing limits and sessions (docs/central-spec.md 16).

Shared with SAML later: the session half (create, look up, end) does not care where the identity came from.
Passwords, hashes and cookie values never reach a log line, an audit record or an error message (rule C13).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import logging
import math
import os
import re
import secrets
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from norn import audit

from .authn import AuthError, Identity
from .authz import ROLES

log = logging.getLogger("norn_central.sessions")

COOKIE = "norn_session"
SCRYPT_N, SCRYPT_R, SCRYPT_P, DKLEN, SALT_LEN = 2**15, 8, 1, 32, 16
MIN_PASSWORD, MAX_PASSWORD = 12, 1024
MAX_N, MAX_R, MAX_P = 2**16, 16, 4                    # upper bounds: a users file must not be able to exhaust memory
NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")
USER_KEYS = {"name", "display", "role", "password"}
RELOAD_EVERY = 30.0
TOUCH_EVERY = 60.0
LOGIN_SLOTS = 4
LOGIN_WAIT = 5.0
WINDOW = 15 * 60
NAME_LIMIT, ADDR_LIMIT = 5, 20
MAX_KEYS = 10_000
TOKEN_MAX = 128
# A fixed hash for names that do not exist, so the answer takes as long as for one that does.
DUMMY_HASH = "scrypt$32768$8$1$Ujcx2l0CV0dlgjHBNcBGOA==$ee4HHTtbvIZ+gEToHuYvSB8wKecuUvZBKLgIjnt4cas="


# ---- hashes --------------------------------------------------------------------------------------
def _maxmem(n: int, r: int, p: int) -> int:
    return max(64 << 20, 129 * n * r + 128 * r * p + (1 << 20))


def _scrypt(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=_maxmem(n, r, p), dklen=dklen)


def hash_password(password: str) -> str:
    salt = os.urandom(SALT_LEN)
    key = _scrypt(password.encode("utf-8"), salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, DKLEN)
    return "$".join(["scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
                     base64.b64encode(salt).decode(), base64.b64encode(key).decode()])


def parse_hash(text: Any) -> tuple[int, int, int, bytes, bytes]:
    """(n, r, p, salt, key) or ValueError. The message never contains the hash."""
    parts = text.split("$") if isinstance(text, str) else []
    if len(parts) != 6 or parts[0] != "scrypt":
        raise ValueError("not a scrypt$n$r$p$salt$hash string")
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, key = base64.b64decode(parts[4], validate=True), base64.b64decode(parts[5], validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("not a scrypt$n$r$p$salt$hash string") from None
    if not (SCRYPT_N <= n <= MAX_N and n & (n - 1) == 0):
        raise ValueError(f"scrypt n must be a power of two from {SCRYPT_N} to {MAX_N}")
    if not SCRYPT_R <= r <= MAX_R or not 1 <= p <= MAX_P:
        raise ValueError("scrypt r must be 8..16 and p 1..4")
    if len(salt) < SALT_LEN or len(salt) > 64 or not DKLEN <= len(key) <= 64:
        raise ValueError("salt must be 16 to 64 bytes and the hash 32 to 64 bytes")
    return n, r, p, salt, key


def verify_hash(password: str, stored: str) -> bool:
    n, r, p, salt, key = parse_hash(stored)
    got = _scrypt(password.encode("utf-8"), salt, n, r, p, len(key))
    return hmac.compare_digest(got, key)


# ---- users file ----------------------------------------------------------------------------------
@dataclass(frozen=True)
class UserEntry:
    name: str
    display: str | None
    role: str
    password: str

    def __repr__(self) -> str:                         # a hash must not appear in a traceback
        return f"UserEntry(name={self.name!r}, role={self.role!r})"


def _label(name: Any) -> str:
    return repr(name if isinstance(name, str) else str(type(name).__name__))[:48]


def resolve_users_file(path: Path) -> tuple[Path | None, list[str]]:
    """The real file behind `path`. Kubernetes mounts a Secret as symlinks (users.yaml -> ..data/users.yaml ->
    ..<timestamp>/users.yaml), so symlinks are followed, but only to a regular file inside the file's own directory."""
    path = Path(path)
    try:
        directory = Path(os.path.realpath(path.parent))
        target = Path(os.path.realpath(path))
        st = os.stat(target)
    except OSError as exc:
        return None, [f"users file {path}: cannot read: {exc.strerror or exc}"]
    if not (target == directory or directory in target.parents):
        return None, [f"users file {path} points outside its directory; refusing to follow it"]
    if not stat.S_ISREG(st.st_mode):
        return None, [f"users file {path} is not a regular file"]
    if st.st_mode & 0o007:
        return None, [f"users file {path} is readable by others (mode {stat.S_IMODE(st.st_mode):04o}); "
                      "remove world access"]
    return target, []


def parse_users(raw: Any) -> tuple[list[UserEntry], list[str]]:
    problems: list[str] = []
    items = raw.get("users") if isinstance(raw, dict) else None
    if not isinstance(items, list) or not items:
        return [], ["users file: users must be a non-empty list"]
    users: list[UserEntry] = []
    seen: set[str] = set()
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            problems.append(f"users[{i}] must be a mapping")
            continue
        name = item.get("name")
        label = f"user {_label(name)}" if isinstance(name, str) else f"users[{i}]"
        n = len(problems)
        if not isinstance(name, str) or not NAME_RE.match(name):
            problems.append(f"{label}: name must match [a-z][a-z0-9._-]{{1,63}}")
        elif name in seen:
            problems.append(f"{label}: name is listed twice")
        else:
            seen.add(name)
        extra = set(item) - USER_KEYS
        if extra:
            problems.append(f"{label}: unknown keys {sorted(str(k) for k in extra)}")
        display = item.get("display")
        if display is not None and (not isinstance(display, str) or not 1 <= len(display) <= 80
                                    or not display.isprintable()):
            problems.append(f"{label}: display must be 1 to 80 printable characters")
        if item.get("role") not in ROLES:
            problems.append(f"{label}: role must be viewer, operator or admin")
        try:
            parse_hash(item.get("password"))
        except ValueError as exc:
            problems.append(f"{label}: password {exc}")
        if len(problems) == n:
            users.append(UserEntry(name, display, item["role"], item["password"]))
    if not problems and not any(u.role == "admin" for u in users):
        problems.append("users file: at least one user must be an admin")
    return users, problems


@dataclass(frozen=True)
class UsersData:
    users: dict
    signature: tuple


def load_users(path: Path) -> tuple[UsersData | None, list[str]]:
    target, problems = resolve_users_file(path)
    if target is None:
        return None, problems
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            raw = yaml.safe_load(fh.read(1_000_000))
    except OSError as exc:
        return None, [f"users file {path}: cannot read: {exc.strerror or exc}"]
    except yaml.YAMLError:
        return None, [f"users file {path}: invalid YAML"]
    users, problems = parse_users(raw)
    if problems:
        return None, problems
    return UsersData({u.name: u for u in users}, (str(target), st.st_mtime_ns, st.st_size)), []


class UserStore:
    """The users file, read again when its target or mtime changes (checked at most every `interval` seconds)."""

    def __init__(self, path: Path, *, clock=time.time, interval: float = RELOAD_EVERY):
        self.path, self._clock, self.interval = Path(path), clock, interval
        data, problems = load_users(self.path)
        if data is None:
            from .config import ConfigError
            raise ConfigError(problems)
        self._data = data
        self._checked = clock()
        self._lock = threading.Lock()

    def get(self, name: str) -> UserEntry | None:
        return self._data.users.get(name)

    def refresh(self) -> set[str]:
        """Reload if due. Returns the names removed or whose role or password changed."""
        now = self._clock()
        with self._lock:
            if now - self._checked < self.interval:
                return set()
            self._checked = now
            target, problems = resolve_users_file(self.path)
            if target is None:
                log.warning("users file not reloaded: %s", problems[0] if problems else "unreadable")
                return set()
            try:
                st = os.stat(target)
            except OSError:
                return set()
            if (str(target), st.st_mtime_ns, st.st_size) == self._data.signature:
                return set()
            data, problems = load_users(self.path)
            if data is None:
                log.warning("users file changed but not reloaded: %d problem(s); keeping the previous users",
                            len(problems))
                self._data = UsersData(self._data.users, (str(target), st.st_mtime_ns, st.st_size))
                return set()
            old, self._data = self._data.users, data
            return {n for n, u in old.items()
                    if n not in data.users or data.users[n].role != u.role or data.users[n].password != u.password}


# ---- guessing ------------------------------------------------------------------------------------
_NAME_KEY = secrets.token_bytes(32)   # per process: unknown names in the audit trail are not reversible

class _Guard:
    """Failures per key in a window; `limit` of them lock the key for the window."""

    def __init__(self, limit: int):
        self.limit = limit
        self._fails: dict[str, deque] = {}
        self._locked: dict[str, float] = {}
        self._lock = threading.Lock()

    def retry_after(self, key: str, now: float) -> int:
        with self._lock:
            until = self._locked.get(key, 0.0)
            if until > now:
                return max(1, math.ceil(until - now))
            self._locked.pop(key, None)
            return 0

    def fail(self, key: str, now: float) -> None:
        with self._lock:
            q = self._fails.setdefault(key, deque())
            q.append(now)
            while q and q[0] <= now - WINDOW:
                q.popleft()
            if len(q) >= self.limit:
                self._locked[key] = now + WINDOW
                q.clear()
            if len(self._fails) + len(self._locked) > MAX_KEYS:
                self._trim(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)

    def _trim(self, now: float) -> None:
        for k in [k for k, q in self._fails.items() if not q or q[-1] <= now - WINDOW]:
            del self._fails[k]
        for k in [k for k, t in self._locked.items() if t <= now]:
            del self._locked[k]
        while len(self._fails) > MAX_KEYS // 2:
            del self._fails[next(iter(self._fails))]


class LoginRefused(Exception):
    """status 401 (wrong name or password) or 429 (locked or busy; `retry_after` seconds)."""

    def __init__(self, status: int, retry_after: int = 0):
        super().__init__(str(status))
        self.status, self.retry_after = status, retry_after


# ---- request helpers -----------------------------------------------------------------------------
def cookie_token(headers: Any) -> str | None:
    value = None
    for key in headers.keys():
        if str(key).lower() == "cookie":
            value = headers[key]
            break
    if not isinstance(value, str):
        return None
    for part in value.split(";"):
        name, _, tok = part.strip().partition("=")
        if name == COOKIE:
            return tok if 0 < len(tok) <= TOKEN_MAX else None
    return None


def cookie_header(token: str | None) -> str:
    base = f"{COOKIE}={token or ''}; HttpOnly; Secure; SameSite=Lax; Path=/"
    return base if token else base + "; Max-Age=0"


def safe_next(value: Any) -> str:
    """A local path only: starts with one `/`, no backslash, no control or space characters."""
    if (isinstance(value, str) and 0 < len(value) <= 512 and value.startswith("/") and not value.startswith("//")
            and "\\" not in value and all(c.isprintable() and not c.isspace() for c in value)):
        return value
    return "/"


def client_address(peer: str, forwarded: str | None, trusted: tuple) -> str:
    """The socket peer; behind a trusted proxy, the right-most X-Forwarded-For entry."""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if forwarded and any(addr in net for net in trusted):
        last = forwarded.split(",")[-1].strip()
        try:
            return str(ipaddress.ip_address(last))
        except ValueError:
            return peer
    return peer


# ---- the service ---------------------------------------------------------------------------------
class SessionService:
    """Sign in, identify and sign out for `local` mode (spec 16). The cookie token is random; only its sha256 is stored.

    The role is never kept in a session: `identify` reads it from the users file each time, so a changed role or a
    removed user takes effect at the next request. Written so SAML can create sessions through the same table."""

    def __init__(self, store: Any, users: UserStore, *, session_hours: int, idle_minutes: int, trusted: tuple = (),
                 clock=time.time, slots: int = LOGIN_SLOTS, wait: float = LOGIN_WAIT):
        self.store, self.users, self.clock = store, users, clock
        self.session_seconds, self.idle_seconds = session_hours * 3600, idle_minutes * 60
        self.trusted = tuple(ipaddress.ip_network(t, strict=False) for t in trusted)
        self._slots, self._wait = threading.BoundedSemaphore(slots), wait
        self._names, self._addrs = _Guard(NAME_LIMIT), _Guard(ADDR_LIMIT)

    # -- sign in -------------------------------------------------------------------------------
    def login(self, name: str, password: str, ip: str, agent: str = "") -> tuple[str, Identity]:
        """Check a password and start a session: (cookie token, Identity). Raises LoginRefused with 401 for any wrong
        name or password (one answer, C13) or 429 when locked or busy. Failures count per name and per address."""
        self._refresh()
        key = name.strip().lower()[:64]
        now = self.clock()
        wait = max(self._addrs.retry_after(ip, now), self._names.retry_after(key, now))
        if wait:
            self._failed(key, "locked", ip)
            raise LoginRefused(429, wait)
        if not self._slots.acquire(timeout=self._wait):
            raise LoginRefused(429, max(1, int(self._wait)))
        try:
            entry = self.users.get(key)
            ok = self._check(password, entry)
        finally:
            self._slots.release()
        now = self.clock()
        if not ok or entry is None:
            self._names.fail(key, now)
            self._addrs.fail(ip, now)
            self._failed(key, "wrong" if entry else "unknown", ip)
            raise LoginRefused(401)
        self._names.clear(key)
        token = secrets.token_urlsafe(32)
        self.store.add_session(self._sid(token), entry.name, now, ip[:64], agent[:200], "local")
        who = self._identity(entry)
        with audit.actor(who.id, who.name, who.role):
            audit.event("login_ok", source="local", ip=ip)
        return token, who

    @staticmethod
    def _check(password: str, entry: UserEntry | None) -> bool:
        # An unknown name is checked against DUMMY_HASH so the time taken does not reveal whether the name exists.
        if len(password) > MAX_PASSWORD:
            return False
        stored = entry.password if entry else DUMMY_HASH
        return verify_hash(password, stored) and entry is not None

    def _failed(self, key: str, reason: str, ip: str) -> None:
        """A known name is recorded as is. Anything else may be a password typed into the name field (C13), so it is
        recorded only as a keyed hash: repeated guesses at one name still group together, and the text cannot be
        recovered, not even by trying a dictionary, without this process's key."""
        name = key if self.users.get(key) is not None else "unknown:" + hmac.new(_NAME_KEY, key.encode(), "sha256").hexdigest()[:16]
        audit.event("login_failed", status="denied", name=name, reason=reason, ip=ip)

    # -- who is calling ------------------------------------------------------------------------
    def identify(self, token: str | None) -> Identity:
        """The Identity for a cookie token, else AuthError(401, "signed_out"). Every `_end` call below raises."""
        self._refresh()
        if not token:
            raise AuthError(401, "signed_out")
        sid = self._sid(token)
        row = self.store.get_session(sid)
        if row is None:
            raise AuthError(401, "signed_out")
        now = self.clock()
        if now >= row["created"] + self.session_seconds:
            self._end(sid, row, "expired")
        if now - row["last_seen"] >= self.idle_seconds:
            self._end(sid, row, "idle")
        entry = self.users.get(row["user"])
        if entry is None:
            self._end(sid, row, "user_changed")
        if now - row["last_seen"] >= TOUCH_EVERY:
            self.store.touch_session(sid, now)
        return self._identity(entry)

    def end(self, token: str | None) -> bool:
        """Sign out. The `logout` audit record is the caller's (it knows the actor)."""
        return bool(token) and self.store.delete_session(self._sid(token)) > 0

    def revoke(self, user: str) -> int:
        rows = self.store.delete_user_sessions(user)
        for row in rows:
            audit.event("session_ended", user=user, source=row["source"], reason="revoked")
        return len(rows)

    def listing(self) -> list[dict]:
        return [{k: r[k] for k in ("user", "created", "last_seen", "ip", "source")}
                for r in self.store.list_sessions()]

    def purge(self) -> int:
        return self.store.purge_sessions(self.clock() - self.session_seconds)

    # -- internals -----------------------------------------------------------------------------
    def _refresh(self) -> None:
        for user in self.users.refresh():
            for row in self.store.delete_user_sessions(user):
                audit.event("session_ended", user=user, source=row["source"], reason="user_changed")

    def _end(self, sid: str, row: dict, reason: str) -> None:
        if self.store.delete_session(sid):
            audit.event("session_ended", user=row["user"], source=row["source"], reason=reason)
        raise AuthError(401, "signed_out")

    @staticmethod
    def _sid(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def _identity(entry: UserEntry) -> Identity:
        return Identity(f"local:{entry.name}", entry.display or entry.name, entry.role)
