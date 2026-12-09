"""Who is calling: a signed ID token from the sidecar (or a named dev user with --demo). Nothing else identifies anyone.

Plain identity headers (X-Forwarded-User and friends) are never read. The token is never logged or echoed.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import jwt

from .authz import ROLES
from .config import CentralConfig, OidcConfig

LEEWAY = 120
JWKS_TIMEOUT = 5.0
JWKS_MIN_INTERVAL = 60.0
JWKS_MAX_BYTES = 1_000_000
MAX_TOKEN_CHARS = 16_384
DEV_HEADER = "x-norn-dev-user"
PLAIN_IDENTITY_HEADERS = ("x-forwarded-user", "x-forwarded-email", "x-forwarded-groups",
                          "x-forwarded-preferred-username")


@dataclass(frozen=True)
class Identity:
    id: str
    name: str
    role: str


SYSTEM = Identity("system:scheduler", "scheduler", "admin")


class AuthError(Exception):
    def __init__(self, status: int, reason: str):
        self.status = status
        self.reason = reason
        super().__init__(reason)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_jwks_url(url: str, timeout: float = JWKS_TIMEOUT) -> dict:
    """GET a JWKS document. Redirects are refused (a 3xx is an error), so the keys come from the configured host."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "norn-central"})
    with opener.open(req, timeout=timeout) as resp:
        body = resp.read(JWKS_MAX_BYTES + 1)
    if len(body) > JWKS_MAX_BYTES:
        raise ValueError("JWKS document too large")
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise ValueError("JWKS document is not an object")
    return doc


class Verifier:
    """Checks the ID token oauth2-proxy forwards on every request (proxy-oidc mode, spec 6.2).

    RS256 only, keys from the configured JWKS URL, cached. Nothing here trusts a header other than the token."""

    def __init__(self, oidc: OidcConfig, fetch_jwks: Callable[[str], dict] | None = None, clock=time.time):
        self.oidc = oidc
        self._fetch = fetch_jwks or fetch_jwks_url
        self._clock = clock
        self._keys: dict[str, object] = {}
        self._fetched_at: float | None = None
        self._lock = threading.Lock()

    def _key_for(self, kid: str):
        # One lock covers the cache and the refetch limit: at most one JWKS fetch a minute, so an attacker sending
        # random `kid` values cannot make Norn Central hammer the identity provider.
        with self._lock:
            key = self._keys.get(kid)
            if key is not None:
                return key
            now = self._clock()
            if self._fetched_at is not None and now - self._fetched_at < JWKS_MIN_INTERVAL:
                raise AuthError(401, "unknown_key")
            self._fetched_at = now                      # counted even on failure, so a dead IdP is not hammered
            try:
                doc = self._fetch(self.oidc.jwks_url)
                self._keys = self._parse(doc)
            except Exception:
                raise AuthError(401, "unknown_key") from None
            key = self._keys.get(kid)
            if key is None:
                raise AuthError(401, "unknown_key")
            return key

    @staticmethod
    def _parse(doc: dict) -> dict:
        keys = {}
        for jwk in doc.get("keys") or []:
            if not isinstance(jwk, dict) or jwk.get("kty") != "RSA" or jwk.get("use", "sig") != "sig":
                continue
            kid = jwk.get("kid")
            if not isinstance(kid, str) or not kid:
                continue
            try:
                keys[kid] = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
            except Exception:
                continue
        return keys

    def verify(self, token: str) -> Identity:
        """The Identity for a valid token, else AuthError (401, or 403 `no_role`). The token is never logged."""
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            raise AuthError(401, "missing_token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthError(401, "bad_token") from None
        kid = header.get("kid")
        if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
            raise AuthError(401, "bad_token")
        key = self._key_for(kid)
        oidc = self.oidc
        # The algorithm list is fixed, never read from the token's own header (blocks `alg: none` and HS256 tricks).
        try:
            claims = jwt.decode(
                token, key, algorithms=["RS256"], audience=oidc.audience, issuer=oidc.issuer, leeway=LEEWAY,
                options={"require": ["exp", "iat"], "verify_exp": False, "verify_iat": False,
                         "verify_nbf": False})                # times are checked below against the injected clock
        except jwt.InvalidAudienceError:
            raise AuthError(401, "wrong_audience") from None
        except jwt.InvalidIssuerError:
            raise AuthError(401, "wrong_issuer") from None
        except jwt.PyJWTError:
            raise AuthError(401, "bad_token") from None
        self._check_times(claims)
        if oidc.tenant_id is not None and claims.get("tid") != oidc.tenant_id:
            raise AuthError(401, "wrong_tenant")
        return Identity(self._identity_id(claims), self._display_name(claims), self._role(claims))

    def _check_times(self, claims: dict) -> None:
        now = self._clock()
        try:
            exp, iat = float(claims["exp"]), float(claims["iat"])
            nbf = float(claims["nbf"]) if "nbf" in claims else None
        except (TypeError, ValueError):
            raise AuthError(401, "bad_token") from None
        if exp + LEEWAY <= now:
            raise AuthError(401, "expired")
        if iat - LEEWAY > now or (nbf is not None and nbf - LEEWAY > now):
            raise AuthError(401, "bad_token")

    def _identity_id(self, claims: dict) -> str:
        # The key is an immutable id claim (oid, sub), never an email or username, which an admin can reuse or change.
        for name in self.oidc.id_claims:
            value = claims.get(name)
            if isinstance(value, str) and value.strip():
                return "oidc:" + value.strip()
        raise AuthError(401, "bad_token")

    def _display_name(self, claims: dict) -> str:
        for name in self.oidc.name_claims:
            value = claims.get(name)
            if isinstance(value, str) and value.strip():
                return "".join(c for c in value if c.isprintable())[:100].strip() or "user"
        return "user"

    def _role(self, claims: dict) -> str:
        raw = claims.get(self.oidc.roles_claim)
        values = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
        mapped = [self.oidc.role_map.get(v) for v in values if isinstance(v, str)]
        ranks = [ROLES.index(r) for r in mapped if r in ROLES]
        if not ranks:
            raise AuthError(403, "no_role")
        return ROLES[max(ranks)]


def plain_identity_headers(headers: Mapping[str, str]) -> list[str]:
    """Names of identity headers a caller sent that Norn Central ignores (the server logs access_denied)."""
    present = {str(k).lower() for k in headers.keys()}
    return [h for h in PLAIN_IDENTITY_HEADERS if h in present]


def identify(headers: Mapping[str, str], cfg: CentralConfig, verifier: Verifier | None,
             sessions: Any = None) -> Identity:
    """Who is calling, by the configured mode (C2): session cookie (local), dev header (dev), bearer token
    (proxy-oidc). Raises AuthError. This is the only place identity is decided."""
    lowered = {str(k).lower(): v for k, v in headers.items()}
    if cfg.auth_mode == "local":                        # the norn_session cookie, nothing else (spec 16.4)
        if sessions is None:
            raise RuntimeError("no session service configured")
        from .sessions import cookie_token
        return sessions.identify(cookie_token(lowered))
    if cfg.auth_mode == "dev":
        name = lowered.get(DEV_HEADER)
        if not name:
            raise AuthError(401, "missing_token")
        for user in cfg.dev_users:
            if user.name == name:
                return Identity("dev:" + user.name, user.name, user.role)
        raise AuthError(401, "unknown_dev_user")
    if cfg.auth_mode != "proxy-oidc" or verifier is None:
        raise RuntimeError("no token verifier configured")
    auth = lowered.get("authorization")
    parts = auth.split(" ") if isinstance(auth, str) else []
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise AuthError(401, "missing_token")
    return verifier.verify(parts[1])
