import base64
import dataclasses
import json
import threading
import time
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from norn_central import authn
from norn_central.authn import SYSTEM, AuthError, Identity, Verifier, identify
from norn_central.config import OidcConfig, demo_config

ISS = "https://login.example.internal/tid/v2.0"
AUD = "client-123"
TID = "tenant-1"
URL = "https://login.example.internal/tid/keys"
ROLE_MAP = {"norn.viewer": "viewer", "norn.operator": "operator", "norn.admin": "admin"}


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


KEY, OTHER = _key(), _key()


def _jwk(key, kid):
    d = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    d.update(kid=kid, use="sig", alg="RS256")
    return d


@pytest.fixture
def oidc():
    return OidcConfig(issuer=ISS, audience=AUD, jwks_url=URL, tenant_id=TID, role_map=dict(ROLE_MAP))


class Jwks:
    def __init__(self, *keys):
        self.keys = list(keys)
        self.calls = 0

    def __call__(self, url):
        assert url == URL
        self.calls += 1
        return {"keys": list(self.keys)}


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def jwks():
    return Jwks(_jwk(KEY, "k1"))


@pytest.fixture
def verifier(oidc, jwks, clock):
    return Verifier(oidc, fetch_jwks=jwks, clock=clock)


def mint(clock, key=KEY, kid="k1", alg="RS256", **over):
    claims = {"iss": ISS, "aud": AUD, "tid": TID, "oid": "oid-1", "sub": "sub-1", "name": "Ann Example",
              "preferred_username": "ann@example.com", "roles": ["norn.operator"],
              "iat": clock.now - 10, "exp": clock.now + 600}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


def test_good_token(verifier, clock):
    ident = verifier.verify(mint(clock))
    assert ident == Identity("oidc:oid-1", "ann@example.com", "operator")


def test_id_claim_fallback_and_email_never_key(verifier, clock):
    ident = verifier.verify(mint(clock, oid=None, email="x@y.z"))
    assert ident.id == "oidc:sub-1"
    assert "@" not in ident.id


@pytest.mark.parametrize("over,reason", [
    ({"iss": "https://evil.example/"}, "wrong_issuer"),
    ({"aud": "other"}, "wrong_audience"),
    ({"tid": "other-tenant"}, "wrong_tenant"),
    ({"tid": None}, "wrong_tenant"),
    ({"exp": -1000}, "expired"),
    ({"exp": None}, "bad_token"),
    ({"iat": None}, "bad_token"),
])
def test_claim_failures(verifier, clock, over, reason):
    if over.get("exp") == -1000:
        over = {"exp": clock.now - 500}
    with pytest.raises(AuthError) as e:
        verifier.verify(mint(clock, **over))
    assert (e.value.status, e.value.reason) == (401, reason)


def test_leeway_edges(verifier, clock):
    assert verifier.verify(mint(clock, exp=clock.now - 100)).role == "operator"        # inside 120 s
    assert verifier.verify(mint(clock, nbf=clock.now + 100)).role == "operator"
    with pytest.raises(AuthError) as e:
        verifier.verify(mint(clock, nbf=clock.now + 500))
    assert e.value.reason == "bad_token"
    with pytest.raises(AuthError):
        verifier.verify(mint(clock, iat=clock.now + 500))


def test_alg_none_refused(verifier, clock):
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    tok = b64({"alg": "none", "kid": "k1"}) + "." + b64({"iss": ISS, "aud": AUD, "exp": clock.now + 60,
                                                         "iat": clock.now, "tid": TID, "oid": "x",
                                                         "roles": ["norn.admin"]}) + "."
    with pytest.raises(AuthError) as e:
        verifier.verify(tok)
    assert e.value.status == 401


def test_key_confusion_hs256_with_public_key(verifier, clock):
    pem = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    claims = {"iss": ISS, "aud": AUD, "tid": TID, "oid": "x", "roles": ["norn.admin"],
              "iat": clock.now, "exp": clock.now + 60}
    try:
        tok = jwt.encode(claims, pem, algorithm="HS256", headers={"kid": "k1"})
    except Exception:                       # PyJWT may itself refuse to sign with a PEM key
        tok = jwt.encode(claims, "x" * 40, algorithm="HS256", headers={"kid": "k1"})
    with pytest.raises(AuthError) as e:
        verifier.verify(tok)
    assert (e.value.status, e.value.reason) == (401, "bad_token")


def test_other_key_same_kid(verifier, clock):
    with pytest.raises(AuthError) as e:
        verifier.verify(mint(clock, key=OTHER))
    assert e.value.reason == "bad_token"


def test_unknown_kid_refetches_once_then_rate_limited(oidc, clock):
    jwks = Jwks(_jwk(KEY, "k1"))
    v = Verifier(oidc, fetch_jwks=jwks, clock=clock)
    v.verify(mint(clock))
    assert jwks.calls == 1
    clock.now += 61
    jwks.keys.append(_jwk(OTHER, "k2"))
    assert v.verify(mint(clock, key=OTHER, kid="k2")).role == "operator"     # refetched, found
    assert jwks.calls == 2
    for _ in range(3):
        with pytest.raises(AuthError) as e:
            v.verify(mint(clock, kid="ghost"))
        assert e.value.reason == "unknown_key"
    assert jwks.calls == 2                                                    # rate limited
    clock.now += 61
    with pytest.raises(AuthError):
        v.verify(mint(clock, kid="ghost"))
    assert jwks.calls == 3
    v.verify(mint(clock))                                                      # known keys still need no fetch
    assert jwks.calls == 3


def test_fetch_failure_is_unknown_key_and_rate_limited(oidc, clock):
    calls = []

    def boom(url):
        calls.append(url)
        raise OSError("down")
    v = Verifier(oidc, fetch_jwks=boom, clock=clock)
    for _ in range(2):
        with pytest.raises(AuthError) as e:
            v.verify(mint(clock))
        assert e.value.reason == "unknown_key"
    assert len(calls) == 1


def test_missing_id_claim(verifier, clock):
    with pytest.raises(AuthError) as e:
        verifier.verify(mint(clock, oid=None, sub=None))
    assert e.value.status == 401


@pytest.mark.parametrize("roles", [None, [], ["something.else"], "nope", 7, [1, None]])
def test_no_role(verifier, clock, roles):
    with pytest.raises(AuthError) as e:
        verifier.verify(mint(clock, roles=roles))
    assert (e.value.status, e.value.reason) == (403, "no_role")


def test_unknown_role_ignored_highest_wins(verifier, clock):
    assert verifier.verify(mint(clock, roles=["junk", "norn.viewer"])).role == "viewer"
    assert verifier.verify(mint(clock, roles=["norn.viewer", "norn.admin", "norn.operator"])).role == "admin"
    assert verifier.verify(mint(clock, roles="norn.admin")).role == "admin"


def test_tenant_not_required_when_unset(oidc, jwks, clock):
    v = Verifier(dataclasses.replace(oidc, tenant_id=None), fetch_jwks=jwks, clock=clock)
    assert v.verify(mint(clock, tid=None)).role == "operator"


def test_garbage_tokens(verifier):
    for tok in ["", "abc", "a.b.c", "x" * 20000]:
        with pytest.raises(AuthError) as e:
            verifier.verify(tok)
        assert e.value.status == 401


def test_error_never_contains_token(verifier, clock):
    tok = mint(clock, aud="other")
    with pytest.raises(AuthError) as e:
        verifier.verify(tok)
    assert tok not in str(e.value) and tok not in repr(e.value)


# ---- identify -----------------------------------------------------------------------------------------------------
@pytest.fixture
def oidc_cfg(oidc):
    return dataclasses.replace(demo_config(), auth_mode="proxy-oidc", oidc=oidc, dev_users=())


def test_identify_bearer(oidc_cfg, verifier, clock):
    tok = mint(clock)
    assert identify({"authorization": f"Bearer {tok}"}, oidc_cfg, verifier).id == "oidc:oid-1"
    assert identify({"Authorization": f"bearer {tok}"}, oidc_cfg, verifier).role == "operator"


@pytest.mark.parametrize("hdr", [None, "", "Bearer", "Bearer ", "Basic abc", "Bearer a b", "abc"])
def test_identify_missing_or_malformed(oidc_cfg, verifier, hdr):
    headers = {} if hdr is None else {"Authorization": hdr}
    with pytest.raises(AuthError) as e:
        identify(headers, oidc_cfg, verifier)
    assert (e.value.status, e.value.reason) == (401, "missing_token")


def test_header_only_identity_refused(oidc_cfg, verifier):
    headers = {"X-Forwarded-User": "root", "X-Forwarded-Email": "r@x", "X-Forwarded-Groups": "norn.admin",
               "X-Forwarded-Preferred-Username": "root", "X-Norn-Dev-User": "root"}
    with pytest.raises(AuthError) as e:
        identify(headers, oidc_cfg, verifier)
    assert e.value.reason == "missing_token"
    assert authn.plain_identity_headers(headers) == list(authn.PLAIN_IDENTITY_HEADERS)
    assert authn.plain_identity_headers({"Authorization": "x"}) == []


def test_identity_headers_do_not_override_token(oidc_cfg, verifier, clock):
    ident = identify({"Authorization": f"Bearer {mint(clock, roles=['norn.viewer'])}",
                      "X-Forwarded-User": "root", "X-Forwarded-Groups": "admin"}, oidc_cfg, verifier)
    assert ident == Identity("oidc:oid-1", "ann@example.com", "viewer")


def test_oidc_mode_without_verifier_fails_closed(oidc_cfg):
    with pytest.raises(RuntimeError):
        identify({"Authorization": "Bearer x"}, oidc_cfg, None)


def test_dev_users():
    cfg = demo_config()
    assert identify({"X-Norn-Dev-User": "alice"}, cfg, None) == Identity("dev:alice", "alice", "operator")
    assert identify({"x-norn-dev-user": "root"}, cfg, None).role == "admin"
    assert identify({"X-Norn-Dev-User": "bob"}, cfg, None).role == "viewer"
    for bad in ["Alice", "alice ", "mallory", "dev:alice"]:
        with pytest.raises(AuthError) as e:
            identify({"X-Norn-Dev-User": bad}, cfg, None)
        assert (e.value.status, e.value.reason) == (401, "unknown_dev_user")
    with pytest.raises(AuthError) as e:
        identify({"X-Forwarded-User": "alice"}, cfg, None)
    assert e.value.status == 401


def test_system_identity():
    assert SYSTEM == Identity("system:scheduler", "scheduler", "admin")


# ---- the default JWKS fetcher -------------------------------------------------------------------------------------
@pytest.fixture
def http_server():
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            if self.path == "/keys":
                body = json.dumps({"keys": [_jwk(KEY, "k1")]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/keys")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}", hits
    srv.shutdown()
    srv.server_close()


def test_default_fetch_gets_keys(http_server):
    base, _ = http_server
    assert authn.fetch_jwks_url(base + "/keys")["keys"][0]["kid"] == "k1"


def test_default_fetch_refuses_redirects(http_server):
    base, hits = http_server
    with pytest.raises(urllib.error.HTTPError):
        authn.fetch_jwks_url(base + "/redirect")
    assert hits == ["/redirect"]


def test_verifier_with_default_fetch_never_follows_redirect(oidc, http_server, clock):
    base, hits = http_server
    v = Verifier(dataclasses.replace(oidc, jwks_url=base + "/redirect"), clock=clock)
    with pytest.raises(AuthError) as e:
        v.verify(mint(clock))
    assert e.value.reason == "unknown_key"
    assert "/keys" not in hits


def test_time_is_real_by_default(oidc, jwks):
    v = Verifier(oidc, fetch_jwks=jwks)
    now = time.time()
    tok = jwt.encode({"iss": ISS, "aud": AUD, "tid": TID, "oid": "o", "roles": ["norn.viewer"],
                      "iat": now, "exp": now + 60}, KEY, algorithm="RS256", headers={"kid": "k1"})
    assert v.verify(tok).role == "viewer"
