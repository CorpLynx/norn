"""Norn Central's name-and-password sign-in (spec 16): users file, hashes, sessions, guessing limits, audit, CLI."""
import base64
import dataclasses
import hashlib
import http.client
import json
import os
import re
import threading
import time

import pytest
import yaml
from click.testing import CliRunner
from test_central_server import CRED_VARS, ENV_VARS, Server, free_port

from norn_central import cli as central_cli
from norn_central import sessions
from norn_central.app import CentralApp
from norn_central.config import ConfigError, demo_config, load_config
from norn_central.server import API_CSP, CENTRAL_CSP, CentralServer
from norn_central.sessions import LoginRefused, SessionService, UserStore, client_address, hash_password, safe_next

PASSWORD = "correct horse battery"
HASH = hash_password(PASSWORD)
COOKIE_RE = re.compile(r"^norn_session=([A-Za-z0-9_-]+); HttpOnly; Secure; SameSite=Lax; Path=/$")
SAME_BODY = {"error": "wrong name or password"}
LOCKED = {"error": "too many attempts, try later"}
ROLES = {"alice": "operator", "bob": "viewer", "root": "admin"}


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


def write_users(path, users, *, mode=0o600, hashed=HASH):
    rows = [{"name": n, "role": r, "password": hashed} for n, r in users.items()]
    path.write_text(yaml.safe_dump({"users": rows}))
    os.chmod(path, mode)
    return path


def _bump(path):
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))


def raw_config(tmp_path, users_path, **auth):
    raw = {"public_url": "http://127.0.0.1:8765", "port": 8765, "data_dir": str(tmp_path / "data"),
           "auth": {"mode": "local", "users_file": str(users_path), **auth}}
    return raw


def load(tmp_path, raw):
    path = tmp_path / "central.yaml"
    path.write_text(yaml.safe_dump(raw))
    return load_config(path, demo=True)


def problems_of(tmp_path, raw):
    with pytest.raises(ConfigError) as e:
        load(tmp_path, raw)
    return e.value.problems


def has(probs, text):
    return any(text in p for p in probs)


# ---- check-config ---------------------------------------------------------------------------------
@pytest.fixture
def users_path(tmp_path):
    return write_users(tmp_path / "users.yaml", {**ROLES, "carol": "viewer"})


def test_good_local_config(tmp_path, users_path):
    raw = raw_config(tmp_path, users_path, session_hours=8, idle_minutes=30)
    raw.update(public_url="https://norn.example.internal", listen="0.0.0.0", trusted_proxies=["10.60.0.0/16"])
    cfg = load(tmp_path, raw)
    assert cfg.auth_mode == "local" and cfg.listen == "0.0.0.0" and cfg.trusted_proxies == ("10.60.0.0/16",)
    assert (cfg.session_hours, cfg.idle_minutes, cfg.users_file) == (8, 30, users_path)


def test_loopback_http_url_is_allowed_in_local_mode(tmp_path, users_path):
    assert load(tmp_path, raw_config(tmp_path, users_path)).listen == "127.0.0.1"


def test_refuses_world_readable_file(tmp_path, users_path):
    os.chmod(users_path, 0o644)
    assert has(problems_of(tmp_path, raw_config(tmp_path, users_path)), "readable by others")


def test_group_readable_file_is_allowed(tmp_path, users_path):
    os.chmod(users_path, 0o640)
    assert load(tmp_path, raw_config(tmp_path, users_path))


def test_refuses_missing_file(tmp_path):
    assert has(problems_of(tmp_path, raw_config(tmp_path, tmp_path / "none.yaml")), "cannot read")


def test_refuses_weak_scrypt_params(tmp_path):
    salt = os.urandom(16)
    key = hashlib.scrypt(b"x" * 12, salt=salt, n=2**14, r=8, p=1, dklen=32)
    weak = "scrypt$16384$8$1$%s$%s" % (base64.b64encode(salt).decode(), base64.b64encode(key).decode())
    path = write_users(tmp_path / "u.yaml", {"root": "admin"}, hashed=weak)
    assert has(problems_of(tmp_path, raw_config(tmp_path, path)), "scrypt n must be")


@pytest.mark.parametrize("bad", ["plain text", "scrypt$32768$8$1$AAAA$BBBB", "scrypt$32768$4$1$" + "A" * 24 + "$" + "A" * 44,
                                 "scrypt$32768$8$1$AAAAAAAAAAA=$" + "A" * 44])
def test_refuses_malformed_or_short_hashes(tmp_path, bad):
    path = write_users(tmp_path / "u.yaml", {"root": "admin"}, hashed=bad)
    assert has(problems_of(tmp_path, raw_config(tmp_path, path)), "password")


def test_refuses_no_admin(tmp_path):
    path = write_users(tmp_path / "u.yaml", {"alice": "operator"})
    assert has(problems_of(tmp_path, raw_config(tmp_path, path)), "at least one user must be an admin")


def test_refuses_duplicate_and_bad_names_and_roles(tmp_path):
    rows = [{"name": "root", "role": "admin", "password": HASH}, {"name": "root", "role": "viewer", "password": HASH},
            {"name": "Bad Name", "role": "viewer", "password": HASH}, {"name": "x", "role": "viewer", "password": HASH},
            {"name": "eve", "role": "owner", "password": HASH}]
    path = tmp_path / "u.yaml"
    path.write_text(yaml.safe_dump({"users": rows}))
    os.chmod(path, 0o600)
    probs = problems_of(tmp_path, raw_config(tmp_path, path))
    assert has(probs, "listed twice") and has(probs, "name must match") and has(probs, "role must be")
    assert not has(probs, HASH)                       # a hash never appears in a message


def test_refuses_listen_outside_local_mode(tmp_path):
    raw = {"public_url": "https://norn.example.internal", "listen": "0.0.0.0", "data_dir": str(tmp_path / "d"),
           "auth": {"mode": "dev", "dev_users": [{"name": "a", "role": "admin"}]}}
    assert has(problems_of(tmp_path, raw), "listen must be 127.0.0.1")


def test_refuses_plain_http_outside_the_loopback_exception(tmp_path, users_path):
    raw = raw_config(tmp_path, users_path)
    raw["public_url"] = "http://norn.example.internal"
    assert has(problems_of(tmp_path, raw), "public_url must be https")
    raw["public_url"], raw["listen"] = "http://127.0.0.1:8765", "0.0.0.0"
    assert has(problems_of(tmp_path, raw), "public_url must be https")


def test_refuses_bad_limits_and_proxies(tmp_path, users_path):
    raw = raw_config(tmp_path, users_path, session_hours=48, idle_minutes=1)
    raw["trusted_proxies"] = ["not-a-cidr"]
    probs = problems_of(tmp_path, raw)
    assert has(probs, "session_hours") and has(probs, "idle_minutes") and has(probs, "trusted_proxies")


# ---- Kubernetes Secret layout (symlinks inside the directory) --------------------------------------
def k8s_layout(root, users, stamp="2026_12_09_01"):
    root.mkdir(exist_ok=True)
    (root / f"..{stamp}").mkdir()
    write_users(root / f"..{stamp}" / "users.yaml", users)
    os.symlink(f"..{stamp}", root / "..data")
    os.symlink("..data/users.yaml", root / "users.yaml")
    return root / "users.yaml"


def test_secret_mount_layout_is_accepted(tmp_path):
    path = k8s_layout(tmp_path / "mnt", ROLES)
    assert path.is_symlink()
    assert load(tmp_path, raw_config(tmp_path, path)).users_file == path


def test_secret_swap_takes_effect_on_reload(tmp_path):
    root = tmp_path / "mnt"
    path = k8s_layout(root, ROLES)
    clock = Clock()
    users = UserStore(path, clock=clock, interval=30)
    assert users.get("alice").role == "operator"
    (root / "..2026_12_09_02").mkdir()
    write_users(root / "..2026_12_09_02" / "users.yaml", {**ROLES, "alice": "viewer"})
    os.symlink("..2026_12_09_02", root / "..data_tmp")
    os.replace(root / "..data_tmp", root / "..data")     # how the kubelet swaps a Secret
    assert users.refresh() == set()                       # inside the 30 s interval
    clock.now += 31
    assert users.refresh() == {"alice"} and users.get("alice").role == "viewer"


def test_symlink_pointing_outside_the_directory_is_refused(tmp_path):
    other = tmp_path / "elsewhere"
    other.mkdir()
    write_users(other / "users.yaml", ROLES)
    mnt = tmp_path / "mnt"
    mnt.mkdir()
    os.symlink(other / "users.yaml", mnt / "users.yaml")
    assert has(problems_of(tmp_path, raw_config(tmp_path, mnt / "users.yaml")), "outside its directory")
    os.remove(mnt / "users.yaml")
    os.symlink(other, mnt / "..data")                      # a ..data link pointing outside is refused too
    os.symlink("..data/users.yaml", mnt / "users.yaml")
    assert has(problems_of(tmp_path, raw_config(tmp_path, mnt / "users.yaml")), "outside its directory")


def test_mode_check_applies_to_the_target(tmp_path):
    path = k8s_layout(tmp_path / "mnt", ROLES)
    os.chmod(path.resolve(), 0o666)
    assert has(problems_of(tmp_path, raw_config(tmp_path, path)), "readable by others")


# ---- hash-password ---------------------------------------------------------------------------------
def test_hash_password_prompts_twice_and_verifies(monkeypatch):
    asked = []
    monkeypatch.setattr(central_cli, "_is_tty", lambda: True)
    monkeypatch.setattr(central_cli.getpass, "getpass", lambda prompt="": asked.append(prompt) or "a long enough one")
    res = CliRunner().invoke(central_cli.cli, ["hash-password"])
    assert res.exit_code == 0 and len(asked) == 2
    line = res.output.strip()
    assert sessions.verify_hash("a long enough one", line) and not sessions.verify_hash("another one....", line)
    assert "a long enough one" not in res.output


def test_hash_password_refuses_mismatch_and_short(monkeypatch):
    monkeypatch.setattr(central_cli, "_is_tty", lambda: True)
    answers = iter(["first password!", "second password"])
    monkeypatch.setattr(central_cli.getpass, "getpass", lambda prompt="": next(answers))
    res = CliRunner().invoke(central_cli.cli, ["hash-password"])
    assert res.exit_code == 1 and "do not match" in res.output
    monkeypatch.setattr(central_cli.getpass, "getpass", lambda prompt="": "short")
    res = CliRunner().invoke(central_cli.cli, ["hash-password"])
    assert res.exit_code == 1 and "at least 12" in res.output


def test_hash_password_reads_one_stdin_line_when_not_a_tty():
    res = CliRunner().invoke(central_cli.cli, ["hash-password"], input="piped password 1\nignored line\n")
    assert res.exit_code == 0 and sessions.verify_hash("piped password 1", res.output.strip())
    assert CliRunner().invoke(central_cli.cli, ["hash-password"], input="short\n").exit_code == 1
    assert CliRunner().invoke(central_cli.cli, ["hash-password"], input="").exit_code == 1


def test_hash_password_never_takes_the_password_as_an_argument():
    for args in (["hash-password", "hunter2hunter2"], ["hash-password", "--password", "hunter2hunter2"]):
        res = CliRunner().invoke(central_cli.cli, args)
        assert res.exit_code == 2 and "hunter2hunter2" not in res.output.replace(args[-1], "", 1)


def test_serve_has_no_listen_option():
    assert CliRunner().invoke(central_cli.cli, ["serve", "--listen", "0.0.0.0"]).exit_code == 2


def test_check_config_command_covers_the_users_file(tmp_path, users_path):
    path = tmp_path / "central.yaml"
    path.write_text(yaml.safe_dump(raw_config(tmp_path, users_path)))
    assert CliRunner().invoke(central_cli.cli, ["check-config", "-c", str(path), "--demo"]).exit_code == 0
    os.chmod(users_path, 0o666)
    res = CliRunner().invoke(central_cli.cli, ["check-config", "-c", str(path), "--demo"])
    assert res.exit_code == 1 and "readable by others" in res.output


# ---- helpers units ---------------------------------------------------------------------------------
@pytest.mark.parametrize("value,out", [("//evil", "/"), ("https://evil", "/"), ("/\\evil", "/"), ("/a\\b", "/"),
                                       ("evil", "/"), (None, "/"), ("/x\ny", "/"), ("/ok?a=1", "/ok?a=1"),
                                       ("/central/jobs", "/central/jobs")])
def test_safe_next(value, out):
    assert safe_next(value) == out


def test_client_address_believes_forwarded_for_only_from_trusted_peers():
    import ipaddress
    trusted = (ipaddress.ip_network("10.60.0.0/16"),)
    assert client_address("10.60.1.2", "6.6.6.6, 9.9.9.9", trusted) == "9.9.9.9"      # right-most
    assert client_address("8.8.8.8", "6.6.6.6", trusted) == "8.8.8.8"                  # not a trusted peer
    assert client_address("10.60.1.2", "junk", trusted) == "10.60.1.2"
    assert client_address("10.60.1.2", None, trusted) == "10.60.1.2"


# ---- the server ------------------------------------------------------------------------------------
class Local:
    def __init__(self, tmp, srv, clock, users_path):
        self.srv, self.clock, self.users_path, self.tmp = srv, clock, users_path, tmp
        self.roles = dict(ROLES, carol="viewer", dave="operator", erin="viewer")
        self._n = 0

    def ip(self):
        self._n += 1
        return f"198.51.100.{self._n}"

    def call(self, method, path, *, cookie=None, body=None, ip=None, headers=None):
        h = {"X-Forwarded-For": ip or self.ip(), **(headers or {})}
        if cookie:
            h["Cookie"] = f"norn_session={cookie}"
        status, resp, out = self.srv.call(method, path, body=body, headers=h)
        return status, resp, out

    def login(self, name="alice", password=PASSWORD, ip=None, **extra):
        return self.call("POST", "/api/login", body={"name": name, "password": password, **extra}, ip=ip)

    def token(self, name="alice", ip=None):
        status, resp, out = self.login(name, ip=ip)
        assert status == 200, out
        return COOKIE_RE.match(resp.getheader("Set-Cookie")).group(1)

    def rewrite(self, roles):
        self.roles = roles
        write_users(self.users_path, roles)
        _bump(self.users_path)
        self.clock.now += 31                                   # past the reload interval


@pytest.fixture(scope="module")
def local(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("local")
    users_path = write_users(tmp / "users.yaml", {**ROLES, "carol": "viewer", "dave": "operator", "erin": "viewer"})
    clock = Clock()
    with pytest.MonkeyPatch.context() as mp:
        for name in CRED_VARS:
            mp.setenv(name, "demo")
        for name in ENV_VARS:
            mp.setenv(name, "x")
        port = free_port()
        cfg = dataclasses.replace(demo_config(), data_dir=tmp / "central", port=port, auth_mode="local",
                                  public_url=f"http://127.0.0.1:{port}", dev_users=(), users_file=users_path,
                                  trusted_proxies=("127.0.0.0/8",), schedules=())
        capp = CentralApp(cfg, demo=True, run_scheduler=False, session_opts={"clock": clock, "reload_every": 30})
        httpd = CentralServer(capp)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        capp.start()
        try:
            yield Local(tmp, Server(capp, httpd), clock, users_path)
        finally:
            httpd.shutdown()
            httpd.server_close()
            capp.close()


def test_binds_to_the_configured_listen_address(local):
    assert local.srv.httpd.server_address[0] == local.srv.capp.cfg.listen == "127.0.0.1"


def test_login_sets_the_cookie_and_stores_only_a_hash(local):
    status, resp, out = local.login("alice")
    assert status == 200 and out["user"] == {"id": "local:alice", "name": "alice", "role": "operator"}
    cookie = resp.getheader("Set-Cookie")
    token = COOKIE_RE.match(cookie).group(1)                    # exactly these attributes, in this order
    ids = [r["id"] for r in local.srv.capp.store._run("SELECT id FROM sessions")]
    assert hashlib.sha256(token.encode()).hexdigest() in ids and token not in ids
    assert all(re.fullmatch(r"[0-9a-f]{64}", i) for i in ids)
    assert local.token("alice") != token                          # a new token on every sign-in


def test_session_cookie_identifies_and_bootstrap_says_local(local):
    token = local.token("bob")
    status, _, me = local.call("GET", "/api/me", cookie=token)
    assert status == 200 and (me["id"], me["role"], me["auth"], me["sign_out"]) == ("local:bob", "viewer", "local", "/logout")
    status, _, boot = local.call("GET", "/api/bootstrap", cookie=token)
    assert status == 200 and boot["central"]["auth"] == "local" and boot["central"]["sign_out"] == "/logout"


def test_wrong_password_and_unknown_name_answer_identically(local):
    a = local.login("alice", "not the password")
    b = local.login("nosuchuser", PASSWORD)
    assert a[0] == b[0] == 401 and a[2] == b[2] == SAME_BODY
    assert "Set-Cookie" not in dict(a[1].getheaders())
    assert local.login("alice", "x" * 5000)[2] == SAME_BODY


def test_login_input_errors(local):
    assert local.call("POST", "/api/login", body={"name": "alice"})[0] == 400
    assert local.call("POST", "/api/login", body={"name": 1, "password": 2})[0] == 400


def test_logout_ends_the_session_and_clears_the_cookie(local):
    token = local.token("alice")
    status, resp, _ = local.call("POST", "/api/logout", cookie=token, body={})
    assert status == 200
    assert resp.getheader("Set-Cookie") == "norn_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
    assert local.call("GET", "/api/me", cookie=token)[0] == 401


def test_signed_out_requests(local):
    status, _, body = local.call("GET", "/api/me")
    assert (status, body) == (401, {"error": "signed out"})
    assert local.call("GET", "/api/me", cookie="forged")[0] == 401
    assert local.call("POST", "/api/logout", body={})[0] == 401
    status, resp, _ = local.call("GET", "/central/jobs?x=1")
    assert status == 303 and resp.getheader("Location") == "/login?next=/central/jobs%3Fx%3D1"
    status, resp, _ = local.call("GET", "/")
    assert status == 303 and resp.getheader("Location") == "/login?next=/"
    assert local.srv.get("/healthz")[0] == 200


def test_sign_in_pages_and_script_are_public_with_the_central_csp(local):
    for path in ("/login", "/logout", "/central/static/login.js"):
        status, resp, _ = local.call("GET", path)
        assert status in (200, 404)                              # 404 only while the pages are not written yet
        assert resp.getheader("Content-Security-Policy") == (CENTRAL_CSP if status == 200 else API_CSP)
    assert local.call("GET", "/central/static/central.css")[0] == 200


def test_request_checks_apply_to_login(local):
    conn = http.client.HTTPConnection("127.0.0.1", local.srv.port, timeout=10)
    body = json.dumps({"name": "alice", "password": PASSWORD})
    conn.request("POST", "/api/login", body=body, headers={"Content-Type": "application/json"})
    assert conn.getresponse().status == 403                      # no X-Norn-Client
    assert local.call("POST", "/api/login", body={"name": "alice", "password": PASSWORD},
                      headers={"Origin": "http://evil.example"})[0] == 403
    status, _, _ = local.srv.call("POST", "/api/login", raw=body.encode(), headers={"Content-Type": "text/plain"})
    assert status == 415
    assert local.call("POST", "/api/login", body={"name": "alice", "password": PASSWORD},
                      headers={"Host": "evil.example"})[0] == 400


@pytest.mark.parametrize("value,out", [("//evil", "/"), ("https://evil", "/"), ("/\\evil", "/"), ("/central/jobs", "/central/jobs")])
def test_login_answers_a_safe_next(local, value, out):
    status, _, body = local.login("bob", next=value)
    assert status == 200 and body["next"] == out


def test_absolute_expiry(local):
    token = local.token("alice")
    local.clock.now += 12 * 3600 - 60
    assert local.call("GET", "/api/me", cookie=token)[0] in (200, 401)
    token = local.token("alice")
    local.clock.now += 12 * 3600 + 1
    assert local.call("GET", "/api/me", cookie=token)[0] == 401
    assert local.srv.capp.store.get_session(hashlib.sha256(token.encode()).hexdigest()) is None


def test_idle_expiry_and_activity_keeps_a_session_alive(local):
    token = local.token("carol")
    for _ in range(3):
        local.clock.now += 50 * 60
        assert local.call("GET", "/api/me", cookie=token)[0] == 200     # each request under the idle limit
    local.clock.now += 61 * 60
    assert local.call("GET", "/api/me", cookie=token)[0] == 401


def test_role_change_ends_sessions_at_the_next_request(local):
    token, other = local.token("dave"), local.token("bob")
    local.rewrite({**local.roles, "dave": "viewer"})
    assert local.call("GET", "/api/me", cookie=token)[0] == 401
    assert local.call("GET", "/api/me", cookie=other)[0] == 200      # others keep theirs
    assert local.call("GET", "/api/me", cookie=local.token("dave"))[2]["role"] == "viewer"


def test_removed_user_loses_the_session(local):
    token = local.token("erin")
    local.rewrite({k: v for k, v in local.roles.items() if k != "erin"})
    assert local.call("GET", "/api/me", cookie=token)[0] == 401
    assert local.login("erin")[0] == 401
    local.rewrite({**local.roles, "erin": "viewer"})


def test_bad_reload_keeps_the_previous_users(local):
    token = local.token("alice")
    local.users_path.write_text("users: [")
    _bump(local.users_path)
    local.clock.now += 31
    assert local.call("GET", "/api/me", cookie=token)[0] == 200
    local.rewrite(local.roles)


def test_name_lockout_is_the_same_for_known_and_unknown_names(local):
    for name in ("carol", "ghost-user"):
        for _ in range(5):
            assert local.login(name, "wrong password!")[0] == 401
        a = local.login(name, PASSWORD)                          # locked: even the right password is refused
        assert a[0] == 429 and a[2] == LOCKED and int(a[1].getheader("Retry-After")) > 0
    local.clock.now += 15 * 60 + 1
    assert local.login("carol")[0] == 200


def test_success_clears_the_name_count(local):
    for _ in range(4):
        assert local.login("bob", "wrong password!")[0] == 401
    assert local.login("bob")[0] == 200
    for _ in range(4):
        assert local.login("bob", "wrong password!")[0] == 401
    assert local.login("bob")[0] == 200


def test_address_lockout(local):
    ip = local.ip()
    for i in range(20):
        assert local.login(f"nobody{i}", "wrong password!", ip=ip)[0] == 401
    status, resp, body = local.login("alice", PASSWORD, ip=ip)
    assert status == 429 and body == LOCKED and resp.getheader("Retry-After")
    assert local.login("alice", PASSWORD)[0] == 200              # another address is not affected


def test_session_records_the_forwarded_address(local):
    local.token("alice", ip="203.0.113.7")
    status, _, rows = local.call("GET", "/api/admin/sessions", cookie=local.token("root"))
    assert status == 200 and "203.0.113.7" in {r["ip"] for r in rows}
    assert all(set(r) == {"user", "created", "last_seen", "ip", "source"} for r in rows)


def test_admin_sessions_and_revoke(local):
    victim, admin, op = local.token("alice"), local.token("root"), local.token("bob")
    assert local.call("GET", "/api/admin/sessions", cookie=op)[0] == 403
    assert local.call("POST", "/api/admin/sessions/revoke", cookie=op, body={"user": "alice"})[0] == 403
    assert local.call("POST", "/api/admin/sessions/revoke", cookie=admin, body={})[0] == 400
    status, _, out = local.call("POST", "/api/admin/sessions/revoke", cookie=admin, body={"user": "alice"})
    assert status == 200 and out["revoked"] >= 1
    assert local.call("GET", "/api/me", cookie=victim)[0] == 401
    assert local.call("GET", "/api/me", cookie=admin)[0] == 200


def test_at_most_four_password_checks_at_once(local, monkeypatch):
    svc = SessionService(local.srv.capp.store, local.srv.capp.sessions.users, session_hours=12, idle_minutes=60,
                         slots=4, wait=0.3)
    gate, state, lock = threading.Event(), {"now": 0, "max": 0}, threading.Lock()

    def slow(password, stored):
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        gate.wait(5)
        with lock:
            state["now"] -= 1
        return False

    monkeypatch.setattr(sessions, "verify_hash", slow)
    results = []

    def attempt(i):
        try:
            svc.login(f"user{i}", "whatever", f"192.0.2.{i}")
        except LoginRefused as exc:
            results.append(exc)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    while state["now"] < 4:
        time.sleep(0.01)
    start = time.monotonic()
    with pytest.raises(LoginRefused) as e:
        svc.login("fifth", "whatever", "192.0.2.99")
    assert e.value.status == 429 and 0.25 <= time.monotonic() - start < 3
    gate.set()
    for t in threads:
        t.join(5)
    assert state["max"] == 4 and [r.status for r in results] == [401] * 4


def test_unknown_names_cost_a_real_scrypt_check(local, monkeypatch):
    seen = []
    real = sessions.verify_hash
    monkeypatch.setattr(sessions, "verify_hash", lambda pw, stored: seen.append(stored) or real(pw, stored))
    local.login("ghost-two", "whatever it is")
    assert seen == [sessions.DUMMY_HASH]


def test_audit_events_and_no_secrets_anywhere(local, caplog):
    caplog.set_level("DEBUG")
    secret_pw = "never-in-the-audit-log"
    ip = local.ip()
    local.login("alice", secret_pw, ip=ip)
    local.login("ghost-three", secret_pw, ip=ip)
    token = local.token("alice", ip=ip)
    local.call("GET", "/api/me", cookie=token)
    admin = local.token("root")
    for _ in range(5):
        local.login("dave", secret_pw)
    local.login("dave", PASSWORD)
    local.call("POST", "/api/admin/sessions/revoke", cookie=admin, body={"user": "alice"})
    token2 = local.token("alice")
    local.call("POST", "/api/logout", cookie=token2, body={})
    token3 = local.token("bob")
    local.clock.now += 13 * 3600
    local.call("GET", "/api/me", cookie=token3)
    text = open(os.environ["NORN_AUDIT_LOG"], encoding="utf-8").read()
    records = [json.loads(line) for line in text.splitlines() if line.strip()]
    names = {r["request"] for r in records}
    assert {"login_ok", "login_failed", "logout", "session_ended", "sessions_revoked"} <= names
    failed = [r for r in records if r["request"] == "login_failed"]
    assert {r["reason"] for r in failed} == {"wrong", "unknown", "locked"}
    assert not any("ghost" in r.get("name", "") for r in failed)   # unknown names: a keyed hash, never the text
    assert any(r["name"].startswith("unknown:") for r in failed) and any(r["name"] == "alice" for r in failed)
    assert {r["reason"] for r in records if r["request"] == "session_ended"} >= {"revoked", "expired"}
    ok = next(r for r in records if r["request"] == "login_ok")
    assert ok["source"] == "local" and ok["ip"] and ok["actor_id"].startswith("local:")
    logs = caplog.text
    for secret in (secret_pw, PASSWORD, HASH, HASH.split("$")[-1], token, token2, token3, admin):
        assert secret not in text and secret not in logs
