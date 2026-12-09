"""Norn Central's HTTP layer against a real server (dev mode, demo lab): request checks, sign-in, permissions, headers."""
import dataclasses
import http.client
import json
import os
import socket
import threading

import pytest

from norn.web.server import PAGE_CSP
from norn_central.app import CentralApp
from norn_central.config import DevUser, Limits, demo_config
from norn_central.server import API_CSP, CENTRAL_CSP, CentralServer

CRED_VARS = ("NORN_CISCO_USERNAME", "NORN_CISCO_PASSWORD", "NORN_PANORAMA_API_KEY", "NORN_PANOS_API_KEY",
             "NORN_SCM_CLIENT_ID", "NORN_SCM_CLIENT_SECRET", "NORN_SCM_TSG_ID")
ENV_VARS = ("NORN_DEVICE_LOCK_DIR", "NORN_DEVICE_SLOTS", "NORN_CACHE_DIR")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, capp, httpd):
        self.capp, self.httpd, self.port = capp, httpd, capp.cfg.port

    def call(self, method, path, user=None, body=None, headers=None, raw=None):
        """One request; returns (status, headers, parsed body: JSON when it is JSON, else text)."""
        h = {"X-Norn-Client": "1"}
        if user:
            h["X-Norn-Dev-User"] = user
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request(method, path, body=data, headers=h)
            r = conn.getresponse()
            text = r.read().decode("utf-8", "replace")
            ctype = r.getheader("Content-Type") or ""
            return r.status, r, (json.loads(text) if ctype.startswith("application/json") else text)
        finally:
            conn.close()

    def get(self, path, user=None, **kw):
        return self.call("GET", path, user, **kw)

    def post(self, path, user=None, body=None, **kw):
        return self.call("POST", path, user, {} if body is None else body, **kw)


def start_server(tmp_path, monkeypatch=None, *, schedules=(), limits=None, run_scheduler=False):
    port = free_port()
    cfg = dataclasses.replace(
        demo_config(), data_dir=tmp_path / "central", port=port, public_url=f"http://127.0.0.1:{port}",
        dev_users=demo_config().dev_users + (DevUser("dave", "operator"),), schedules=tuple(schedules),
        limits=limits or Limits(jobs_per_user=12, jobs_running=4, queue_max=50, traces_per_user=3, traces_total=8))
    capp = CentralApp(cfg, demo=True, run_scheduler=run_scheduler)
    httpd = CentralServer(capp)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    capp.start()
    return Server(capp, httpd)


def stop_server(srv):
    srv.httpd.shutdown()
    srv.httpd.server_close()
    srv.capp.close()


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    with pytest.MonkeyPatch.context() as mp:
        for name in CRED_VARS:
            mp.setenv(name, "demo")  # so the lab's setdefault leaves them, and they are restored afterwards
        for name in ENV_VARS:
            mp.setenv(name, "x")
        server = start_server(tmp_path_factory.mktemp("central"))
        try:
            yield server
        finally:
            stop_server(server)


def test_bind_is_loopback_only(srv):
    assert srv.httpd.server_address[0] == "127.0.0.1"


def test_healthz_is_open_and_needs_no_host(srv):
    status, _, body = srv.get("/healthz", headers={"Host": "elsewhere.example"})
    assert (status, body) == (200, "ok\n")


@pytest.mark.parametrize("headers,status", [
    ({"Host": "evil.example"}, 400),
    ({"Host": "127.0.0.1:1"}, 400),
    ({"Origin": "http://evil.example"}, 403),
])
def test_host_and_origin_checked_before_sign_in(srv, headers, status):
    assert srv.get("/api/me", headers=headers)[0] == status  # no user sent: the header check wins over the 401


def test_local_origin_is_accepted(srv):
    assert srv.get("/api/me", "alice", headers={"Origin": f"http://127.0.0.1:{srv.port}"})[0] == 200


def test_post_needs_client_header_json_and_small_body(srv):
    path = "/api/jobs"
    ok = {"kind": "inventory.list"}
    # built by hand: the helper always adds X-Norn-Client
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    conn.request("POST", path, body=json.dumps(ok), headers={"X-Norn-Dev-User": "alice",
                                                              "Content-Type": "application/json"})
    assert conn.getresponse().status == 403
    conn.close()
    assert srv.call("POST", path, "alice", raw=b"kind=x", headers={"Content-Type": "text/plain"})[0] == 415
    assert srv.call("POST", path, "alice", raw=b"{not json", headers={"Content-Type": "application/json"})[0] == 400
    assert srv.call("POST", path, "alice", raw=b"[1]", headers={"Content-Type": "application/json"})[0] == 400
    # more than 64 KiB: refused from the header alone, before the body is read
    with socket.create_connection(("127.0.0.1", srv.port), timeout=10) as s:
        s.sendall((f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\nX-Norn-Client: 1\r\n"
                   f"X-Norn-Dev-User: alice\r\nContent-Type: application/json\r\nContent-Length: 70000\r\n\r\n").encode())
        assert s.recv(200).startswith(b"HTTP/1.0 413")


def test_other_methods_are_refused(srv):
    for method in ("PUT", "DELETE", "OPTIONS"):
        assert srv.call(method, "/api/me", "alice")[0] == 405
    assert srv.get("/api/nope", "alice")[0] == 404


def test_unknown_dev_user_and_missing_user(srv):
    assert srv.get("/api/me", "mallory")[0] == 401
    status, _, body = srv.get("/api/me")
    assert (status, body["error"]) == (401, "missing_token")


def test_plain_forwarded_identity_is_ignored_and_audited(srv):
    status, _, _ = srv.get("/api/me", headers={"X-Forwarded-User": "root", "X-Forwarded-Email": "root@example.com"})
    assert status == 401
    log = open(os.environ["NORN_AUDIT_LOG"], encoding="utf-8").read()
    assert '"request": "access_denied"' in log and "x-forwarded-user" in log


def test_me(srv):
    status, _, me = srv.get("/api/me", "root")
    assert status == 200
    assert (me["id"], me["name"], me["role"], me["demo"]) == ("dev:root", "root", "admin", True)
    assert "admin.audit" in me["permissions"] and "Admin" in [n["label"] for n in me["nav"]]
    assert {u["name"] for u in me["dev_users"]} >= {"alice", "bob", "root"}
    _, _, bob = srv.get("/api/me", "bob")
    assert bob["role"] == "viewer" and "Admin" not in [n["label"] for n in bob["nav"]]
    assert "trace.run" not in bob["permissions"]


# role, method, path, body, expected status
MATRIX = [
    ("viewer", "GET", "/api/traces", None, 200),
    ("viewer", "GET", "/api/routes/snapshots", None, 200),
    ("viewer", "POST", "/api/trace", {}, 403),
    ("viewer", "POST", "/api/console", {}, 403),
    ("viewer", "POST", "/api/jobs", {"kind": "aws.find-ip", "params": {"ip": "10.0.0.1"}}, 403),
    ("viewer", "POST", "/api/routes/pin", {"snapshot": "x", "pinned": True}, 403),
    ("viewer", "GET", "/api/jobs?scope=all", None, 403),
    ("viewer", "GET", "/api/admin/audit", None, 403),
    ("operator", "POST", "/api/trace", {}, 400),                       # allowed; the body is incomplete
    ("operator", "POST", "/api/console", {}, 403),                     # console_operators is false
    ("operator", "POST", "/api/jobs", {"kind": "aws.map"}, 403),       # an admin kind
    ("operator", "POST", "/api/jobs", {"kind": "aws.find-ip", "params": {"ip": "x"}}, 400),
    ("operator", "GET", "/api/admin/config", None, 403),
    ("operator", "POST", "/api/routes/pin", {"snapshot": "nosuchid", "pinned": True}, 404),
    ("admin", "GET", "/api/admin/audit", None, 200),
    ("admin", "GET", "/api/admin/config", None, 200),
    ("admin", "GET", "/api/admin/schedules", None, 200),
    ("admin", "GET", "/api/jobs?scope=all", None, 200),
    ("admin", "POST", "/api/admin/schedules/nope/run", {}, 404),
]
USER = {"viewer": "bob", "operator": "alice", "admin": "root"}


@pytest.mark.parametrize("role,method,path,body,status", MATRIX)
def test_permission_matrix(srv, role, method, path, body, status):
    assert srv.call(method, path, USER[role], body=body)[0] == status


def test_kinds_are_filtered_by_role(srv):
    names = {role: {k["name"] for k in srv.get("/api/kinds", USER[role])[2]} for role in USER}
    assert "inventory.list" in names["viewer"] and "aws.find-ip" not in names["viewer"]
    assert "aws.find-ip" in names["operator"] and "aws.map" not in names["operator"]
    assert "aws.map" in names["admin"]
    params = next(k for k in srv.get("/api/kinds", "root")[2] if k["name"] == "topology.show")["params"]
    assert {"name", "type", "required", "choices", "help"} <= set(params[0])


def test_security_headers_and_csp(srv):
    for path in ("/api/me", "/api/nope"):
        _, r, _ = srv.get(path, "alice")
        assert r.getheader("Content-Security-Policy") == API_CSP
        assert r.getheader("Cache-Control") == "no-store"
        assert r.getheader("X-Content-Type-Options") == "nosniff"
        assert r.getheader("Referrer-Policy") == "no-referrer"
        assert r.getheader("X-Frame-Options") == "DENY"
        assert r.getheader("Access-Control-Allow-Origin") is None
    status, r, page = srv.get("/")
    assert status == 200 and r.getheader("Content-Security-Policy") == PAGE_CSP and "<html" in page
    for name in ("jobs", "tools", "routes", "admin"):
        status, r, _ = srv.get(f"/central/{name}")
        assert status == 200 and r.getheader("Content-Security-Policy") == CENTRAL_CSP
        assert r.getheader("X-Frame-Options") == "DENY"
    assert "script-src 'self'" in CENTRAL_CSP and "frame-ancestors 'none'" in CENTRAL_CSP


def test_static_files_are_a_fixed_list(srv):
    status, r, js = srv.get("/central/static/central.js")
    assert status == 200 and r.getheader("Content-Type").startswith("text/javascript") and "Norn Central" in js
    assert srv.get("/central/static/central.css")[1].getheader("Content-Type").startswith("text/css")
    for path in ("/central/static/jobs.html", "/central/static/../app.py", "/central/static/%2e%2e%2fapp.py",
                 "/central/static/..%2f..%2fconfig.py", "/central/static/", "/central/secret"):
        assert srv.get(path)[0] == 404, path


def test_pages_and_bootstrap_carry_central_data(srv):
    status, _, boot = srv.get("/api/bootstrap", "bob")
    assert status == 200 and boot["central"]["user"]["name"] == "bob" and boot["history"] == []
    assert boot["central"]["demo"] is True and boot["central"]["sign_out"] is None
    assert srv.get("/api/bootstrap")[0] == 401  # data always needs a user


def test_favicon_is_an_empty_answer_not_a_404(srv):
    status, headers, _ = srv.get("/favicon.ico")
    assert status == 204 and headers.getheader("Content-Security-Policy")
    assert srv.get("/favicon.ico", headers={"Host": "elsewhere.example"})[0] == 400   # Host is still checked
