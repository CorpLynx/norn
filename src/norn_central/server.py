"""HTTP for Norn Central: request checks, sign-in, permissions, routes (docs/central-spec.md 7; rules C2-C4).

Binds 127.0.0.1 only (local sign-in may bind `listen`). Order of failures: header checks (400, 403, 413, 415), then who (401, 403), then the route.
In dev mode (--demo) a browser cannot send X-Norn-Dev-User when it navigates, so pages and static files are served
without a user there; every data call still needs one.
"""
from __future__ import annotations

import contextlib
import json
import logging
import re
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any, NamedTuple
from urllib.parse import parse_qs, quote, urlsplit

from norn import audit
from norn.errors import NornError
from norn.web.server import BODY_DEADLINE, MAX_BODY, PAGE_CSP, BadRequest

from . import authz
from .app import ApiError, CentralApp
from .authn import DEV_HEADER, AuthError, identify, plain_identity_headers
from .jobs import LimitError
from .kinds import ParamError
from .sessions import LoginRefused, client_address, cookie_header, cookie_token, safe_next

log = logging.getLogger("norn_central.server")

API_CSP = "default-src 'none'; frame-ancestors 'none'"
CENTRAL_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
PAGES = ("jobs", "tools", "routes", "estate", "admin")
STATIC = {"central.css": "text/css; charset=utf-8", "central.js": "text/javascript; charset=utf-8"}
ID = r"([A-Za-z0-9_-]{1,64})"
REASONS = {"no_role": "no role is assigned to you: ask an admin", "unknown_dev_user": "unknown user",
           "signed_out": "signed out"}
LOCAL_PAGES = ("login", "logout")                      # static/<name>.html, served at /<name> in local mode
LOCAL_STATIC = {"login.js": "text/javascript; charset=utf-8"}
LOGIN_FAILED = "wrong name or password"
LOCKED = "too many attempts, try later"


class Raw(NamedTuple):
    """A non-JSON answer."""

    body: bytes
    ctype: str
    csp: str = API_CSP
    extra: tuple = ()
    status: int = 200


class Route(NamedTuple):
    method: str
    pattern: re.Pattern
    action: str
    name: str
    page: bool = False  # served without a user in dev mode; in local mode a missing session redirects to /login
    public: bool = False  # needs no sign-in at all (local mode: /login, /logout, /api/login)


def _routes(local: bool = False) -> list[Route]:
    def r(method: str, path: str, action: str, name: str, page: bool = False, public: bool = False) -> Route:
        return Route(method, re.compile(path + "$"), action, name, page, public)

    sign_in = [
        r("GET", "/login", "page", "login_page", public=True), r("GET", "/logout", "page", "logout_page", public=True),
        r("POST", "/api/login", "page", "login", public=True), r("POST", "/api/logout", "me", "logout"),
        r("GET", "/api/admin/sessions", "admin.sessions", "sessions"),
        r("POST", "/api/admin/sessions/revoke", "admin.sessions", "sessions_revoke"),
    ] if local else []
    return sign_in + [
        r("GET", "/", "page", "root", True), r("GET", "/index.html", "page", "root", True),
        r("GET", "/central/(" + "|".join(PAGES) + ")", "page", "page", True),
        r("GET", "/central/static/([A-Za-z0-9._-]+)", "page", "static", True),
        r("GET", "/routes/" + ID + "/page", "routes.view", "routes_page", True),
        r("GET", "/api/bootstrap", "me", "bootstrap"), r("GET", "/api/me", "me", "me"),
        r("GET", "/api/kinds", "kinds.list", "kinds"),
        r("GET", "/api/traces", "trace.view", "traces"),
        r("GET", "/api/traces/" + ID, "trace.view", "trace"),
        r("GET", "/api/traces/" + ID + "/map", "trace.view", "trace_map"),
        r("POST", "/api/trace", "trace.run", "run_trace"),
        r("POST", "/api/trace/progress", "trace.run", "progress"),
        r("POST", "/api/trace/cancel", "trace.cancel", "cancel"),
        r("POST", "/api/traces/" + ID + "/share", "trace.share", "trace_share"),
        r("POST", "/api/console", "console", "console"),
        r("POST", "/api/jobs", "me", "job_submit"),
        r("GET", "/api/jobs", "job.view", "jobs"),
        r("GET", "/api/jobs/" + ID, "job.view", "job"),
        r("POST", "/api/jobs/" + ID + "/cancel", "job.cancel", "job_cancel"),
        r("POST", "/api/jobs/" + ID + "/share", "job.share", "job_share"),
        r("GET", "/api/routes/snapshots", "routes.view", "snapshots"),
        r("POST", "/api/routes/lookup", "routes.lookup", "lookup"),
        r("POST", "/api/routes/diff", "routes.diff", "diff"),
        r("POST", "/api/routes/pin", "routes.collect", "pin"),
        r("GET", "/api/estate", "estate.view", "estate"),
        r("GET", "/api/admin/audit", "admin.audit", "audit"),
        r("GET", "/api/admin/schedules", "admin.schedules", "schedules"),
        r("POST", "/api/admin/schedules/([A-Za-z0-9_.-]{1,64})/run", "admin.schedules", "schedule_run"),
        r("GET", "/api/admin/config", "admin.config", "config"),
    ]


def _job_summary(job: Any) -> dict[str, Any]:
    keys = ("id", "kind", "owner", "owner_name", "state", "created", "started", "finished", "shared", "error")
    return {k: getattr(job, k) for k in keys}


def make_handler(capp: CentralApp) -> type[BaseHTTPRequestHandler]:
    """Build the request handler class for one CentralApp.

    Pages and static files are read into memory here, once. To add a route: add a `Route` in `_routes` (its `action`
    names the permission in authz.MIN_ROLE) and an `r_<name>` method on Handler; `_handle` does the rest in order."""
    cfg = capp.cfg
    dev = cfg.auth_mode == "dev"
    local = cfg.auth_mode == "local"
    if dev:
        hosts = {f"127.0.0.1:{cfg.port}", f"localhost:{cfg.port}"}
        origins = {f"http://{h}" for h in hosts}
    else:
        hosts, origins = {urlsplit(cfg.public_url).netloc}, {cfg.public_url.rstrip("/")}
    routes = _routes(local)
    root = resources.files("norn.web").joinpath("static/app.html").read_bytes()
    here = resources.files("norn_central").joinpath("static")
    pages = {name: here.joinpath(f"{name}.html").read_bytes() for name in PAGES}
    static = {name: here.joinpath(name).read_bytes() for name in STATIC}
    types = dict(STATIC)
    if local:                                          # written by another work package: absent means 404, not a crash
        for name in LOCAL_PAGES:
            with contextlib.suppress(OSError):
                pages[name] = here.joinpath(f"{name}.html").read_bytes()
        for name, ctype in LOCAL_STATIC.items():
            types[name] = ctype
            with contextlib.suppress(OSError):
                static[name] = here.joinpath(name).read_bytes()

    class Handler(BaseHTTPRequestHandler):
        server_version = "norn-central"
        sys_version = ""
        timeout = 10  # a stalled client cannot hold a thread

        def log_message(self, fmt: str, *args: Any) -> None:
            pass  # access logs could carry ids; the audit log is the record

        # ---- answers ---------------------------------------------------------------------------
        def _send(self, status: int, body: bytes, ctype: str, csp: str = API_CSP, extra: tuple = ()) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", csp)
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, data: Any, status: int = 200, extra: tuple = ()) -> None:
            self._send(status, json.dumps(data, default=str).encode(), "application/json", extra=extra)

        def _error(self, status: int, message: str, **extra: Any) -> None:
            self.close_connection = True  # a body we did not read must not be taken for the next request
            self._json({"error": message, **extra}, status)

        # ---- the checks ------------------------------------------------------------------------
        def _read_body(self, length: int) -> bytes:
            """Exactly `length` bytes within BODY_DEADLINE seconds in total."""
            end = time.monotonic() + BODY_DEADLINE
            chunks, got = [], 0
            while got < length:
                left = end - time.monotonic()
                if left <= 0:
                    raise BadRequest("request body not received in time", HTTPStatus.REQUEST_TIMEOUT)
                self.connection.settimeout(min(left, self.timeout))
                try:
                    part = self.rfile.read1(min(length - got, 8192))
                except OSError:
                    raise BadRequest("request body not received in time", HTTPStatus.REQUEST_TIMEOUT) from None
                if not part:
                    raise BadRequest("request body shorter than Content-Length", HTTPStatus.REQUEST_TIMEOUT)
                chunks.append(part)
                got += len(part)
            return b"".join(chunks)

        def _body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            try:
                data = json.loads(self._read_body(length) or b"{}")
            except ValueError:
                raise BadRequest("invalid JSON") from None
            if not isinstance(data, dict):
                raise BadRequest("JSON object expected")
            return data

        def _header_checks(self, method: str) -> bool:
            if self.headers.get("Host") not in hosts:
                self._error(400, "bad host")
                return False
            origin = self.headers.get("Origin")
            if origin and origin not in origins:
                self._error(403, "bad origin")
                return False
            if method != "POST":
                return True
            if self.headers.get("X-Norn-Client") != "1":
                self._error(403, "missing X-Norn-Client header")
                return False
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                self._error(415, "Content-Type must be application/json")
                return False
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self._error(413 if length > MAX_BODY else 400, "request too large" if length > MAX_BODY
                            else "invalid Content-Length")
                return False
            return True

        def _address(self) -> str:
            return client_address(self.client_address[0], ", ".join(self.headers.get_all("X-Forwarded-For") or []),
                                  capp.sessions.trusted if capp.sessions else ())

        def _identify(self, path: str, route: Route) -> Any:
            """The Identity, or None after answering the request (a 303 to /login, or a 401 or 403 JSON error).

            Rejections are audited: plain identity headers or a 403 or any dev-mode refusal as `access_denied`, a
            bad token as `token_rejected`. A request with no credentials at all is not logged (just noise)."""
            try:
                return identify(self.headers, cfg, capp.verifier, capp.sessions)
            except AuthError as exc:
                if local and exc.status == 401 and route.page and route.method == "GET":
                    self._send(303, b"", "text/plain; charset=utf-8",
                               extra=(("Location", "/login?next=" + quote(safe_next(self.path), safe="/")),))
                    return None
                plain = plain_identity_headers(self.headers)
                if plain or exc.status == 403 or dev:
                    audit.event("access_denied", status="denied", reason=exc.reason, route=path,
                                headers=",".join(plain))
                elif exc.reason != "missing_token":
                    audit.event("token_rejected", status="denied", reason=exc.reason)
                self._error(exc.status, REASONS.get(exc.reason, exc.reason))
                return None

        # ---- dispatch --------------------------------------------------------------------------
        def _handle(self, method: str) -> None:
            split = urlsplit(self.path)
            path = split.path
            if path == "/healthz" and method == "GET":
                self._send(200, b"ok\n", "text/plain; charset=utf-8")
                return
            if not self._header_checks(method):
                return
            if path == "/favicon.ico" and method == "GET":   # browsers ask on every page; answer, quietly
                self._send(204, b"", "image/x-icon")
                return
            found = None
            for route in routes:
                m = route.pattern.match(path)
                if m and route.method == method:
                    found = (route, m)
                    break
            if found is None:
                known = any(r.pattern.match(path) for r in routes)
                self._error(405 if known or method not in ("GET", "POST") else 404,
                            "method not allowed" if known or method not in ("GET", "POST") else "not found")
                return
            route, m = found
            # Pipeline from here: identity (401/403), then the permission table (403), then the route itself.
            # `anonymous` routes skip identity: sign-in pages and static files in local mode, and pages in dev mode
            # when the browser sent no X-Norn-Dev-User (a navigation cannot). Every /api route still needs one.
            anonymous = route.public or (dev and route.page and DEV_HEADER not in {k.lower() for k in self.headers.keys()})
            anonymous = anonymous or (local and route.name == "static")
            identity = None
            if not anonymous:
                identity = self._identify(path, route)
                if identity is None:
                    return
            # Everything inside this scope is audited with the actor, including device requests Norn makes in-process.
            scope = (audit.actor(identity.id, identity.name, identity.role) if identity
                     else contextlib.nullcontext())
            with scope:
                if identity and capp.first_seen(identity):
                    audit.event("login_seen")
                if identity and not authz.allowed(identity, route.action, cfg):
                    audit.event("access_denied", status="denied", reason="forbidden", route=path)
                    self._error(403, "not allowed")
                    return
                self._run(route, m, identity, parse_qs(split.query))

        def _run(self, route: Route, m: re.Match, identity: Any, query: dict[str, list[str]]) -> None:
            try:
                body = self._body() if route.method == "POST" else {}
                out = getattr(self, "r_" + route.name)(identity, m, query, body)
            except ApiError as exc:
                self._json({"error": str(exc), **exc.extra}, exc.status)
            except BadRequest as exc:
                self._json({"error": str(exc)}, exc.status)
            except ParamError as exc:
                self._json({"error": str(exc), "field": exc.field}, 400)
            except LimitError as exc:
                self._json({"error": str(exc)}, 429, extra=(("Retry-After", str(exc.retry_after)),))
            except NornError as exc:
                self._json({"error": str(exc)}, 400)
            except Exception as exc:  # noqa: BLE001  never leak a traceback to a client
                log.exception("request failed: %s %s", route.method, route.name)
                self._json({"error": f"internal error: {type(exc).__name__}"}, 500)
            else:
                if isinstance(out, Raw):
                    self._send(out.status, out.body, out.ctype, out.csp, out.extra)
                elif isinstance(out, tuple):
                    self._json(out[0], out[1])
                else:
                    self._json(out)

        def do_GET(self) -> None:  # noqa: N802
            self._handle(self.command)

        # Anything else is answered 405 by the same checks (no CORS, ever, so no OPTIONS either).
        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_GET  # noqa: N815

        # ---- pages -----------------------------------------------------------------------------
        def r_root(self, identity, m, query, body):
            return Raw(root, "text/html; charset=utf-8", PAGE_CSP)

        def r_page(self, identity, m, query, body):
            return Raw(pages[m.group(1)], "text/html; charset=utf-8", CENTRAL_CSP)

        def r_static(self, identity, m, query, body):
            name = m.group(1)
            if name not in static:
                raise ApiError(404, "not found")
            return Raw(static[name], types[name], CENTRAL_CSP)

        def _local_page(self, name: str) -> Raw:
            if name not in pages:
                raise ApiError(404, "not found")
            return Raw(pages[name], "text/html; charset=utf-8", CENTRAL_CSP)

        def r_login_page(self, identity, m, query, body):
            return self._local_page("login")

        def r_logout_page(self, identity, m, query, body):
            return self._local_page("logout")

        # ---- local sign-in (spec 16.5) ---------------------------------------------------------
        def r_login(self, identity, m, query, body):
            name, password = body.get("name"), body.get("password")
            if not isinstance(name, str) or not isinstance(password, str) or not name:
                raise ApiError(400, "name and password are required")
            try:
                token, who = capp.sessions.login(name, password, self._address(), self.headers.get("User-Agent") or "")
            except LoginRefused as exc:
                if exc.status == 429:
                    raise LimitError(LOCKED, exc.retry_after) from None
                raise ApiError(401, LOGIN_FAILED) from None
            out: dict[str, Any] = {"user": {"id": who.id, "name": who.name, "role": who.role}}
            if "next" in body:
                out["next"] = safe_next(body["next"])
            return Raw(json.dumps(out).encode(), "application/json", API_CSP, (("Set-Cookie", cookie_header(token)),))

        def r_logout(self, identity, m, query, body):
            if capp.sessions.end(cookie_token(self.headers)):
                audit.event("logout")
            return Raw(b'{"ok": true}', "application/json", API_CSP, (("Set-Cookie", cookie_header(None)),))

        def r_sessions(self, identity, m, query, body):
            return capp.sessions.listing()

        def r_sessions_revoke(self, identity, m, query, body):
            user = body.get("user")
            if not isinstance(user, str) or not user:
                raise ApiError(400, "user is required", field="user")
            count = capp.sessions.revoke(user)
            audit.event("sessions_revoked", user=user[:64], count=count)
            return {"revoked": count}

        def r_routes_page(self, identity, m, query, body):
            text, csp = capp.snapshot_page(m.group(1))
            return Raw(text.encode("utf-8"), "text/html; charset=utf-8", csp)

        # ---- who and what ----------------------------------------------------------------------
        def r_bootstrap(self, identity, m, query, body):
            return capp.bootstrap(identity)

        def r_me(self, identity, m, query, body):
            return capp.me(identity)

        def r_kinds(self, identity, m, query, body):
            return capp.kinds_for(identity)

        # ---- traces ----------------------------------------------------------------------------
        def r_traces(self, identity, m, query, body):
            return capp.store.list_traces(identity)

        def r_trace(self, identity, m, query, body):
            return capp.visible_trace(identity, m.group(1))

        def r_trace_map(self, identity, m, query, body):
            tid = m.group(1)
            page = capp.path_map(identity, tid, query.get("evidence", [""])[0] == "1")
            return Raw(page.encode("utf-8"), "text/html; charset=utf-8", API_CSP,
                       (("Content-Disposition", f'attachment; filename="norn-path-map-{tid}.html"'),))

        def r_run_trace(self, identity, m, query, body):
            return capp.run_trace(identity, body)

        def r_progress(self, identity, m, query, body):
            return capp.trace_progress(identity, body)

        def r_cancel(self, identity, m, query, body):
            return capp.cancel_trace(identity, body)

        def r_trace_share(self, identity, m, query, body):
            return capp.share_trace(identity, m.group(1), body)

        def r_console(self, identity, m, query, body):
            return capp.console(body)

        # ---- jobs ------------------------------------------------------------------------------
        def r_job_submit(self, identity, m, query, body):
            job = capp.submit_job(identity, body)
            return {"id": job.id, "state": job.state}, 202

        def r_jobs(self, identity, m, query, body):
            scope = query.get("scope", ["mine"])[0]
            if scope not in ("mine", "shared", "all"):
                raise ApiError(400, "scope: mine, shared or all", field="scope")
            if scope == "all" and identity.role != "admin":
                raise ApiError(403, "not allowed")
            return [_job_summary(j) for j in capp.store.list_jobs(identity, scope)]

        def r_job(self, identity, m, query, body):
            return capp.visible_job(identity, m.group(1)).to_dict()

        def r_job_cancel(self, identity, m, query, body):
            return capp.cancel_job(identity, m.group(1)).to_dict()

        def r_job_share(self, identity, m, query, body):
            return capp.share_job(identity, m.group(1), body).to_dict()

        # ---- routes ----------------------------------------------------------------------------
        def r_estate(self, identity, m, query, body):
            return capp.estate_view()

        def r_snapshots(self, identity, m, query, body):
            return capp.snapshots()

        def r_lookup(self, identity, m, query, body):
            return capp.routes_lookup(body)

        def r_diff(self, identity, m, query, body):
            return capp.routes_diff(body)

        def r_pin(self, identity, m, query, body):
            return capp.pin_snapshot(body.get("snapshot"), body.get("pinned"))

        # ---- admin -----------------------------------------------------------------------------
        def r_audit(self, identity, m, query, body):
            try:
                limit = int(query.get("limit", ["200"])[0])
            except ValueError:
                limit = 0
            if not 1 <= limit <= 1000:
                raise ApiError(400, "limit: 1 to 1000", field="limit")
            return capp.read_audit(since=query.get("since", [None])[0], limit=limit,
                                   actor=query.get("actor", [None])[0], status=query.get("status", [None])[0])

        def r_schedules(self, identity, m, query, body):
            return capp.schedules()

        def r_schedule_run(self, identity, m, query, body):
            return capp.run_schedule(m.group(1)).to_dict(), 202

        def r_config(self, identity, m, query, body):
            return capp.config_view()

    return Handler


class CentralServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, capp: CentralApp):
        super().__init__((capp.cfg.listen, capp.cfg.port), make_handler(capp))
        self.capp = capp
