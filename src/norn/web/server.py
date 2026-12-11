"""Local web server for the norn UI (stdlib only).

Security model (it can drive read-only queries against real devices):
- binds to 127.0.0.1 only;
- every /api call needs the per-run session secret: the X-Norn-Token header (scripts, tests) or the `norn_session`
  cookie plus the custom header `X-Norn-Client: 1` (a cross-site page can't send that without a CORS preflight, which
  this server never allows). Never the query string;
- the cookie is issued by GET /?c=<code>: a separate one-time login code (60 s, single use, memory only) that the start-up
  URL carries. The code does appear in argv (`open <url>`, visible to `ps`), which is why it is single-use and expires
  fast; the long-lived secret never goes on a command line, in a URL or in a log. The cookie is HttpOnly, SameSite=Strict,
  Path=/ and has no Domain/Max-Age (a session cookie); no Secure flag because loopback is plain http;
- Host header must be 127.0.0.1:<port> or localhost:<port> (blocks DNS rebinding);
- POST bodies must be JSON and at most 64 KiB; Origin, when sent, must be this server;
- POST /api/trace/progress {id, since} is authenticated like every other route; it returns the hops a running trace has
  decided so far (node, status, component and a progress line: no evidence, nothing a device was sent). It sends nothing
  to any device, so it is not audit-logged;
- POST /api/trace/cancel {id} is authenticated like every other route; it only sets a cooperative cancel flag
  on a running trace (no thread is killed), and is audit-logged (mode=trace, status=cancelled);
- device console commands still pass the same read-only guards as the CLI.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import defusedxml.minidom
import xml.etree.ElementTree as ET
from collections import OrderedDict
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from norn import __version__, audit
from norn.errors import CancelToken, NornError, ReadOnlyViolation
from norn.inventory import Inventory
from norn.models import Flow, truncate
from norn.netutil import PROTOCOL_NUMBERS
from norn.output import exit_code
from norn.web.topology import annotate_addresses, auto_topology, overlay

MAX_BODY = 64 * 1024
BODY_DEADLINE = 10.0  # seconds to receive a whole POST body (the socket timeout is per read; this is the total)
CONSOLE_IDLE = 60.0  # seconds without a command before a device's console session is closed
CONSOLE_GAP = 1.0  # minimum seconds between console commands to the same device
RUN_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")  # client-chosen id of a running trace (for /api/trace/cancel)
LOGIN_TTL = 60.0  # seconds the one-time login code stays valid
COOKIE_NAME = "norn_session"
CANCEL_RATE = (30, 10.0)  # at most 30 cancel calls per 10 s
PROGRESS_MAX = 400  # events kept per running trace (a trace stops at max_hops; this only bounds a misbehaving one)
TOKEN_RE = re.compile(r"[A-Za-z0-9._@\\\-]{1,64}")
ICON_KINDS = ("router", "firewall", "prisma", "tgw", "vpc-router", "eni", "host", "endpoint", "igw", "external",
              "natgw", "gwlbe", "vpce", "nlb", "error", "lan", "users", "account", "peering", "vgw", "exit", "generic")

# One-click console commands offered per platform in the UI (bootstrap sends them). The console accepts an exact list
# only (rule 1): these are all in it. PANOS_CLI maps the fixed PAN-OS words to op-command parts; the `test ...` forms are
# parsed in panos_cli_to_xml.
QUICK = {
    "cisco_iosxe": ["show ip interface brief", "show ip route", "show ip access-lists", "show interfaces description",
                    "show version"],
    "panos": ["show system info", "show interface all", "show routing route", "show high-availability state",
              "test security-policy-match from trust to untrust source 10.1.10.25 destination 8.8.8.8 protocol 6 "
              "destination-port 443"],
}
PANOS_CLI = {
    "show system info": ["show", "system", "info"],
    "show interface all": None,  # special-cased: <show><interface>all</interface></show>
    "show routing route": ["show", "routing", "route"],
    "show high-availability state": ["show", "high-availability", "state"],
}
class App:
    """All the state of one `norn serve` process, and the work behind each API route (the HTTP handler below only
    checks the request and calls these methods; Norn Central calls them in-process too).

    State: the session secret and the one-time login code; the topology and presets; `history` (finished traces, last 50);
    `runs` / `progress` / `cancelled_runs` (traces in flight, by client-chosen run id); and the console's per-device locks
    and sessions. Locks: `history_lock`, `runs_lock` and `console_lock` are each short and never held across device I/O.
    `on_trace` (Norn Central) is called with each finished history entry. `demo` swaps in the lab's topology and presets."""

    def __init__(self, inv: Inventory, *, demo: bool, code_ttl: float = LOGIN_TTL, clock: Any = time.monotonic,
                 topology: dict[str, Any] | None = None, on_trace: Callable[[dict[str, Any]], None] | None = None):
        self.inv = inv
        self.on_trace = on_trace  # Norn Central: called with each finished history entry, in the request thread
        self.demo = demo
        if demo:
            from norn.demo import lab

            self.topology = annotate_addresses(lab.TOPOLOGY, inv)
            self.presets = lab.PRESETS
            self.title = "Acme Corp demo lab"
        else:
            # `topology` is the live AWS map (web/aws_map.py), built once at startup by the caller; None = the plain inventory view
            self.topology = annotate_addresses(topology or auto_topology(inv), inv)
            self.presets = []
            self.title = str(inv.path)
        self.token = secrets.token_urlsafe(24)  # long-lived per-run session secret
        self._clock = clock
        self._code_lock = threading.Lock()
        self._code: str | None = secrets.token_urlsafe(24)  # one-time login code; memory only, cleared on use
        self._code_expiry = clock() + code_ttl
        self.history: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.history_lock = threading.Lock()  # guards history (two trace threads write, the console/UI threads read)
        self.trace_slots = threading.BoundedSemaphore(2)  # at most two traces at once; a third waits 1 s, then gets 429
        self.runs_lock = threading.Lock()
        self.progress: dict[str, list[dict[str, Any]]] = {}  # run id -> live events of a running trace (runs_lock)
        self.runs: dict[str, CancelToken] = {}  # running traces by run id
        self.cancelled_runs: OrderedDict[str, None] = OrderedDict()  # recently cancelled, so a repeat cancel is idempotent
        self._cancel_times: list[float] = []
        # console_lock is short: it guards only the per-device session table and the rate-limit bookkeeping below.
        # Device I/O runs under that device's own lock, never under console_lock.
        self.console_lock = threading.Lock()
        self._device_locks: dict[str, threading.Lock] = {}
        self._console_last: dict[str, float] = {}
        self._console_idle: dict[str, threading.Timer] = {}
        from norn.engine import Clients

        self.console_clients = Clients(inv)

    @property
    def login_code(self) -> str | None:
        return self._code

    def redeem_code(self, code: str) -> bool:
        """True once for the right, unexpired code; any outcome other than a wrong guess spends it."""
        with self._code_lock:
            if self._code is None:
                return False
            if self._clock() > self._code_expiry:
                self._code = None
                return False
            if not hmac.compare_digest(code.encode("utf-8"), self._code.encode()):
                return False
            self._code = None
            return True

    # ---- data ------------------------------------------------------------------------------
    def bootstrap(self) -> dict[str, Any]:
        from norn.viz.svg import _icon

        devices = {name: {"platform": d.platform, "site": d.site, "via": d.via, "host": d.host, "serial": d.serial,
                          "aws": bool(d.aws), "quick": QUICK.get(d.platform, [])}
                   for name, d in self.inv.devices.items()}
        return {"version": __version__, "mode": "demo" if self.demo else "live", "title": self.title,
                "topology": self.topology, "presets": self.presets, "devices": devices,
                "icons": {k: _icon(k) for k in ICON_KINDS},
                "history": self.history_list()}

    def history_list(self) -> list[dict[str, Any]]:
        with self.history_lock:
            items = list(self.history.items())
        return [{"id": k, "created": v["created"], "outcome": v["trace"]["Outcome"], "title": v["title"],
                 "preset": v.get("preset")} for k, v in reversed(items)]

    def history_get(self, tid: str) -> dict[str, Any] | None:
        with self.history_lock:
            return self.history.get(tid)

    # ---- trace -------------------------------------------------------------------------------
    def run_trace(self, body: dict[str, Any]) -> dict[str, Any]:
        """Validate the request, run the trace on this (request) thread and return the new history entry.

        The browser keeps `POST /api/trace` open until the trace ends and polls /api/trace/progress with the run id it chose;
        `runs` / `progress` exist only while the trace runs. A cancelled trace is still a normal INCOMPLETE entry. The entry
        holds the full trace (evidence included; it goes to the logged-in browser only), its topology overlay, and the
        forward-path SVG map. It is stored in `history` and handed to `on_trace`."""
        from norn.engine import Tracer
        from norn.viz import build_map, render_svg

        flow, start_at = self._flow(body)
        with_return = body.get("return", False)
        if not isinstance(with_return, bool):  # strict: "false" / 0 / null must not silently switch the doubled queries on
            raise BadRequest("return: must be true or false")
        run_id = body.get("id")
        if run_id is None:
            run_id = secrets.token_hex(8)
        elif not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            raise BadRequest("id: 8-64 characters from A-Z a-z 0-9 _ -")
        token = CancelToken()
        with self.runs_lock:
            if run_id in self.runs:
                raise BadRequest("id: a trace with this id is already running", HTTPStatus.CONFLICT)
            self.runs[run_id] = token
            self.progress[run_id] = []

        def record(event: dict[str, Any]) -> None:  # called from the trace thread; the UI polls /api/trace/progress
            with self.runs_lock:
                events = self.progress.get(run_id)
                if events is not None and len(events) < PROGRESS_MAX:
                    events.append(event)

        try:
            if not self.trace_slots.acquire(timeout=1):
                raise BadRequest("another trace is running; try again in a moment", HTTPStatus.TOO_MANY_REQUESTS)
            try:
                started = time.time()
                tracer = Tracer(self.inv, cancel=token, on_event=record,
                                progress=lambda msg: record({"event": "progress", "text": msg}))
                result = tracer.trace_with_return(flow, start_at=start_at) if with_return else tracer.trace(flow, start_at=start_at)
            finally:
                self.trace_slots.release()
        finally:
            with self.runs_lock:
                self.runs.pop(run_id, None)
                self.progress.pop(run_id, None)
        trace = result.to_dict()
        port = f":{flow.dst_port}" if flow.dst_port else ""
        # The entry is the unit the UI works with: /api/trace returns it and /api/traces/<id> serves it again.
        entry = {
            "id": "", "created": time.strftime("%H:%M:%S"), "elapsed_ms": int((time.time() - started) * 1000),
            "title": f"{flow.src} → {flow.dst}{port} {flow.protocol}", "preset": body.get("preset"),
            "run_id": run_id, "cancelled": result.cancelled,
            "trace": trace, "overlay": overlay(self.topology, trace),
            "map_svg": render_svg(build_map(trace), header=False),  # forward path only
        }
        ret = trace.get("Return")
        if ret:
            entry["title"] += " + return"
            entry["exit_code"] = exit_code(result)
            if ret.get("Hops"):  # the same mapping onto the topology, for the second packet stream
                entry["return_overlay"] = overlay(self.topology, {k: ret[k] for k in ("Flow", "Hops", "Outcome", "Reason")})
        with self.history_lock:
            tid = secrets.token_hex(4)
            while tid in self.history:  # ids are unique
                tid = secrets.token_hex(4)
            entry["id"] = tid
            self.history[tid] = entry
            while len(self.history) > 50:
                self.history.popitem(last=False)
        if self.on_trace is not None:
            self.on_trace(entry)
        return entry

    def trace_progress(self, body: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """Events a running trace has produced since index `since`. Unknown or finished id -> 404 (the /api/trace call
        then returns, or has returned, the full result)."""
        run_id, since = body.get("id"), body.get("since", 0)
        if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            raise BadRequest("id: 8-64 characters from A-Z a-z 0-9 _ -")
        if not isinstance(since, int) or isinstance(since, bool) or since < 0:
            raise BadRequest("since: a whole number >= 0")
        with self.runs_lock:
            events = self.progress.get(run_id)
            if events is None:
                return {"error": "no running trace with this id (unknown, or it already finished)"}, 404
            return {"id": run_id, "events": events[since:], "next": len(events)}, 200

    def cancel_trace(self, body: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """Ask a running trace to stop. The engine sees the flag before its next device/API request or hop, so a
        request already in flight finishes (bounded by its own timeout). Idempotent; unknown/finished id -> 404."""
        run_id = body.get("id")
        if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            raise BadRequest("id: 8-64 characters from A-Z a-z 0-9 _ -")
        now = time.monotonic()
        with self.runs_lock:
            window = CANCEL_RATE[1]
            self._cancel_times = [t for t in self._cancel_times if now - t < window]
            if len(self._cancel_times) >= CANCEL_RATE[0]:
                raise BadRequest("too many cancel requests; wait a moment", HTTPStatus.TOO_MANY_REQUESTS)
            self._cancel_times.append(now)
            token = self.runs.get(run_id)
            if token is None:
                if run_id in self.cancelled_runs:  # repeat after the trace already stopped
                    return {"id": run_id, "status": "cancelled", "already": True}, 200
                return {"error": "no running trace with this id (unknown, or it already finished)"}, 404
            first = not token.cancelled
            token.cancel()
            if first:
                self.cancelled_runs[run_id] = None
                while len(self.cancelled_runs) > 50:
                    self.cancelled_runs.popitem(last=False)
        if first:
            audit.log("trace", "-", f"cancel run {run_id}", "cancelled")  # id only: never the access token
        return {"id": run_id, "status": "cancelling", "already": not first}, 200

    def _flow(self, b: dict[str, Any]) -> tuple[Flow, str | None]:
        """Request body -> (Flow, start_at). Every field is checked here because it ends up in device queries."""
        def ip(key: str) -> str:
            try:
                return str(ipaddress.ip_address(str(b.get(key, "")).strip()))
            except ValueError:
                raise BadRequest(f"{key}: not an IP address") from None

        proto = str(b.get("protocol") or "tcp").lower()
        if proto not in PROTOCOL_NUMBERS and not proto.isdigit():
            raise BadRequest("protocol: unknown")
        port = b.get("port")
        port = int(port) if str(port or "").strip().isdigit() else None
        if port is not None and not 1 <= port <= 65535:
            raise BadRequest("port: must be 1-65535")
        if proto in ("tcp", "udp") and port is None:
            raise BadRequest("port: required for tcp/udp")
        opt = {}
        for key in ("application", "user"):
            v = str(b.get(key) or "").strip()
            if v:
                if not TOKEN_RE.fullmatch(v):
                    raise BadRequest(f"{key}: unsupported characters")
                opt[key] = v
        start_at = str(b.get("start_at") or "").strip() or None
        if start_at and start_at not in self.inv.devices:
            raise BadRequest("start_at: not an inventory device")
        return Flow(src=ip("src"), dst=ip("dst"), protocol=proto, dst_port=port, **opt), start_at

    # ---- console -----------------------------------------------------------------------------
    def console(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run one allowlisted command on a device and return its output (rule 1: same guards as the CLI).

        Order matters: the per-device rate limit and lock are taken first (a busy device answers 429 at once, other devices
        are unaffected), then the command goes through `CiscoClient.show` / `PanosClient.request`, which refuse anything off
        the allowlist and audit it. A refusal or device error is a normal answer (`status` "refused" / "error"), not an HTTP error."""
        name, command = str(body.get("device", "")), " ".join(str(body.get("command", "")).split())
        dev = self.inv.devices.get(name)
        if dev is None:
            raise BadRequest("unknown device")
        if not command or len(command) > 400:
            raise BadRequest("command: 1-400 characters")
        started = time.time()
        with self.console_lock:  # short: rate-limit bookkeeping and the per-device lock table only
            if time.monotonic() - self._console_last.get(name, -CONSOLE_GAP) < CONSOLE_GAP:
                raise BadRequest(f"wait {CONSOLE_GAP:g} s between console commands on a device",
                                 HTTPStatus.TOO_MANY_REQUESTS)
            self._console_last[name] = time.monotonic()
            dev_lock = self._device_locks.setdefault(name, threading.Lock())
        kind = "ssh" if dev.platform == "cisco_iosxe" else "panos"
        if not dev_lock.acquire(blocking=False):  # one command at a time per device; others are never blocked
            raise BadRequest(f"{name}: a console command is still running; try again when it finishes",
                             HTTPStatus.TOO_MANY_REQUESTS)
        try:
            with audit.mode("console"):
                try:
                    with self.console_lock:  # session table only (no I/O in Clients.device)
                        client = self.console_clients.device(dev)
                    if dev.platform == "cisco_iosxe":
                        if not re.fullmatch(r"[ -~]*", str(body.get("command", ""))):
                            raise ReadOnlyViolation("console accepts printable ASCII, single-line commands only")
                        client._cache.pop(command, None)  # console always re-runs
                        output = client.show(command)
                    else:
                        xml_cmd = panos_cli_to_xml(command)
                        root = client.request({"type": "op", "cmd": xml_cmd}, xml_cmd)
                        output = pretty_xml(root)
                        client.api._cache.clear()
                    status = "ok"
                except ReadOnlyViolation as exc:
                    audit.refused(exc, kind, name, command)
                    output, status = f"refused by norn read-only guard: {exc}", "refused"
                except NornError as exc:
                    output, status = str(exc), "error"
                self._arm_idle(name)
        finally:
            dev_lock.release()
        return {"device": name, "command": command, "status": status, "output": truncate(output),
                "elapsed_ms": int((time.time() - started) * 1000)}

    def _arm_idle(self, name: str) -> None:
        """(Re)start the idle timer for this device's console session."""
        t = threading.Timer(CONSOLE_IDLE, self._idle_close, args=(name,))
        t.daemon = True
        with self.console_lock:
            old = self._console_idle.pop(name, None)
            if old:
                old.cancel()
            self._console_idle[name] = t
        t.start()

    def _idle_close(self, name: str) -> None:
        with self.console_lock:
            dev_lock = self._device_locks.setdefault(name, threading.Lock())
            client = self.console_clients._devices.get(name)
        if not dev_lock.acquire(blocking=False):  # a command is running; it re-arms the timer when it ends
            return
        try:
            if client is not None and hasattr(client, "close"):
                client.close()
        finally:
            dev_lock.release()
        with self.console_lock:
            self._console_idle.pop(name, None)

    def close(self) -> None:
        with self.console_lock:
            timers = list(self._console_idle.values())
        for t in timers:
            t.cancel()
        self.console_clients.close()  # takes no lock: shutdown never waits on a stalled device


def panos_cli_to_xml(command: str) -> str:
    """An exact list of PAN-OS CLI commands -> XML API op syntax. Raw XML is not accepted."""
    from norn.drivers.panos import build_op

    if command == "show interface all":
        return "<show><interface>all</interface></show>"
    if command in PANOS_CLI:
        return build_op(PANOS_CLI[command])
    words = command.split()
    for prefix in (["test", "security-policy-match"], ["test", "nat-policy-match"], ["test", "routing", "fib-lookup"]):
        if words[:len(prefix)] == prefix:
            rest = words[len(prefix):]
            if len(rest) % 2:
                raise BadRequest("expected key value pairs, e.g. source 10.1.1.1 destination 10.2.2.2 "
                                 "protocol 6 destination-port 443")
            return build_op(prefix, dict(zip(rest[0::2], rest[1::2], strict=True)))
    raise ReadOnlyViolation("PAN-OS console accepts only: " + ", ".join(PANOS_CLI) +
                            ", test security-policy-match|nat-policy-match|routing fib-lookup <key value ...>")


def scrubbed_env() -> dict[str, str]:
    """The environment without credentials for processes norn launches: NORN_*, AWS_*, anything named
    *_TOKEN, *_SECRET, *_PASSWORD, *_API_KEY, *_KEY, or containing CRED (inventory *_env names are arbitrary)."""
    def secret(name: str) -> bool:
        up = name.upper()
        return up.startswith(("NORN_", "AWS_")) or "CRED" in up or up.endswith(
            ("_TOKEN", "_SECRET", "_PASSWORD", "_API_KEY", "_KEY"))

    return {k: v for k, v in os.environ.items() if not secret(k)}


def launch_browser(url: str) -> None:
    """Open url in the user's browser without passing it norn's credential variables."""
    opener = {"darwin": "open"}.get(sys.platform, "xdg-open" if sys.platform.startswith("linux") else None)
    if opener and shutil.which(opener):
        subprocess.Popen([opener, url], env=scrubbed_env(), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return
    # shortcut: elsewhere (Windows) the browser inherits the full environment; upgrade with os.startfile
    # from a scrubbed child process if Windows becomes a supported workstation.
    import webbrowser

    webbrowser.open(url)


def pretty_xml(root: Any) -> str:
    text = ET.tostring(root, encoding="unicode")
    pretty = defusedxml.minidom.parseString(text).toprettyxml(indent="  ")
    return "\n".join(line for line in pretty.splitlines()[1:] if line.strip())


class BadRequest(Exception):
    """A request the server refuses with a plain message and an HTTP status (400 unless given). The handler turns it into
    a JSON `{"error": ...}` body, so never put device output or secrets in the message."""
    def __init__(self, message: str, status: HTTPStatus = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


# ==== HTTP =======================================================================================
def _script_source(page: str) -> str:
    """The page's one inline script as a CSP hash. Norn Central shows this page to several people, so a missed esc()
    must not be able to run script of its own: only this exact script may run."""
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    if len(scripts) != 1:
        raise RuntimeError(f"app.html must have exactly one inline script, found {len(scripts)}")
    return "'sha256-" + base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii") + "'"


# The page is served with a CSP that allows exactly one script: the page's own, pinned by its sha256 (computed here, at import,
# from the bytes that are served). This keeps a missed esc() from becoming script execution (rule 10; Norn Central shows this
# page to several people). So: app.html must keep exactly one inline <script> (a second one, or an inline handler such as
# onclick="...", is blocked by the browser and the page silently does nothing); any edit to that script changes the hash,
# which is fine because the hash follows the file. `style-src 'unsafe-inline'` is for the page's own <style> and style="..."
# attributes. Norn Central imports PAGE_CSP so it serves the same page under the same policy.
PAGE = resources.files("norn.web").joinpath("static/app.html").read_text(encoding="utf-8")
PAGE_CSP = ("default-src 'none'; script-src " + _script_source(PAGE) + "; style-src 'unsafe-inline'; "
            "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def make_handler(app: App, port: int, verbose: bool) -> type[BaseHTTPRequestHandler]:
    """Build the request handler class for one App and port. Routes: GET / (page, or one-time login with ?c=), GET
    /api/bootstrap, /api/traces, /api/traces/<id>; POST /api/trace, /api/trace/progress, /api/trace/cancel, /api/console.
    Everything else is 404. No CORS headers are ever sent."""
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    page = PAGE

    class Handler(BaseHTTPRequestHandler):
        server_version = "norn"
        timeout = 10  # seconds; a stalled client can't hold a thread forever
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            if verbose:  # own line format: stdlib may re-read self.requestline; drop any query string (?token=)
                msg = re.sub(r"\?\S*|[\x00-\x1f\x7f]", "?", fmt % args)
                sys.stderr.write(f"{self.address_string()} [{self.log_date_time_string()}] {msg}\n")

        # ---- helpers -------------------------------------------------------------------------
        def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if "Content-Security-Policy" not in (extra or {}):  # JSON and error bodies: nothing may load or run
                self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, data: Any, status: int = 200) -> None:
            self._send(status, json.dumps(data, default=str).encode(), "application/json")

        def _guard(self, api: bool) -> bool:
            """Checks common to every request; on failure it has already sent the error and returns False. Host first (DNS
            rebinding), then Origin if sent. For /api: the X-Norn-Token header alone is enough (scripts, tests); a browser
            session needs the cookie and X-Norn-Client together, because a cross-site page can send the cookie but not that
            header without a preflight, and this server never answers one."""
            if self.headers.get("Host") not in allowed_hosts:
                self._send(HTTPStatus.MISDIRECTED_REQUEST, b"bad host", "text/plain")
                return False
            origin = self.headers.get("Origin")
            if origin and origin not in {f"http://{h}" for h in allowed_hosts}:
                self._send(HTTPStatus.FORBIDDEN, b"bad origin", "text/plain")
                return False
            if api:
                def same(a: str) -> bool:
                    return hmac.compare_digest(a.encode("utf-8"), app.token.encode())

                if same(self.headers.get("X-Norn-Token", "")):
                    return True
                jar = SimpleCookie()
                try:
                    jar.load(self.headers.get("Cookie", ""))
                except Exception:  # malformed Cookie header: treat as no cookie
                    jar = SimpleCookie()
                morsel = jar.get(COOKIE_NAME)
                if not (morsel and same(morsel.value)):
                    self._json({"error": "session missing or ended; run `norn serve` again or open the URL it prints"}, 401)
                    return False
                if self.headers.get("X-Norn-Client") != "1":  # the CSRF header: needs a preflight cross-site
                    self._json({"error": "missing X-Norn-Client header"}, 403)
                    return False
            return True

        def _read_body(self, length: int) -> bytes:
            """Read exactly `length` bytes within BODY_DEADLINE seconds in total; a slow or short body is a 408."""
            end = time.monotonic() + BODY_DEADLINE
            chunks: list[bytes] = []
            got = 0
            while got < length:
                left = end - time.monotonic()
                if left <= 0:
                    raise BadRequest("request body not received in time", HTTPStatus.REQUEST_TIMEOUT)
                self.connection.settimeout(min(left, self.timeout))
                try:
                    part = self.rfile.read1(min(length - got, 8192))
                except (TimeoutError, OSError):
                    raise BadRequest("request body not received in time", HTTPStatus.REQUEST_TIMEOUT) from None
                if not part:  # client closed before sending the whole body
                    raise BadRequest("request body shorter than Content-Length", HTTPStatus.REQUEST_TIMEOUT)
                chunks.append(part)
                got += len(part)
            return b"".join(chunks)

        def _body(self) -> dict[str, Any]:
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                raise BadRequest("Content-Type must be application/json", HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise BadRequest("invalid Content-Length") from None
            if length < 0 or length > MAX_BODY:
                raise BadRequest("request too large", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            try:
                data = json.loads(self._read_body(length) or b"{}")
            except ValueError:
                raise BadRequest("invalid JSON") from None
            if not isinstance(data, dict):
                raise BadRequest("JSON object expected")
            return data

        # ---- routes ----------------------------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            split = urlsplit(self.path)
            path = split.path
            if path in ("/", "/index.html"):
                if self._guard(api=False):
                    codes = parse_qs(split.query).get("c")
                    if codes is not None:  # one-time login: spend the code, set the session cookie, drop it from the URL
                        if not app.redeem_code(codes[0]):
                            self._send(401, b"This login link was already used or has expired.\n"
                                       b"Run `norn serve` again (or `norn demo serve`) and open the new URL.\n",
                                       "text/plain; charset=utf-8")
                            return
                        self._send(303, b"", "text/plain", {
                            "Location": "/",
                            "Set-Cookie": f"{COOKIE_NAME}={app.token}; HttpOnly; SameSite=Strict; Path=/"})
                        return
                    self._send(200, page.encode(), "text/html; charset=utf-8",
                               {"Content-Security-Policy": PAGE_CSP, "X-Frame-Options": "DENY"})
                return
            if not path.startswith("/api/"):
                self._send(404, b"not found", "text/plain")
                return
            if not self._guard(api=True):
                return
            if path == "/api/bootstrap":
                self._json(app.bootstrap())
            elif path == "/api/traces":
                self._json(app.history_list())
            elif path.startswith("/api/traces/"):
                entry = app.history_get(path.rsplit("/", 1)[1])
                self._json(entry if entry else {"error": "unknown trace"}, 200 if entry else 404)
            else:
                self._json({"error": "not found"}, 404)

        def do_POST(self) -> None:  # noqa: N802
            if not self._guard(api=True):
                return
            try:
                body = self._body()
                if self.path == "/api/trace":
                    self._json(app.run_trace(body))
                elif self.path == "/api/trace/progress":
                    data, status = app.trace_progress(body)
                    self._json(data, status)
                elif self.path == "/api/trace/cancel":
                    data, status = app.cancel_trace(body)
                    self._json(data, status)
                elif self.path == "/api/console":
                    self._json(app.console(body))
                else:
                    self._json({"error": "not found"}, 404)
            except BadRequest as exc:
                self._json({"error": str(exc)}, exc.status)
            except NornError as exc:
                self._json({"error": str(exc)}, 400)
            except Exception as exc:  # never leak a traceback to the page
                self._json({"error": f"internal error: {type(exc).__name__}"}, 500)
                if verbose:
                    raise

    return Handler


def serve(inv: Inventory, *, demo: bool, port: int = 8765, open_browser: bool = True,
          verbose: bool = False, on_ready: Any = None, topology: dict[str, Any] | None = None) -> None:
    """Run the UI until Ctrl-C. Binds 127.0.0.1 only (there is deliberately no host option). `on_ready(url, app)` receives the
    one-time login URL (the CLI prints it); `topology` is the live AWS map the CLI built, or None for the plain inventory view."""
    app = App(inv, demo=demo, topology=topology)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app, port, verbose))
    httpd.daemon_threads = True
    # The one-time code is in argv (visible to `ps`), but it is single-use and dies after 60 s; the session secret is not.
    url = f"http://127.0.0.1:{port}/?c={app.login_code}"
    if on_ready:
        on_ready(url, app)
    if open_browser:
        threading.Timer(0.4, launch_browser, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        app.close()
