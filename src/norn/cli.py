"""Command line: `norn <service> <command> [options]`, modelled on the AWS CLI."""

from __future__ import annotations

import ipaddress
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import click
from rich.console import Console
from rich.markup import escape

from norn import __version__
from norn.errors import NornError
from norn.inventory import Inventory, load_inventory
from norn.models import Flow
from norn.netutil import PROTOCOL_NUMBERS
from norn.output import clean, emit, exit_code


class Ctx:
    """Per-invocation state shared by every command through `pass_ctx`: the global options, the two consoles (stdout for
    results, stderr for status and warnings, so `-o json` output stays clean to pipe) and the lazily loaded inventory.
    With --demo the inventory is the built-in simulated lab, which also installs the simulated transports."""

    def __init__(self, inventory_path: str | None, output: str, query: str | None, no_color: bool, debug: bool,
                 demo: bool = False):
        self.inventory_path = inventory_path
        self.output = output
        self.query = query
        self.debug = debug
        self.demo = demo
        self.console = Console(no_color=no_color, highlight=False)
        self.err = Console(stderr=True, no_color=no_color, highlight=False)
        self._inv: Inventory | None = None
        self.declared_only = False  # --declared-only: ignore the estate (set by a command before it reads `inv`)

    @property
    def inv(self) -> Inventory:
        """Loaded on first use, so commands that need no inventory (`viz render`) work without one."""
        if self._inv is None:
            if self.demo:
                from norn.demo import install

                self._inv = install()
            else:
                self._inv = load_inventory(self.inventory_path, declared_only=self.declared_only)
        return self._inv

    def emit(self, data: Any, verbose: bool = False) -> None:
        emit(self.console, data, self.output, self.query, verbose=verbose)

    def status(self, message: str) -> Any:
        """A spinner on stderr, only for table output on a terminal; otherwise a no-op that keeps pipes clean."""
        if self.output == "table" and self.err.is_terminal:
            return self.err.status(message)
        return _Null()


class _Null:
    def __enter__(self) -> _Null:
        return self

    def __exit__(self, *a: Any) -> None:
        return None

    def update(self, *_: Any, **__: Any) -> None:
        return None


pass_ctx = click.make_pass_decorator(Ctx)


def _ip(_: Any, __: Any, value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise click.BadParameter(f"{value!r} is not an IP address") from None


def _protocol(_: Any, __: Any, value: str) -> str:
    v = value.lower()
    if v.isdigit() or v in PROTOCOL_NUMBERS:
        return v
    raise click.BadParameter(f"unknown protocol {value!r}")


def flow_options(require_port: bool = False) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        opts = [
            click.option("--source", "-s", required=True, callback=_ip, help="Source IP address."),
            click.option("--destination", "-d", required=True, callback=_ip, help="Destination IP address."),
            click.option("--port", "-p", type=click.IntRange(1, 65535), required=require_port,
                         help="Destination port (TCP/UDP)."),
            click.option("--protocol", default="tcp", show_default=True, callback=_protocol,
                         help="tcp, udp, icmp or an IP protocol number."),
            click.option("--source-port", type=click.IntRange(1, 65535),
                         help="Source port. Default: unspecified (49152 is used for NACL return-path checks)."),
            click.option("--application", help="PAN-OS App-ID to test (e.g. ssl, web-browsing)."),
            click.option("--user", help="Source user for PAN-OS / Prisma Access user-based rules."),
        ]
        for opt in reversed(opts):
            fn = opt(fn)
        return fn

    return deco


# Commands that take a flow add these options with @flow_options(), then build the Flow with make_flow().
def make_flow(source: str, destination: str, port: int | None, protocol: str, source_port: int | None,
              application: str | None, user: str | None) -> Flow:
    if protocol in ("tcp", "udp", "6", "17") and port is None:
        raise click.UsageError("--port is required for tcp/udp")
    return Flow(src=source, dst=destination, protocol=protocol, dst_port=port, src_port=source_port,
                application=application, user=user)


# ===== root ==================================================================================
@click.group(context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 110})
@click.option("--inventory", "-i", "inventory_path", envvar="NORN_INVENTORY", type=click.Path(dir_okay=False),
              help="Inventory YAML. Default: $NORN_INVENTORY, ./inventory.yaml, ~/.norn/inventory.yaml")
@click.option("--output", "-o", type=click.Choice(["table", "json", "text"]),
              default=lambda: os.environ.get("NORN_OUTPUT", "table"), show_default="table",
              help="Output format (like the AWS CLI --output).")
@click.option("--query", help="JMESPath query applied to the JSON form of the result (like the AWS CLI --query).")
@click.option("--no-color", is_flag=True, help="Disable colour.")
@click.option("--debug", is_flag=True, help="Show tracebacks on errors.")
@click.option("--demo", is_flag=True, envvar="NORN_DEMO",
              help="Run against the built-in simulated Acme Corp lab instead of your inventory.")
@click.version_option(__version__, prog_name="norn")
@click.pass_context
def cli(click_ctx: click.Context, inventory_path: str | None, output: str, query: str | None, no_color: bool,
        debug: bool, demo: bool) -> None:
    """Read-only network path tracer for Cisco IOS-XE, PAN-OS/Panorama, Prisma Access and AWS.

    \b
    Examples:
      norn trace run -s 10.1.1.10 -d 10.20.5.4 -p 443
      norn trace run -s 10.1.1.10 -d 10.20.5.4 -p 443 --output json --query 'Hops[?status==`BLOCK`]'
      norn panos test-security-policy --device fw-dc1 -s 10.1.1.10 -d 10.20.5.4 -p 443
      norn panorama list-devices
      norn aws find-ip --ip 10.20.5.4
      norn trace run -s 10.1.1.10 -d 10.20.5.4 -p 443 --map trace.html --open
      norn viz render --input trace.json --out-file trace.html
    """
    click_ctx.obj = Ctx(inventory_path, output, query, no_color, debug, demo)


# ===== trace ==================================================================================
@cli.group()
def trace() -> None:
    """Trace a flow hop by hop."""


@trace.command("run")
@flow_options()
@click.option("--start-at", help="Inventory device to start from (skips source lookup).")
@click.option("--max-hops", type=click.IntRange(1, 200), default=64, show_default=True,
              help="Stop with INCOMPLETE once the result holds this many hops (every listed hop counts).")
@click.option("--timeout", type=click.FloatRange(1, 3600), default=None,
              help="Overall time budget in seconds (default: inventory trace_timeout, else 120). "
                   "On expiry the trace ends INCOMPLETE with the hops so far. Ctrl-C does the same (exit 4). "
                   "With --return the reverse trace gets its own budget of the same length.")
@click.option("--no-return-check", is_flag=True, help="Skip NACL return-path checks in AWS.")
@click.option("--return", "with_return", is_flag=True,
              help="Also trace the return path (destination back to source) and compare it with the forward path "
                   "(symmetric / asymmetric). Off by default: it doubles the read-only queries to devices and AWS. "
                   "Forward blocked or incomplete skips it; a blocked return path exits 3, an unverified one 4.")
@click.option("--verbose", "-v", is_flag=True, help="Show hop details and the raw requests/answers.")
@click.option("--map", "map_file", type=click.Path(dir_okay=False, writable=True),
              help="Also write a path map: .html (interactive) or .svg (static).")
@click.option("--open", "open_map", is_flag=True, help="Open the path map in a browser (writes a temp file if no --map).")
@click.option("--with-evidence", is_flag=True, help="Keep raw device output (hop evidence) in the map. Do not share it.")
@click.option("--declared-only", is_flag=True,
              help="Use only what the inventory file declares: ignore links learned by `norn topology crawl` and "
                   "everything in the estate (`norn discover run`).")
@click.option("--no-learned", is_flag=True, hidden=True, help="Alias of --declared-only.")
@pass_ctx
def trace_run(ctx: Ctx, source: str, destination: str, port: int | None, protocol: str, source_port: int | None,
              application: str | None, user: str | None, start_at: str | None, max_hops: int,
              timeout: float | None, no_return_check: bool, with_return: bool, verbose: bool, map_file: str | None, open_map: bool,
              with_evidence: bool, declared_only: bool, no_learned: bool) -> None:
    """Trace SOURCE -> DESTINATION across every device and cloud component on the path."""
    from norn.engine import Tracer

    no_learned = declared_only or no_learned
    ctx.declared_only = no_learned

    # Exit codes (D8): 0 REACHABLE/EXITED, 3 BLOCKED, 4 INCOMPLETE, 1 error, 2 usage; output.exit_code decides.
    flow = make_flow(source, destination, port, protocol, source_port, application, user)
    inv = ctx.inv  # load (and validate) before the spinner starts
    with ctx.status(f"tracing {flow.describe()}") as status:
        tracer = Tracer(inv, max_hops=max_hops, check_return=not no_return_check, timeout=timeout,
                        use_learned=False if no_learned else None,
                        progress=lambda m: status.update(f"tracing {flow.describe()}: {m}"))
        result = tracer.trace_with_return(flow, start_at=start_at) if with_return else tracer.trace(flow, start_at=start_at)
    if result.cancelled or (result.return_path is not None and result.return_path.cancelled):  # Ctrl-C: the engine stopped at the next safe point and kept the hops found so far
        ctx.err.print("[yellow]cancelled (Ctrl-C):[/] showing the hops found so far; the result is INCOMPLETE")
    ctx.emit(result, verbose=verbose)
    if map_file or open_map:
        path = write_map([result.to_dict()], map_file, with_evidence=with_evidence)
        ctx.err.print(f"path map written to {path}")
        if result.return_path is not None:
            ctx.err.print("[dim]the path map shows the forward path only; the return path is in the table / JSON output[/]")
        if open_map:
            open_in_browser(path)
    sys.exit(exit_code(result))


# ===== viz ======================================================================================
def strip_evidence(traces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copies of the traces without raw device output (hop evidence), safe to share."""
    return [{**t, "Hops": [{k: v for k, v in h.items() if k != "evidence"} for h in t.get("Hops") or []]}
            for t in traces]


def write_private(path: str, text: str) -> None:
    """Write a file readable by the owner only (0600), also when it already exists."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(text)


def write_map(traces: list[dict[str, Any]], out_file: str | None, *, with_evidence: bool = False) -> str:
    """Write an .html or .svg path map (mode 0600). With no file, write a temp .html.
    Hop evidence (raw device output) is left out unless with_evidence."""
    import tempfile
    from pathlib import Path

    from norn.viz import build_map, render_html, render_svg

    if not with_evidence:
        traces = strip_evidence(traces)
    if out_file is None:
        fd, out_file = tempfile.mkstemp(prefix="norn-map-", suffix=".html")  # mkstemp creates it 0600
        os.close(fd)
    path = Path(out_file)
    if path.suffix.lower() == ".svg":
        if len(traces) != 1:
            raise click.UsageError("an .svg map holds one trace; use .html for several")
        text = render_svg(build_map(traces[0]))
    elif path.suffix.lower() in (".html", ".htm"):
        text = render_html(traces)
    else:
        raise click.UsageError(f"{out_file}: map file must end in .html or .svg")
    write_private(str(path), text)
    return str(path.resolve())


def open_in_browser(path: str) -> None:
    from pathlib import Path

    from norn.web.server import launch_browser

    launch_browser(Path(path).resolve().as_uri())


def _load_traces(inputs: tuple[str, ...]) -> list[dict[str, Any]]:
    import json

    traces = []
    sources = inputs or ("-",)
    for src in sources:
        text = sys.stdin.read() if src == "-" else open(src, encoding="utf-8").read()
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise NornError(f"{src}: not JSON ({exc})") from None
        items = data if isinstance(data, list) else [data]
        for item in items:
            if not (isinstance(item, dict) and "Hops" in item and "Outcome" in item):
                raise NornError(f"{src}: not a norn trace (expected 'trace run --output json' "
                                    "output without --query)")
            traces.append(item)
    if not traces:
        raise NornError("no traces to render")
    return traces


@cli.group()
def viz() -> None:
    """Render path maps from saved traces (`trace run --output json`)."""


@viz.command("render")
@click.option("--input", "inputs", multiple=True, type=click.Path(dir_okay=False, allow_dash=True),
              help="Trace JSON file (repeatable; '-' or omitted = stdin). A JSON list of traces also works.")
@click.option("--out-file", required=True, type=click.Path(dir_okay=False, writable=True),
              help=".html (interactive, several traces with a picker) or .svg (one trace, static).")
@click.option("--open", "open_map", is_flag=True, help="Open the result in a browser.")
@click.option("--with-evidence", is_flag=True, help="Keep raw device output (hop evidence) in the map. Do not share it.")
@pass_ctx
def viz_render(ctx: Ctx, inputs: tuple[str, ...], out_file: str, open_map: bool, with_evidence: bool) -> None:
    """Draw a NetBrain-style path map of one or more traces.

    \b
    norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --output json > t.json
    norn viz render --input t.json --out-file t.html --open
    norn trace run ... --output json | norn viz render --out-file t.svg
    """
    traces = _load_traces(inputs)
    path = write_map(traces, out_file, with_evidence=with_evidence)
    ctx.emit({"OutFile": path, "Traces": len(traces),
              "Outcomes": ", ".join(t.get("Outcome", "?") for t in traces)})
    if open_map:
        open_in_browser(path)


# ===== routes ======================================================================================
@cli.group()
def routes() -> None:
    """Every routing table at once: collect them, look an address up in all of them, or draw one offline page.

    A route walk reads saved tables only (no ACLs, policy, NAT, security groups or NACLs). To ask whether a
    flow is allowed, use `norn trace run`.

    \b
    norn routes collect --out-dir captures                   # every table, read-only: one file per device or region
    norn routes build captures --out-file routes.html --open
    norn routes lookup 10.20.1.50 captures                   # the best route in every table
    norn routes lookup 10.20.0.0/16 captures                 # routes equal to, inside or covering a range
    norn routes lookup 10.20.1.50 captures --from core-rtr1  # walk the tables from one of them
    norn --demo routes build --open                          # the demo lab, collected and drawn
    """


def _routes_log(ctx: Ctx) -> Callable[[str], None]:
    if ctx.output == "table" and not ctx.query:
        return lambda m: ctx.err.print(escape(clean(m)), highlight=False)
    return lambda m: None


@routes.command("collect")
@click.option("--out-dir", default="captures", show_default=True, type=click.Path(file_okay=False),
              help="Directory for the capture files (each 0600) and manifest.routes.json.")
@click.option("--only", multiple=True, metavar="NAME",
              help="Only this device or AWS account (inventory name, or account id). Repeatable.")
@click.option("--platform", "platforms", multiple=True, type=click.Choice(["aws", "panos", "iosxe"]),
              help="Only this platform. Repeatable.")
@pass_ctx
def routes_collect(ctx: Ctx, out_dir: str, only: tuple[str, ...], platforms: tuple[str, ...]) -> None:
    """Read every routing table into capture files (read-only, audited like every Norn request).

    \b
    IOS-XE: show ip route, and show ip route vrf NAME for each VRF in show vrf.
    PAN-OS: the route table of the device's routing engine (through Panorama or directly).
    AWS, per account and region: VPC and Transit Gateway route tables and what they point at.
    """
    from pathlib import Path

    from norn.routes.collect import collect

    results = collect(None, Path(out_dir), demo=ctx.demo, only=list(only) or None,
                      platforms=list(platforms) or None, log=_routes_log(ctx), inv=ctx.inv)
    if not results:
        raise NornError("nothing to collect: the inventory lists no devices or AWS accounts for the platforms asked")
    ctx.emit([{"Target": r.target, "Platform": r.platform, "File": r.file or "-",
               "Status": f"FAILED: {r.error}" if r.error else "ok", "Notes": "; ".join(r.notes)} for r in results])
    if all(r.error for r in results):
        sys.exit(1)


@routes.command("build")
@click.argument("captures", nargs=-1, type=click.Path(exists=True))
@click.option("--out-file", type=click.Path(dir_okay=False),
              help="Page to write (.html, 0600). Default: a new private temp file.")
@click.option("--title", default="", help="Title shown on the page. Default: the capture directory's name.")
@click.option("--json", "json_file", type=click.Path(dir_okay=False),
              help="Also write the normalized snapshot as JSON (0600).")
@click.option("--open", "open_page", is_flag=True, help="Open the page in a browser.")
@pass_ctx
def routes_build(ctx: Ctx, captures: tuple[str, ...], out_file: str | None, title: str, json_file: str | None,
                 open_page: bool) -> None:
    """One offline HTML page from capture files: search, every table, the graph and route walks.

    It needs no credentials and no network. The page holds every route and internal address: share it with care.
    With --demo and no capture files, the demo lab is collected first.
    """
    import json
    import tempfile
    from pathlib import Path

    from norn.routes import write_private
    from norn.routes.build import build_snapshot
    from norn.routes.render import write

    if not captures:
        if not ctx.demo:
            raise click.UsageError("give capture files or directories (from `norn routes collect`), or use --demo")
        from norn.routes.collect import collect

        tmp = tempfile.mkdtemp(prefix="norn-routes-demo-")  # 0700
        collect(None, Path(tmp), demo=True, log=_routes_log(ctx), inv=ctx.inv)
        captures, title = (tmp,), title or "Norn demo lab"
    snap = build_snapshot([Path(c) for c in captures], title)
    if not snap.tables:
        raise NornError("no routing tables found in " + ", ".join(captures)
                        + "".join(f"; {w}" for w in snap.warnings[:5]))
    if out_file is None:
        fd, out_file = tempfile.mkstemp(prefix="norn-routes-", suffix=".html")  # 0600
        os.close(fd)
    elif Path(out_file).suffix.lower() not in (".html", ".htm"):
        raise click.UsageError(f"{out_file}: the page must end in .html")
    path = write(snap, Path(out_file)).resolve()
    if json_file:
        write_private(Path(json_file), json.dumps(snap.to_dict(), indent=1))
    ctx.emit({"OutFile": str(path), "Devices": len(snap.devices), "Tables": len(snap.tables),
              "Routes": sum(len(t.routes) for t in snap.tables), "Hosts": len(snap.hosts),
              "Warnings": len(snap.warnings)})
    if ctx.output == "table" and not ctx.query:
        for w in snap.warnings[:20]:
            ctx.err.print(f"[yellow]warning:[/] {escape(clean(w))}")
        if len(snap.warnings) > 20:
            ctx.err.print(f"... {len(snap.warnings) - 20} more, listed in the page")
    if open_page:
        open_in_browser(str(path))


@routes.command("lookup")
@click.argument("query")
@click.argument("captures", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--from", "start", metavar="TABLE|HOST",
              help="Walk the tables from here: a table (id, or device/table name) or a host (address or name), "
                   "which starts in its subnet's route table.")
@pass_ctx
def routes_lookup(ctx: Ctx, query: str, captures: tuple[str, ...], start: str | None) -> None:
    """An address: what owns it and every table's best route. A CIDR: routes equal to, inside or covering it.

    With --from, walk the tables hop by hop. A walk reads routing tables only; it is not a trace and says
    nothing about whether the flow is allowed.
    """
    from pathlib import Path

    from norn.routes import report
    from norn.routes.build import build_snapshot, find_start
    from norn.routes.model import address, network

    ip = address(query)
    if ip is None and ("/" not in query or network(query) is None):
        raise click.BadParameter(f"{query!r} is not an IP address or a CIDR", param_hint="QUERY")
    if start and ip is None:
        raise click.UsageError("--from walks to an address, not a range")
    snap = build_snapshot([Path(c) for c in captures])
    if ip is None:
        data = report.prefixes(snap, query)
    elif start:
        try:
            table, start_ips = find_start(snap, start)
        except ValueError as exc:
            raise click.BadParameter(str(exc), param_hint="--from") from None
        data = report.walk(snap, str(ip), table, start_ips)
    else:
        data = report.lookup(snap, str(ip))
    if ctx.output == "json" or ctx.query:
        ctx.emit(data)
        return
    for line in report.header_lines(data, text=ctx.output == "text"):
        ctx.console.print(line, markup=False, highlight=False, soft_wrap=True)
    if data["Rows"]:
        ctx.emit(data["Rows"])
    for line in report.footer_lines(data, text=ctx.output == "text"):
        ctx.console.print(line, markup=False, highlight=False, soft_wrap=True)


@routes.command("diff")
@click.argument("before", type=click.Path(exists=True))
@click.argument("after", type=click.Path(exists=True))
@pass_ctx
def routes_diff(ctx: Ctx, before: str, after: str) -> None:
    """What changed in the routing between two captures (each a directory from routes collect, or one file).

    Compares only what both sides collected: an account, region or device only one side has is reported once
    as not collected, and a table the collector could not read is never reported as removed.
    """
    from pathlib import Path

    from norn.routes import diff as routes_diff_mod
    from norn.routes.build import build_snapshot

    data = routes_diff_mod.diff(build_snapshot([Path(before)]), build_snapshot([Path(after)]), before, after)
    if ctx.output == "json" or ctx.query:
        ctx.emit(data)
        return
    for line in routes_diff_mod.header_lines(data, text=ctx.output == "text"):
        ctx.console.print(line, markup=False, highlight=False, soft_wrap=True)
    if data["Rows"]:
        ctx.emit(data["Rows"])
    for line in routes_diff_mod.footer_lines(data, text=ctx.output == "text"):
        ctx.console.print(line, markup=False, highlight=False, soft_wrap=True)


# ===== inventory ===================================================================================
@cli.group()
def inventory() -> None:
    """Inspect and validate the inventory."""


@inventory.command("list")
@pass_ctx
def inventory_list(ctx: Ctx) -> None:
    """List devices, networks, AWS accounts and links."""
    inv = ctx.inv
    rows: list[dict[str, Any]] = []
    if inv.panorama:
        p = inv.panorama
        rows.append({"Type": "panorama", "Name": p.host, "Detail": f"peer {p.peer_host or '-'}; "
                     f"follow HA active: {'yes' if p.follow_ha_active else 'no'}"})
    for d in inv.devices.values():
        where = f"via panorama serial {d.serial}" if d.via == "panorama" else (d.host or "")
        rows.append({"Type": "device", "Name": d.name, "Detail": f"{d.platform} {where}"
                     + (f" aws:{d.aws.account}/{d.aws.region}" if d.aws else "")})
    for n in inv.networks:
        rows.append({"Type": "network", "Name": n.prefix, "Detail": f"gateway {n.gateway}" + (f" vrf {n.vrf}" if n.vrf else "")})
    for a in inv.aws_accounts:
        rows.append({"Type": "aws-account", "Name": a.name, "Detail": f"{a.account_id} {','.join(a.regions)} "
                     + (a.role_arn or a.profile or "default credentials")})
    for l in inv.links:
        rows.append({"Type": "link", "Name": l.name, "Detail": f"{l.a.label()} <-> {l.b.label()}"})
    if inv.prisma:
        rows.append({"Type": "prisma-access", "Name": "prisma-access",
                     "Detail": f"MU pools {','.join(inv.prisma.mobile_user_pools) or '-'}; "
                               f"{len(inv.prisma.remote_networks)} remote networks; "
                               f"{len(inv.prisma.service_connections)} service connections"})
    ctx.emit(rows)


@inventory.command("validate")
@pass_ctx
def inventory_validate(ctx: Ctx) -> None:
    """Load the inventory and report problems."""
    inv = ctx.inv
    ctx.emit({"Inventory": str(inv.path), "Devices": len(inv.devices), "Networks": len(inv.networks),
              "AwsAccounts": len(inv.aws_accounts), "Links": len(inv.links), "Prisma": bool(inv.prisma),
              "DiscoveredAddresses": len(inv.discovered), "Status": "OK"})


@inventory.command("resolve")
@click.option("--ip", required=True, callback=_ip)
@click.option("--aws/--no-aws", "search_aws", default=False, help="Also search AWS ENIs.")
@pass_ctx
def inventory_resolve(ctx: Ctx, ip: str, search_aws: bool) -> None:
    """Show what norn knows about an IP."""
    inv = ctx.inv
    rows = []
    owned = inv.device_by_address(ip)
    if owned:
        rows.append({"Match": "device-address", "Value": owned[0].name + (f" {owned[1]}" if owned[1] else "")})
    net = inv.network_for(ip)
    if net:
        rows.append({"Match": "network", "Value": f"{net.prefix} gateway {net.gateway}"})
    loc = inv.prisma_location(ip)
    if loc:
        rows.append({"Match": "prisma-access", "Value": f"{loc[0]} {loc[1]}"})
    if search_aws and inv.aws_accounts:
        from norn.drivers.aws import AwsEnv

        with ctx.status(f"searching AWS for {ip}"):
            hit = AwsEnv(inv).find_eni(ip)
        if hit:
            acct, region, eni = hit
            rows.append({"Match": "aws-eni", "Value": f"{eni['NetworkInterfaceId']} {eni['VpcId']} {eni['SubnetId']} "
                                                      f"{acct}/{region}"})
    if not rows:
        rows.append({"Match": "none", "Value": "not found"})
    ctx.emit(rows)


@inventory.command("discover")
@click.option("--device", "devices", multiple=True, help="Only these devices (repeatable). Default: all.")
@pass_ctx
def inventory_discover(ctx: Ctx, devices: tuple[str, ...]) -> None:
    """Pull interface IPs from devices (read-only) so next hops resolve to devices."""
    from norn.engine import Clients
    from norn.drivers import cisco_iosxe, panos

    inv = ctx.inv
    targets = [inv.device(d) for d in devices] if devices else list(inv.devices.values())
    clients = Clients(inv)
    found_by_device: dict[str, dict[str, str]] = {}
    rows = []

    def one(dev: Any) -> tuple[Any, dict[str, str] | None, str | None]:
        try:
            c = clients.device(dev)
            mod = cisco_iosxe if dev.platform == "cisco_iosxe" else panos
            return dev, mod.discover_addresses(c), None
        except NornError as exc:
            return dev, None, str(exc)

    with ctx.status(f"discovering interface addresses on {len(targets)} devices"):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(one, targets))
    clients.close()
    for dev, found, err in results:
        if err:
            rows.append({"Device": dev.name, "Addresses": 0, "Status": f"error: {err}"})
            continue
        found_by_device[dev.name] = dict(found or {})
        rows.append({"Device": dev.name, "Addresses": len(found or {}), "Status": "ok"})
    path = inv.merge_discovered(found_by_device)
    ctx.emit(rows)
    ctx.err.print(f"saved {len(inv.discovered)} addresses to {path}")
    for ip in sorted(inv.ambiguous):
        ctx.err.print(f"warning: {ip} is claimed by {', '.join(inv.ambiguous_owners(ip))}; kept for neither")


# ===== topology (learned links, D18) ===============================================================
@cli.group()
def topology() -> None:
    """Learn tunnel and attachment links from the devices and clouds in the inventory (read-only)."""


@topology.command("crawl")
@click.option("--device", "devices", multiple=True, help="Only these inventory devices (repeatable).")
@click.option("--scope", type=click.Choice(["control-plane", "devices", "all"]), default="all", show_default=True)
@click.option("--no-aws", is_flag=True, help="Skip the AWS VPN reads.")
@click.option("--no-prisma", is_flag=True, help="Skip the Strata Cloud Manager reads.")
@click.option("--timeout", type=click.FloatRange(10, 7200), default=None, help="Overall crawl budget in seconds.")
@click.option("--force", is_flag=True, help="Ignore the per-device cooldown.")
@click.option("--dry-run", is_flag=True, help="Print every request the crawl would send; send nothing, write nothing.")
@pass_ctx
def topology_crawl(ctx: Ctx, devices: tuple[str, ...], scope: str, no_aws: bool, no_prisma: bool,
                   timeout: float | None, force: bool, dry_run: bool) -> None:
    """Ask the inventory's devices, Panorama, AWS and SCM about tunnels; store the links two sources agree on.

    Exit 0 when every subject answered, 4 when one did not (its links are kept as they were)."""
    inv = ctx.inv
    if dry_run:
        from norn.discovery.plan import plan

        ctx.emit([{"Subject": p.subject, "Guard": p.guard_id, "Request": p.request}
                  for p in plan(inv, scope=scope, devices=devices, aws=not no_aws, prisma=not no_prisma)])
        return
    from norn.discovery.crawl import Crawler

    with ctx.status("crawling"):
        result = Crawler(inv, scope=scope, devices=devices, aws=not no_aws, prisma=not no_prisma, force=force,
                         timeout=timeout).run()
    summary = result.summary()
    if ctx.output == "table":
        ctx.emit([{"Item": k, "Value": v if isinstance(v, (int, str)) else (", ".join(map(str, v)) or "-")}
                  for k, v in summary.items()])
    else:
        ctx.emit(summary)
    for subject, why in sorted(result.run.subjects_failed.items()):
        ctx.err.print(f"[yellow]not answered:[/] {escape(subject)}: {escape(why)}")
    if inv.topology is None:
        ctx.err.print("note: the inventory has no `topology:` section, so traces do not use learned links yet")
    sys.exit(0 if result.complete else 4)


def _topology_state(inv: Any) -> Any:
    from norn.discovery.store import TopologyStore

    return TopologyStore(inv).load()


def _link_row(lk: Any, now: float, ttl_fresh: float) -> dict[str, Any]:
    age = int(now - lk.last_confirmed) if lk.last_confirmed else None
    return {"Id": lk.id or "-", "Name": lk.name, "Origin": lk.origin, "Kind": lk.kind, "Oper": lk.oper,
            "A": lk.a.label(), "B": lk.b.label(), "AgeSeconds": age,
            "Stale": age is not None and age > ttl_fresh, "Absent": lk.absent_since is not None,
            "Conflicts": list(lk.conflicts), "Sources": sorted({p.source for p in lk.provenance})}


@topology.command("show")
@click.option("--origin", type=click.Choice(["declared", "learned", "inferred"]))
@click.option("--stale", is_flag=True, help="Only links older than ttl_fresh.")
@click.option("--device", help="Only links with an end on this device.")
@click.option("--as-inventory", is_flag=True, help="Print learned links as `links:` YAML to paste into the inventory.")
@pass_ctx
def topology_show(ctx: Ctx, origin: str | None, stale: bool, device: str | None, as_inventory: bool) -> None:
    """The stored links: crawl confirmations of declared links, learned and inferred links."""
    import time as _time

    from norn.discovery.links import end_to_dict
    from norn.discovery.policy import TopologyPolicy

    inv = ctx.inv
    state = _topology_state(inv)
    ttl = (inv.topology or TopologyPolicy()).ttl_fresh
    now = _time.time()
    links = [lk for lk in state.links if (not origin or lk.origin == origin)
             and (not device or device in (lk.a.device, lk.b.device))]
    rows = [r for r in (_link_row(lk, now, ttl) for lk in links) if not stale or r["Stale"]]
    if as_inventory:
        learned = [lk for lk in links if lk.origin == "learned" and not lk.conflicts]
        doc = {"links": [{"name": f"learned-{lk.id}", "a": end_to_dict(lk.a), "b": end_to_dict(lk.b)} for lk in learned]}
        import yaml

        sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))
        return
    ctx.emit(rows)
    if state.candidates:
        ctx.err.print(f"{len(state.candidates)} neighbour address(es) seen that are not in the inventory "
                      "(`-o json` lists them under norn topology diff)")


@topology.command("diff")
@pass_ctx
def topology_diff(ctx: Ctx) -> None:
    """Learned vs declared: learned links not declared, declared tunnel links not seen, conflicts.

    Exit 0 when there is nothing to report, 5 when there is."""
    inv = ctx.inv
    state = _topology_state(inv)
    confirmed = {lk.name for lk in state.links if lk.origin == "declared" and lk.last_confirmed}
    rows = []
    for lk in state.links:
        if lk.origin != "declared":
            rows.append({"Finding": "conflict" if lk.conflicts else f"{lk.origin}, not declared", "Link": lk.name,
                         "Detail": ", ".join(lk.conflicts) or (lk.id or "")})
        elif lk.conflicts:
            rows.append({"Finding": "declared, crawl disagrees", "Link": lk.name, "Detail": ", ".join(lk.conflicts)})
    for d in inv.links:
        if d.name not in confirmed and not (d.a.external or d.b.external) and not (d.a.next_hop or d.b.next_hop):
            rows.append({"Finding": "declared, not observed", "Link": d.name, "Detail": f"{d.a.label()} <-> {d.b.label()}"})
    for c in state.candidates:
        rows.append({"Finding": "neighbour not in inventory", "Link": c.address, "Detail": f"{c.seen_by}: {c.note}"})
    ctx.emit(rows)
    sys.exit(5 if rows else 0)


@topology.command("clear")
@pass_ctx
def topology_clear(ctx: Ctx) -> None:
    """Delete the learned-topology store (topology.json) only. The inventory is never touched."""
    from norn.discovery.store import TopologyStore

    store = TopologyStore(ctx.inv)
    ctx.emit({"Store": str(store.path), "Deleted": store.clear()})


# ===== discover (auto-discovery, D29) ===============================================================
@cli.group()
def discover() -> None:
    """Learn the estate (devices, networks, accounts, links) from the systems the inventory seeds (read-only).

    Needs a `discovery:` section in the inventory (docs/autodiscovery-spec.md section 10). What is learned is saved in
    the estate file; traces use it unless --declared-only. The inventory file itself is never written."""


_ENTITY_KINDS = {"devices": "device", "networks": "network", "accounts": "account", "links": "link",
                 "candidates": "candidate", "leads": "lead", "hostkeys": "hostkey"}


def _cell_text(v: Any) -> Any:
    if isinstance(v, (int, str)):
        return v
    if isinstance(v, dict):
        return ", ".join(f"{a}: {b}" for a, b in v.items()) or "-"
    return ", ".join(map(str, v)) or "-"


def _age(now: float, then: float) -> int | None:
    return int(now - then) if then else None


@discover.command("run")
@click.option("--dry-run", is_flag=True, help="Print every request discovery would send; send nothing, write nothing.")
@click.option("--only", type=click.Choice(["aws", "panos", "cisco", "prisma", "links", "networks"]), multiple=True,
              help="Only these parts (repeatable). aws = accounts + appliances, panos = Panorama + firewalls.")
@pass_ctx
def discover_run(ctx: Ctx, dry_run: bool, only: tuple[str, ...]) -> None:
    """Ask the seeded systems what exists, resolve it against the saved estate, report the drift and save.

    Exit 0 when every subject answered, 4 when one did not (what it knew before is kept), 1 on error."""
    from norn.discovery.run import run_discovery

    ctx.declared_only = True  # discovery compares against what is declared, never against its own earlier result
    inv = ctx.inv
    with ctx.status("discovering"):
        summary = run_discovery(inv, only=list(only) or None, dry_run=dry_run)
    if dry_run:
        ctx.emit(summary.plan)
        return
    if ctx.output == "table":
        ctx.emit([{"Item": k, "Value": _cell_text(v)} for k, v in summary.to_dict().items()])
    else:
        ctx.emit({**summary.to_dict(), "ReviewItems": summary.review})
    for subject, why in sorted(summary.unanswered.items()):
        ctx.err.print(f"[yellow]not answered:[/] {escape(subject)}: {escape(why)}")
    for item in summary.review:
        ctx.err.print(f"[yellow]needs review:[/] {escape(str(item.get('kind')))} {escape(str(item.get('key')))}: "
                      f"{escape(str(item.get('why')))}")
    sys.exit(summary.exit_code)


@discover.command("show")
@click.option("--entity", type=click.Choice(list(_ENTITY_KINDS)), default=None, help="Only this kind of entity.")
@pass_ctx
def discover_show(ctx: Ctx, entity: str | None) -> None:
    """The saved estate: every entity with its state, age and the subjects that reported it."""
    import time as _time

    from norn.discovery.estate_store import estate_path, load_estate

    estate = load_estate()
    if estate is None:
        ctx.err.print(f"no estate saved yet ({estate_path()}); run `norn discover run`")
        ctx.emit([])
        return
    now = _time.time()
    want = _ENTITY_KINDS.get(entity or "")
    rows = []
    for (kind, key), e in sorted(estate.entities.items()):
        if want and kind != want:
            continue
        rows.append({"Kind": kind, "Key": key, "State": e.state, "AgeSeconds": _age(now, e.last_confirmed),
                     "MissingRuns": e.missing_runs, "Sources": sorted(e.support), "Data": _plain(e.fact.data)})
    ctx.emit(rows)


def _plain(value: Any) -> Any:
    from norn.discovery.estate import thaw

    return thaw(value)


@discover.command("diff")
@click.option("--run", "back", type=click.IntRange(1, 50), default=1, show_default=True,
              help="Which run: 1 is the last, 2 the one before it, and so on.")
@pass_ctx
def discover_diff(ctx: Ctx, back: int) -> None:
    """What one run changed: added, changed, missing, gone and back entities, and what needs a person."""
    from norn.discovery.estate_store import load_estate

    estate = load_estate()
    if estate is None or len(estate.drift) < back:
        ctx.err.print("no such run in the estate; `norn discover run` first")
        ctx.emit([])
        return
    rec = estate.drift[-back]
    if ctx.output != "table":
        ctx.emit(rec)
        return
    rows = []
    for change in ("review", "added", "changed", "missing", "gone", "back"):
        for it in rec[change]:
            detail = it.get("why") or ", ".join(it.get("fields", [])) or it.get("state", "")
            rows.append({"Change": change, "Kind": it.get("kind"), "Key": it.get("key"), "Detail": detail})
    ctx.emit(rows)


@discover.command("export")
@pass_ctx
def discover_export(ctx: Ctx) -> None:
    """Print the effective inventory (declared plus learned) as YAML, to pin something by hand. Never writes a file."""
    from norn.discovery.effective import export_document

    doc = export_document(ctx.inv)
    if ctx.output != "table":
        ctx.emit(doc)
        return
    import yaml

    sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))


@discover.command("clear")
@click.option("--yes", is_flag=True, help="Do not ask first.")
@pass_ctx
def discover_clear(ctx: Ctx, yes: bool) -> None:
    """Delete the saved estate (estate.json) only. The inventory and topology.json are never touched."""
    from norn.discovery.estate_store import estate_path

    path = estate_path()
    if not yes:
        click.confirm(f"Delete the estate {path}?", abort=True, err=True)
    try:
        path.unlink()
        deleted = True
    except FileNotFoundError:
        deleted = False
    ctx.emit({"Estate": str(path), "Deleted": deleted})


@discover.group("hostkeys")
def discover_hostkeys() -> None:
    """SSH host keys pinned by `discovery.cisco.host_keys: pin_on_first_use` (the `known_hosts` file next to the estate)."""


@discover_hostkeys.command("list")
@pass_ctx
def discover_hostkeys_list(ctx: Ctx) -> None:
    """Every pinned host key: address, key type and SHA256 fingerprint (never the key itself)."""
    from norn.discovery import hostkeys

    ctx.emit([{"Address": k.address, "KeyType": k.key_type, "Fingerprint": k.fingerprint}
              for k in hostkeys.list_pinned()])


@discover_hostkeys.command("forget")
@click.argument("address", callback=_ip)
@click.option("--yes", is_flag=True, help="Do not ask first.")
@pass_ctx
def discover_hostkeys_forget(ctx: Ctx, address: str, yes: bool) -> None:
    """Clear the pinned key of one address, after you have verified out of band that its new key is genuine. The next
    run pins whatever key the device then presents."""
    from norn import audit
    from norn.discovery import hostkeys

    if not yes:
        click.confirm(f"Forget the pinned SSH host key of {address}? The next discovery run pins whatever key it "
                      "presents then.", abort=True, err=True)
    with audit.mode("discover"):
        forgotten = hostkeys.forget(address)
    ctx.emit({"Address": address, "Forgotten": forgotten})


# ===== cisco ====================================================================================
@cli.group()
def cisco() -> None:
    """Cisco IOS-XE lookups (show commands only)."""


def _cisco_client(ctx: Ctx, device: str) -> Any:
    from norn.drivers.cisco_iosxe import CiscoClient

    dev = ctx.inv.device(device)
    if dev.platform != "cisco_iosxe":
        raise NornError(f"{device} is not a cisco_iosxe device")
    return CiscoClient(dev)


@cisco.command("show-route")
@click.option("--device", required=True)
@click.option("--destination", "-d", required=True, callback=_ip)
@click.option("--vrf")
@pass_ctx
def cisco_show_route(ctx: Ctx, device: str, destination: str, vrf: str | None) -> None:
    """Route and CEF entry for a destination."""
    c = _cisco_client(ctx, device)
    try:
        cef = c.cef(destination, vrf or c.device.vrf)
        prefix, source = c.route(destination, vrf or c.device.vrf)
    finally:
        c.close()
    ctx.emit([{"Device": device, "Prefix": cef.prefix or prefix, "Source": source, "Type": e.kind,
               "NextHop": e.next_hop, "Interface": e.interface} for e in cef.entries]
             or [{"Device": device, "Prefix": None, "Type": "no route"}])


@cisco.command("check-acl")
@click.option("--device", required=True)
@click.option("--acl", required=True, help="ACL name or number.")
@flow_options()
@pass_ctx
def cisco_check_acl(ctx: Ctx, device: str, acl: str, **flow_kw: Any) -> None:
    """Evaluate a flow against an ACL on the device."""
    flow = make_flow(**flow_kw)
    c = _cisco_client(ctx, device)
    try:
        res = c.acl(acl, flow)
    finally:
        c.close()
    ctx.emit({"Device": device, "Acl": acl, "Action": res.action, "MatchedEntry": res.line, "AclExists": res.exists,
              "UncertainEntries": res.uncertain})


# ===== panos ====================================================================================
@cli.group()
def panos() -> None:
    """PAN-OS firewall lookups (XML API, show/test only)."""


def _panos_client(ctx: Ctx, device: str) -> Any:
    from norn.engine import Clients

    dev = ctx.inv.device(device)
    if dev.platform != "panos":
        raise NornError(f"{device} is not a panos device")
    return Clients(ctx.inv).device(dev)


@panos.command("lookup-route")
@click.option("--device", required=True)
@click.option("--destination", "-d", required=True, callback=_ip)
@click.option("--virtual-router", help="Virtual router (legacy) or logical router (advanced). Default from inventory.")
@pass_ctx
def panos_lookup_route(ctx: Ctx, device: str, destination: str, virtual_router: str | None) -> None:
    """FIB lookup on the firewall (test routing fib-lookup)."""
    c = _panos_client(ctx, device)
    vr = virtual_router or c.device.virtual_router
    fib = c.fib_lookup(vr, destination)
    zone = c.interfaces().get(fib.interface, {}).get("zone") if fib else None
    ctx.emit({"Device": device, "Router": vr, "Destination": destination,
              "Interface": fib.interface if fib else None, "NextHop": (fib.next_hop or "connected") if fib else None,
              "Zone": zone, "Result": "route" if fib else "no route"})


def _zones(c: Any, flow: Flow, from_zone: str | None, to_zone: str | None) -> tuple[str | None, str | None]:
    if from_zone and to_zone:
        return from_zone, to_zone
    ifs = c.interfaces()
    vr = c.device.virtual_router
    if not from_zone:
        back = c.fib_lookup(vr, flow.src)
        from_zone = ifs.get(back.interface, {}).get("zone") if back else None
    if not to_zone:
        fwd = c.fib_lookup(vr, flow.dst)
        to_zone = ifs.get(fwd.interface, {}).get("zone") if fwd else None
    return from_zone, to_zone


@panos.command("test-security-policy")
@click.option("--device", required=True)
@click.option("--from-zone", help="Default: zone of the interface routing back to the source.")
@click.option("--to-zone", help="Default: zone of the interface routing to the destination.")
@flow_options()
@pass_ctx
def panos_test_security(ctx: Ctx, device: str, from_zone: str | None, to_zone: str | None, **flow_kw: Any) -> None:
    """Which security rule matches (test security-policy-match)."""
    flow = make_flow(**flow_kw)
    c = _panos_client(ctx, device)
    fz, tz = _zones(c, flow, from_zone, to_zone)
    m = c.security_match(flow, fz, tz)
    ctx.emit({"Device": device, "FromZone": fz, "ToZone": tz, "Rule": m.rule or "(no match)", "Action": m.action})


@panos.command("test-nat-policy")
@click.option("--device", required=True)
@click.option("--from-zone")
@click.option("--to-zone")
@flow_options()
@pass_ctx
def panos_test_nat(ctx: Ctx, device: str, from_zone: str | None, to_zone: str | None, **flow_kw: Any) -> None:
    """Which NAT rule matches and how it translates (test nat-policy-match)."""
    from norn.drivers.panos import _nat_translation

    flow = make_flow(**flow_kw)
    c = _panos_client(ctx, device)
    fz, tz = _zones(c, flow, from_zone, to_zone)
    rule = c.nat_match(flow, fz, tz)
    nat = _nat_translation(c, rule, None, flow) if rule else None  # the flow decides a bi-directional rule's direction
    ctx.emit({"Device": device, "FromZone": fz, "ToZone": tz, "Rule": rule or "(no match)",
              "TranslatedSource": nat.new_src if nat else None, "TranslatedDestination": nat.new_dst if nat else None,
              "TranslatedPort": nat.new_port if nat else None})


# ===== panorama ================================================================================
@cli.group()
def panorama() -> None:
    """Panorama: managed firewalls, HA state, device groups (read-only)."""


def _panorama(ctx: Ctx) -> Any:
    from norn.drivers.panos import PanoramaClient

    if not ctx.inv.panorama:
        raise NornError("no panorama section in the inventory")
    return PanoramaClient(ctx.inv.panorama)


@panorama.command("list-devices")
@click.option("--connected-only", is_flag=True, help="Hide firewalls not connected to Panorama.")
@pass_ctx
def panorama_list_devices(ctx: Ctx, connected_only: bool) -> None:
    """Managed firewalls with HA state, device group and whether they are in the inventory."""
    pano = _panorama(ctx)
    with ctx.status("reading managed devices from Panorama"):
        devices = pano.devices()
    rows = []
    for d in sorted(devices.values(), key=lambda x: x.hostname):
        if connected_only and not d.connected:
            continue
        inv_dev = ctx.inv.device_by_serial(d.serial)
        rows.append({"Serial": d.serial, "Hostname": d.hostname, "MgmtIp": d.ip, "Model": d.model,
                     "Version": d.sw_version, "Connected": d.connected, "HaState": d.ha_state, "HaPeer": d.ha_peer,
                     "DeviceGroup": d.device_group, "Inventory": inv_dev.name if inv_dev else None})
    ctx.emit(rows)


@panorama.command("generate-inventory")
@click.option("--all", "include_all", is_flag=True, help="Include firewalls already in the inventory.")
@click.option("--include-passive", is_flag=True,
              help="Also list HA passive members (normally the active member stands for the pair).")
@pass_ctx
def panorama_generate_inventory(ctx: Ctx, include_all: bool, include_passive: bool) -> None:
    """Print YAML `devices:` entries for Panorama-managed firewalls (paste into inventory.yaml)."""
    import json

    pano = _panorama(ctx)
    with ctx.status("reading managed devices from Panorama"):
        devices = pano.devices()
    lines = ["devices:"]
    for d in sorted(devices.values(), key=lambda x: x.hostname):
        if not d.connected:
            continue
        if not include_all and (ctx.inv.device_by_serial(d.serial)
                                or (d.ha_peer and ctx.inv.device_by_serial(d.ha_peer))):
            continue  # already in the inventory, directly or as its HA pair
        peer = devices.get(d.ha_peer or "")
        if not include_passive and (d.ha_state or "").startswith("passive") and peer and peer.connected:
            continue  # norn follows HA to the active member, so the pair needs one entry
        name = d.hostname or d.serial
        comment = ", ".join(x for x in (d.model, d.ip, f"dg {d.device_group}" if d.device_group else "",
                                        f"HA {d.ha_state} peer {d.ha_peer}" if d.ha_state else "") if x)
        lines += [f"  # {comment}", f"  - name: {json.dumps(name)}", "    platform: panos",
                  f"    serial: {json.dumps(d.serial)}"]
    click.echo("\n".join(lines) + "\n" if len(lines) > 1 else "# no firewalls to add\n", nl=False)


@panorama.command("show-device")
@click.option("--device", required=True, help="Inventory device name or serial number.")
@pass_ctx
def panorama_show_device(ctx: Ctx, device: str) -> None:
    """How norn will reach a firewall: serial, HA redirection, device-group chain."""
    pano = _panorama(ctx)
    dev = ctx.inv.devices.get(device) or ctx.inv.device_by_serial(device)
    if dev is None or not dev.serial:
        raise NornError(f"{device}: not an inventory panos device with a serial")
    target, notes = pano.resolve_target(dev)
    managed = pano.devices().get(dev.serial)
    chain = []
    g = managed.device_group if managed else None
    parents = pano.dg_parents() if g else {}
    while g and g not in chain:
        chain.append(g)
        g = parents.get(g)
    ctx.emit({"Device": dev.name, "Serial": dev.serial, "Via": dev.via, "QueriedSerial": target,
              "DeviceGroupChain": chain + ["shared"], "Notes": notes})


# ===== prisma ==================================================================================
@cli.group()
def prisma() -> None:
    """Prisma Access (Strata Cloud Manager API, GET only)."""


@prisma.command("list-security-rules")
@click.option("--folder", default="Mobile Users", show_default=True)
@pass_ctx
def prisma_list_rules(ctx: Ctx, folder: str) -> None:
    """List security rules in evaluation order (pre, then post)."""
    from norn.drivers.prisma import ScmClient

    rules = ScmClient().security_rules(folder)
    ctx.emit([{"Position": r["_position"], "Name": r.get("name"), "From": r.get("from"), "To": r.get("to"),
               "Source": r.get("source"), "Destination": r.get("destination"), "Application": r.get("application"),
               "Service": r.get("service"), "Action": r.get("action"), "Disabled": r.get("disabled", False),
               "Folder": r.get("folder")} for r in rules])


@prisma.command("test-security-policy")
@click.option("--folder", default="Mobile Users", show_default=True)
@click.option("--from-zone", default="trust", show_default=True)
@click.option("--to-zone", default="trust", show_default=True)
@flow_options()
@pass_ctx
def prisma_test_security(ctx: Ctx, folder: str, from_zone: str, to_zone: str, **flow_kw: Any) -> None:
    """Evaluate the folder's rules against a flow (config-based)."""
    from norn.drivers.prisma import Resolver, ScmClient, evaluate_rules

    flow = make_flow(**flow_kw)
    scm = ScmClient()
    res = evaluate_rules(scm.security_rules(folder), Resolver(scm, folder), flow, from_zone, to_zone)
    ctx.emit({"Folder": folder, "Rule": res.rule or "(no definite match)", "Position": res.position,
              "Action": res.action, "UncertainRulesAbove": res.uncertain})


# ===== aws ====================================================================================
@cli.group("aws")
def aws_group() -> None:
    """AWS lookups across inventory accounts (Describe/Get/Search only)."""


def _aws_env(ctx: Ctx) -> Any:
    from norn.drivers.aws import AwsEnv

    return AwsEnv(ctx.inv)


@aws_group.command("map")
@pass_ctx
def aws_map_cmd(ctx: Ctx) -> None:
    """The live AWS map the web UI draws: VPCs, subnets, hosts, gateways, NLBs, Transit Gateway (Describe calls only).

    Use -o json for the full structure (groups, nodes with details, links, counts, read failures).
    """
    from norn.web.aws_map import build_aws_map

    if not ctx.inv.aws_accounts:
        raise NornError("the inventory has no aws: accounts")
    with ctx.status("reading AWS (read-only)"):
        topo = build_aws_map(ctx.inv, progress=None if ctx.output != "table" else lambda m: ctx.err.print(escape(m)))
    if ctx.output == "table":
        ctx.emit([{"Account": n["label"], "Status": n["sub"]} for n in topo["nodes"] if n["kind"] in ("account", "error")]
                 + [{"Account": "total", "Status": ", ".join(f"{v} {k}" for k, v in topo["counts"].items())}])
        return
    ctx.emit(topo)


@aws_group.command("find-ip")
@click.option("--ip", required=True, callback=_ip)
@pass_ctx
def aws_find_ip(ctx: Ctx, ip: str) -> None:
    """Find the ENI that owns an IP in any inventory account/region."""
    env = _aws_env(ctx)
    with ctx.status(f"searching {len(env.targets())} account/region pairs"):
        hit = env.find_eni(ip)
    if not hit:
        ctx.emit({"Ip": ip, "Found": False})
        return
    acct, region, eni = hit
    ctx.emit({"Ip": ip, "Account": acct, "Region": region, "NetworkInterfaceId": eni["NetworkInterfaceId"],
              "VpcId": eni.get("VpcId"), "SubnetId": eni.get("SubnetId"), "AvailabilityZone": eni.get("AvailabilityZone"),
              "InterfaceType": eni.get("InterfaceType"), "InstanceId": (eni.get("Attachment") or {}).get("InstanceId"),
              "Description": eni.get("Description"), "SecurityGroups": [g["GroupId"] for g in eni.get("Groups", [])],
              "SourceDestCheck": eni.get("SourceDestCheck")})


@aws_group.command("describe-route")
@click.option("--account", required=True, help="Inventory account name or id.")
@click.option("--region", required=True)
@click.option("--subnet-id", required=True)
@click.option("--destination", "-d", required=True, callback=_ip)
@pass_ctx
def aws_describe_route(ctx: Ctx, account: str, region: str, subnet_id: str, destination: str) -> None:
    """Longest-prefix match in a subnet's route table."""
    from norn.drivers.aws import lookup_route, route_target

    env = _aws_env(ctx)
    acct = env.account(account).account_id
    subnet = env.subnet(acct, region, subnet_id)
    rtb = env.route_table(acct, region, subnet_id, subnet["VpcId"])
    route = lookup_route(env, acct, region, rtb, destination)
    kind, target = route_target(route) if route else ("none", None)
    ctx.emit({"RouteTableId": rtb["RouteTableId"], "Destination": destination,
              "MatchedPrefix": route.get("_matched") if route else None, "TargetType": kind, "Target": target,
              "State": route.get("State") if route else None})


@aws_group.command("search-tgw-routes")
@click.option("--account", required=True, help="TGW owner account (name or id).")
@click.option("--region", required=True)
@click.option("--route-table-id", required=True)
@click.option("--destination", "-d", required=True, callback=_ip)
@pass_ctx
def aws_search_tgw(ctx: Ctx, account: str, region: str, route_table_id: str, destination: str) -> None:
    """Longest-prefix match in a Transit Gateway route table."""
    env = _aws_env(ctx)
    route = env.search_tgw_routes(env.account(account).account_id, region, route_table_id, destination)
    if not route:
        ctx.emit({"RouteTableId": route_table_id, "Destination": destination, "Result": "no route"})
        return
    ctx.emit([{"RouteTableId": route_table_id, "Prefix": route.get("DestinationCidrBlock") or route.get("PrefixListId"),
               "Type": route.get("Type"), "State": route.get("State"),
               "AttachmentId": a.get("TransitGatewayAttachmentId"), "ResourceType": a.get("ResourceType"),
               "ResourceId": a.get("ResourceId")} for a in route.get("TransitGatewayAttachments", [])]
             or [{"RouteTableId": route_table_id, "Prefix": route.get("DestinationCidrBlock"), "State": route.get("State")}])


# ===== serve / demo =================================================================================
def _live_aws_topology(ctx: Ctx) -> dict[str, Any] | None:
    """The live AWS map for `serve` (read-only Describe calls, once, at startup). Any failure is a warning and the plain
    inventory view is used instead."""
    from norn.web.aws_map import build_aws_map, merge_with_inventory
    from norn.web.topology import auto_topology

    inv = ctx.inv
    ctx.err.print("[bold]Building the AWS map[/] (read-only; --no-aws-map skips it)")
    try:
        topo = build_aws_map(inv, progress=lambda m: ctx.err.print(escape(m)))
        topo = merge_with_inventory(topo, auto_topology(inv))
    except Exception as exc:  # noqa: BLE001 - the map is a convenience; the server must still start
        ctx.err.print(f"[yellow]warning:[/] could not build the AWS map ({escape(type(exc).__name__)}: {escape(str(exc)[:200])}); "
                      "showing the inventory view instead")
        return None
    c = topo.get("counts", {})
    ctx.err.print(f"  AWS map: {c.get('accounts', 0)} accounts, {c.get('vpcs', 0)} VPCs, {c.get('subnets', 0)} subnets, "
                  f"{c.get('instances', 0)} instances, {c.get('nodes', 0)} nodes"
                  + (f" · [yellow]{c['read_failures']} reads failed (marked on the map)[/]" if c.get("read_failures") else ""))
    return topo


def _serve(ctx: Ctx, port: int, open_browser: bool, verbose: bool, aws_map: bool = False) -> None:
    from norn.web.server import serve

    inv = ctx.inv
    topology = _live_aws_topology(ctx) if aws_map and not ctx.demo and inv.aws_accounts else None

    def ready(url: str, app: Any) -> None:
        mode = "DEMO LAB (simulated devices)" if ctx.demo else f"LIVE inventory {inv.path} (read-only queries)"
        ctx.err.print(f"[bold]Norn web UI[/] · {mode}")
        ctx.err.print(f"  open  [cyan]{url}[/]")
        if open_browser:
            ctx.err.print("  (opening your browser; this link works once and expires in 60 s)")
        else:
            ctx.err.print("  open it within 60 s; the link works once. If it expires, restart this command.")
        ctx.err.print("  bound to 127.0.0.1 only; every API call needs the session this link starts. Ctrl-C to stop.")

    try:
        serve(inv, demo=ctx.demo, port=port, open_browser=open_browser, verbose=verbose, on_ready=ready, topology=topology)
    except OSError as exc:
        raise NornError(f"can't listen on 127.0.0.1:{port}: {exc.strerror or exc}") from None


@cli.command("serve")
@click.option("--port", type=click.IntRange(1024, 65535), default=8765, show_default=True)
@click.option("--open/--no-open", "open_browser", default=True, show_default=True,
              help="Open the one-time login URL in your browser (--no-open only prints it).")
@click.option("--verbose", "-v", is_flag=True, help="Log HTTP requests.")
@click.option("--aws-map/--no-aws-map", "aws_map", default=True, show_default=True,
              help="With AWS accounts in the inventory, read them (Describe calls only) at startup and draw the real VPCs, "
                   "subnets, hosts, gateways and load balancers. --no-aws-map shows the plain inventory view.")
@click.option("--declared-only", is_flag=True,
              help="Use only what the inventory file declares; ignore the estate learned by `norn discover run`.")
@pass_ctx
def serve_cmd(ctx: Ctx, port: int, open_browser: bool, verbose: bool, aws_map: bool, declared_only: bool) -> None:
    """Local web UI: topology, multi-packet flow animation, path maps, read-only device console.

    With --demo (or `norn demo serve`) it runs against the simulated Acme Corp lab.
    """
    ctx.declared_only = declared_only
    _serve(ctx, port, open_browser, verbose, aws_map)


@cli.group()
def demo() -> None:
    """Built-in simulated lab (Acme Corp) to try norn without touching real devices.

    \b
    norn demo serve                  # web UI on http://127.0.0.1:8765
    norn demo scenarios              # preset flows and their expected outcome
    norn --demo trace run -s 10.1.10.25 -d 10.20.1.50 -p 443
    norn --demo panorama list-devices
    """


@demo.command("serve")
@click.option("--port", type=click.IntRange(1024, 65535), default=8765, show_default=True)
@click.option("--open/--no-open", "open_browser", default=True, show_default=True,
              help="Open the one-time login URL in your browser (--no-open only prints it).")
@click.option("--verbose", "-v", is_flag=True, help="Log HTTP requests.")
@pass_ctx
def demo_serve(ctx: Ctx, port: int, open_browser: bool, verbose: bool) -> None:
    """Web UI against the demo lab."""
    ctx.demo = True
    _serve(ctx, port, open_browser, verbose)


@demo.command("scenarios")
@pass_ctx
def demo_scenarios(ctx: Ctx) -> None:
    """Preset scenarios, with the CLI command for each."""
    from norn.demo import PRESETS

    rows = []
    for p in PRESETS:
        f = p["flow"]
        cmd = f"norn --demo trace run -s {f['src']} -d {f['dst']} --protocol {f['protocol']} -p {f['port']}"
        cmd += "".join(f" --{k.replace('_', '-')} {f[k]}" for k in ("application", "user", "start_at") if f.get(k))
        rows.append({"Id": p["id"], "Scenario": p["title"], "Expect": p["expect"], "Command": cmd})
    ctx.emit(rows)


# ===== configure ===================================================================================
@cli.group()
def configure() -> None:
    """Check credentials and connectivity."""


@configure.command("check")
@click.option("--test-connections", is_flag=True, help="Also make one read-only call to each device/account.")
@pass_ctx
def configure_check(ctx: Ctx, test_connections: bool) -> None:
    """Show which credential environment variables are set (values are never printed)."""
    inv = ctx.inv
    rows = []
    seen: set[str] = set()

    def env_row(var: str | None, used_by: str, required: bool = True) -> None:
        if not var or var in seen:
            return
        seen.add(var)
        rows.append({"Check": f"env {var}", "UsedBy": used_by,
                     "Status": "set" if os.environ.get(var) else ("MISSING" if required else "not set (optional)")})

    for d in inv.devices.values():
        if d.platform == "cisco_iosxe":
            env_row(d.username_env, d.name)
            env_row(d.password_env, d.name)
            env_row(d.secret_env, d.name, required=False)
        elif d.via == "direct":
            env_row(d.api_key_env, d.name)
    if inv.panorama:
        env_row(inv.panorama.api_key_env, "panorama")
    if inv.prisma:
        for v in ("NORN_SCM_CLIENT_ID", "NORN_SCM_CLIENT_SECRET", "NORN_SCM_TSG_ID"):
            env_row(v, "prisma-access")
    if inv.aws_accounts:
        base = "AWS_PROFILE" if os.environ.get("AWS_PROFILE") else (
            "AWS_ACCESS_KEY_ID" if os.environ.get("AWS_ACCESS_KEY_ID") else None)
        rows.append({"Check": "aws base credentials", "UsedBy": "sts:AssumeRole",
                     "Status": f"from {base}" if base else "default chain (SSO/instance role/config)"})
        for a in inv.aws_accounts:
            env_row(a.external_id_env, a.name)

    if test_connections:
        from norn.engine import Clients

        clients = Clients(inv)
        if inv.panorama:
            try:
                info = clients.panorama.system_info()  # type: ignore[union-attr]
                n = len(clients.panorama.devices())  # type: ignore[union-attr]
                status = f"ok (Panorama {info.get('sw-version', '?')}, {n} managed firewalls)"
            except Exception as exc:
                status = f"FAILED: {exc}"
            rows.append({"Check": "connect panorama", "UsedBy": inv.panorama.host, "Status": status})
        for d in inv.devices.values():
            try:
                c = clients.device(d)
                if d.platform == "cisco_iosxe":
                    c.show("show version")
                    status = "ok (show version)"
                else:
                    info = c.system_info()
                    status = f"ok ({info.get('model', '?')} PAN-OS {info.get('sw-version', '?')})"
            except Exception as exc:  # report every failure, keep going
                status = f"FAILED: {exc}"
            used_by = f"panorama target {d.serial}" if d.via == "panorama" else d.host
            rows.append({"Check": f"connect {d.name}", "UsedBy": used_by, "Status": status})
        clients.close()
        if inv.aws_accounts:
            from norn.drivers.aws import AwsEnv

            env = AwsEnv(inv)
            for a in inv.aws_accounts:
                try:
                    env.call(a.account_id, a.regions[0], "describe_vpcs", MaxResults=5)
                    status = "ok (ec2:DescribeVpcs)"
                except Exception as exc:
                    status = f"FAILED: {exc}"
                rows.append({"Check": f"aws {a.name}", "UsedBy": a.role_arn or a.profile or "base credentials",
                             "Status": status})
        if inv.prisma:
            from norn.drivers.prisma import ScmClient

            try:
                if ScmClient.transport_override is not None:  # simulated (demo lab): no OAuth endpoint
                    n = len(ScmClient().security_rules(inv.prisma.mobile_users_folder))
                    status = f"ok ({n} rules in {inv.prisma.mobile_users_folder})"
                else:
                    ScmClient()._get_token()
                    status = "ok (token issued)"
            except Exception as exc:
                status = f"FAILED: {exc}"
            rows.append({"Check": "strata cloud manager", "UsedBy": "prisma-access", "Status": status})
    ctx.emit(rows)


# ===== entry point ===============================================================================
_GLOBAL_WITH_VALUE = {"--output", "-o", "--query", "--inventory", "-i"}
_GLOBAL_FLAGS = {"--no-color", "--debug", "--demo"}


def hoist_global_options(argv: list[str]) -> list[str]:
    """Allow global options anywhere on the line, as the AWS CLI does
    (`norn trace run ... --output json`). Click only accepts group options before the subcommand, so these are moved
    to the front before click sees the line (D7). Everything after a bare `--` is left alone. When you add a global
    option to `cli`, add it to _GLOBAL_WITH_VALUE or _GLOBAL_FLAGS too, or it will only work before the subcommand."""
    globals_, rest = [], []
    i = 0
    while i < len(argv):
        arg = argv[i]
        name = arg.split("=", 1)[0]
        if arg == "--":
            rest.extend(argv[i:])
            break
        if name in _GLOBAL_WITH_VALUE:
            if "=" in arg:
                globals_.append(arg)
            elif i + 1 < len(argv):
                globals_.extend(argv[i:i + 2])
                i += 1
            else:
                rest.append(arg)
        elif arg in _GLOBAL_FLAGS:
            globals_.append(arg)
        else:
            rest.append(arg)
        i += 1
    return globals_ + rest


def main() -> None:
    """Console-script entry point. click runs with standalone_mode=False so that this function maps every failure to
    an exit code: NornError (a user-facing problem, no traceback) is 1, Ctrl-C is 130, anything unexpected is 1
    with a one-line message unless --debug asks for the traceback. Messages are `clean`ed: they may hold device text."""
    import warnings

    # Inventory and driver warnings: one plain line each, not Python's file:line format.
    warnings.showwarning = lambda msg, *_a, **_k: Console(stderr=True).print(
        f"[yellow]warning:[/] {escape(clean(str(msg)))}")
    try:
        cli(args=hoist_global_options(sys.argv[1:]), prog_name="norn", standalone_mode=False)
    except click.exceptions.Exit as exc:
        sys.exit(exc.exit_code)
    except click.ClickException as exc:
        exc.show()
        sys.exit(exc.exit_code)
    except (click.exceptions.Abort, KeyboardInterrupt):
        sys.exit(130)
    except NornError as exc:
        Console(stderr=True).print(f"[red]error:[/] {escape(clean(str(exc)))}")
        sys.exit(1)
    except Exception as exc:
        if "--debug" in sys.argv:
            raise
        Console(stderr=True).print(f"[red]unexpected error:[/] {type(exc).__name__}: {escape(clean(str(exc)))} (use --debug for a traceback)")
        sys.exit(1)
