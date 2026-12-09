"""`norn-central serve | check-config` (docs/central-spec.md 4). There is no --host: it binds 127.0.0.1 only (C3)."""
from __future__ import annotations

import dataclasses
import signal
import sys
from typing import Any

import click

from norn.errors import NornError

from . import kinds
from .config import CentralConfig, ConfigError, check_schedule_kinds, load_config


def _fail(problems: list[str]) -> None:
    for p in problems:
        click.echo(f"error: {p}", err=True)
    sys.exit(1)


def _load(config: str | None, demo: bool) -> CentralConfig:
    try:
        cfg = load_config(config, demo=demo)
    except ConfigError as exc:
        _fail(exc.problems)
    problems = check_schedule_kinds(cfg, set(kinds.REGISTRY))
    if problems:
        _fail(problems)
    return cfg


def _terminate(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


@click.group()
def cli() -> None:
    """Norn Central: one shared Norn for a team."""


@cli.command()
@click.option("-c", "--config", type=click.Path(dir_okay=False), help="central.yaml (not needed with --demo).")
@click.option("--demo", is_flag=True, help="Run against the built-in demo lab, with dev sign-in. No real devices.")
@click.option("--port", type=click.IntRange(1, 65535), help="Loopback port (default: the config's).")
def serve(config: str | None, demo: bool, port: int | None) -> None:
    """Start the server on 127.0.0.1."""
    from .app import CentralApp
    from .authn import Verifier
    from .server import CentralServer

    cfg = _load(config, demo)
    if port:
        cfg = dataclasses.replace(cfg, port=port,
                                  public_url=f"http://127.0.0.1:{port}" if cfg.auth_mode == "dev" else cfg.public_url)
    verifier = Verifier(cfg.oidc) if cfg.auth_mode == "proxy-oidc" else None
    try:
        capp = CentralApp(cfg, demo=demo, verifier=verifier)
        httpd = CentralServer(capp)
    except ConfigError as exc:
        _fail(exc.problems)
    except (NornError, OSError) as exc:
        _fail([str(exc)])
    signal.signal(signal.SIGTERM, _terminate)
    capp.start()
    url = f"http://127.0.0.1:{cfg.port}/" + ("#as=alice" if cfg.auth_mode == "dev" else "")
    click.echo(f"Norn Central is listening on {url}" + ("  (demo lab, dev sign-in)" if demo else ""))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        capp.close()


@cli.command("check-config")
@click.option("-c", "--config", required=True, type=click.Path(dir_okay=False), help="central.yaml to check.")
@click.option("--demo", is_flag=True, help="Check as `serve --demo` would.")
def check_config(config: str, demo: bool) -> None:
    """Check the configuration and print every problem; exit 1 if there is any."""
    _load(config, demo)
    click.echo("configuration ok")


def main() -> None:
    cli(prog_name="norn-central")
