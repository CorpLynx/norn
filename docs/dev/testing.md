# Setup, testing and contributing

How to get a working checkout, run the tests, follow the repository's rules, and make the common changes.
Other guides in this folder: core.md, safety.md, drivers.md, web-ui.md, demo-lab.md, routes.md, discovery.md,
central.md, deployment.md. The rules themselves live in [AGENTS.md](../../AGENTS.md); safety.md explains how
they are enforced in code.

## 1. Setup

| Item | Detail |
|---|---|
| Python | `requires-python = ">=3.10"` ([pyproject.toml](../../pyproject.toml)). The author develops on a newer Python (3.15), so **keep 3.10 syntax**: no `except*`, no PEP 695 `type` statements or generic-class syntax, no 3.11+ stdlib (`tomllib`, `typing.Self`, `datetime.UTC`). Use `from __future__ import annotations` for `X \| None` hints, as the existing modules do. |
| Runtime deps | boto3, click, defusedxml, jmespath, netmiko, ntc-templates, pyyaml, requests, rich (all pinned to a major range). |
| Extras | `dev` (pytest, pinned), `central` (PyJWT, for Norn Central's signed-token check). |
| Not in extras | `ruff` is installed into `.venv` by hand for linting. `moto` is optional; no test imports it. |
| Entry points | `norn` -> `norn.cli:main`; `norn-central` -> `norn_central.cli:main`. `python -m norn` and `python -m norn_central` work too. |

```bash
cd tracer
python3 -m venv .venv
.venv/bin/pip install -e ".[central,dev]"     # editable install: Norn, Norn Central, pytest
.venv/bin/pip install ruff                    # for the lint command below
.venv/bin/norn --help
```

Without the `central` extra the Norn Central tests that verify signed tokens fail on the `jwt` import; install it.
Package data (`static/*`, `data/*.json`) is declared in `pyproject.toml`; add a line there when you add a new
kind of file to a package.

### Running the demo (no devices, no AWS)

```bash
.venv/bin/norn demo scenarios                      # the presets and their expected outcomes
.venv/bin/norn --demo serve                        # single-user web UI on 127.0.0.1:8765
.venv/bin/norn --demo trace run --source ... --destination ... --port 443 --protocol tcp
.venv/bin/python -m norn_central serve --demo      # Norn Central with dev sign-in (loopback only)
```

`--demo` plugs the simulated "Acme Corp" lab in below the read-only guards (see demo-lab.md). `norn serve` opens
the browser with a one-time login code in the URL; `--no-open` only prints it. Nothing in the demo or the tests
touches a real device or AWS account.

## 2. The test suite

Last full run (this checkout): **1752 passed, 1 skipped in 102 s** (about 1 min 42 s on a laptop, one process,
node, kubectl and terraform installed). The skip is the Terraform `validate` test (see section 2.4).

```bash
.venv/bin/python -m pytest -q -p no:cacheprovider                    # everything
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_routes_*.py   # one area
.venv/bin/python -m pytest -q -p no:cacheprovider -k "preset and guest" -x # one test, stop on first failure
.venv/bin/ruff check src --select F,E9,B --ignore B008               # the lint used during the build
```

`-p no:cacheprovider` keeps pytest from writing `.pytest_cache` into the tree. `testpaths = ["tests"]` is set, so
bare `pytest` finds everything. There is no CI: run both commands before handing over a change.

### 2.1 Layout

All files are flat in [tests/](../../tests/). Group by prefix:

| Area | Files | What they cover |
|---|---|---|
| Core / engine | `test_engine_refinements`, `test_never_guess`, `test_robustness`, `test_limits`, `test_cancel`, `test_return_path`, `test_fix_return_and_exit`, `test_packet_flow`, `test_netutil`, `test_unevaluated_features`, `test_r18`, `test_artifacts` | Tracer loop, verdict rules (never guess, UNKNOWN downgrade), deadline and cancel, return path and symmetry, exit rules, device slots, protocol/prefix helpers |
| Safety | `test_readonly`, `test_hardening`, `test_owasp`, `test_reaudit`, `test_reaudit_low`, `test_audit_console`, `test_session_login` | The read-only allowlists, TLS/SSH rules, escaping, session login and console scope, audit records |
| Drivers | `test_cisco_acl`, `test_driver_refinements`, `test_fix_panos_nat`, `test_fix_prisma_verdicts`, `test_fix_aws_verdicts`, `test_aws_assume`, `test_aws_base_identity`, `test_aws_read`, `test_aws_map`, `test_aws_live_findings`, `test_aws_live_privatelink`, `test_aws_privatelink_nlb`, `test_route_diag` | Per-driver verdicts, AssumeRole and the session policy, AWS reads, PrivateLink/NLB, why-no-route evidence |
| Web / UI | `test_ui_polish`, `test_ui_regressions`, `test_viz_style`, `test_topology_detail` | The `norn serve` page, path-map SVG/HTML, topology mapping. Some run the page's JavaScript under node |
| Routes | `test_routes_aws`, `_panos`, `_iosxe`, `_collect`, `_lookup`, `_diff`, `_render`, `_cli`, `_boundary`, `_multi_account`, `_engine_crosscheck`, `_js_parity` | `norn routes`: parsers, collection, offline lookup, diff, the rendered page, and parity of `routing.js` with `lookup.py` |
| Discovery | `test_discovery`, `test_discovery_crawl`, `test_discovery_observe` | Learned links, the crawler, per-device parsers and secret keep-lists |
| Demo | `test_demo_presets` | Every preset in `norn.demo.PRESETS` gives its `expect` outcome (the quickest regression check) |
| Central | `test_central_*` (authn, authz, config, local_auth, store, jobs, kinds, scheduler, server, pages, e2e, deploy, terraform, `seams_norn`, `seams_web`) | Norn Central: tokens, roles, SQLite store, job runner and kinds, scheduler, HTTP server, pages, deploy manifests, and the seams it needs in Norn and the web server |

Test names carry history (`test_fix_*`, `test_reaudit*`, `test_r18`): they were added with a fix or a review round.
New tests go in the file of the area they belong to, or a new `test_<area>_<topic>.py`.

### 2.2 `tests/conftest.py`

[conftest.py](../../tests/conftest.py) sets up three things:

- **`NORN_AUDIT_LOG`.** Norn writes an audit record for every device request, by default to
  `~/.local/state/norn/audit.log`. The suite must never touch that file. conftest sets the variable at import time
  (to a temp directory, because module- and session-scoped fixtures run before the per-test one) and an autouse
  fixture points it at a fresh `tmp_path` for each test, so tests can read the log they produced.
- **`route_fixtures`.** Path to `tests/fixtures/routes/basic`: small hand-written captures (one AWS region, two
  PAN-OS firewalls, one IOS-XE router).
- **`demo_captures`** (session scope). Runs `norn.routes.collect.collect(..., demo=True)` once and returns the
  directory of captures. They come through the real clients and guards, so they exercise the same code as a live
  collection.

### 2.3 Fixtures

| Path | Holds | How it is made |
|---|---|---|
| `tests/fixtures/routes/basic/{aws,iosxe,panos}` | Hand-written capture files in the format `norn routes collect` writes | By hand; edit them directly |
| `tests/fixtures/routes/multi-account/captures/` | A made-up AWS landing zone: five accounts, two regions, two peered transit gateways, with planted problems (dev reaches prod around the firewalls, a routing loop, a stale route, a blackhole, a down VPN tunnel, SSH open to any address) | Generated by `python tests/fixtures/routes/multi-account/make_captures.py [OUT]`. Ids derive from names, so output is deterministic. Change the script, regenerate, commit both. Its README.md lists the planted findings |
| `tests/fixtures/aws_live/privatelink/` | One JSON file per EC2/ELBv2 Describe call, recorded in the first live run (account id replaced by 111122223333) | Replayed through `AwsEnv.backend_override` by `test_aws_live_privatelink.py` |
| `tests/fixtures/aws_live/privatelink_console/` | Console transcripts (`console_A/B/T.txt`) for the same scenario | Plain text |

Anything recorded from a real account must have account ids, names and addresses scrubbed before it is committed.

### 2.4 Tests that skip without a tool

| Test file | Needs | Skip rule |
|---|---|---|
| `test_ui_polish`, `test_routes_js_parity`, `test_central_pages`, `test_central_seams_web` | `node` on PATH (`test_central_pages` also tries `/opt/homebrew/bin/node`) | `shutil.which("node")` is None |
| `test_central_deploy` | `kubectl` (renders and checks the kustomize base) | `shutil.which("kubectl")` is None |
| `test_central_terraform` | `terraform` for the structure checks; the `init`/`validate` test also needs `NORN_TF_VALIDATE=1` (it downloads providers) | skip reason says so |
| `test_aws_privatelink_nlb` | `boto3` import (`importorskip`) | always present after install |

A skip is not a pass. On a machine without node the JavaScript is untested; say so when you report results.
`pytest -rs` lists every skip and its reason. To run the Terraform validation:
`NORN_TF_VALIDATE=1 .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_central_terraform.py`.

## 3. Conventions

From [AGENTS.md](../../AGENTS.md), which is the authority; read it before a first change.

### 3.1 Hard rules (the short form)

1. **Read-only, always.** Every request path goes through `src/norn/readonly.py` (Cisco full-word `show`
   allowlist, PAN-OS `<show>`/`<test>` only, SCM GET only, AWS Describe allowlist plus `sts:AssumeRole`).
   Never add Reachability Analyzer or Network Access Analyzer calls.
2. **Never guess.** What Norn cannot evaluate is UNKNOWN or WARN, never an assumed match. Any UNKNOWN hop makes
   the trace INCOMPLETE. A failed read is not "empty".
3. **Credentials from environment variables only.** The inventory names the variables (`*_env`); never print
   values.
4. **Escape device-bound and device-sourced values** (`build_op`, `safe_token`, `html.escape`, `esc()` in JS).
5. **Simulate only through the transport seams** (`CiscoClient.connection_override`, `XmlApi.session_override`,
   `ScmClient.transport_override`, `AwsEnv.backend_override`), below the guards. Driver, engine and guard code never
   branch on "demo".
6. **The web server stays local and authenticated.** Loopback only, no `--host`, no CORS, no unauthenticated
   routes. Norn Central replaces this with rules C1-C13.
7. **Every new request path calls `deadline.check()`** before it sends, and writes an audit record.
8. **Changes to the allowlists need the owner's approval.** That covers `readonly.py`, the AWS session policy
   (`src/norn/data/`, `iam/norn-readonly-policy.json`), and the Norn Central argv templates. Do not widen one to
   make a test pass; stop and ask.

### 3.2 Code style

- Python 3.10 syntax (section 1). Lint must be clean with `ruff check src --select F,E9,B --ignore B008`.
- Keep changes scoped. The owner reviews diffs; there is no CI.
- Follow the neighbouring file: dataclasses for models, click for commands, plain functions over deep class trees.
- Comments say why, not what. Rules that are not obvious from code get a line pointing at the decision (`D17`).
- No external URLs in any page Norn serves or writes (offline, no leaks). Pages use a strict CSP.
- Artifacts (maps, captures, stores) are written private (0600/0700), through `cli.write_private` or the
  equivalent.

### 3.3 The decision log

[docs/decisions.md](../decisions.md) records why things are built as they are, newest first (D28 is the latest at
the time of writing). Add a new **D-number** (next number, dated, at the top) when you:

- choose between real alternatives that a later reader might undo (a new dependency, a new program, a new data
  format, a different way to read a device);
- change or add a safety rule or an allowlist (with the owner's approval);
- decide what Norn will deliberately not do (like Reachability Analyzer);
- accept a known gap.

Do not add one for a bug fix or a routine feature. Say what was decided and why, in a short paragraph. Before
reversing an existing decision, read it.

### 3.4 Specs and how features are built

Features are built **spec first, then work packages**. The spec goes in `docs/` (for example `routes-spec.md`,
`discovery-spec.md`, `central-spec.md`; the design guide for UI), then the work is split into small packages
that each have their own tests, and every package leaves the suite green. Update the spec when the design changes,
and `docs/gaps-and-roadmap.md` when a gap opens or closes. User-facing behaviour goes in README.md; AGENTS.md
changes only for rules, the code map or the status.

## 4. Recipes

### 4.1 Add a CLI command

1. Add the command in [src/norn/cli.py](../../src/norn/cli.py) under the right group (`trace`, `viz`, `routes`,
   `inventory`, `topology`, ... defined with `@cli.group()`), copying a neighbour such as `inventory list`. The
   AWS-CLI-style global options (`--output`, `--query`, `-i`, `--demo`) are hoisted by the root; do not redefine them.
2. Anything that talks to a device goes through the existing clients, so the guards apply. If it needs a command
   or API call that is not allowed yet, that is an allowlist change: stop and get approval (rule 8).
3. Call `deadline.check()` before each request and make sure it writes an audit record.
4. Keep exit codes consistent: 0 ok, 1 error, 2 usage; `trace run` also uses 3 (blocked) and 4 (incomplete).
5. Test with click's `CliRunner` against the demo lab (see `test_routes_cli.py`), checking exit code, JSON output
   and the usage-error path.
6. Document it in README.md. If Norn Central should offer it, add a job kind (4.3).

### 4.2 Test a driver with the transport seams

The demo lab installs simulators at the four seams, so a driver test needs no mocks of its own:

```python
from norn.demo import install
from norn.engine import Tracer
from norn.models import Flow

inv = install()                      # idempotent; plugs the simulators in
result = Tracer(inv).trace(Flow(src="10.0.0.1", dst="10.1.0.9", protocol="tcp", dst_port=443))
assert result.outcome.value == "BLOCKED"
hop = result.hops[1]                 # check status, component, evidence, reason on structured fields
```

- To test one new behaviour, add a preset in the lab (with an `expect` outcome) or, better for a narrow case,
  override a seam in the test: `monkeypatch.setattr(CiscoClient, "connection_override", ...)`, or a fake
  `XmlApi.session_override` / `AwsEnv.backend_override` that answers from a dict or from recorded JSON (as
  `test_aws_live_privatelink.py` does). Wrapping the installed override (`inner = CiscoClient.connection_override`)
  lets you change one answer and keep the rest (see `test_cancel.py`).
- If the real device's output format is what changed, change the matching simulator in `src/norn/demo/` too.
- Always add the negative case: the device fails to answer, the output cannot be parsed. The expected result is
  UNKNOWN or `DeviceError`, never PASS and never "no rows".
- Preset count and outcomes are asserted in `test_demo_presets.py`; update it when you add a preset.
- Remember the autouse audit fixture: the records your trace wrote are in `os.environ["NORN_AUDIT_LOG"]`.

See drivers.md and demo-lab.md for the driver and simulator APIs.

### 4.3 Add a Norn Central job kind

Job kinds are the only commands Norn Central runs, as `norn` subprocesses. They live in
[src/norn_central/kinds.py](../../src/norn_central/kinds.py) (`_KINDS`, collected into `REGISTRY`).

1. The Norn command must exist first (4.1) and print JSON with `-o json`.
2. Add one `_kind(name, title, role, params, timeout, entries)` line. `name` is `group.command` and becomes the
   argv words (`"aws.find-ip"` -> `aws find-ip`). `params` are `_P(name, type, required)` with a type from the
   validators (`ipv4`, `ip`, `ip_or_cidr`, `port`, `protocol`, `name`, `names`, `label`, `enum`, `enums`, `bool`).
   `entries` map each parameter to its flag. Values are validated and passed as list items; never a shell, a free
   flag or a user path (rule C7). Use `on_done=` only for kinds whose output the server stores.
3. Pick the lowest role that is safe: `viewer`, `operator` (reads devices), `admin` (inventory, crawls, maps).
4. Add a typical parameter set to `TYPICAL` in `tests/test_central_kinds.py` (and the role to `ROLES` if it is not
   an operator kind). That file checks that every kind's argv parses in Norn's own click command, so a flag typo
   fails there.
5. If the kind can be scheduled, `check_schedule_kinds` in `config.py` already validates the name.
6. Add the kind to the UI list only if it needs a special form; the kinds list API (`kinds.list`) feeds the page.
7. Update `docs/central-spec.md`. See central.md.

### 4.4 When a trace looks wrong

1. **Reproduce offline.** If it is a live trace, save the JSON (`-o json`, with `--with-evidence` only if you
   will keep the file private). Re-run the same flow with `--demo` if a preset resembles it.
2. **Read the hop, not the summary.** Each hop has a status, a component, a reason and evidence. The first hop that is not
   what you expect is where to look. A trace with any UNKNOWN hop ends INCOMPLETE by design; find the UNKNOWN first.
3. **Pick the owner of the wrong answer** (core.md and drivers.md map these):

   | Symptom | Look in |
   |---|---|
   | Wrong next hop, ended too early or EXITED wrongly | `src/norn/engine.py`, `steps.py`, `inventory.py` (links, `outside_known_networks`) |
   | Wrong PASS/BLOCK at a Cisco hop | `drivers/cisco_iosxe.py`, `cisco_acl.py`, then `cisco_routing.py` for no-route evidence |
   | PAN-OS zone, FIB, NAT or policy | `drivers/panos.py`, `panos_routing.py`; check the XML the simulator or device returned |
   | Prisma rule, schedule or UNKNOWN | `drivers/prisma.py` |
   | AWS SG/NACL/route/TGW/GWLB/NAT/PrivateLink | `drivers/aws.py` (`AwsWalker`), `aws_read.py` |
   | Return path or symmetry | `symmetry.py`, `Flow.reply` handling in the drivers |
   | A command was refused | `readonly.py` (a refusal is correct; do not widen it) |
   | Something looks wrong only in the UI or map | `web/topology.py`, `viz/`, `web/static/app.html` |

4. **Check the raw evidence** (hop evidence, or the audit log, `NORN_AUDIT_LOG`) to see exactly which read-only
   request was made and what came back. Parsing failures must be `DeviceError`; if "no rows" appears where the
   output was unreadable, that is itself a bug.
5. **Write the failing test first**, at the seam (4.2), then fix the driver (and the simulator if the output format
   was the problem). Run the whole suite and ruff.
