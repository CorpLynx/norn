# Norn Central: one shared Norn for a team

Status: APPROVED by the owner (2026-12-09), recorded as D27. Being built in work packages W1 to W9 (section 12);
section 15 records where the build differs from this text.
It builds on `docs/auth-spec.md`, which designed sign-in and roles for a multi-user Norn and is folded in here.
Where the two differ, this document wins.

## 1. What it is

`norn-central` is a second program in this repository (package `src/norn_central/`). It runs one Norn for a whole
team behind single sign-on, so several people can use it at once from a browser:
- Everything Norn does today is available there to signed-in users, by role: traces, path maps, the console, every
  lookup command, topology, routes and the admin checks. Section 3 maps each command.
- Results are kept: traces and jobs survive restarts, and an owner can share one with the team by link.
- Scheduled work runs once for everybody: route collection, the AWS map, and the topology crawl if enabled.

It reuses Norn as a library: the same engine, drivers, read-only guards, audit log, `never guess` rules and page.
`norn` (the CLI) and `norn serve` are not changed in behaviour. The only Norn changes are the four seams in section 9,
and each one leaves single-user Norn exactly as it is.

Not in version 1:
- more than one replica (SQLite and in-memory run state; section 11 pins `replicas: 1`);
- editing the inventory or credentials in the browser;
- per-user device credentials (one set of read-only service credentials, as today);
- sharing outside the deployment (no public links, no export of evidence to non-operators).

## 2. Picture

```
Browser --https--> Ingress (TLS, 180 s timeouts) --> Pod
   oauth2-proxy :4180 (sign-in, cookie, refresh) --> norn-central 127.0.0.1:8765 (verifies the signed token)
                                                       |  in-process: traces, console, routes lookup/diff, path maps
                                                       |  subprocess jobs: norn <command> -o json (one per job)
                                                       v
                                  devices, Panorama, SCM, AWS (hub role -> NornReadOnly in each account, D26)
   PVC /var/lib/norn-central: central.db (SQLite), jobs/, routes/, topology/, cache/, audit/ (all 0700 / 0600)
```

Norn Central binds 127.0.0.1 only, like `norn serve`. oauth2-proxy runs as a sidecar in the same pod, so it reaches
Norn Central on loopback and nothing else can. Anyone who reaches the port another way (port-forward, exec) still
needs a valid signed token (section 6).

## 3. Feature parity

Every Norn command has a home. "Job" means a subprocess `norn <args> -o json` built from a fixed template (section 8).
"In-process" means Norn's own functions called inside Norn Central.

| Norn today | In Norn Central | Who (lowest role) | How it runs |
|---|---|---|---|
| `serve`: topology, trace (+ return), live progress, cancel, history, presets, path map | Trace page: Norn's own `app.html`, same API (section 7) | view: viewer; run: operator | In-process: `norn.web.server.App.run_trace` |
| `serve`: device console | Trace page console panel | admin (operator if `console_operators: true`) | In-process: `App.console` |
| `serve --aws-map` / `aws map` | The Trace page topology; refreshed by schedule `aws-map` and by an admin | viewer; refresh: admin | Job `aws.map`; result swapped into the page |
| `trace run --map/--with-evidence`, `viz render` | "Path map" download on a trace; "Map selected" in Jobs | viewer (no evidence); evidence: operator | In-process: `norn.viz` |
| `aws find-ip`, `aws describe-route`, `aws search-tgw-routes` | Tools | operator | Jobs |
| `cisco show-route`, `cisco check-acl` | Tools | operator | Jobs |
| `panos lookup-route`, `panos test-security-policy`, `panos test-nat-policy` | Tools | operator | Jobs |
| `prisma list-security-rules`, `prisma test-security-policy` | Tools | operator | Jobs |
| `panorama list-devices`, `panorama show-device` | Tools | operator | Jobs |
| `inventory list`, `inventory resolve` | Tools | viewer (list), operator (resolve) | Jobs |
| `inventory validate`, `configure check` (`--test-connections`) | Admin: Health | admin | Jobs |
| `inventory discover`, `panorama generate-inventory` | Admin: suggestions to download; never written to the inventory | admin | Jobs |
| `topology show`, `topology diff` | Admin: Topology | viewer | Jobs |
| `topology crawl`, `topology clear` | Admin: Topology; crawl also by schedule (off by default) | admin | Jobs |
| `discover run` | Admin: "Run now"; schedule `discover` (from `discovery.schedule`, default 6h) when the inventory has a `discovery:` section | admin | Job `discover.run`; one at a time |
| `discover show`, `discover diff` | Estate page (`GET /api/estate`) | viewer | In-process: reads the saved estate |
| `routes collect` | Routes: "Collect now"; schedule `routes` (daily) | operator | Job `routes.collect`; each run becomes a snapshot |
| `routes build` | Built automatically for every snapshot; opened at `/routes/<id>/page` | viewer | In-process: `norn.routes.render` |
| `routes lookup`, `routes diff` | Routes page | viewer | In-process: `norn.routes.report`, `norn.routes.diff` |
| `demo scenarios`, `demo serve` | `norn-central --demo`: everything against the demo lab, with dev sign-in | anyone on the machine | as above |

Not carried over, on purpose: `serve`/`demo serve` (Norn Central is the server), `--open` flags, and file paths
given by users (Norn Central chooses every path itself).

## 4. Modules

```
src/norn_central/
  __init__.py      version                                                   (pre-made)
  config.py        central.yaml -> CentralConfig; startup checks, fail closed (W3)
  authn.py         signed-token verification (PyJWT), dev sign-in -> Identity (W3)
  authz.py         roles, the permission table, owner and sharing checks (W3)
  store.py         SQLite: traces, jobs, snapshots, schedule state (W4)
  jobs.py          job runner: queue, limits, subprocess executor, cancel, timeouts (W4)
  scheduler.py     schedules -> jobs as the system user (W4)
  auditship.py     merges each job's audit file into the main log; optional stdout copy (W4)
  kinds.py         every job kind: parameters, validation, argv template, result handling (W5)
  app.py           CentralApp: wraps norn.web.server.App, owns run ownership, topology swaps, snapshots (W7)
  server.py        HTTP: request checks, identify, authorize, routes, static files (W7)
  cli.py           `norn-central serve|check-config` (+ `--demo`, `-c central.yaml`) (W7)
  __main__.py      python -m norn_central (W7)
  static/          central pages: jobs.html, tools.html, routes.html, admin.html, central.css, central.js (W8)
deploy/            Dockerfile, k8s/ (kustomize base), oauth2-proxy.cfg, iam/ (CloudFormation), README.md (W6)
tests/test_central_*.py                                                       (each W adds its own)
```

Norn changes (section 9): `src/norn/limits.py` (new), `src/norn/audit.py`, `src/norn/drivers/aws.py`
(`session_name` only), `src/norn/drivers/cisco_iosxe.py`, `src/norn/drivers/panos.py` (W1);
`src/norn/web/server.py` (one hook), `src/norn/web/static/app.html` (W2).

All code runs on Python 3.10 or later (`ast.parse(..., feature_version=(3, 10))` must pass). Dependencies: Norn's,
plus `PyJWT>=2.10,<3` (the `central` extra). Nothing else.

## 5. Configuration (`central.yaml`)

```yaml
public_url: https://norn.example.internal      # the only Host and Origin accepted (https required outside dev)
port: 8765                                     # loopback port; the sidecar's upstream
data_dir: /var/lib/norn-central                # 0700, never a symlink; created if missing
inventory: /etc/norn/inventory.yaml            # Norn's inventory (also NORN_INVENTORY); not used with --demo
auth:
  mode: proxy-oidc                             # proxy-oidc | dev (dev only with --demo)
  issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
  audience: <client-id>
  jwks_url: https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys   # https, same host as issuer
  tenant_id: <tenant-id>                       # optional: when set, the token's tid must equal it
  roles_claim: roles                           # claim holding role values
  role_map: {norn.viewer: viewer, norn.operator: operator, norn.admin: admin}
  id_claims: [oid, sub]                        # first present one is the identity key
  name_claims: [preferred_username, name, email]   # display only, never a key
  dev_users:                                   # dev mode only
    - {name: alice, role: operator}
    - {name: bob, role: viewer}
    - {name: root, role: admin}
console_operators: false                       # true lets operators use the console
limits: {traces_per_user: 2, traces_total: 6, jobs_per_user: 3, jobs_running: 4, queue_max: 50}
device_slots: {ssh: 2, panos: 4}               # concurrent sessions per device across all traces and jobs (N1)
retention_days: 30                             # traces and jobs older than this are deleted (shared ones too)
routes_keep: 30                                # newest route snapshots kept (pinned ones always)
schedules:
  - {name: routes, kind: routes.collect, at: "02:00"}          # daily, UTC
  - {name: aws-map, kind: aws.map, every: 6h}                  # only if the inventory has aws accounts
  - {name: topology, kind: topology.crawl, every: 1d, enabled: false}
```

When the inventory has a `discovery:` section and no `discover.run` schedule is configured, Norn Central adds
`{name: discover, kind: discover.run, every: <discovery.schedule>}` (D29).

`config.load_config(path, *, demo) -> CentralConfig` (frozen dataclasses) raises `ConfigError` listing every problem.
Startup checks, all fail closed (exit 1):
- `public_url` is https and has no path (dev: `http://127.0.0.1:<port>` is allowed);
- `proxy-oidc`: issuer and jwks_url are https, same host; `role_map` is non-empty and maps only to viewer, operator
  or admin; `dev_users` is not set;
- `dev`: only with `--demo`; at least one dev user; roles valid;
- `data_dir`: not a symlink, owned by the process user, mode 0700 (fixed if created by us);
- the inventory loads (not with `--demo`), and if it has AWS accounts the AWS session policy loads (Norn's
  `session_policy()`, which already fails closed);
- schedules name known kinds, `every` is `<n>m|h|d` with at least 15m, `at` is `HH:MM`;
- `device_slots` values are 1..16.

## 6. Identity and roles

### 6.1 Sign-in modes

| Mode | Where | Identity comes from |
|---|---|---|
| `proxy-oidc` | Production | `Authorization: Bearer <ID token>` forwarded by oauth2-proxy (`pass_authorization_header`), verified on every request |
| `dev` | `--demo` only, loopback | `X-Norn-Dev-User: <name>` naming one of `dev_users`; the pages show a user picker. Refused without `--demo` |

There is no other way in. Plain identity headers (`X-Forwarded-User`, `-Email`, `-Groups`, ...) are ignored, and a
request that carries them without a valid token is logged as `access_denied`.

### 6.2 Token verification (`authn.Verifier`)

1. Missing or malformed bearer token: 401 `missing_token`.
2. PyJWT, `algorithms=["RS256"]` only, keys from `jwks_url` (fetched with no redirects, 5 s timeout, cached; refetched
   at most once a minute, on an unknown `kid`).
3. Required claims: `iss` = issuer, `aud` = audience, `exp`, `nbf`/`iat` with 120 s leeway; `tid` = tenant_id when set.
4. Identity key: `oidc:<first of id_claims>`. Never the email or username. Display name: first of `name_claims`.
5. Role: the highest of the token's `roles_claim` values mapped through `role_map`. None: 403 `no_role`, and the page
   says "ask an admin". There is no default role and no default admin.

`authn.Identity(id, name, role)` is frozen. `authn.AuthError(status, reason)` carries 401 or 403 and a reason code
(`missing_token`, `bad_token`, `expired`, `wrong_issuer`, `wrong_audience`, `wrong_tenant`, `unknown_key`, `no_role`,
`unknown_dev_user`). The token itself is never logged or echoed.

### 6.3 Roles and permissions (`authz`)

Roles, lowest first: `viewer`, `operator`, `admin`. `authz.allowed(identity, action, cfg) -> bool`; anything not in
the table is denied.

| Action | viewer | operator | admin |
|---|---|---|---|
| `page` (all pages), `me`, `kinds.list` | yes | yes | yes |
| `trace.view` (own, shared) | yes | yes | all |
| `trace.run`, `trace.cancel` (own runs) | no | yes | any |
| `trace.share` (own) | yes | yes | any |
| `map.evidence` (path map with hop evidence) | no | yes | yes |
| `console` | no | if `console_operators` | yes |
| `job.run` | by kind: each kind names its lowest role (section 8.4) | | |
| `job.view` (own, shared), `job.cancel` (own), `job.share` (own) | yes | yes | all / any |
| `routes.view`, `routes.lookup`, `routes.diff` | yes | yes | yes |
| `estate.view` (the Estate page: learned entities, drift, candidates, leads, host-key fingerprints) | yes | yes | yes |
| `routes.collect` | no | yes | yes |
| `admin.*` (audit, schedules, config, topology refresh) | no | no | yes |

Ownership: every trace and job has an owner. It is visible to its owner, to everyone signed in when its owner shared
it, and to admins. Only the owner or an admin changes sharing or cancels it. An admin opening another user's private
trace or job is audited (`admin_read`). Scheduled jobs belong to `system:scheduler` and are shared.

## 7. HTTP API

Request checks on every request, as `norn serve` does them, except the loopback session secret:
- `Host` equals the `public_url` host (dev: `127.0.0.1:<port>` or `localhost:<port>`); `Origin`, when sent, equals
  `public_url`;
- every POST sends `X-Norn-Client: 1` and `Content-Type: application/json`, at most 64 KiB, received within 10 s;
- no CORS, ever. Every response: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY`; JSON and errors: `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
  and `Cache-Control: no-store`;
- then identify (6.1), then authorize (6.3). Order of failures: 400 or 403 for header checks, 401, 403, then the route.

| Route | Body / query | Answer |
|---|---|---|
| `GET /healthz` | | `ok` (no sign-in, no data) |
| `GET /` | | Norn's `app.html` with its own CSP (`norn.web.server.PAGE_CSP`) |
| `GET /central/<page>` | jobs, tools, routes, admin | central pages (W8); CSP `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` |
| `GET /central/static/<file>` | | `central.css`, `central.js` only (fixed list) |
| `GET /api/bootstrap` | | Norn's bootstrap, with `history` = what this user may see, plus `central` (below) |
| `POST /api/trace` | Norn's body | Norn's answer, plus `owner`, `owner_name`, `shared: false` |
| `POST /api/trace/progress` | `{id, since}` | Norn's answer; only the run's owner or an admin, else 404 |
| `POST /api/trace/cancel` | `{id}` | Norn's answer; owner or admin, else 404 |
| `GET /api/traces` | | the history entries this user may see (summaries, newest first) |
| `GET /api/traces/<id>` | | the entry, if visible, else 404 |
| `POST /api/traces/<id>/share` | `{shared: bool}` | the entry |
| `GET /api/traces/<id>/map` | `?evidence=1` | path map HTML download (`Content-Disposition: attachment`); evidence needs `map.evidence` and adds Norn's "do not share" banner |
| `POST /api/console` | Norn's body | Norn's answer |
| `GET /api/me` | | `{id, name, role, permissions: [...], nav: [{label, href}], sign_out, demo, dev_users?}` (`dev_users` only in dev mode) |
| `GET /api/kinds` | | kinds this user may run: `[{name, title, group, role, params: [{name, type, required, choices, help}]}]` |
| `POST /api/jobs` | `{kind, params}` | 202 `{id, state}`; 400 `{error, field}`; 403; 429 with `Retry-After` |
| `GET /api/jobs` | `?scope=mine\|shared\|all` | job summaries (all: admin) |
| `GET /api/jobs/<id>` | | `{id, kind, owner, owner_name, params, state, created, started, finished, exit_code, result, text, stderr_tail, error, shared}` |
| `POST /api/jobs/<id>/cancel`, `/share` | `{}`, `{shared}` | the job |
| `GET /api/routes/snapshots` | | `[{id, created, collected, tables, routes, pinned, job}]` newest first |
| `GET /routes/<id>/page` | | the snapshot's routes page, with the CSP its own meta tag declares (also sent as a header) |
| `POST /api/routes/lookup` | `{snapshot, query, from?}` | `norn.routes.report` data (as `routes lookup -o json`) |
| `POST /api/routes/diff` | `{before, after}` | `norn.routes.diff.diff` data |
| `POST /api/routes/pin` | `{snapshot, pinned}` | operator; the snapshot |
| `GET /api/admin/audit` | `?since=<ts>&limit=<n<=1000>&actor=&status=` | parsed audit records, newest first |
| `GET /api/admin/schedules`, `POST /api/admin/schedules/<name>/run` | | schedule state; 202 with the job |
| `GET /api/admin/config` | | the configuration without secrets (there are none in it; env values are never shown) |

`central` in the bootstrap: `{user: {id, name, role}, permissions: [...], nav: [{label, href}], sign_out:
"/oauth2/sign_out", demo: bool, dev_users: [{name, role}]}` (`dev_users` only in dev mode).

Dev mode only: the chosen dev user travels in the URL hash as `as=<name>` (for example `/central/jobs#as=bob`), so it
survives moving between pages without browser storage. Every page reads it at load, sends it as `X-Norn-Dev-User`,
and adds it to its nav links. Outside dev mode the parameter is ignored. Its presence is what switches `app.html` into central mode (N4).

## 8. Jobs

### 8.1 Lifecycle

`queued -> running -> done | failed | cancelled | timeout`. Limits (config): per user running+queued
`jobs_per_user`, running at once `jobs_running`, queued at most `queue_max`; above any of them, 429. Traces have their
own limits (`traces_per_user`, `traces_total`) counted in `CentralApp`, also 429.

### 8.2 Executor (`jobs.JobRunner`)

- argv: `[sys.executable, "-m", "norn", "-o", "json", ("--demo" | "-i", <inventory>), *kind.argv(params, ctx)]`.
  Never a shell. `ctx` gives the job directory and data directory, so Norn Central chooses every path.
- Job directory `<data_dir>/jobs/<id>/` (0700), the working directory.
- Environment: an allowlist only. `PATH`, `HOME` (the job directory), `LANG`, `TZ`; `AWS_*`; `NORN_*` except
  `NORN_AUDIT_STDOUT` and `NORN_CENTRAL_*`; every variable named by an inventory `*_env` key; then
  `NORN_AUDIT_LOG=<job dir>/audit.jsonl`, `NORN_AUDIT_ACTOR=<name>`, `NORN_AUDIT_ACTOR_ID=<id>`,
  `NORN_AUDIT_ROLE=<role>`, `NORN_AUDIT_JOB=<job id>`, `NORN_DEVICE_LOCK_DIR=<data_dir>/locks`,
  `NORN_DEVICE_SLOTS=ssh=2,panos=4`, `NORN_CACHE_DIR=<data_dir>/cache`.
- `start_new_session=True`. Timeout or cancel: SIGTERM to the process group, SIGKILL 5 s later. Norn's reads are
  read-only, so stopping one mid-way is safe.
- stdout kept up to 16 MiB (more: `failed`, "output too large"); stderr's last 8 KiB kept as `stderr_tail`.
- Exit codes: Norn exits 0 when it answered and 1 on an error (2 on a usage error, which here means a bug in a kind).
  0 is `done`, anything else is `failed` with the last stderr line as `error`. Output that should be JSON but does not
  parse is `failed`.
- Afterwards: `auditship.merge(<job dir>/audit.jsonl)`, then the kind's `on_done(job, ctx, app)` hook if any.

### 8.3 Parameters (`kinds.validate`)

Types: `ipv4`, `ip` (v4 or v6), `ip_or_cidr`, `port` (1..65535), `protocol` (`tcp|udp|icmp` or 0..255), `name`
(`[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}`), `names` (list of `name`, at most 50), `label`
(1 to 128 printable characters, no control characters, no leading `-` or space, no trailing space: for names other
systems choose, such as PAN-OS users `corp\alice` and Prisma folders `Mobile Users`), `enum` (fixed choices), `bool`.
Every value is checked before it reaches argv; a value can never start with `-`. A wrong or unknown parameter is 400
`{error, field}`. Device names, accounts and route table ids are `name`s; whether they exist is Norn's answer, not
a guess by Norn Central.

### 8.4 Kinds

| Kind | Role | argv after the global options | Params | Timeout |
|---|---|---|---|---|
| `aws.find-ip` | operator | `aws find-ip --ip IP` | ip | 120 s |
| `aws.describe-route` | operator | `aws describe-route --account A --region R --subnet-id S -d IP` | account, region, subnet_id, destination | 60 s |
| `aws.search-tgw-routes` | operator | `aws search-tgw-routes --account A --region R --route-table-id T -d IP` | account, region, route_table_id, destination | 60 s |
| `aws.map` | admin | `aws map` | | 900 s |
| `cisco.show-route` | operator | `cisco show-route --device D -d IP [--vrf V]` | device, destination, vrf? | 90 s |
| `cisco.check-acl` | operator | `cisco check-acl --device D --acl A -s IP -d IP [-p P] [--protocol X] [--source-port P] [--application N] [--user N]` | as listed | 90 s |
| `panos.lookup-route` | operator | `panos lookup-route --device D -d IP [--virtual-router N]` | | 90 s |
| `panos.test-security-policy` | operator | `panos test-security-policy --device D -s IP -d IP [--from-zone Z] [--to-zone Z] [-p P] [--protocol X] [--source-port P] [--application N] [--user N]` | | 90 s |
| `panos.test-nat-policy` | operator | `panos test-nat-policy ...` (same parameters) | | 90 s |
| `prisma.list-security-rules` | operator | `prisma list-security-rules [--folder N]` | | 120 s |
| `prisma.test-security-policy` | operator | `prisma test-security-policy [--folder N] -s IP -d IP ...` (same flow parameters) | | 120 s |
| `panorama.list-devices` | operator | `panorama list-devices [--connected-only]` | | 120 s |
| `panorama.show-device` | operator | `panorama show-device --device D` | | 60 s |
| `inventory.list` | viewer | `inventory list` | | 30 s |
| `inventory.resolve` | operator | `inventory resolve --ip IP [--aws]` | | 120 s |
| `inventory.validate` | admin | `inventory validate` | | 30 s |
| `inventory.discover` | admin | `inventory discover [--device D ...]` | devices? | 600 s |
| `panorama.generate-inventory` | admin | `panorama generate-inventory [--all] [--include-passive]` | (text result: YAML) | 300 s |
| `configure.check` | admin | `configure check [--test-connections]` | | 300 s |
| `topology.show` | viewer | `topology show [--origin X] [--stale] [--device D] [--as-inventory]` | (`--as-inventory`: text) | 30 s |
| `topology.diff` | viewer | `topology diff` | | 30 s |
| `topology.crawl` | admin | `topology crawl [--device D ...] [--scope X] [--no-aws] [--no-prisma] [--force]` | | 1800 s |
| `topology.clear` | admin | `topology clear` | | 30 s |
| `discover.run` | admin | `discover run [--only G ...] [--dry-run]` (G: aws, panos, cisco, prisma, links, networks) | only?, dry_run? | `discovery.limits.timeout` + 60 s, else 1800 s |
| `routes.collect` | operator | `routes collect --out-dir <job dir>/captures [--only N ...] [--platform X ...]` | only?, platforms? | 1800 s |

Kinds with a text result (`panorama.generate-inventory`, `topology.show --as-inventory`) keep stdout as `text`, and
for them `-o json` is replaced by `-o text`. Each kind is a `kinds.Kind(name, title, group, role, params, timeout,
argv, output="json", on_done=None)`. `kinds.REGISTRY` holds them all.

`on_done` hooks (run by `CentralApp`):
- `routes.collect`: move `captures/` to `<data_dir>/routes/<job id>/` (0700), build the page with `norn.routes`
  (`build_snapshot`, `render`) to `page.html` (0600), record the snapshot, and delete the oldest unpinned snapshots
  beyond `routes_keep`.
- `aws.map`: save the JSON as `<data_dir>/topology/aws-map.json` (0600) and swap it into the Trace page's topology
  (`annotate_addresses`, as `norn serve --aws-map` does). On start, Norn Central loads the last saved map if there
  is one.

A parity test (W5) walks Norn's click commands and fails if a command is neither a kind nor listed in
`kinds.IN_PROCESS` or `kinds.NOT_CARRIED` (each with its reason). A new Norn command must be placed before it builds.

### 8.5 Schedules (`scheduler.Scheduler`)

A thread that wakes every 30 s. `every: <n>m|h|d` runs that often; `at: HH:MM` runs daily (UTC). A schedule that was
due while Norn Central was down runs once at start. A schedule never runs twice at the same time; if its job is still
running, the turn is skipped (and the skip is visible in its state). Scheduled jobs run as
`Identity("system:scheduler", "scheduler", "admin")` and are shared. `aws-map` is skipped when the inventory has no
AWS accounts.

## 9. Norn seams (small, single-user Norn unchanged)

**N1. Device slots (`norn.limits`).** Several traces and jobs may ask the same router at once; IOS has few vty lines.
`limits.device_slot(kind, key, deadline=None)` is a context manager that holds one of N slots per device, across
threads and processes. It is active only when `NORN_DEVICE_LOCK_DIR` is set; otherwise it does nothing (so `norn`
and `norn serve` behave as today).
- Slots per kind from `NORN_DEVICE_SLOTS` (`ssh=2,panos=4`; default 2 and 4).
- Lock files `<dir>/<kind>-<sha256(key)[:16]>-<n>.lock` (0600, dir 0700, never a symlink) with
  `fcntl.flock(LOCK_EX | LOCK_NB)`; poll every 0.2 s. While waiting, call `deadline.check()` when one is given (so a
  trace deadline or a cancel ends the wait), else give up after 60 s with `DeviceError("<device>: busy ...")`.
- Thread safety: flock is per open file, so a slot is one open file held for the duration.
- Cisco (`drivers/cisco_iosxe.py`, `CiscoClient`): a slot of kind `ssh`, key the host, is taken before
  `ConnectHandler` and released in `close()` (and if connecting fails). PAN-OS (`drivers/panos.py`, `XmlApi`): a
  slot of kind `panos`, key the host, around each HTTP request. AWS and SCM: none (their APIs throttle).
- Without `fcntl` (Windows) the limiter warns once and does nothing.

**N2. Who is asking, in the audit log (`norn.audit`).**
- `audit.actor(id, name, role, job=None)`: a context manager (contextvars) whose values are added to every record
  written inside it as `actor`, `actor_id`, `role`, `job`. Outside it, the environment variables
  `NORN_AUDIT_ACTOR`, `NORN_AUDIT_ACTOR_ID`, `NORN_AUDIT_ROLE` and `NORN_AUDIT_JOB` are used when set. With neither,
  records are exactly as today. `audit.current_actor()` returns the values in effect or None.
- `NORN_AUDIT_STDOUT=1`: each record is also written to stdout as one JSON line (Norn Central sets it for itself only,
  so the cluster's log agent ships the audit trail).
- `audit.write_record(record: dict)`: writes an already-formed record (a dict with `ts`, `kind`, `request`, `status`)
  through the same file handler, for merging job audit files. Anything else is refused with ValueError.
- `audit.event(name, **fields)`: a Norn Central event record (`kind: "central"`, `request: name`, `status: "ok"` or
  given), for `access_denied`, `token_rejected`, `job_started`, `job_finished`, `share_changed`, `admin_read`,
  `login_seen`. Never tokens, cookies or credential values.

**N3. CloudTrail names the person.** `drivers.aws.session_name()` uses the audit actor's name when one is in effect:
`norn-<actor name>`, cleaned to `[\w+=,.@-]` and cut to 64 characters, as today. Otherwise unchanged.

**N4. The page and the App know about Norn Central.**
- `norn.web.server.App(..., on_trace=None)`: when given, it is called with each finished history entry, in the
  request thread, after the entry is recorded. Nothing else in `App` changes.
- `app.html`: when `bootstrap.central` is present: a nav bar (from `central.nav`), the user's name and role, a sign-out
  link; history items show the owner and a "shared" mark; a loaded trace has a "Share with team" toggle (`POST
  /api/traces/<id>/share`) and a "Path map" download (with "include evidence" only if `map.evidence` is permitted);
  the run form is hidden without `trace.run`, the console without `console`. In demo mode a small user picker sets
  the `X-Norn-Dev-User` header for every call (kept in memory, never in storage). Without `central` the page behaves
  exactly as today (a test compares).

## 10. Rules for Norn Central (added to AGENTS.md)

The rules as first approved. Password sign-in (D28) changed C2, C3 and C5 and added C13: the current wording is
in section 16.9 and in AGENTS.md, which wins.

- C1. Norn's hard rules all hold. Norn Central has no device request path of its own: devices are reached only
  through Norn (`App` in-process, or a `norn` subprocess), so the guards, deadlines and audit apply unchanged.
- C2. One way in: a verified signed token on every request but `/healthz` (dev sign-in only with `--demo` on
  loopback). Plain identity headers are never trusted.
- C3. Bind 127.0.0.1 only. No `--host` option. The sidecar is the only route from outside the pod.
- C4. The request checks of section 7 on every request; no CORS; strict CSP everywhere.
- C5. Roles come only from the token; deny by default; no default admin.
- C6. Ownership and sharing as in 6.3; admin reads of private items are audited.
- C7. Jobs run `norn` with argv built from fixed templates and validated values; never a shell, never a flag from a
  user, never a path from a user; environment from the allowlist only.
- C8. Every device request is audited by Norn with the actor (N2); Norn Central adds its own events. Never tokens,
  cookies or credential values.
- C9. Data at rest is private: directories 0700, files 0600 (SQLite included), never through a symlink.
- C10. Hop evidence leaves only for `map.evidence` holders, with Norn's banner (rule 9). Device output is escaped
  in every page (rule 10); pages use no external URLs and no browser storage.
- C11. Limits of section 8.1 and device slots (N1); 429 with `Retry-After` when full.
- C12. The inventory and credentials are never edited through Norn Central. They come from mounted files and the
  environment (rule 4); `configure check` shows set or unset, never values.

## 11. Deployment (W6)

- **Image** (`deploy/Dockerfile`): `python:3.12-slim`, multi-stage; `pip install .[central]` from the repo; no
  compilers left in the final stage; user `10001`, no shell needed at runtime; `ENTRYPOINT ["norn-central"]`,
  `CMD ["serve", "-c", "/etc/norn-central/central.yaml"]`.
- **Kubernetes** (`deploy/k8s/`, kustomize base):
  - Deployment `replicas: 1`, `strategy: Recreate`. Containers `norn-central` and `oauth2-proxy` (pinned by digest,
    placeholder in the base).
  - Norn Central: `runAsNonRoot`, `readOnlyRootFilesystem`, all capabilities dropped, `seccompProfile:
    RuntimeDefault`, `allowPrivilegeEscalation: false`. Volumes: the PVC at `/var/lib/norn-central`, the config and
    inventory ConfigMaps, an `emptyDir` at `/tmp`. Device credentials from a Secret as env. Env `NORN_AUDIT_STDOUT=1`,
    `NORN_AUDIT_LOG=/var/lib/norn-central/audit/audit.log`, `AWS_REGION`.
  - Probes: Norn Central binds loopback, which the kubelet cannot reach over HTTP, so its probes are `exec`
    (`python -c` fetching `http://127.0.0.1:8765/healthz`); oauth2-proxy uses `httpGet /ping` on 4180.
  - Service on 4180 only; Ingress with TLS and 180 s read/send timeouts (a trace may take its full 120 s deadline;
    nginx's default is 60 s); NetworkPolicy: ingress only from the ingress controller namespace to 4180; egress only
    to DNS, the IdP, the device networks and AWS (CIDRs as placeholders).
  - ServiceAccount `norn-central`, with the IRSA annotation shown as an option (Pod Identity needs none).
  - PVC 10 Gi, ReadWriteOnce.
- **oauth2-proxy** (`deploy/oauth2-proxy.cfg`): `docs/auth-spec.md` section 8, plus `upstream_timeout = "180s"`
  (its default is 30 s), `upstreams = ["http://127.0.0.1:8765"]`, `pass_authorization_header = true`,
  `pass_user_headers = false`, `insecure_oidc_skip_nonce = false`, `skip_auth_routes = ["^/healthz$"]`.
- **IAM** (`deploy/iam/`, CloudFormation):
  - `hub-role.yaml`: the role the pod runs as. Trust: EKS Pod Identity (`pods.eks.amazonaws.com`, `sts:AssumeRole`
    and `sts:TagSession`), or IRSA (the cluster's OIDC provider, `sub` = `system:serviceaccount:<ns>:norn-central`),
    chosen by a parameter. Permission: `sts:AssumeRole` on `arn:aws:iam::*:role/NornReadOnly` only, limited to the
    organization with `aws:ResourceOrgID` when an org id is given.
  - `spoke-role.yaml` (for a StackSet): `NornReadOnly` with exactly the actions of `iam/norn-readonly-policy.json`
    (a test compares them), trusted by the hub role ARN with an `sts:ExternalId` condition. Pod Identity's session
    tags are transitive, so the trust also allows `sts:TagSession` unless the parameter says session tags are
    disabled on the association (the recommended setting: Norn does not use them).
- **EKS Auto Mode overlay** (`deploy/k8s/overlays/eks-auto/`, W6): a StorageClass `norn-gp3` (provisioner
  `ebs.csi.eks.amazonaws.com`, gp3, encrypted, `WaitForFirstConsumer`) used by the PVC; an `IngressClassParams`
  (`eks.amazonaws.com/v1`, `scheme: internal`, the ACM certificate ARN as a placeholder) and an `IngressClass` with
  controller `eks.amazonaws.com/alb`; Ingress annotations `target-type: ip`, health check `/ping` on 4180,
  `load-balancer-attributes: idle_timeout.timeout_seconds=180`, HTTPS 443 only; the image from the ECR repository
  (placeholder). No IRSA annotation: the cluster uses Pod Identity.
- `deploy/README.md`: the steps in order, the Entra app registration (auth-spec section 7), and what to check first;
  it points to `deploy/terraform/README.md` for the cluster.

### 11.1 The cluster (Terraform, W9)

`deploy/terraform/`: a small EKS cluster to host Norn Central, in the owner's style (`terraform-aws-modules/vpc/aws`
`~> 6.0`, `terraform-aws-modules/eks/aws` `~> 21.0`, `hashicorp/aws` `~> 6.0`, Terraform `>= 1.9`, all pinned and
commented).
- **EKS Auto Mode** (`compute_config`, node pool `general-purpose`): no node groups to manage, and it includes the Pod
  Identity agent, EBS block storage and the ALB. The Kubernetes version is a variable.
- **Network:** a new VPC by default (three AZs, private and public subnets, one NAT gateway to keep it small, the ELB
  discovery tags on the subnets), or an existing VPC and private subnets given as variables. API endpoint private;
  public access only for the CIDRs given (none by default).
- **Identity:** the hub role (trust `pods.eks.amazonaws.com`, `sts:AssumeRole` and `sts:TagSession`; permission
  `sts:AssumeRole` on `NornReadOnly` in the listed spoke accounts only, plus `aws:ResourceOrgID` when an org id is
  given) and an `aws_eks_pod_identity_association` for namespace `norn-central`, service account `norn-central`,
  with session tags disabled. Cluster access entries for the admin principals given.
- **`modules/norn-readonly-role`:** `NornReadOnly` for one account, its policy read from `iam/norn-readonly-policy.json`
  (one source of truth), trusted by the hub role with an `sts:ExternalId` condition. The root can create it in the
  cluster's own account; other accounts use it with a provider alias, or the CloudFormation StackSet (W6).
- **Also:** an ECR repository `norn-central` (immutable tags, scan on push, keep the last 20 images), secrets
  encryption with KMS, control-plane logs (api, audit, authenticator) kept 30 days.
- **Not in Terraform:** anything inside the cluster (the kustomize overlay does that, so there is no Kubernetes or
  Helm provider and no two-phase apply), the ACM certificate and DNS (passed in as variables), and the IdP.
- **Outputs:** cluster name and endpoint, region, ECR URL, hub role ARN, the `aws eks update-kubeconfig` command.
- **Checked only offline:** `terraform fmt -check -recursive`, `terraform init -backend=false` and
  `terraform validate`. Never `plan`, `apply`, `import` or anything else that reaches AWS.

## 12. Work packages

Each package owns its files and touches nothing else. Shared files (`pyproject.toml`, this spec, `AGENTS.md`,
`docs/decisions.md`) are edited only by the lead.

| | Owns | Needs | Done when |
|---|---|---|---|
| W1 | N1, N2, N3: `src/norn/limits.py`, `src/norn/audit.py`, `src/norn/drivers/aws.py` (`session_name`), `src/norn/drivers/cisco_iosxe.py`, `src/norn/drivers/panos.py`; `tests/test_central_seams_norn.py` | | slots hold across threads and processes, end on deadline; no lock dir = no change; audit fields and env; stdout copy; `write_record`; session name; all existing tests pass |
| W2 | N4: `src/norn/web/server.py` (`on_trace` only), `src/norn/web/static/app.html`; `tests/test_central_seams_web.py` | | the hook is called once per trace; the page without `central` is unchanged; with it, nav, owner, share, map, role-hidden controls; existing web tests pass |
| W3 | `config.py`, `authn.py`, `authz.py`; `tests/test_central_config.py`, `tests/test_central_authn.py`, `tests/test_central_authz.py` | | every startup check; token tests with a local RSA key and a fake JWKS (good, wrong iss/aud/tid, expired, `alg: none`, HS256, wrong key, unknown kid, no role, unknown role, header-only identity); the permission table; 3.10 syntax check of all of `norn_central` |
| W4 | `store.py`, `jobs.py`, `scheduler.py`, `auditship.py`; `tests/test_central_store.py`, `tests/test_central_jobs.py`, `tests/test_central_scheduler.py` | | limits and 429s, timeout and cancel kill the process group, env allowlist, file modes, output caps, restart recovery (running jobs become `failed: interrupted`), schedule timing with a fake clock |
| W5 | `kinds.py`; `tests/test_central_kinds.py` | | every kind's argv; validation refuses `-x`, `--inventory=...`, spaces, unknown params; the parity test |
| W6 | `deploy/**`; `tests/test_central_deploy.py` | | manifests parse; security context and probes as specified; spoke policy actions equal `iam/norn-readonly-policy.json`; no `:latest` tags |
| W7 | `app.py`, `server.py`, `cli.py`, `__main__.py`; `tests/test_central_server.py`, `tests/test_central_e2e.py` | W1-W5 | the API and checks of section 7 in dev mode against the demo lab; two users at once; ownership and sharing; every kind runs in demo; routes snapshot to page, lookup and diff; audit records carry the actor |
| W8 | `src/norn_central/static/**`; `tests/test_central_pages.py` | the API of section 7 | the four pages work against W7's server; no external URLs, no storage APIs, no inline scripts, everything escaped; design-guide colours |
| W9 | `deploy/terraform/**`; `tests/test_central_terraform.py` | | `fmt`, `init -backend=false` and `validate` pass; section 11.1 met; namespace and service account match the manifests; spoke policy read from `iam/`; no account ids or secrets in the code |

W6 owns `deploy/**` except `deploy/terraform/**`, which is W9's. W1 to W6 and W9 run in parallel; W7 and W8 follow. The lead then runs the whole suite, `ruff check src --select F,E9,B
--ignore B008`, and the demo end to end in a browser.

## 13. Interfaces between packages

Packages are built at the same time, so they meet at these names. Duck typing is fine: W4 must not import W3 or W5
in its own tests.

```python
# authn (W3)
@dataclass(frozen=True)
class Identity: id: str; name: str; role: str            # role in ("viewer", "operator", "admin")
class AuthError(Exception): status: int; reason: str        # AuthError(401, "missing_token")
class Verifier:
    def __init__(self, oidc: OidcConfig, fetch_jwks: Callable[[str], dict] | None = None, clock=time.time): ...
    def verify(self, token: str) -> Identity: ...
def identify(headers: Mapping[str, str], cfg: CentralConfig, verifier: Verifier | None) -> Identity: ...
SYSTEM = Identity("system:scheduler", "scheduler", "admin")

# authz (W3)
ROLES = ("viewer", "operator", "admin")
def allowed(identity, action: str, cfg) -> bool: ...        # actions as in 6.3; "job.run" checked with may_run
def may_run(identity, kind_role: str) -> bool: ...
def can_see(identity, owner_id: str, shared: bool) -> bool: ...
def can_change(identity, owner_id: str) -> bool: ...
def permissions(identity, cfg) -> list[str]: ...            # for /api/me and the bootstrap

# config (W3)
def load_config(path: Path | None, *, demo: bool) -> CentralConfig: ...   # path None + demo: a built-in dev config
class ConfigError(Exception): problems: list[str]

# kinds (W5)
@dataclass(frozen=True)
class Param: name: str; type: str; required: bool = False; choices: tuple[str, ...] = (); help: str = ""
@dataclass(frozen=True)
class Kind:
    name: str; title: str; group: str; role: str; command: str        # command: "aws find-ip"
    params: tuple[Param, ...]; timeout: float
    build: Callable[[dict, JobContext], list[str]]                     # argv after the global options
    on_done: str | None = None                                         # "routes_snapshot" | "aws_map"
    def argv(self, params: dict, ctx) -> list[str]: ...
    def output_for(self, params: dict) -> str: ...                     # "json" | "text"
class ParamError(ValueError): field: str
def validate(kind: Kind, raw: dict) -> dict: ...
REGISTRY: dict[str, Kind]; IN_PROCESS: dict[str, str]; NOT_CARRIED: dict[str, str]   # command -> reason

# jobs (W4)
@dataclass(frozen=True)
class JobContext: job_id: str; job_dir: Path; data_dir: Path
class LimitError(Exception): retry_after: int
class JobRunner:
    def __init__(self, store, kinds: Mapping[str, Kind], *, data_dir: Path, base_argv: list[str],
                 inventory_env: Iterable[str] = (), limits, validate=None, on_done=None,
                 env: Mapping[str, str] | None = None, clock=time.time, max_workers: int = 4): ...
        # argv = base_argv + ["-o", kind.output_for(params)] + kind.argv(params, ctx)
        # on_done(job_record, kind, ctx) is called after the audit merge, when the job is done
    def submit(self, identity, kind_name: str, params: dict) -> JobRecord: ...
    def cancel(self, job_id: str, identity) -> JobRecord | None: ...
    def start(self) -> None: ...; def stop(self, timeout: float = 10) -> None: ...

# store (W4); every method is thread-safe
class Store:
    def __init__(self, path: Path): ...
    def put_trace(self, entry: dict, owner) -> None: ...; def get_trace(self, tid: str) -> dict | None: ...
    def list_traces(self, viewer, *, limit: int = 200) -> list[dict]: ...
    def set_trace_shared(self, tid: str, shared: bool) -> None: ...
    def add_job(self, job: JobRecord) -> None: ...; def update_job(self, job_id: str, **fields) -> None: ...
    def get_job(self, job_id: str) -> JobRecord | None: ...
    def list_jobs(self, viewer, scope: str = "mine", limit: int = 200) -> list[JobRecord]: ...
    def add_snapshot(self, snap: dict) -> None: ...; def list_snapshots(self) -> list[dict]: ...
    def get_snapshot(self, sid: str) -> dict | None: ...; def set_snapshot_pinned(self, sid: str, pinned: bool) -> None
    def delete_snapshot(self, sid: str) -> None: ...
    def schedule_state(self, name: str) -> dict: ...; def set_schedule_state(self, name: str, **fields) -> None: ...
    def purge(self, older_than: float) -> int: ...

# scheduler (W4)
class Scheduler:
    def __init__(self, schedules, runner: JobRunner, store: Store, *, enabled=lambda s: True, clock=time.time): ...
    def tick(self) -> list[str]: ...        # one pass; returns job ids started (tests call this directly)
    def start(self) -> None: ...; def stop(self) -> None: ...

# auditship (W4)
def merge(path: Path) -> int: ...           # job audit file -> norn.audit.write_record; returns records merged

# norn (W1, W2)
audit.actor(id, name, role, job=None)  # context manager; audit.current_actor() -> dict | None
audit.write_record(record: dict); audit.event(name, **fields)
limits.device_slot(kind: str, key: str, deadline=None)   # context manager
norn.web.server.App(..., on_trace: Callable[[dict], None] | None = None)
```

## 14. Open questions for the owner

1. The identity provider: Entra is assumed (`docs/norn-roadmap.md`); the verifier is generic OIDC.
2. Do operators get the console (`console_operators`)? Default no.
3. Retention (30 days) and who reviews the audit trail.
4. A shared, short-lived AWS answer cache across users (fewer API calls) is left for later: it trades freshness
   (rule 2) for load.
5. More than one replica needs a shared database and a shared run table; not planned.

## 15. As built

Where the build differs from the text above. Each was a choice the text left open or got wrong.

- **Parameters (W5):** `user` and the Prisma `folder` are `label`s (section 8.3), not `name`s: `name` refused real
  values. argv is a list, never a shell, so a label only has to be unreadable as an option and stay on one line.
- **Device slots (W1):** `NORN_DEVICE_SLOTS` keys are lowercase letters; anything invalid falls back to the defaults
  for every kind, and a kind with no setting gets 2. The Cisco slot is taken when the SSH session opens and held
  until it closes; PAN-OS takes one per API request. A job that forks while holding a slot would keep it.
- **Audit (W1):** records gain the actor fields after the existing keys, so single-user records are unchanged.
  `event()` writes `kind`, `request` and `status` after its own fields. The merge reads `audit.jsonl` of each job,
  not rotated files.
- **Identity (W3):** every token failure is 401 except `no_role` (403). `exp`, `nbf` and `iat` are checked against
  the injected clock by hand (PyJWT takes no clock); signature, `iss` and `aud` go through `jwt.decode`. A JWKS
  fetch failure is 401 `unknown_key` and counts toward the 60 s refetch limit. `authz.allowed(..., "job.run")` is
  False: callers use `may_run(identity, kind.role)`.
- **Jobs (W4):** a queued job that is cancelled is marked cancelled at once. Output over 16 MiB kills the job (failed).
  An `on_done` hook that raises turns the job to failed ("post-processing failed"). The store's purge leaves job
  directories for the server to delete.
- **Norn page (W2):** central mode is all behind `bootstrap.central`. Share and the path map download sit in the
  left rail. The page sends the `#as=` demo user on its first bootstrap call (Central's dev mode refuses a call
  without one; other servers ignore the header) and drops it unless bootstrap says demo. `PAGE_CSP` allows only the
  page's own inline script, by its sha256 computed from `app.html` at import: several users see each other's
  shared traces, so a missed `esc()` must not be able to run script. Inline handlers and `javascript:` URLs are
  refused by a test, since a hash covers neither.
- **Server (W7):** in dev mode, pages and static files are served without a user (a browser navigation cannot send
  the header); every `/api` call needs one. `/healthz` skips the Host check for the pod's exec probe;
  `/favicon.ico` is an empty 204. Schedules report the state of their last job, not the scheduler's "started".
  Snapshots live in `routes/<job_id>/captures/` with `page.html` beside them.
- **Central pages (W8):** "Run again" carries the kind and parameters in the URL hash (no storage). Failed and
  timed-out jobs use the warn colour, as the design guide says.
- **Deployment (W6, W9):** the image build uses `deploy/Dockerfile.dockerignore`, so only `src/` and the package
  metadata enter the build context. The EKS overlay lets the ALB reach the pod from the VPC CIDR (`10.60.0.0/16`,
  the Terraform default) because ALB `target-type: ip` traffic does not come from an ingress-controller namespace.
  Terraform: the EKS module creates the KMS key; the cluster creator is not made admin (`admin_principal_arns`
  only); the hub role refuses to exist without at least one spoke account; `public_access_cidrs` refuses
  `0.0.0.0/0`; Pod Identity session tags are off, so spoke trusts need no `sts:TagSession`.


## 16. Sign-in with name and password (`auth.mode: local`, proof of concept)

Status: approved for the proof of concept (2026-12-09, D28). Entra sign-in comes later, by SAML
(`docs/central-saml-plan.md`), on the same session layer built here. `proxy-oidc` and `dev` stay as they are.

### 16.1 What changes

| | `proxy-oidc` | `local` |
|---|---|---|
| Who checks the password | Entra, through the oauth2-proxy sidecar | Norn Central |
| Proof on each request | signed ID token (bearer) | session cookie `norn_session` |
| Users and roles | Entra app roles | `users.yaml` (a Kubernetes Secret) |
| Listens on | 127.0.0.1 (sidecar in front) | `listen` (default 127.0.0.1; `0.0.0.0` in the pod, ALB in front) |

### 16.2 Configuration

```yaml
public_url: https://norn.example.internal      # http://127.0.0.1:<port> is allowed in local mode only with listen 127.0.0.1
listen: 0.0.0.0                                # local mode only; anything else must be 127.0.0.1
trusted_proxies: [10.60.0.0/16]                # the ALB's subnets: only their X-Forwarded-For is believed
auth:
  mode: local
  users_file: /etc/norn-central/users/users.yaml   # a Secret mounted as a directory
  session_hours: 12                            # absolute lifetime, 1..24
  idle_minutes: 60                             # 5..480
```

`users.yaml`:

```yaml
users:
  - name: alice            # [a-z][a-z0-9._-]{1,63}, unique
    display: Alice Example # optional, 1..80 printable
    role: operator         # viewer | operator | admin
    password: "scrypt$32768$8$1$<salt b64>$<hash b64>"
```

Startup checks (added to `check-config`, any failure exits 1): the file exists and is a regular file,
is not a symlink that leaves its own directory (Kubernetes mounts a Secret's files as symlinks into `..data/`, so
the target is resolved and checked), and is not readable by others (`mode & 0o007 == 0`; group-readable is allowed for the Secret's `fsGroup`); every
entry is valid, names are unique, there is at least one admin, and every hash parses with
`n >= 2**15`, `r >= 8`, `p >= 1`, a 16-byte or longer salt and a 32-byte hash. `listen` other than 127.0.0.1 in a mode
other than `local` is refused. There are no default users and no default password.

The file is read again when its resolved path or mtime changes (checked at most every 30 s, on a request), so a changed Secret takes
effect without a restart. A user removed, or whose role changed, loses their sessions at their next request.

### 16.3 Passwords

- `norn-central hash-password` prompts twice without echo (`getpass`), refuses fewer than 12 characters, and prints
  one hash line. It never takes a password as an argument or from the environment; with stdin not a TTY it reads one
  line from stdin (for scripting).
- Hash: `hashlib.scrypt(password, salt=16 random bytes, n=2**15, r=8, p=1, maxmem=64 MiB, dklen=32)`, compared with
  `hmac.compare_digest`. An unknown name is checked against a fixed dummy hash, so the answer takes the same time.
- At most 4 password checks run at once (a semaphore; others wait up to 5 s, then 429): scrypt uses 32 MiB each.
- Passwords, hashes and cookie values are never logged, audited, echoed or put in an error.

### 16.4 Sessions (`norn_central/sessions.py`, shared with SAML later)

- Token: `secrets.token_urlsafe(32)`. The store keeps only `sha256(token)` hex. A new token on every sign-in.
- Table `sessions(id TEXT PRIMARY KEY /* sha256 hex */, user TEXT, created REAL, last_seen REAL, ip TEXT,
  agent TEXT, source TEXT /* "local" or "saml" */)`. `last_seen` is written at most once a minute.
- A session ends at `created + session_hours`, after `idle_minutes` without a request, on sign-out, or when its user
  is removed or changes role. Ended sessions are deleted; a purge runs with retention.
- Cookie: `norn_session=<token>; HttpOnly; Secure; SameSite=Lax; Path=/`, no `Max-Age` (ends with the browser), and
  `Max-Age=0` on sign-out. `Lax`, not `Strict`: SAML's return is a cross-site POST followed by a redirect, and a
  `Strict` cookie would not be sent on that redirect. Cross-site writes are still stopped by C4 (Origin and
  `X-Norn-Client` on every POST).
- Identity: `Identity(f"local:{name}", display or name, role)`. The role is read from `users.yaml` on each request,
  never stored in the session.

### 16.5 Routes

| Route | Who | What |
|---|---|---|
| `GET /login` | anyone | sign-in page (`static/login.html`, `static/login.js`) |
| `POST /api/login` `{name, password}` | anyone | 200 `{user}` and `Set-Cookie`; 401 `{error: "wrong name or password"}`; 429 with `Retry-After` |
| `POST /api/logout` | signed in | ends the session; 200 and the clearing cookie |
| `GET /logout` | anyone | a page whose script posts `/api/logout`, then goes to `/login` |
| `GET /api/admin/sessions` | admin | `[{user, created, last_seen, ip, source}]` (never the id) |
| `POST /api/admin/sessions/revoke` `{user}` | admin | ends every session of that user |

All C4 checks apply to `/api/login` (it is a JSON POST with `X-Norn-Client`). In local mode a page request without a
valid session gets `303` to `/login?next=<path>`; `next` must be a path on this server that starts with `/` and not
`//`, else `/`. An `/api` request without one gets 401 `{error: "signed out"}`. `bootstrap.central` and `/api/me`
gain `auth: "local"` and `sign_out: "/logout"`; pages that get a 401 go to `/login?next=<their path>`.

### 16.6 Guessing

- Per name (as typed, lowercased, unknown names too): 5 failures in 15 minutes lock it for 15 minutes.
- Per client address: 20 failures in 15 minutes lock it for 15 minutes.
- A locked name or address gets 429 `{error: "too many attempts, try later"}` with `Retry-After`, the same answer
  for known and unknown names. A success clears the name's count.
- Client address: the socket peer; when the peer is in `trusted_proxies`, the right-most `X-Forwarded-For` entry.
- Counters live in memory (one replica, section 14).

### 16.7 Audit

`login_ok` (actor, source, ip), `login_failed` (`name`: a known name as is, any other as `unknown:<keyed hash>`, since it may be a password
typed into the name field; `reason`
`unknown|wrong|locked`; ip), `logout`, `session_ended` (`reason` `expired|idle|user_changed|revoked`),
`sessions_revoked` (admin, user). The `reason` is only in the audit trail; the answer is always the same.

### 16.8 Deployment

- `deploy/k8s/components/local-auth/` (a kustomize Component): removes the oauth2-proxy container and its ConfigMap,
  sets `listen: 0.0.0.0` and `auth.mode: local` in `central.yaml`, mounts Secret `norn-central-users` at
  `/etc/norn-central/users/` as a directory, never by `subPath`, which would never see Secret updates
  (`defaultMode: 0440`, pod `fsGroup: 10001`), points the Service and the ALB health
  check at port 8765 `/healthz`, and changes the NetworkPolicy's ingress port to 8765.
- `deploy/k8s/overlays/eks-auto-local/`: `eks-auto` plus that component.
- The ALB terminates TLS; ALB to pod is HTTP inside the VPC (as with the sidecar).

### 16.9 Rules changed (AGENTS.md)

- C2: a verified signed token, **or in local mode a valid session cookie**, on every request but `/healthz`, `/login`,
  `/logout`, `/api/login` and static files.
- C3: bind 127.0.0.1 only, **except `listen: 0.0.0.0` in local mode**, where the NetworkPolicy admits only the VPC.
- C5: roles only from the token **or from `users.yaml`**; deny by default; no default admin.
- C13 (new): passwords only as scrypt hashes in a Secret; never in config, argv, environment, logs or audit; no
  default users.

### 16.10 Work packages

| WP | Files | Owner of the contract |
|---|---|---|
| L1 | `config.py` (local mode, listen, trusted_proxies, users file), `sessions.py` (new), `authn.py` (`identify` from the cookie), `store.py` (sessions table), `server.py`, `app.py`, `cli.py` (`hash-password`, `--listen` refused), tests `test_central_local_auth.py` | 16.2-16.7 |
| L2 | `static/login.html`, `static/logout.html`, `static/login.js` (new; L1 serves them at `/login`, `/logout` and `/central/static/login.js` with the Central page CSP), `static/central.js` (401 to login, sign-out link), `src/norn/web/static/app.html` (same, only when `central.auth == "local"`), `static/admin.html`/`central.js` Sessions card, tests in `test_central_pages.py` | 16.5 |
| L3 | `deploy/k8s/components/local-auth/`, `deploy/k8s/overlays/eks-auto-local/`, `deploy/README.md`, `deploy/k8s/base/secret-users-example.yaml`, tests in `test_central_deploy.py` | 16.8 |
