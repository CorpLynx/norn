# Norn Central: developer guide

Norn Central (`src/norn_central/`) is one Norn shared by a team. It is a second program in this repository, not a mode
of `norn serve` (D27). It imports Norn as a library, so the engine, drivers, read-only guards and audit log are the
same ones the CLI uses. This guide describes the code as it is now. The design lives in
[central-spec.md](../central-spec.md) (sections 15 and 16 record where the build differs from the first text) and the
rules in [AGENTS.md](../../AGENTS.md) (C1 to C13). Deployment is in deployment.md. Other guides: core.md, safety.md,
drivers.md, web-ui.md, demo-lab.md, routes.md, discovery.md, testing.md.

## 1. The picture

```
proxy-oidc:  browser --https--> ALB (TLS, 180 s idle) --> pod
                 oauth2-proxy :4180 (Entra sign-in, cookie, refresh) --> norn-central 127.0.0.1:8765
local:       browser --https--> ALB --> norn-central 0.0.0.0:8765 (checks the password, sets norn_session)
dev:         browser --http--> norn-central 127.0.0.1:8765     (norn-central --demo only)

norn-central process (one replica)
  server.py   HTTP checks, identity, permission, route
  app.py      CentralApp: ownership, limits, hooks, retention
     |-- in-process: norn.web.server.App  -> traces, console, topology page      --> devices
     |-- in-process: norn.viz, norn.routes -> path maps, route lookup and diff
     `-- JobRunner: one `python -m norn -o json ...` subprocess per job           --> devices, Panorama, SCM, AWS
  store.py (SQLite)   scheduler.py   sessions.py (local)   auditship.py
  data dir (PVC): central.db, jobs/, routes/, topology/, cache/, locks/, audit/
AWS: hub role (pod identity) -> NornReadOnly in each account (D26)
```

C1 is the rule behind the shape: Norn Central has no device request path of its own. Everything that touches a device
runs through Norn, either as `App` in-process or as a `norn` subprocess, so the read-only guards, deadlines and audit
apply unchanged. Trace and console stay in-process because `App` already runs traces in threads and gives progress and
cancel. Every other command is a subprocess job because that gives exact parity with the CLI, isolation, and a safe
stop (everything Norn does is a read).

## 2. Modules and how they connect

| Module | Job | Depends on |
|---|---|---|
| [config.py](../../src/norn_central/config.py) | `central.yaml` to frozen `CentralConfig`; every startup check, all fail closed | authz (roles), sessions (users file, local mode), Norn's inventory loader |
| [authz.py](../../src/norn_central/authz.py) | roles, the permission table, `can_see` / `can_change` | nothing |
| [authn.py](../../src/norn_central/authn.py) | `Identity`, `AuthError`, token `Verifier`, `identify()` | config, authz, sessions (lazily) |
| [sessions.py](../../src/norn_central/sessions.py) | local sign-in: users file, scrypt, lockouts, session service, cookie helpers | authn, store (passed in), `norn.audit` |
| [store.py](../../src/norn_central/store.py) | SQLite: traces, jobs, snapshots, schedule state, sessions | nothing from Norn Central |
| [kinds.py](../../src/norn_central/kinds.py) | job kinds: parameter types, validation, fixed argv templates | nothing |
| [jobs.py](../../src/norn_central/jobs.py) | `JobRunner`: queue, limits, subprocess, timeout, cancel, env allowlist | store, kinds (by duck type), auditship |
| [auditship.py](../../src/norn_central/auditship.py) | merge a job's audit file into the main log | `norn.audit` |
| [scheduler.py](../../src/norn_central/scheduler.py) | schedules to jobs, as the system identity | jobs, store |
| [app.py](../../src/norn_central/app.py) | `CentralApp`: owns everything above, wraps Norn's `App`, route snapshots, topology swap, retention, audit reading | all of the above |
| [server.py](../../src/norn_central/server.py) | HTTP: request checks, identify, authorize, routes, pages | app, authn, authz, sessions |
| [cli.py](../../src/norn_central/cli.py) | `norn-central serve`, `check-config`, `hash-password` | app, server, config |
| [static/](../../src/norn_central/static/) | the four central pages, sign-in and sign-out pages | the HTTP API |

`__main__.py` makes `python -m norn_central` the same as the command. The job runner starts Norn as
`python -m norn`, which is why Norn's own `__main__` matters here (see core.md).

How a request flows through the objects: `server.Handler` calls `authn.identify` (which asks `sessions` in local mode),
then `authz.allowed`, then a `r_<name>` method, which calls one `CentralApp` method. `CentralApp` calls the `Store`,
the `JobRunner`, or Norn's `App`. A finished job calls back into `CentralApp.on_job_done` through the runner.

## 3. The request pipeline

Everything is in `Handler._handle` in [server.py](../../src/norn_central/server.py). The order matters, because each
step must not trust what the next one reads (C2, C4).

1. `GET /healthz` is answered first, with no checks and no data. The kubelet's exec probe sends a `Host` the allow
   list would refuse.
2. **Header checks** (`_header_checks`): `Host` must be the `public_url` host (dev: `127.0.0.1:<port>` or
   `localhost:<port>`), else 400. `Origin`, when sent, must be `public_url`, else 403. For POST: `X-Norn-Client: 1`
   (403), `Content-Type: application/json` (415), `Content-Length` at most 64 KiB (413 or 400). There is no CORS and no
   `OPTIONS`: other methods get 405 from the same code. The body itself is read later, in 10 s total
   (`_read_body`, `BODY_DEADLINE`). Every response carries `nosniff`, `no-referrer`, `X-Frame-Options: DENY`,
   `Cache-Control: no-store` and a CSP (`_send`).
3. `/favicon.ico` is an empty 204. Then the **route table** is searched (`_routes`): no match is 404, a path with the
   wrong method is 405. Note that this happens before identity, so an anonymous caller can learn that a path exists;
   it can learn nothing else.
4. **Identity** (`_identify` calls `authn.identify`), by `auth.mode`:
   - `proxy-oidc`: `Authorization: Bearer <ID token>` from oauth2-proxy. `Verifier.verify` checks RS256 only, keys
     from the JWKS URL (no redirects, 5 s timeout, cached, refetch at most once a minute), `iss`, `aud`, `exp`, `iat`,
     `nbf` with 120 s leeway against an injectable clock, and `tid` when configured. The identity key is
     `oidc:<oid or sub>`, never an email. The role is the highest mapped value of the `roles` claim; none is 403
     `no_role`. Plain `X-Forwarded-*` identity headers are never read (`plain_identity_headers` only reports them so
     the denial is audited).
   - `local`: the `norn_session` cookie, looked up by `SessionService.identify` (section 9). A signed-out page request
     gets `303 /login?next=<path>`, an API request gets 401 `signed out`.
   - `dev`: `X-Norn-Dev-User: <name>` naming a configured dev user. Allowed only with `--demo`, on loopback.
   Routes marked `public` (the local sign-in pages and `POST /api/login`) skip this step. In dev mode a page request
   without the header also skips it, because a browser navigation cannot send one; every `/api` call still needs it.
   In local mode static files are anonymous too (the sign-in page needs its script).
5. **First sight and permission.** `capp.first_seen` writes one `login_seen` audit event per identity per process.
   `authz.allowed(identity, route.action, cfg)` must be true, else 403 and an `access_denied` event. From here on every
   audit record written in the request carries the actor, because the rest of the request runs inside
   `audit.actor(...)` (this is how device requests that Norn makes in-process name the person, C8).
6. **The route** (`_run`): read the JSON body for POST, call `r_<name>`, and map errors: `ApiError` to its status,
   `BadRequest` and `NornError` to 400, `ParamError` to 400 with `field`, `LimitError` to 429 with `Retry-After`, anything
   else to 500 with the exception name only (never a traceback).

Two details that surprise people. A route's `action` is the minimum permission for the route, but per-item checks
(ownership, `job.run` by kind) happen inside `CentralApp`, after the generic check. And `POST /api/jobs` uses action
`me` for that reason: `submit_job` calls `authz.may_run(identity, kind.role)`.

## 4. Roles, ownership and sharing

Roles, lowest first: `viewer`, `operator`, `admin` ([authz.py](../../src/norn_central/authz.py)). `MIN_ROLE` maps an
action to its lowest role. An action not in it is denied, and any `admin.*` action needs admin (C5). `console` is
operator only when `console_operators` is true. Roles come only from the token (`role_map`) or from `users.yaml`;
there is no default role and no default admin.

| Action | viewer | operator | admin |
|---|---|---|---|
| pages, `me`, `kinds.list`, `trace.view`, `trace.share` (own), routes view, lookup, diff, `estate.view` | yes | yes | yes |
| `trace.run`, `trace.cancel`, `map.evidence`, `routes.collect` (also pin) | no | yes | yes |
| `console` | no | only if `console_operators` | yes |
| `job.run` | by kind (`may_run`) | by kind | by kind |
| `admin.*` (audit, schedules, config, sessions) | no | no | yes |

Ownership (C6): every trace and job has an owner id (`oidc:<id>`, `local:<name>`, `dev:<name>` or
`system:scheduler`). `can_see` is true for the owner, for anyone when `shared`, and for admins. `can_change` (share,
cancel) is the owner or an admin. When an admin opens another user's private trace or job, `CentralApp.visible_trace` and
`visible_job` write an `admin_read` audit event. Unknown and invisible items both answer 404, so ids do not leak.
Scheduled jobs belong to the system identity and are shared. Trace progress and cancel are limited to the run's owner
or an admin through `_own_run`, which also remembers the last 100 finished runs so an owner can still poll one that just
ended. Hop evidence in a path map needs `map.evidence` and keeps Norn's "do not share" banner (C10); without it the
evidence is stripped with `strip_evidence`.

`/api/admin/sessions` uses action `admin.sessions`. It is not in `MIN_ROLE`; the `admin.` prefix rule covers it, so it
is admin only but does not appear in `permissions()`. The admin page decides from the role instead.

## 5. Job kinds, fixed argv, and why never a shell

[kinds.py](../../src/norn_central/kinds.py) holds `REGISTRY`, one `Kind` per runnable command. A `Kind` has a name
(`aws.find-ip`), a lowest role, typed `Param`s, a timeout, and a `build` function that returns the argv after Norn's
global options. The runner's full argv is
`[python, -m, norn, ("--demo" | "-i", inventory), "-o", json|text, *kind argv]` ([jobs.py](../../src/norn_central/jobs.py)).

C7 is the rule: a job runs `norn` with an argv from a fixed template and validated values; never a shell, never a flag
or a path chosen by a user. In practice:

- `subprocess.Popen` gets a list with `shell=False`, so there is no word splitting or expansion to attack.
- `validate(kind, raw)` refuses any unknown parameter name, then checks each value by type before it can reach argv:
  `ipv4`, `ip`, `ip_or_cidr`, `port`, `protocol`, `name` (starts with a letter or digit, so never `-x`), `names` (at most
  50), `label` (free text for names other systems choose, such as `corp\alice` or `Mobile Users`, but no control
  characters, no leading `-` or space), `enum`, `enums`, `bool`. A wrong value is `ParamError`, answered 400
  `{error, field}`.
- `_template` places each value right after its own option, from entries written in this file. Boolean flags are added
  only when the value is `true`.
- Paths are never parameters. `routes.collect` gets `--out-dir <job dir>/captures` from the `fixed` hook, using the job
  directory Norn Central chose.
- Whether a device or account exists is Norn's answer, not a guess here.

The registry is complete by construction: a parity test walks Norn's click commands and fails if a command is neither
a kind nor listed in `IN_PROCESS` or `NOT_CARRIED` (each with its reason). A new Norn command must be placed there.
`output_for` gives `text` instead of `json` for `panorama.generate-inventory` and for `topology.show` with
`as_inventory`; those keep stdout as `text`.

### Limits and device slots

Counted in `JobRunner.submit` (jobs) and `CentralApp.run_trace` (traces), all under C11:

- `jobs_per_user`: queued plus running jobs of one owner. `queue_max`: queued jobs overall. `jobs_running`: bounds the
  worker threads, together with an internal cap of four (`workers = min(max_workers, jobs_running)`), so a value above
  four does not add workers today.
- `traces_per_user` and `traces_total`: running traces. `CentralApp` replaces Norn's own trace semaphore with one sized
  `traces_total`.
- A full limit raises `LimitError`, which the server answers 429 with `Retry-After` (5 s).
- Device slots (N1, `norn.limits`) cap concurrent sessions per device across all traces and jobs. `CentralApp` sets
  `NORN_DEVICE_LOCK_DIR` (`<data>/locks`) and `NORN_DEVICE_SLOTS` in its own environment, and the runner passes both to
  every job, so threads and processes share one set of lock files. A cap of 2 for `ssh` protects IOS's few vty lines.
  See safety.md and drivers.md for the limiter itself.

### Environment allowlist

`JobRunner._env` passes only `PATH`, `LANG`, `TZ`, `AWS_*`, `NORN_*` (except `NORN_AUDIT_STDOUT` and `NORN_CENTRAL_*`),
and the variables the inventory names in `*_env` keys (`inventory_env()` in app.py). It then sets `HOME` to the job
directory and the audit variables (`NORN_AUDIT_LOG`, `NORN_AUDIT_ACTOR`, `NORN_AUDIT_ACTOR_ID`, `NORN_AUDIT_ROLE`,
`NORN_AUDIT_JOB`), the lock directory, the slot setting and the cache directory. Anything else, including the server's
own settings, never reaches a job. `start_new_session=True` puts the job in its own process group; a timeout or cancel
sends SIGTERM to the group, then SIGKILL after five seconds, and the group is swept once more at the end.

### Job lifecycle

`queued -> running -> done | failed | cancelled | timeout`. stdout is capped at 16 MiB (more is `failed`, "output too
large"); the last 8 KiB of stderr is kept as `stderr_tail`. Exit 0 is `done`; anything else is `failed` with the last
stderr line as the error; JSON that does not parse is `failed`. On start-up, jobs still `queued` or `running` are
failed as "interrupted (server restarted)": run state is not recovered. After the process ends the runner merges its
audit file, calls `on_done` for `done` jobs, then stores the result and final state (so a job that reads `done` already
has its snapshot or map) and writes a `job_finished` event. An `on_done` hook that
raises turns the job `failed` ("post-processing failed").

`CentralApp.on_job_done` runs the two hooks:

- `routes_snapshot` (`routes.collect`): move `captures/` to `<data>/routes/<job id>/captures`, build the snapshot with
  `norn.routes`, write `page.html` at 0600, record it, and prune to `routes_keep` (pinned ones stay). See routes.md.
- `aws_map` (`aws.map`): write `<data>/topology/aws-map.json` (0600, atomic rename) and swap it into the Trace page's
  topology. The saved map is loaded again at start.

## 6. Audit merging

Norn's audit handler rotates files and is not safe with several writers, so a job subprocess never writes the main log
(D27). Each job writes `<job dir>/audit.jsonl` (`NORN_AUDIT_LOG`) with the actor fields from its environment. When the
job ends, [auditship.py](../../src/norn_central/auditship.py) `merge` reads that file (never through a symlink, only a
regular file) and re-writes each record with `norn.audit.write_record`, then deletes it. One central process, one
handler, one log. Lines that are not JSON objects are skipped and counted in a warning. The server's own events
(`login_seen`, `access_denied`, `token_rejected`, `job_started`, `job_finished`, `share_changed`, `admin_read`, and the
sign-in events) go through `audit.event`. The server sets `NORN_AUDIT_STDOUT=1` so the cluster's log agent ships the
trail; the runner drops that variable for jobs, so a record is not printed twice. Never put a token, cookie or
credential value in an event (C8, C13). The audit file is read back by `CentralApp.read_audit` (the last 8 MiB, newest
first) for the admin page.

## 7. Schedules

[scheduler.py](../../src/norn_central/scheduler.py): a thread wakes every 30 s and calls `tick`. `every: <n>m|h|d` (at
least 15 minutes, checked in config) runs that often; `at: HH:MM` runs daily in UTC. State (`last_run`, `last_job`,
`status`) is in the store, so a schedule due while the server was down runs once at start. A schedule never overlaps
itself: while its last job is queued or running the turn is skipped and the status says so; a full queue is
"skipped: server busy". Jobs run as the system identity (`system:scheduler`, admin) and are shared. `aws-map` is skipped
when the inventory has no AWS accounts (`CentralApp._schedule_enabled`). "Run now" on the admin page calls `run_now`,
which does not check `enabled`. Defaults when `schedules` is absent: `routes` daily 02:00, `aws-map` every 6h,
`topology` (crawl) off. With a `discovery:` section in the inventory, `discover` (`discover.run`) is added at
`discovery.schedule` (`CentralApp._schedules_for_inventory`). A second `discover.run`, queued or "Run now", gets 409
while one is queued or running; the estate's run lock also refuses it inside the subprocess.

Auto-discovery (D29, [autodiscovery.md](autodiscovery.md)):
- **Estate page:** `GET /api/estate` (`CentralApp.estate_view`) reads the saved estate, the same `estate_path()` the
  jobs write. It returns states as of now, names as traces use them (`effective.device_names`), the drift timeline
  (review items first), candidates, leads (pending ones from `leads.json` too) and host-key fingerprints, never the key.
- **Inventory refresh:** `CentralApp.refresh_inventory` reloads the inventory and the Trace page's map when the
  estate file changes. It checks once at each trace start and every minute in the maintenance thread, and stats one
  file when nothing changed. So a scheduled, partial (exit 4) or command-line run reaches traces without a restart.
  A failed reload keeps the current inventory.

## 8. Data directory layout

`data_dir` (the PVC in the cluster, `/var/lib/norn-central`) must be a real directory owned by the process user, mode
0700; config creates it if it is missing and refuses a symlink or a wider mode (C9). `CentralApp` makes these under it,
each 0700:

| Path | Holds |
|---|---|
| `central.db` | SQLite (0600, created before SQLite opens it): traces, jobs, snapshots, schedule state, sessions |
| `jobs/<id>/` | one job's working directory: its `audit.jsonl` while running, `captures/` for route collection |
| `routes/<job id>/` | a snapshot: `captures/` and `page.html` (0600) |
| `topology/aws-map.json` | the last AWS map (0600) |
| `cache/` | `NORN_CACHE_DIR`, shared by traces and jobs; with discovery: `estate.json`, `leads.json`, `known_hosts` |
| `locks/` | device-slot lock files |
| `audit/audit.log` | the main audit log, when `NORN_AUDIT_LOG` points here (the manifests do) |

Retention (`CentralApp.maintain`, hourly): delete traces and finished jobs older than `retention_days` (shared ones too),
sessions past their lifetime, job directories with no database row, and route snapshots beyond `routes_keep` unless
pinned.

## 9. Sign-in modes and the session layer

| Mode | Who checks | Proof on each request | Listens on |
|---|---|---|---|
| `proxy-oidc` | Entra, through oauth2-proxy | signed ID token (bearer) | 127.0.0.1 |
| `local` | Norn Central | `norn_session` cookie | `listen` (0.0.0.0 in the pod) |
| `dev` | nobody (demo) | `X-Norn-Dev-User` header | 127.0.0.1, `--demo` only |

C3 says bind 127.0.0.1 only, and `cli.py` has no `--host`. The single exception is `listen: 0.0.0.0` in `local` mode
(D28): with no sidecar the pod must accept the ALB, and the NetworkPolicy admits only the VPC. `config._listen` refuses
any other `listen` in any other mode.

Local mode ([sessions.py](../../src/norn_central/sessions.py), spec 16):

- **Users** come from `users.yaml`, a Kubernetes Secret mounted as a directory. `resolve_users_file` follows a symlink only
  to a regular file inside the file's own directory (a mounted Secret is a chain of symlinks) and refuses a file that
  others can read. `UserStore` re-reads it when its target or mtime changes (checked at most every 30 s), so a changed
  Secret needs no restart. A removed user or a changed role or password ends that user's sessions.
- **Passwords** are scrypt hashes only (C13): `norn-central hash-password` prints one, from a prompt or one line of stdin,
  never from an argument or the environment. Parameters are bounded (`n` from 2^15 to 2^16, `r` 8 to 16, `p` 1 to 4) so a
  users file cannot exhaust memory. Comparison is `hmac.compare_digest`; an unknown name is checked against a fixed
  dummy hash so timing does not reveal it. At most four checks run at once, because each uses about 32 MiB.
- **Guessing:** five failures per name or twenty per client address in 15 minutes lock that key for 15 minutes. Locked or
  not, known name or not, the answer is the same (401 `wrong name or password`, or 429 `too many attempts`). The reason
  (`unknown`, `wrong`, `locked`) goes only to the audit trail, and a name that is not a real user is logged as a keyed
  hash, because someone may have typed a password into the name field. The client address is the socket peer, or the
  right-most `X-Forwarded-For` entry when the peer is in `trusted_proxies`.
- **Sessions:** a random token (`secrets.token_urlsafe(32)`); only its sha256 is stored. The cookie is `HttpOnly; Secure;
  SameSite=Lax; Path=/` with no `Max-Age`. `Lax` rather than `Strict` is deliberate: SAML's return is a cross-site POST
  followed by a redirect. Cross-site writes are still stopped by C4 (Origin and `X-Norn-Client`). A session ends at
  `session_hours`, after `idle_minutes` idle, on sign-out, or when its user changes. The role is never stored in the
  session; it is read from the users file on each request.
- **Routes:** `/login`, `/logout`, `POST /api/login`, `POST /api/logout`, and the admin list and revoke
  (`/api/admin/sessions`). `safe_next` accepts only a local path for the redirect after sign-in.

`SessionService` does not care where an identity came from (`source` is `local` or `saml`), which is why the SAML plan
in [central-saml-plan.md](../central-saml-plan.md) reuses it. SAML is a plan, not built.

## 10. Pages

The central pages are plain files in [static/](../../src/norn_central/static/): `jobs.html`, `tools.html`,
`routes.html`, `admin.html` (all load `central.js` and `central.css`), and `login.html` and `logout.html` (load
`login.js`). The Trace page at `/` is Norn's own `app.html` (see web-ui.md), which switches into central mode when
`bootstrap.central` is present. The pages are served from memory with a strict CSP: no inline script, no external URLs,
no browser storage (C10). Every API value goes through `esc()` or `textContent` in `central.js`. In dev mode the chosen
user lives in the URL hash (`#as=name`) so it survives moving between pages. "Run again" carries the kind and
parameters in the hash too.

## 11. How to add things

**A job kind.** Add a `_kind(...)` to `_KINDS` in kinds.py with the lowest role, typed params, timeout and option
entries (`"v"` value, `"f"` flag, `"r"` repeated). Reuse an existing parameter type; a new type needs a checker in
`_check` and a test that it refuses `-x` and spaces. If the result needs processing, add an `on_done` name and handle it
in `CentralApp.on_job_done`. Add the cases to `tests/test_central_kinds.py`. If you are wrapping a new Norn command, the
parity test will fail until you do. The Tools page builds its form from `GET /api/kinds`, so no page change is needed.

**A route.** In `_routes` add `r(method, path, action, name)`. Pick the `action` from `authz.MIN_ROLE`, or add one there
with its lowest role. Add `r_<name>(self, identity, m, query, body)` to the handler: return a dict (200), a
`(dict, status)` tuple, or `Raw` for non-JSON. Put the logic in a `CentralApp` method, raise `ApiError` for expected
failures, and do ownership checks there (`visible_job` and `visible_trace` are the pattern). Add a test in
`tests/test_central_server.py`, and one in `tests/test_central_authz.py` if you added an action.

**A page.** Add `static/<name>.html` (copy `jobs.html`, set `data-page`), add the name to `PAGES` in server.py, add a
`page<Name>` function and an entry in `pages` in `central.js`, and add a `NAV` entry in app.py (or a conditional one,
as Admin is). A new script or stylesheet file must be added to `STATIC`. `package-data` already includes `static/*`.
Keep to the page CSP and add a case to `tests/test_central_pages.py` (no external URLs, no storage, escaped output).

## 12. Tests

All Central tests are `tests/test_central_*.py`: config, authn (a local RSA key and a fake JWKS; wrong issuer, audience,
tenant, expiry, `alg: none`, HS256, unknown `kid`), authz, store, jobs (real subprocesses), scheduler (fake clock),
kinds, server, e2e (two users against the demo lab), local_auth, pages, deploy, terraform, and the two seam files for
the changes in Norn itself. Run them with `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_central_*.py`.
See testing.md.

## 13. Known gaps and spec disagreements

- Spec section 10 still shows the original C2, C3 and C5; section 16.9 and AGENTS.md carry the current wording.
- Spec sections 4 and 13 sketch `Kind` with `argv` and `output` fields and an `on_done` callable. The code has `command`,
  `build`, `output_for()` and `on_done` as a string naming a `CentralApp` hook.
- Spec 16.2 asks for `n >= 2**15`, `r >= 8`, `p >= 1`. The code also caps `n` at 2^16, `r` at 16, `p` at 4, the salt at
  64 bytes and the hash at 64 bytes.
- The route table is matched before identity (404 and 405 come first); spec 7 lists failures as header checks, then 401,
  then 403.
- `sign_out` is `null` in dev mode, `/logout` in local mode and `/oauth2/sign_out` in proxy-oidc mode.
- `jobs_running` above four adds no workers (the runner's internal cap is four).
- `Scheduler.run_now` ignores `enabled`.
- One replica only: SQLite, in-memory run state and in-memory login counters (spec 14).
