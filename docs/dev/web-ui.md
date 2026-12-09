# The web UI (`norn serve`) and path maps

For someone changing `src/norn/web/` or `src/norn/viz/`. Read AGENTS.md rules 7, 9 and 10 first; they are the
contract this page explains. Other guides: core.md (engine, `Tracer`), safety.md (read-only guards, audit),
drivers.md, demo-lab.md (the simulated network the UI runs against with `--demo`), routes.md, discovery.md,
central.md (Norn Central reuses `App` and the page), deployment.md, testing.md. Look and feel: `docs/design-guide.md`.
Why it is built this way: D12 (local stdlib server), D14 (one-time login), D11 (path maps).

Files:

| File | What it is |
|---|---|
| [server.py](../../src/norn/web/server.py) | `App` (state and the work behind each route) and the HTTP handler |
| [topology.py](../../src/norn/web/topology.py) | hop -> topology node (`Locator`, `overlay`), `auto_topology`, interface addresses |
| [aws_map.py](../../src/norn/web/aws_map.py) | the live AWS map (accounts > VPCs > subnets > hosts) |
| [static/app.html](../../src/norn/web/static/app.html) | the whole single-page UI: CSS, HTML and one script |
| [viz/model.py](../../src/norn/viz/model.py), [svg.py](../../src/norn/viz/svg.py), [html.py](../../src/norn/viz/html.py) | path maps from a trace |

## The security model in one page

`norn serve` can drive read-only queries against real devices, so it is a single-user program on loopback:

- It binds `127.0.0.1` only. There is no `--host` option and there must not be one.
- A run has one long-lived session secret (`App.token`, 24 random bytes). It is never put in argv, an environment
  variable, a URL or a log.
- Login is a separate **one-time code** (`App.login_code`, valid `LOGIN_TTL` = 60 s, single use, memory only). The start-up
  URL is `http://127.0.0.1:PORT/?c=<code>`. `GET /?c=<code>` spends the code (`App.redeem_code`, constant-time compare)
  and answers 303 to `/` with `Set-Cookie: norn_session=<token>; HttpOnly; SameSite=Strict; Path=/` (a session cookie: no
  Domain, no Max-Age; no `Secure` because loopback is plain http). A used or expired code gets a 401 text page. No route
  mints new codes: restart the command. The code is visible in `ps` while the browser opens, which is accepted only
  because it works once and dies in 60 s.
- `launch_browser` opens the URL with a scrubbed environment (`scrubbed_env` drops `NORN_*`, `AWS_*` and names that look
  like secrets) so the browser process does not inherit credentials.

### Checks on every request

All in `_guard` inside `make_handler`:

1. `Host` must be `127.0.0.1:<port>` or `localhost:<port>` (else 421). This blocks DNS rebinding.
2. If `Origin` is sent it must be `http://` plus one of those hosts (else 403). Checked on GET and POST.
3. For `/api/...` routes: either the `X-Norn-Token` header equals the secret (scripts, tests), or the `norn_session`
   cookie equals it **and** `X-Norn-Client: 1` is present (else 401 / 403). The custom header is the CSRF defence: a
   cross-site page can make the browser send the cookie but cannot add that header without a CORS preflight, and the server
   never answers a preflight and sends no CORS headers.
4. POST bodies (`_body`): `Content-Type: application/json` (else 415), `Content-Length` at most `MAX_BODY` = 64 KiB
   (else 413), the whole body within `BODY_DEADLINE` = 10 s (else 408; `_read_body` enforces the total, the socket
   timeout is only per read), valid JSON that is an object (else 400).
5. Every response carries `Cache-Control: no-store`, `nosniff`, `Referrer-Policy: no-referrer` and, unless it set its own,
   `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.

Handler errors: `BadRequest` carries a status and a plain message; `NornError` becomes 400; anything else becomes a 500
with only the exception class name (no traceback to the page). Never put device output or secrets in a `BadRequest`.

`log_message` drops query strings (the login code lives there) and control characters.

## HTTP API

All JSON. Authenticated as above except `GET /`.

| Route | What it does |
|---|---|
| `GET /` | the page, or (with `?c=`) the one-time login |
| `GET /api/bootstrap` | `App.bootstrap()`: version, mode (`demo` / `live`), title, topology, presets, devices (platform, site, quick console commands), the icon SVGs, trace history list |
| `GET /api/traces` | history list (newest first: id, created, outcome, title, preset) |
| `GET /api/traces/<id>` | one full history entry, or 404 |
| `POST /api/trace` | run a trace; the response is the new history entry |
| `POST /api/trace/progress` `{id, since}` | hops a running trace has decided so far; 404 if unknown or finished |
| `POST /api/trace/cancel` `{id}` | set the cooperative cancel flag; audited |
| `POST /api/console` `{device, command}` | one allowlisted read-only command on a device |

Do not add unauthenticated routes or CORS. Norn Central adds its own routes in its own server
(`src/norn_central/server.py`); see central.md.

## How a trace runs

`App.run_trace(body)` in [server.py](../../src/norn/web/server.py):

1. `_flow` validates the body (IP addresses, protocol, port 1-65535, required for tcp/udp; `application`/`user` match
   `TOKEN_RE`; `start_at` must be an inventory device). `return` must be a real boolean: the string `"false"` is an
   error, because it would otherwise switch on the return trace, which doubles the device queries.
2. The run id is the client's (`id`, 8-64 chars of `A-Za-z0-9_-`, `RUN_ID_RE`) or random. A running id twice is 409.
   The id and a fresh `CancelToken` go in `App.runs`; an empty event list goes in `App.progress` (both under `runs_lock`).
3. `trace_slots` (a semaphore of 2) allows two traces at once. A third waits 1 s, then gets 429.
4. A `Tracer(inv, cancel=token, on_event=record, progress=...)` runs on the request thread. `record` appends to
   `progress[run_id]` (capped at `PROGRESS_MAX` = 400 events). `trace_with_return` runs when `return` is true.
5. `finally`: the run leaves `runs` and `progress`, so `/progress` and `/cancel` for it become 404.
6. The history entry is built: `trace` (`result.to_dict()`, evidence included), `overlay` (and `return_overlay`) from
   `topology.overlay`, `map_svg` (forward path only, from `viz`), title, timing, `preset`, `run_id`, `cancelled`,
   `exit_code` when there is a return trace. It is stored in `App.history` under `history_lock` (an `OrderedDict`; the
   oldest of more than 50 is dropped), then passed to `App.on_trace` if set.

The browser holds `POST /api/trace` open and meanwhile polls `/api/trace/progress` every 250 ms with the `since` index it
already has. Progress sends nothing to any device, so it is not audited.

**Cancel** (`App.cancel_trace`): rate limited (30 per 10 s), sets the `CancelToken`, remembers the id in `cancelled_runs`
(last 50) so a repeat is idempotent, and writes one audit record (`trace`, `cancel run <id>`, `cancelled`). It kills no
thread. The engine checks the flag in `deadline.check()` next to the deadline, so a request already on the wire finishes
first. The trace then ends INCOMPLETE "cancelled by user" with the hops so far, and `/api/trace` returns that as a normal
entry.

**History** lives in memory only and is lost when the server stops. A deep link `#trace=<id>` to a lost entry shows
"no longer available".

**`on_trace` hook**: `App(..., on_trace=fn)` calls `fn(entry)` for every finished trace, in the request thread, after the
entry is in history. Norn Central uses it to store the trace for its owner (`norn_central/app.py`, `_on_trace`). The hook
runs after the response is built, so an exception in it becomes a 500 for that request: keep it short and safe.

## The console

`App.console` is the "Device" tab's command line. It accepts an exact list only (AGENTS.md rule 1).

- Cisco: anything that passes `readonly.check_cisco_command`, printable ASCII on one line, through `CiscoClient.show`.
- PAN-OS: `panos_cli_to_xml` maps the four fixed `show ...` commands in `PANOS_CLI`, and the three
  `test security-policy-match | nat-policy-match | routing fib-lookup key value ...` forms, to op XML built by `build_op`.
  Raw XML is not accepted. The request goes through `PanosClient.request`, whose guard refuses the rest. The answer is
  pretty-printed with defusedxml.
- Limits: one command at a time per device (a busy device answers 429 at once, other devices are not blocked); at least
  `CONSOLE_GAP` = 1 s between commands on a device; a session closes after `CONSOLE_IDLE` = 60 s; output is cut by
  `models.truncate` (256 KiB). `console_lock` guards only the session table and rate-limit bookkeeping; device I/O runs
  under the device's own lock.
- A refusal is an answer, not an HTTP error: `status` is `refused` (and `audit.refused` writes it) or `error`.
- Every command is audited with mode `console`. In demo mode the commands go to the simulators through the same seams.

## The CSP and why the page has exactly one script

`PAGE_CSP` in [server.py](../../src/norn/web/server.py) is sent with the page:

```
default-src 'none'; script-src 'sha256-<hash of the page's script>'; style-src 'unsafe-inline';
connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

`_script_source` finds the single `<script>...</script>` in `app.html` when the module is imported, hashes its exact
bytes with SHA-256 and puts the hash in the policy. It raises `RuntimeError` at import if there is not exactly one script.
The reason: the page renders device-controlled text, and Norn Central shows it to several people. A missed `esc()` would
otherwise be script execution in someone else's session. With the hash, only this script can run, whatever ends up in the
DOM.

What breaks if someone:

- **adds a second inline `<script>`**: the module fails at import (`app.html must have exactly one inline script`).
  Put new JavaScript inside the existing script, in a new lettered section.
- **adds an inline event handler** (`onclick="..."`, `onchange=...`, `javascript:` URLs): the policy has no
  `'unsafe-inline'` for scripts, so the browser silently ignores it. The button does nothing and nothing is logged on
  the server. Attach handlers in the script (`el.onclick = ...`, `addEventListener`).
- **adds an external script, font, image or API call**: blocked by `default-src 'none'`. `img-src data:` and
  `connect-src 'self'` are all it gets. The page must work offline (rule 10).
- **writes `</script>` anywhere in the script, even in a comment or a string**: the HTML parser ends the script there. The
  regex in `_script_source` would also cut the script short and hash the wrong text.
- **edits the script**: nothing to do. The hash is computed from the file at import. Norn Central serves the same bytes
  (`norn_central/server.py` imports `PAGE_CSP`), so both always agree. Tests: `tests/test_session_login.py`,
  `tests/test_ui_regressions.py`.

`style-src 'unsafe-inline'` exists for the page's own `<style>` and `style="..."` attributes; that is not a script risk.

JSON and error responses get `default-src 'none'; frame-ancestors 'none'`. The offline path-map page has its own
policy in a `<meta>` tag (see Path maps).

## The page ([app.html](../../src/norn/web/static/app.html))

One file, about 1600 lines, no build step and no external assets. Style rules are in `docs/design-guide.md`.

**CSS** (numbered, `/* ===== 1. tokens ===== */` to `9.`): design tokens (light, dark through `prefers-color-scheme`), layout
grid, top bar and form, verdict band, left rail, canvas, playback panel, inspector and console, resize handles, reduced
motion.

**HTML**: about a hundred lines of static structure with ids the script binds to (`#form`, `#canvas`, `#events`,
`#insp`, `#pmview` (the path-map view), `#cen` for Central).

**JavaScript** (lettered sections, headers `/* ===== A. name ===== */`):

| Section | Content |
|---|---|
| A | helpers (`$`, `$$`, `esc`, `badge`), constants, the state object `S` |
| B | session and API: `api()` wraps `fetch` (same-origin, `credentials`, `X-Norn-Client`), `ApiError`, `explain()` turns a status into advice |
| C | topology rendering: groups, nodes, links as SVG; curves that avoid crossing a device (`bendOf`) |
| D | pan and zoom |
| E | verdict banner (`effectiveVerdict` mirrors `output.exit_code`) |
| F | trace form, validation, running state, `runFlow`, `pollProgress`, live events, `cancelRun` |
| G | `loadEntry`: turns a history entry into playback steps and renders it |
| H | the overlay and packet animation, playback (`goto`, `play`, `reveal`) |
| I-J | event list, inspector (Hop, Device and JSON tabs) |
| K | device pane and the console |
| L | left rail: scenarios and history |
| M | view switching, keyboard, `requestAnimationFrame` loop |
| N | panel resizing (memory only) |
| O | find a device by name, id, interface or address |
| N (again) | Norn Central (the second section also carries the letter N; the codebase has two) |

**State object `S`.** One plain object. `S.boot` is the bootstrap answer, `S.topo` the topology, `S.nodes` / `S.links`
index it, `S.entry` is the trace on screen (a history entry from the server), `S.steps` its playback steps, `S.k` the
current step, `S.hn` hop index -> node id, `S.live` the progress of a running trace, `S.runId` the id cancel sends.
Nothing is written to `localStorage`, `sessionStorage` or cookies by the page; sizes and remembered form values live in
memory and reset on reload. Keep it that way (rule 10, and central.md C10).

**Steps.** `loadEntry` builds one step per hop (forward, then return hops), each with `pidx`, the position in its
direction's overlay path. A final step without a hop moves the packet onto the destination node. The slider, the event
list, the inspector and the animation all read `S.steps[S.k]`.

**Escaping.** Everything that came from a device, an inventory, AWS or a trace goes through `esc()` before it goes into
`innerHTML` or a template string, including numbers and enum values (`badge` escapes its status). Prefer `textContent`
where there is no markup. Anything else (a hand-built href, for example Norn Central's links) must pass an allowlist like
`safeHref` (same-origin paths only). Server-side SVG (`map_svg`, icons) is escaped where it is made (`viz/svg.py`, `_t`),
not trusted because it is "ours".

**Deep links.** `#preset=<id>[&step=<n>][&node=<id>]` re-runs a demo scenario; `#trace=<id>` reopens a history entry.
`loadEntry` writes `#trace=` after each trace. Old `#token=` links are dropped (the session is the cookie).

**Central mode.** The page is also Norn Central's trace page. Everything extra is behind `S.boot.central` (section N,
`CEN()`, `can(perm)`): a navigation bar, a user label, a share checkbox, a map download that uses `fetch` so identity
headers travel with it, and `#as=<name>` for the demo user picker. Without `central` in the bootstrap none of it runs or
shows. Do not make the base page depend on it.

## The topology

A topology is plain JSON: `title`, `size`, `groups` (boxes, nestable through `parent`), `nodes` (`id`, `label`, `kind`,
position, `group`, and match keys) and `links` (`a`, `b`, optional `label`, `kind`, `a_if`, `b_if`). Where it comes from:

- **Demo**: `lab.TOPOLOGY`, hand-placed (demo-lab.md).
- **Inventory only**: `topology.auto_topology(inv)` builds a grid: Prisma Access, one box per site, one box per AWS
  account, then wraps the boxes into rows, adds an Internet node and the inventory's declared links.
- **Live AWS**: `aws_map.build_aws_map(inv)`, merged beside the on-prem boxes by `merge_with_inventory`. The CLI builds it
  **once, at startup** (`_live_aws_topology`, `--aws-map` default on); a failure prints a warning and the inventory view is
  used. It does not refresh while the server runs.

`annotate_addresses` adds interface addresses (from the discovery cache and static `addresses`) for the close zoom level.
An address that several devices claim is not attributed to any.

**Match keys** place hops (`Locator`): `devices` (inventory names, `prisma-access`), `ids` (ENIs, gateways, TGW pieces),
`vpcs`, `accounts`, `cidrs` (longest prefix wins; `0.0.0.0/0` is the Internet), `ips` (exact host addresses from the AWS
map; an address two nodes claim is attributed to neither). `Locator.hop` uses structured hop fields only (domain,
component, node, ingress, egress, location), never summary text; it picks the most specific thing the hop is about, with a
few component-specific orders (a target-group hop belongs to its load balancer, a TGW hop to its attachment or table).

**`overlay(topology, trace)`** returns `hop_nodes`, `step_index`, `path`, `status` (worst per node) and `dest`. The browser
only draws it. A return trace gets a second overlay (`return_overlay`).

### The AWS map ([aws_map.py](../../src/norn/web/aws_map.py))

Pipeline: `build_aws_map` reads every (account, region) pair from `AwsEnv.targets()` in parallel (up to 8 workers, each in a
copied context so audit labels carry over), then `build_map` turns the `Region` objects into the topology.

- Reads go through `AwsEnv.call` (allowlist, audit, deadline) and `norn.aws_read`, the reader `norn routes` shares (D25).
  `DescribeInstances` is used only for Name tags and state (D22). Nothing here calls boto3 directly. No Reachability
  Analyzer (D2/D3).
- `_Build` makes the nodes and links in steps (`read_vpcs`, `read_routes`, `read_hosts`, `read_gateways`, `read_nlbs`,
  `read_tgws`, `place_devices`). Inventory devices that are VM-Series instances are placed onto their ENIs.
- `build_map` caps crowded subnets: devices and infrastructure always draw; hosts are listed by name and cut so the whole
  map has about `NODE_CAP` = 400 nodes, the rest becoming one "+N more" node that still matches searches. Then it lays out
  accounts, VPCs and subnets bottom up, with the Transit Gateway's account in the middle and the Internet node in a row
  above.
- A failed read is never silently left out: the account node says "could not read: ...", the topology carries `notes`, and
  the UI toasts the count (D22).
- Everything read from AWS is text someone else typed. `_s` (`aws_read.clean`) strips control characters and caps length,
  and the UI escapes again.
- Extra node fields: `ips`, `addrs`, `find`, `detail` (inspector sections), `minor` (host names fade when zoomed out).

Tests: `tests/test_aws_map.py` builds maps from the demo's simulated AWS.

## Path maps (`src/norn/viz/`)

A path map is drawn from a trace's JSON, so a saved trace renders the same as a live one (D11).

1. [model.py](../../src/norn/viz/model.py) `build_map(trace)` -> `PathMap`. Forwarding components become nodes on one
   horizontal line (`NODE_KINDS` maps `(domain, component)` to an icon kind). Security-group and NACL hops become badges on
   the edge they guard (`CHECK_COMPONENTS`); `engine link` hops label the next edge. Containers (site, Prisma, AWS account
   and region, VPC) are boxes behind the nodes (`_boxes`). The map always ends at a destination: the delivering node, or
   a synthetic end that says not reached / outside known networks / unknown. Forward path only; a return trace is ignored.
2. [svg.py](../../src/norn/viz/svg.py) `render_svg(pm, header=True)` -> one standalone SVG (no scripts, fonts or images).
   Everything from the trace passes `html.escape` (`_t`). Elements for hops carry `data-hop`.
3. [html.py](../../src/norn/viz/html.py) `render_html(traces)` -> one offline page: the SVG, a hop list, a detail and
   evidence pane, pan/zoom, packet-flow animation. `_payload` gives the script the SVGs, the trace and the node order.
   The trace JSON is embedded in a `<script>` through `_json_for_script`, which turns `<`, `>`, `&`, U+2028 and U+2029 into
   `\uXXXX` escapes, so device output cannot end the script element or start a comment. The page's JS has its own `esc()`.
   The page has a CSP `<meta>` with `default-src 'none'` and inline script allowed (it must be one self-contained file);
   it has no external URLs.
   The placeholders (`__TITLE__`, `__DATA__` ...) are substituted with the data last, so trace text that looks like a
   placeholder is left alone.

**Evidence stripping.** Hop evidence is raw device output. `render_html` and `render_svg` do not remove it; the caller does:
`cli.write_map` calls `strip_evidence` unless `--with-evidence` is given, writes the file 0600 with `write_private`, and
the page shows a red "do not share" banner when any hop still has evidence. The web UI is different: it shows evidence to
the logged-in browser, and its path-map tab uses `map_svg`, which has no evidence in it. Norn Central only serves a map
with evidence to holders of `map.evidence`.

Tests: `tests/test_viz_style.py`, `tests/test_artifacts.py`.

## Changing things

- **New API route**: add it in `do_GET` / `do_POST`, put the logic in an `App` method, validate every field (a 400 with a
  clear message), audit it if it sends anything to a device, add a test next to `tests/test_session_login.py`. Check Norn
  Central's server does not need the same route.
- **New hop component**: add it to `NODE_KINDS` in `viz/model.py` (and an icon in `viz/svg.py` `_icon` plus `ICON_KINDS`
  in `server.py` if it is new), and to `Locator.hop` if it needs a special key order.
- **New UI feature**: add a section to the script (next letter), escape everything, no new storage, no new external URL,
  no second script, no inline handlers. Run `tests/test_ui_polish.py` and `tests/test_ui_regressions.py`.
- **Check the script still parses** after editing `app.html`:
  `node -e "new Function(require('fs').readFileSync('src/norn/web/static/app.html','utf8').match(/<script>([\s\S]*?)<\/script>/)[1])"`.
