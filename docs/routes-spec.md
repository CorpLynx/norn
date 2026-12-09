# `norn routes`: every route table, in one offline page (proposal)

Status: BUILT M1 to M4 (2026-12-09), recorded as D25. M5 (the guard changes in section 7) is not done: each one
needs the owner's approval on its own. This folded route-viewer into Norn as a `routes` command group; the
route-viewer folder was then removed (2026-12-09), so Norn is the only copy. Where the build differs from the plan
below, section 10 says how.

## 1. Why

`norn trace run` answers "why can't A reach B on port X, and where does it stop?": one flow, asked live,
with ACLs, firewall policy, NAT, security groups and NACLs. Norn has no view of the routing tables as a
whole:
- the AWS map lists at most 8 tables per VPC, 14 routes each, in a router node's details, and no TGW route tables;
- `aws describe-route` and `aws search-tgw-routes` look up one destination in one table;
- `cisco show-route` and `panos lookup-route` look up one destination on one device.

route-viewer answers a different question: **what does every table say about this address or range?** It
reads every IOS-XE, PAN-OS and AWS table (VPC and Transit Gateway) once. It then offers:
- a longest-prefix match for an address in all of them at once;
- for a CIDR, the routes that are equal to it, inside it or cover it;
- a route walk from any table, with no source address needed, that splits on equal-cost routes and reports
  loops and blackholes.

That is how you find mistakes that no single trace shows: a propagation that skips the firewalls, a stale
blackhole, a loop for a range nobody traces, the routes a change would affect.

route-viewer already has no device clients. Every live read goes through Norn's inventory, clients, read-only
guards and audit log, and `route-viewer demo` collects Norn's demo lab. It is a second front end on Norn
with its own CLI, packaging and UI. Folding it in gives one install, one inventory, and one copy of the AWS
reading code (section 4).

Two parts of route-viewer duplicate Norn and should not come over as they are:
- **its trace.** A walk over saved tables, which said "delivered" without asking about any filter. Norn's
  trace is the authority; the walk keeps its use but gets its own words (section 5).
- **its host and security group layer**, added on 2026-12-08. Norn's AWS map already shows hosts, NLBs,
  endpoints and security group rule summaries (D22), and the trace evaluates security groups;
  route-viewer only listed their rules.

## 2. What gets built

| Command | Does | Needs |
|---|---|---|
| `norn routes collect [--out-dir DIR] [--only NAME ...] [--platform aws\|panos\|iosxe ...]` | Reads every route table through Norn's clients into one capture file per device or account/region (0600), plus `manifest.routes.json` listing what failed and why. A device that fails does not lose the others | inventory, credentials |
| `norn routes build CAPTURES... [--out-file routes.html] [--title T] [--json FILE] [--open]` | One offline HTML page from capture files | nothing: no credentials, no network |
| `norn routes lookup ADDRESS CAPTURES... [--from TABLE\|HOST]` | Longest-prefix match in every table; for a CIDR, routes equal, inside or covering; with `--from`, a route walk | nothing; `-o table\|json\|text` and `--query` work as everywhere |
| `norn --demo routes build --open` | Collects the demo lab and opens the page | replaces `route-viewer demo` |

route-viewer's `-o FILE` becomes `--out-file` and `--out-dir`. In Norn, `-o` is the global output format and
can appear anywhere on the line (D7); `viz render` uses `--out-file` for the same reason. `--inventory` and
`--demo` are Norn's global options already.

The page keeps everything route-viewer's page does today, except what section 5 removes:
- search;
- the lookup in every table and the CIDR search;
- each table's routes, with a filter and the winning route marked;
- a graph grouped by account, region, VPC and device, with continuation and next-hop edges;
- the route walk;
- deep links (`#q=...&trace=...&from=...`);
- collection times and warnings;
- the list of capture files.

## 3. Where each piece goes

| route-viewer | Norn | Change |
|---|---|---|
| `model.py` | `src/norn/routes/model.py` | Drop `SecurityGroup` and `Host.security_groups` (section 5) |
| `parsers/aws.py`, `panos.py`, `iosxe.py`, `parsers/__init__.py` | `src/norn/routes/parse/` | Parse PAN-OS captures with `defusedxml`, as Norn parses device answers; a capture file can come from anywhere |
| `topology.py`, `lookup.py` | `src/norn/routes/` | Walk outcomes renamed (section 5) |
| `collect.py` | `src/norn/routes/collect.py` | Import Norn directly (drop the `NornMissing` check). AWS reads go through the shared reader (section 4). Files written with `cli.write_private` |
| `render.py` | `src/norn/routes/render.py` | Output through `cli.write_private`. Keep the per-script `sha256` CSP, which is stricter than `viz/html.py`'s `'unsafe-inline'` |
| `cli.py` (argparse) | `@cli.group("routes")` in `src/norn/cli.py` (click) | Flags as in section 2. Table, JSON and text renderers in `output.py` style |
| `web/*.js`, `app.css`, `index.html` | `src/norn/routes/static/` | Restyle and drop storage (section 6) |
| `web/vendor/`: cytoscape (352 KB, MIT), klay (496 KB, EPL-1.0), cytoscape-klay (19 KB, MIT), with their licenses | `src/norn/routes/static/vendor/` | Norn's first third-party JavaScript (question 2) |
| `tests/` (63 tests) | `tests/routes/` | Norn's conftest already sets `NORN_AUDIT_LOG`. The moto-based script test does not move (question 1) |
| `examples/norn-demo-lab/`, `examples/multi-account/` (captures and `make_captures.py`) | `tests/routes/fixtures/`, and pointed to from the README | The multi-account landing zone is the only fixture with NAT gateways, GWLB, peering and prefix lists, which the demo lab leaves out on purpose |
| `scripts/aws-routes.sh`, `examples/aws-only/` | not moved | question 1 |

Add `"norn.routes" = ["static/*", "static/vendor/*"]` to the package data. `datetime.UTC` (3.11+) becomes
`timezone.utc`, so Norn's 3.10 floor stays. No new Python dependency: route-viewer needs only PyYAML.

Size: about 3,200 lines of Python and 2,100 of JS, CSS and HTML move, plus about 800 lines of tests.

## 4. One AWS reader, not two

`web/aws_map._read_region` and route-viewer's `collect_aws` call mostly the same operations, each in its own
way. They include VPCs, subnets, ENIs, security groups, route tables, NAT gateways, endpoints, TGWs and
attachments, plus `DescribeInstances` for names (D22). Move the reading into one module, for example
`src/norn/aws_read.py`. Each caller names the parts it needs:
- the map adds the ELB v2 reads and the PrivateLink service configurations;
- routes adds:
  - VPN connections, customer gateways, VPN gateways;
  - VPC peerings and TGW peering attachments;
  - `SearchTransitGatewayRoutes` for each associated TGW route table (states `active` and `blackhole`);
  - the entries of every prefix list a route uses.

Failures are handled one way, as D22 does: "could not read: <reason>", and never an empty answer (rule 3).
The `.aws.json` capture format stays the boundary: `build` and `lookup` never call AWS.

## 5. Keeping the line between a route walk and a trace

Hard rules 2 and 3 and D24 say Norn never reports a result it did not verify. route-viewer's walk reads
saved tables and nothing else, so in Norn:

- **A route walk is not a trace, and never sounds like one.** Its outcomes get their own words, never PASS,
  BLOCK, REACHABLE, EXITED or BLOCKED:

  | Outcome | Meaning |
  |---|---|
  | `local` | ends at a connected or VPC-local route (route-viewer said "delivered") |
  | `leaves` | goes out a gateway (internet gateway, VPN, Direct Connect, a peering), named |
  | `blackhole` | a blackhole, Null0 or discard route |
  | `no route` | no route matches |
  | `loop` | the walk comes back to a table it already passed |
  | `unresolved` | the next hop is not in the captures |

- **`routes lookup` has no verdict exit codes.** D8's 0/3/4 belong to traces. Here 0 means it answered,
  1 means an error and 2 a usage error.
- **Every walk ends with the command that asks for real**, for example
  `norn trace run -s 10.30.10.15 -d 10.10.20.50`, with the start host's address filled in when the walk began at a
  host. The page is a file; it cannot call `norn serve`, whose API needs the session cookie (rule 7). A command to
  copy keeps it that way.
- **Owners, not rules.** An address that belongs to an ENI shows its owner's name and kind: instance, load
  balancer, endpoint, NAT gateway, RDS, Lambda, resolver. The page does not list security group rules.
  The AWS map shows them, and the trace evaluates them. A list of rules beside a route walk reads like an
  evaluation, which it is not (question 3).
- **Every table shows when it was collected**, and the header shows the oldest. A capture is never read by
  `trace run`: routes snapshots never feed the engine.

## 6. Fitting the design guide

- **Scope.** The guide admits a UI feature only if it helps answer why A cannot reach B. The routes page is
  therefore a separate offline page, like the `viz` path maps, and not a tab in `norn serve` (version 1).
  Add a short "Routes page" section to `docs/design-guide.md` saying so.
- **Colour.** Blue is the interface; green, red, amber, violet and teal are verdicts.
  - route-viewer draws its walk in violet, which is Norn's UNKNOWN: make it blue.
  - Walk outcomes are not verdicts. Show them as neutral labels, with the outcome word in the text.
  - The vendor chips (AWS orange, which is close to amber, and the others) become neutral grey.
- **No storage.** route-viewer's `theme.js` saves the theme in `localStorage`, which the guide forbids. The
  theme follows `prefers-color-scheme`, and the toggle is kept in memory or in the URL hash.
- **Tokens.** The page's CSS starts from the guide's tokens (colour, type, spacing) instead of tfroam's.
- **Escaping and CSP (rule 10).** Keep what route-viewer already does:
  - `default-src 'none'`, scripts allowed by hash;
  - embedded JSON escaped for `<`, `>`, `&` and U+2028;
  - `esc()` on every capture-derived string;
  - no external URLs.

## 7. Guard changes (owner's approval each; none needed for version 1)

| Change | What it gains | Without it |
|---|---|---|
| `ec2:DescribeTransitGatewayRouteTables` | Every TGW route table with its Name tag, including tables no attachment is associated with | Tables are found through attachment associations only; an unassociated table is not shown |
| `ec2:DescribeInternetGateways`, `ec2:DescribeEgressOnlyInternetGateways` | Gateway names | Gateways shown by id, as the AWS map does today (D22) |
| `TunnelInsideCidr` and `TunnelInsideIpv6Cidr` in the `DescribeVpnConnections` keep-list (`discovery/observe/aws.py`) | Exact join of a firewall's tunnel next hop (169.254.x.x) to its VPN | Joins fall back to the outside addresses and the customer gateway, which can be ambiguous |
| Cisco `show ipv6 route` and `show ipv6 route vrf NAME` | IPv6 tables on routers | IPv6 only for AWS, which returns it already |

Each AWS action goes into `_AWS_ALLOWED`, both policy JSON copies (`iam/` and `src/norn/data/`), and
`demo/sim_aws.py`. Check the session policy length again too: 990 of 2048 characters at D22.

## 8. Milestones

| | Work | Done when |
|---|---|---|
| M1 | Move and adapt, with no change in behaviour: package layout, click CLI, Python 3.10, `defusedxml`, `write_private`, fixtures | route-viewer's tests pass in Norn (except the moto test); `norn --demo routes build --open` works; `ruff check src --select F,E9,B --ignore B008` is clean |
| M2 | The line with `trace run` (section 5) and the design guide (section 6); D25 and the `AGENTS.md` code map | Tests check that walk outcomes never use verdict words and that the page has no storage calls |
| M3 | One AWS reader (section 4) | The map and routes use the same reader; the AWS map's tests pass unchanged |
| M4 | Check the walk against the engine: for every demo preset whose forward trace ends REACHABLE, a walk from the source's route table passes the same AWS route tables as the trace's route table and TGW hops | It catches drift between the two implementations of AWS routing (`drivers/aws.py`'s walker and `routes/lookup.py`) |
| M5 | Optional: the guard changes in section 7, one at a time | Each approved and recorded |

Later, not in this proposal:
- a "routes to this address" view inside `norn serve`;
- a diff between two snapshots (what changed in the routing since yesterday): built as `norn routes diff`
  (section 10);
- a redacted page for sharing (question 5).

## 9. Open questions

1. **The shell script.** `scripts/aws-routes.sh` collects with the AWS CLI alone (CloudShell works), so it runs
   outside Norn's guards: no allowlist, no audit log, and the CLI's own credentials. Options:
   - ship it in Norn, documented as outside the guards;
   - keep it in route-viewer's folder;
   - drop it.

   `routes build` reads its files whichever way. Recommendation: keep it out of Norn, and document the capture
   format so it stays possible. Its moto test and the `aws-only` example stay with it.
2. **Third-party JavaScript.** About 870 KB of vendored cytoscape and klay would be Norn's first. The
   alternative is drawing with Norn's own canvas code from `app.html`, which means rewriting `graph.js`
   (about 580 lines) and its layout. Recommendation: vendor them for version 1. Revisit together with the
   viewer-sharing proposal in `docs/gaps-and-roadmap.md`, which already worries about two viewers; this
   would be a third.
3. **Security groups in the routes page.** Names only (recommended), full rules as route-viewer shows them
   now, or nothing?
4. **Python floor.** Recommendation: keep 3.10 and replace `datetime.UTC`.
5. **Sharing (rule 9).** The page holds every route and internal address, so it is written 0600 and the README
   says not to share it casually. A version safe to share would need the AI-safe export's address replacement
   (`docs/ai-safe-export-spec.md`) to map prefixes consistently, so lookups still work on the redacted page.
   That comes later.
6. **The route-viewer folder.** It is not a git repository and has no license, so nothing outside needs a
   notice. After M1, cut it down to a README that points to `norn routes` (plus the script, if question 1 keeps
   it there), or delete it.

## 10. As built (2026-12-09)

Built on branch `norn-routes`. The open questions were settled with the recommendations above: the shell script
stayed out (1), the libraries are vendored (2), security groups are names only (3), Python stays 3.10 (4), the page
is 0600 with a warning in the README (5), and the route-viewer folder was removed (6), taking
`scripts/aws-routes.sh`, its moto demo and its test with it. Files that script wrote still load. Third-party notices
for the vendored libraries are in `THIRD_PARTY.md`.

Differences from the plan:
- The parsers live in `src/norn/routes/parsers/` (not `parse/`), and the tests are flat like Norn's others:
  `tests/test_routes_*.py`, `tests/test_aws_read.py`, fixtures in `tests/fixtures/routes/` (`basic/`,
  `multi-account/`). The demo-lab captures are not kept as files: the tests collect them once per run.
- The walk outcome is `no-route` (one token, for `-o json`), and a walk that hits the 32-table limit ends `limit`.
- `routes collect` no longer reads `DescribeSecurityGroups`: ENIs carry the group names, so the call bought nothing
  the page shows. Captures from `scripts/aws-routes.sh` that include security groups still load; only names are used.
- Capture files carry their own collection time (`!! collected:` in IOS-XE text, a `collected` attribute on the
  PAN-OS bundle, `collected` in AWS JSON); the manifest's time is the fallback. A file that says nothing gets no time,
  and the page says "collection time not recorded" rather than inventing one.
- `routes lookup` takes a CIDR as well as an address. The prefix search was only in the page before; it now has a
  Python twin (`lookup.prefix_search`).
- `aws_read.read(env, acct, region, parts)` holds the shared calls ("core" plus `security_groups`, `instances`,
  `peering`, `vpn`); the map asks for `security_groups` and `instances`, routes for `peering`, `vpn` and
  `instances`. A failed call is recorded as `(service:Operation, reason)` in both.
- M4 compares routers, firewalls and AWS route tables in order, for the REACHABLE and EXITED presets (11 of them).
  All agree.
- `norn routes diff BEFORE AFTER` (2026-12-09, after the route-viewer folder was removed), from the "later" list
  in section 8. It is offline like `build` and `lookup`, and compares only what both sides collected. Places are
  matched by AWS account and region (capture sources now record both) or by device. A table that the other
  side's collector warned it could not read is `not-collected`. Associations (subnets, edge gateways, TGW
  attachments) are matched by table id. A route is compared on protocol, next hops, state, active, distance,
  metric and prefix list, but not age.
