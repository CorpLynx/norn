# `norn routes`: developer guide

`norn routes` answers "what does every routing table say about this address or range?" It reads every IOS-XE,
PAN-OS and AWS (VPC and Transit Gateway) route table once, saves what it read to files, and does everything else
offline from those files. Code: [`src/norn/routes/`](../../src/norn/routes/). Decision: D25 in
[decisions.md](../decisions.md). Spec: [routes-spec.md](../routes-spec.md), whose section 10 lists where the build
differs from the plan. For the read-only guards every request passes see safety.md; for the Cisco, PAN-OS and AWS
clients see drivers.md; for how the page fits the other UI see web-ui.md; for the test layout see testing.md.

## The one rule: a route walk is not a trace

`norn trace run` asks live devices about one flow and gives verdicts. `norn routes` reads saved tables and knows
nothing about ACLs, firewall policy, NAT, security groups or NACLs. So:

- a walk's outcomes are not verdicts (`local`, `leaves`, `blackhole`, `no-route`, `loop`, `unresolved`, `limit`;
  `OUTCOMES` in [lookup.py](../../src/norn/routes/lookup.py)), never PASS, BLOCK, REACHABLE or EXITED;
- `routes lookup` has no verdict exit codes (0 answered, 1 error, 2 usage);
- every walk ends with the `norn trace run ...` command that asks the devices
  ([report.py](../../src/norn/routes/report.py) `ask_command`);
- security groups are names only, never rules;
- captures never feed the engine (`tests/test_routes_boundary.py` checks this, and that the page uses no storage,
  no network and no status colours).

Keep these properties when you change anything here.

## The pipeline

```
collect (live, read-only)        build (offline)                           use (offline)
 clients -> capture files   ->   parsers -> Snapshot -> topology.resolve -> lookup / walk / diff / report / page
 + manifest.routes.json
```

| Command | Code | Needs |
|---|---|---|
| `norn routes collect` | [collect.py](../../src/norn/routes/collect.py) | inventory and credentials |
| `norn routes build` | [build.py](../../src/norn/routes/build.py), [render.py](../../src/norn/routes/render.py) | captures only |
| `norn routes lookup ADDR-OR-CIDR CAPTURES [--from TABLE-OR-HOST]` | [report.py](../../src/norn/routes/report.py), [lookup.py](../../src/norn/routes/lookup.py) | captures only |
| `norn routes diff BEFORE AFTER` | [diff.py](../../src/norn/routes/diff.py) | two sets of captures |
| `norn --demo routes build --open` | collects the demo lab (demo-lab.md), then builds | nothing real |

The CLI wiring is the `routes` group in [`cli.py`](../../src/norn/cli.py).

## Collect

`collect()` wraps `_collect()` in `audit.mode("routes")`, so every request lands in the audit log as mode `routes`.
It goes through the same clients as a trace (`CiscoClient`, `make_client`/`PanoramaClient`, `AwsEnv`), so the read-only
allowlists, the deadline, the AWS keep-lists and credentials-from-environment all apply unchanged. It adds no request
the guards did not already allow (D25).

What is read, per target:

| Platform | Requests | Capture file |
|---|---|---|
| IOS-XE | `show version`, `show vrf`, `show ip route`, `show ip route vrf NAME` for every VRF with IPv4 | `<name>.iosxe.txt`: output after `!! device:`, `!! collected:` and `!! command:` marker lines |
| PAN-OS | `show system info`, `show interface all`, then the routing engine's table: legacy `show routing route` or Advanced Routing `show advanced-routing route` (the configured one first, the other if it fails) | `<name>.panos.xml`: a `<routeviewer-panos>` bundle of each answer's `<response>` |
| AWS, per account and region | the shared reads of [`aws_read.py`](../../src/norn/aws_read.py) (VPCs, subnets, route tables, TGWs and attachments, NAT gateways, endpoints, ENIs; plus `peering`, `vpn` and `instances` parts), `SearchTransitGatewayRoutes` for each TGW route table an attachment is associated with, and the entries of each prefix list a route uses | `<account>-<region>.aws.json`: the EC2 API's own answers under `data` |

Things worth knowing:

- Norn's Cisco allowlist has no full `show ip interface`, so router interface addresses are derived from the connected
  and local routes (`parsers.derive_interfaces`).
- The AWS allowlist has no `DescribeTransitGatewayRouteTables`, so a TGW route table that no attachment is associated
  with is not seen. It forwards nothing, so this is accepted (routes-spec section 7 lists it as an approvable change).
- `DescribeVpnConnections` passes the keep-list in [`discovery/observe/aws.py`](../../src/norn/discovery/observe/aws.py),
  which drops the tunnel inside CIDRs. See "How the sources are joined" for what that costs.
- Each target is written the moment it is read. A target that fails becomes a `Result` with `error` set and the run
  carries on; a target that partly works is written with `notes` (a command or call that failed). Only one request is
  required per platform: `show ip route`, one routing engine's table, `DescribeRouteTables`.
- `manifest.routes.json` is always written. It records the run time (the fallback collection time of every file in it)
  and each failure; `routes build` turns failures into page warnings.
- Files are written with `write_private` ([`routes/__init__.py`](../../src/norn/routes/__init__.py)): 0600, atomic.
- The capture format keeps the marker `routeviewer` (`FORMAT`) from the tool this was folded in from, so older files
  still load. Each file carries its own collection time (`!! collected:`, a `collected` attribute, `collected` in
  the JSON). A file with none gets none; the page says "collection time not recorded" instead of inventing one.

## Parsers: capture text into the common model

[`model.py`](../../src/norn/routes/model.py) is the one vocabulary:

| Object | Is | Examples |
|---|---|---|
| `Group` | outer box on the graph | an AWS account and region |
| `Device` | owns tables | VPC, transit gateway, router, firewall |
| `Table` | one routing domain with `Route`s | VPC route table, TGW route table, VRF, virtual router, logical router |
| `Route` | a prefix, protocol and `NextHop`s (several next hops means equal-cost paths) | |
| `Gateway` | something routes point at that is not a table; may continue into other tables (`next`) | internet gateway, VPN, peering, NAT gateway, `neighbor` (a next hop nobody collected) |
| `Interface` | a device address in a table | used to join next hops to owners |
| `Anchor` | "a next hop of this IP lands on that node" | the VPC router at every subnet's .1 |
| `Host` | owns addresses but is not routing | instance, load balancer, endpoint, NAT gateway; security group names only |
| `Edge` | a drawn line: `route`, `pass` or `link` | built by `topology.resolve` |

`Snapshot` holds them all, `merge()`s parsers' results (the first object with an id wins), and round-trips through
`to_dict()`/`from_dict()`. `to_dict()` drops empty values and defaults; the page embeds that JSON.

[`parsers/__init__.py`](../../src/norn/routes/parsers/__init__.py) `load()` reads every file: `detect()` picks the
platform from the file name (`x.aws.json`) and then from content. A file that cannot be read or parsed becomes a
warning, never an error. AWS files are parsed into `RegionData` and built together at the end, because a VPC route in
one account points at a transit gateway whose route tables only another account's file describes. After that
`derive_interfaces` and `_stamp` (collection times; the snapshot's time is the oldest) run.

Per platform:

- **IOS-XE** ([iosxe.py](../../src/norn/routes/parsers/iosxe.py)). Text. `_split` cuts it into command sections by the
  `!! command:` marker or by a prompt followed by `show`. One table per VRF. IOS quirks handled in `_parse_v4`: a
  classful parent line ("is variably subnetted") with children that may or may not carry a mask; a route whose details
  wrap to the next line; ECMP as extra `[ad/metric] via` lines; leaked routes (`(VRF-B)` or `%VRF-B`) becoming
  `NextHop.vrf`; `Null0` as discard. IPv6 parsing exists for hand-made captures; the collector does not ask for it.
- **PAN-OS** ([panos.py](../../src/norn/routes/parsers/panos.py)). XML through defusedxml. Legacy routing gives one
  table per virtual router (flags give the protocol; `A` is active; `E` marks ECMP paths; the "next hop" of a connected
  route is the firewall's own address). Advanced Routing answers with FRR-style JSON inside the XML, one table per
  logical router; `selected`/`installed` mark the route in use. The error answer of the idle engine is ignored.
- **AWS** ([aws.py](../../src/norn/routes/parsers/aws.py)). JSON; also accepts a bare `aws ec2 describe-route-tables`
  answer. `_vpc_routes` and `_tgw_routes` turn each route into one `Route` per prefix (a managed prefix list expands to
  its entries; one whose entries were not collected is shown but never matches), choose what `hop.to` points at by the
  target kind, and make `Gateway` objects for the rest. A blackhole route keeps its dead target but is a discard.
  `_hosts` decides who owns each ENI from the text AWS writes in its description.

### Adding a platform parser

1. Add `parsers/<platform>.py` with `looks_like(text)` and `parse(text, source, name_hint) -> Snapshot`. Make one
   `Device`, its `Table`s and `Route`s, and the device's `Interface`s. Add a `snap.sources` entry
   (`{"file", "platform", "device"}`). Report what you could not read as `snap.warnings`; never return "no routes" for
   output you did not understand (hard rule 3). Use ids like `dev:<name>:<kind>:<table>` so they stay stable.
2. Register it in `detect()` and `load()` in `parsers/__init__.py`, and add its collection time to `times`.
3. Add its collector to `collect.py`. It must use an existing guarded client; a new request type needs the guard,
   audit and approval steps in safety.md first. Write the capture with `write_private` and include a collection time.
4. If it has its own platform colour, add it to the palettes in `static/theme.js` and the legend in `app.js`.
5. Tests: a fixture under `tests/fixtures/routes/`, a `tests/test_routes_<platform>.py`, and include it in the cases of
   `tests/test_routes_js_parity.py` if it adds a new way for a walk to end.

## How the sources are joined

[`topology.py`](../../src/norn/routes/topology.py) `resolve()` runs once on the merged snapshot and fills in
`NextHop.to` for every non-connected route, in this order:

1. another VRF or virtual router on the same device (a leaked route);
2. the table that owns that IP on an interface (any device, any capture);
3. an `Anchor` a parser registered (an AWS VPC router, the AWS end of a VPN tunnel);
4. a `neighbor` gateway, which is how a walk reports that the next hop was not collected.

Gateways with `match_ips` (VPNs, appliance ENIs) gain the tables of devices whose interfaces hold those addresses, which
is how a walk crosses from a transit gateway into the firewall at the far end. Because the keep-list drops tunnel inside
CIDRs, a device joined to exactly one AWS VPN by its public address also sends its link-local (169.254.x.x) tunnel
next hops into that VPN; with two VPNs the next hop stays unresolved rather than guessed. An address on several
interfaces is resolved deterministically and noted as a warning. Finally `_edges` builds `route`, `pass` and `link`
edges for the graph.

`build_snapshot()` is `parsers.load()` followed by `resolve()`. `find_start()`/`find_table()` resolve a `--from` text
to a table (or a host's subnet table) and raise `ValueError` for no match or several.

## Lookup and the route walk

Everything is in [lookup.py](../../src/norn/routes/lookup.py).

**`best_routes(table, ip)`** is the longest-prefix match in one table. Inactive routes are listed on the page but never
match; IPv4 and IPv6 never mix. The longest matching prefix wins. All routes of that length are kept, then ranked:
local or connected first, then static, then propagated (AWS's order), then lower distance. Routes that still tie are all
returned: that is how equal-cost routes appear. Devices mark only the routes they installed as active, so for them
the rank rarely matters.

**`lookup_all`** runs that in every table, most specific first, ties by table id. **`prefix_search`** (for a CIDR)
returns routes equal to, inside or covering the prefix. Each has a twin in `routing.js`.

**`trace(snap, ip, start)`** is the route walk. From a table it follows the best route's next hop into the next table,
branching on every equal-cost route and on every table a gateway continues into. Each branch ends in one outcome:

| Outcome | Meaning |
|---|---|
| `local` | a connected or VPC-local route: the address is on that network (it says who owns it, from interfaces or hosts) |
| `leaves` | out through a gateway to something that was not collected (internet gateway, VPN, peering, NAT...) |
| `blackhole` | a discard, Null0 or AWS blackhole route |
| `no-route` | no route matches in that table |
| `loop` | back at a table this branch already passed (`visited` is copied per branch) |
| `unresolved` | the next hop is not in the captures, or a bare TGW attachment with no collected table to continue into |
| `limit` | the branch reached `MAX_HOPS` (32) steps. Steps include gateways, so this is a little under 32 tables |

`MAX_PATHS` (8) stops the whole walk, so a mesh of ECMP routes cannot run away. A `pass_through` gateway (VGW, VPN,
TGW peering) continues only into tables of a different device than the one it came from.

## Diff

[`diff.py`](../../src/norn/routes/diff.py), `norn routes diff BEFORE AFTER`. Offline, and it compares only what both
sides collected. The unit is a place: an AWS account and region, or one device. Rows carry one of:

| Change | Meaning |
|---|---|
| `not-collected` | a place only the before side has, or a table the other side's collector warned it could not read |
| `newly-collected` | a place only the after side has |
| `table-added`, `table-removed` | a table in a place both collected |
| `association` | a subnet, edge gateway or TGW attachment added, removed or moved to another table (matched by id) |
| `added`, `removed`, `changed` | one prefix in a table both have |

A route is compared as text (`route_text`): protocol, next hops, state, active, distance, metric and prefix list. Age
is left out, so a route that only got older is not a change. A place missing on one side is one row, never a row per
table. The diff never says why something changed; the captures do not record that. It warns if BEFORE is newer than
AFTER and if a TGW table was cut at 1000 routes.

## Report

[`report.py`](../../src/norn/routes/report.py) turns lookups, prefix searches and walks into plain data (for `-o json`
and `--query`) and into header and footer lines for the table and text views. `owners()` names what owns an address.
`walk()` always attaches `Ask` and a note that only routing tables were read.

## The page

`norn routes build` writes one HTML file that loads nothing from the network.

- [`render.py`](../../src/norn/routes/render.py) fills [`index.html`](../../src/norn/routes/static/index.html) once,
  with one regex pass over `{{CSP}}`, `{{TITLE}}`, `{{CSS}}`, `{{DATA}}` and `{{SCRIPTS}}`, so text from a device can never
  be taken for a placeholder. The snapshot is embedded as JSON escaped for `<`, `>`, `&` and U+2028/9. Every script
  is inline and listed in the CSP by SHA-256 hash (`default-src 'none'`, no `'unsafe-inline'` script, no connections).
  `SCRIPTS` is ordered: each file uses globals the earlier ones set. The file is written 0600.
- `static/vendor/`: cytoscape, klay and cytoscape-klay (licenses beside them, notices in `THIRD_PARTY.md`).
- [`theme.js`](../../src/norn/routes/static/theme.js): colour tokens, as CSS variables for the page and a stylesheet palette
  for the graph, so the two cannot drift. Follows `prefers-color-scheme`; the toggle lives in memory only (no storage
  APIs, design-guide.md). Status colours are never used: a walk is not a verdict.
- [`routing.js`](../../src/norn/routes/static/routing.js): address maths on BigInt, `prepare()` (indexes), longest-prefix
  match, `trace`, `prefixSearch`, `textSearch`. No DOM, so it also runs under Node.
- [`graph.js`](../../src/norn/routes/static/graph.js): the cytoscape view: elements from the model, klay layout,
  camera, hover tips, selection fading, match and path highlighting, box titles drawn as HTML when zoomed out.
- [`app.js`](../../src/norn/routes/static/app.js): the page: left list and search, graph, right detail panel, route walk
  form, URL-hash state (`#q=...&sel=...&trace=...&from=...`). Everything from the snapshot reaches the page as text
  (`textContent`, text nodes), never HTML (hard rule 10).
- [`app.css`](../../src/norn/routes/static/app.css): styles.

### JS and Python lookups must agree

The page cannot call Python, so `routing.js` re-implements `lookup.py`: the same LPM and ranking, the same walk, and
the same outcome and detail text. [`tests/test_routes_js_parity.py`](../../tests/test_routes_js_parity.py) runs both over
the same snapshot (the route fixtures, the demo lab and the multi-account fixture), for every address and for a
walk from every table, and requires identical results: the matching tables and prefixes for lookups, and the outcome,
node list and detail text for walks. It also checks that `formatIP` matches Python's `str(ip_address)`. The test needs
`node` and is skipped without it, so run it where node exists after any change to either side.

When you change lookup behaviour, change both files and the test data in the same commit. Things that must stay equal
by hand: `OUTCOMES`, `MAX_HOPS`, `MAX_PATHS`, `_RANK`, `describe_hop`, the exit-text table, `HOST_KINDS`. The CLI passes
`str(ip)` (canonical text) because the walk detail prints the address as given, and the page passes `formatIP(ip)`.
The parity test does not cover `prefixSearch`, `textSearch` or `classify`; they are small, but check them by hand.

## Tests

`tests/test_routes_*.py` (collect, parsers, lookup, diff, render, CLI, boundary, JS parity, the multi-account
fixture, and the engine cross-check that compares walks with the trace engine's route hops on the demo presets) and
`tests/test_aws_read.py`. Fixtures are in `tests/fixtures/routes/`. Run them with
`.venv/bin/python -m pytest -q -p no:cacheprovider tests/ -k "routes or discovery or topology"`.
