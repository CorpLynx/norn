# Topology discovery: developer guide

Discovery learns the links (tunnels, VPN and Prisma attachments) that would otherwise have to be written by hand under
`links:` in the inventory, and lets a trace use them only when the evidence is strong. Code:
[`src/norn/discovery/`](../../src/norn/discovery/). Decision: D18 in [decisions.md](../decisions.md) (it amends D5:
topology still comes from the inventory). Specs: [discovery-spec.md](../discovery-spec.md) (where it and the design
disagree, the spec wins) and [topology-discovery-design.md](../topology-discovery-design.md) (rationale and threat
model). For the guards the crawler passes see safety.md; for the clients and the engine see core.md and drivers.md.

Not to be confused with `norn inventory discover` (the address cache, `Inventory.discovered`), or with
[`norn routes`](routes.md), which reads routing tables. Discovery reads tunnels and attachments.

## Rules the crawler keeps

From discovery-spec.md section 3; a change that breaks one is rejected:

- Every request goes through a client that applies the read-only guards, the deadline and the audit log (audit mode
  `crawl`), plus a narrower discovery allowlist on top.
- It contacts only what the inventory names. A neighbour it hears about is recorded as a candidate, never contacted.
  (`norn topology crawl` still keeps this rule. Under D29, `norn discover run` runs the same crawl over the run's
  inventory, which includes devices Panorama, AWS or the in-scope Cisco walk named: see
  [autodiscovery.md](autodiscovery.md).)
- A link is `learned` only when two observations from different sources agree on both ends. One source is `inferred`
  and never forwards a trace.
- A declared link always wins. Disagreement is reported, never applied.
- A failed query is not evidence of absence. A parser that cannot parse raises `DeviceError`, never "no rows".
- Everything a device says is untrusted: control characters stripped, length capped, used as a join key only if it
  parses as an IP or is a safe token (`model.clean_text`, `is_token`, `join_ip`).
- No secret is kept: AWS and SCM answers pass a keep-list (below) before anything else sees them.
- No demo branches; simulators plug in under the four transport seams.

## What is observed

All parsers are in [`observe/`](../../src/norn/discovery/observe/) and are pure: text, XML or JSON in, frozen
observation objects ([model.py](../../src/norn/discovery/model.py)) out. Each carries a `Provenance` (source, subject,
local observation time, run id, and a SHA-256 digest of the parsed fragment; raw output is never stored). The formats
are assumed, not verified on real equipment (V20 to V23 in gaps-and-roadmap.md); treat the parsers as the first thing
to check against real output.

| Source | Request (guard id) | Observation |
|---|---|---|
| IOS-XE | `show ip interface brief` (B3), `show interfaces Tunnel<n>` per tunnel (B6), `show crypto session` (B7) | `InterfaceAddr`, `TunnelEnd` (local and peer IP from the tunnel's source and destination, kind IPsec or GRE, up/down from the interface and the crypto session) |
| PAN-OS | `show interface all` (C2), `show vpn flow` (C4); direct, or through Panorama with `target=<serial>` (following HA to the active member) | `InterfaceAddr`, `TunnelEnd` (IPsec) |
| Panorama | `show devices all` (C11) | `ManagedFirewall` (serial, HA state; picks the active HA member) |
| AWS, per account and region | `DescribeVpnConnections` (A1), `DescribeCustomerGateways` (A2), `DescribeTransitGatewayAttachments` filtered to VPN | `AwsVpn`, one per tunnel (outside IP, customer gateway IP, TGW or VGW id, attachment id, up/down) |
| Strata Cloud Manager | service connections, remote networks, IPsec tunnels, IKE gateways (D2 to D5) | `PrismaTunnel` (name, kind, customer-side peer IP) |

A subject that fails produces an `Unanswered` observation instead. `crawl.py` `_guard()` makes any failure, a parser's
included, reject that subject's whole set; a subject that answers with nothing to report is still recorded as
answered, because "no tunnels" is an answer.

The AWS and SCM answers carry pre-shared keys, so `keep_fields` (AWS, applied in `AwsEnv._boto_call_once`) and
`keep_scm_fields` (applied in `ScmClient`) keep only listed fields. It is a keep-list, not a removal list, so a field
AWS adds later is dropped by default. One consequence for `norn routes`: tunnel inside CIDRs are dropped too.

[`clients.py`](../../src/norn/discovery/clients.py) holds the crawl-only clients (`DiscoveryCiscoClient`,
`DiscoveryPanos`, `DiscoveryPanorama`). Each checks the discovery allowlist first, then sends through the normal
client, and enforces the per-device `Budget` (gap between commands, command count, time). Trace and console code never
constructs them.

## How links are inferred and joined

[`join.py`](../../src/norn/discovery/join.py) is pure: observations and the inventory in, candidate links out. Three
joins, in this order:

1. **Device tunnel to AWS VPN.** The tunnel's peer IP equals an AWS tunnel's outside IP. The far end is the TGW
   attachment or the VGW. `learned` only if the tunnel's local IP also equals the customer gateway IP; if it does not
   (the device is behind NAT) the link is `inferred`. A TGW VPN with no known attachment id yields only a candidate,
   because the engine could not use the far end.
2. **Device tunnel to Prisma service connection.** The service connection's customer-side IP equals the tunnel's local
   IP and is owned by that one device. `learned` only if the tunnel is up and the owner matches; SCM alone gives
   an `inferred` link to the owning device.
3. **Device tunnel to device tunnel.** Each one's peer is the other's local IP: `learned`. If only one side was seen and
   the peer address belongs to another inventory device, `inferred`.

An address that belongs to no inventory device becomes a `Candidate` (`seen_by`, `address`, a note). Who owns an
address comes from the inventory first (static addresses and the unambiguous discovery cache), then from the one
device that reported it on its own interface this crawl; an address two devices report has no owner.

A link's id is `sha256(kind + the two ends, sorted)[:16]` ([links.py](../../src/norn/discovery/links.py)), so the same
link found from both ends is one link and the id is stable across runs. Interface names are normalised first (`Tu100`,
`tunnel100` become `Tunnel100`) so ends compare equal.

`_mark_conflicts` makes any end that leads to two different far nodes ambiguous: every link through it becomes
`inferred` and lists the others in `conflicts`. Two tunnels from one device to the same VPN are not a conflict.

## The store

[`store.py`](../../src/norn/discovery/store.py): `topology.json` in the cache directory (`default_path()`), holding the
last five crawl runs (`RunRecord`: which subjects answered, which failed and why), every stored link, the neighbour
candidates, and per-device SSH auth-failure times (wall clock, so a second process honours the cooldown).

- The file is untrusted on load. Any failed check (schema, key names, sizes, characters, an unknown device, a
  duplicate id, a symlink, more than 5 MiB) means the whole file is ignored with a warning and the store reads as
  empty. It is never partly used. `load()` does not raise.
- `save()` is atomic (0600 temp file, `os.replace`) under the same lock as the address cache and refuses a symlinked
  directory.
- `norn topology clear` deletes the file only. The inventory is never written; `topology show --as-inventory` prints
  YAML to paste.

## Merge with the declared topology

[`merge.py`](../../src/norn/discovery/merge.py) is pure too (the clock is an argument). In order:

1. A candidate that names an end of a **declared** link is compared with it. If it agrees, a `declared` record is
   written (keyed by the declared link's name) with the observation's state and provenance: the crawl *confirmed* the
   declared link. If it disagrees, the declared record gets `conflicts` and the candidate is stored with
   `declared:<name>` in its `conflicts`; the view refuses any link with conflicts, so it is never used.
2. Any other candidate is stored with its own origin.
3. A stored link this run did not find is **carried**. It is marked absent (`absent_since`) only if every subject
   behind it answered this run; on the second such run it is removed. If any of its subjects did not answer it is left
   untouched. This is rule 5 again: a failed query is not evidence of absence.
4. Candidates seen by a subject that did not answer this run are kept; others are replaced by this run's.

`MergeReport` lists new, changed, confirmed, conflicting, absent and removed ids for `norn topology crawl`'s summary.

## Origins and staleness

| Origin | Meaning | Used by a trace |
|---|---|---|
| `declared` | written in the inventory | yes, always |
| `learned` | two observations from different sources agree on both ends | yes, if fresh or stale, not absent, not in conflict, unambiguous |
| `inferred` | one source, a NAT heuristic, or an ambiguous end | never: the hop is UNKNOWN and the trace INCOMPLETE (hard rule 3) |

[`view.py`](../../src/norn/discovery/view.py) `TopologyView` is what the engine asks (`engine._topology_view`, one per
`Tracer`; `from_device`, `from_aws`, `from_prisma`). It returns `Found`, `Unusable` or `None`. A declared link is
always `Found`, tagged with how long ago a crawl last confirmed it. A learned link is checked in this order:
different far ends from one end (`Unusable`), then not `learned` (inferred), in conflict, absent from the last crawl,
or older than `ttl_max` (expired). Otherwise it is `fresh` until `ttl_fresh` since it was last confirmed and `stale`
after. Stale is still used, with a WARN hop and a "run `norn topology crawl`" detail. Several learned tunnels from one
device to one far end (an AWS VPN has two) name the device only, so the engine treats the ingress interface as inferred
(WARN) and never picks one.

Policy comes from the inventory's `topology:` section ([`policy.py`](../../src/norn/discovery/policy.py)): `use_learned`
(default true), `ttl_fresh` (1 h), `ttl_max` (24 h) and the crawl limits (timeout, devices, sessions, command gap,
per-device budget, row cap, cooldown). With no `topology:` section no store is read, link hops have no tags, and traces
behave exactly as before. `trace run --no-learned` uses declared links only (`declared_only`).

`found_status_and_details`, `link_hop` and `unusable_hop` build the hops: link hops carry `[declared]`,
`[learned 12m ago]` or `[learned 3h ago, stale]` in the summary and a `link` field in JSON (origin, oper, sources, age).

## The crawl

[`crawl.py`](../../src/norn/discovery/crawl.py) `Crawler.run()`: load the previous store; collect
(`_collect`: Panorama first, because its list says which firewall is the active HA member; then AWS regions and SCM in
parallel; then devices through a small session pool); `join`; `merge`; save; audit `begin` and `end` lines. A device
crawled within `cooldown` or whose login failed recently is skipped and not marked answered. Two SSH authentication
failures on one credential stop further tries with it in this run. `norn topology crawl --dry-run` prints what would be
sent ([`plan.py`](../../src/norn/discovery/plan.py)) with the guard ids, and sends nothing.

The CLI is the `topology` group in [`cli.py`](../../src/norn/cli.py): `crawl` (exit 0 when every subject answered, 4
when one did not), `show`, `diff` (exit 5 when there is something to report: learned but not declared, declared but not
observed, conflicts, neighbours not in the inventory), `clear`.

## How the web UI consumes it

The web UI does not read `topology.json` and has no crawl button (the spec leaves a web trigger out of version 1).
`norn serve` runs traces through the same `Tracer`, so it gets learned links the same way the CLI does, through
`TopologyView`: a trace that crosses a learned link shows that hop as `[learned 12m ago]`, with WARN when the link is
stale or its tunnel was seen down, and a trace stopped by an inferred, conflicting or expired link shows the UNKNOWN
"link" hop and ends INCOMPLETE. The topology canvas ([`web/topology.py`](../../src/norn/web/topology.py)) is drawn from
the inventory (and the live AWS map), not from the store, so learned links are not drawn as lines. See web-ui.md.

## Tests

`tests/test_discovery.py` (model, links, policy and the pure join/merge/store/view pieces),
`tests/test_discovery_observe.py` (every parser, including bad and hostile input), `tests/test_discovery_crawl.py`
(the crawler, budgets, cooldowns, audit, and the engine hook). The golden test
learns the demo lab's two learnable links and checks that every preset keeps its outcome; with the links expired,
presets that cross them end INCOMPLETE. Run with
`.venv/bin/python -m pytest -q -p no:cacheprovider tests/ -k "routes or discovery or topology"`; see testing.md.
