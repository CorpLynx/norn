# The core: how a trace works

This guide is for someone new to the project. It follows one trace from the command line to the printed result and
names the module that does each step. Read `../../AGENTS.md` (the hard rules) first, and `safety.md` for the
read-only guarantees. Drivers are in `drivers.md`; tests are in `testing.md`.

Norn is a read-only path tracer. Given a source IP, a destination IP and optionally a port and protocol, it asks the
real devices on the way (Cisco IOS-XE over SSH, PAN-OS/Panorama and Prisma Access over HTTPS, AWS through boto3) how
each would handle the packet, hop by hop, and reports where it ends.

## Modules at a glance

| Module | What it does |
|---|---|
| [cli.py](../../src/norn/cli.py) | The `norn` command: click groups, global options, the `trace run` command, output and exit code. |
| [engine.py](../../src/norn/engine.py) | `Tracer` (the trace loop) and `Clients` (lazy, per-run connections). Owns topology decisions. |
| [steps.py](../../src/norn/steps.py) | The position types the loop moves between (`DeviceAt`, `AwsAt`, `PrismaAt`) and what a driver returns (`StepResult`, `Egress`). |
| [models.py](../../src/norn/models.py) | `Flow`, `Hop`, `Status`, `Outcome`, `TraceResult`, `ReturnPath`, and the JSON form (`to_dict`). |
| [inventory.py](../../src/norn/inventory.py) | Loads and validates the YAML inventory; lookups for addresses, networks and links; the discovery address cache. |
| [symmetry.py](../../src/norn/symmetry.py) | Builds the return flow and compares forward and return paths. |
| [output.py](../../src/norn/output.py) | Table, JSON and text rendering, `--query`, terminal-safe text, and `exit_code`. |
| [netutil.py](../../src/norn/netutil.py) | Small IP, port and protocol helpers shared by the drivers. |
| [readonly.py](../../src/norn/readonly.py), [audit.py](../../src/norn/audit.py), [limits.py](../../src/norn/limits.py) | Safety: see `safety.md`. |
| [aws_read.py](../../src/norn/aws_read.py) | One reader for the AWS Describe calls that the web map and `norn routes collect` share (D22, D25). |

The drivers (`drivers/cisco_iosxe.py`, `panos.py`, `prisma.py`, `aws.py`) sit below the engine. Discovery, routes, the
web UI and the demo lab are other areas (`discovery.md`, `routes.md`, `web-ui.md`, `demo-lab.md`).

## How a trace flows

```
norn trace run -s SRC -d DST -p PORT            cli.py: parse, make_flow(), load inventory
        |
        v
Tracer(inv, ...)                                engine.py: Deadline starts, Clients (lazy), topology view
        |
        v
locate_source(flow) -> (position, first hop)    --start-at | network prefix | Prisma | device address | AWS ENI search
        |
        v
  +---> loop check (position + flow seen before?  -> BLOCKED "forwarding loop")
  |     driver step: StepResult                 cisco_iosxe.step / panos.step / AwsWalker.walk / prisma.step
  |         .hops     appended to the result
  |         .flow     replaces the flow (NAT)
  |         .outcome  -> stop
  |         .next     -> go to that position
  |         .egress   -> Tracer._resolve_egress(): link, AWS appliance, connected, next-hop owner, EXITED/INCOMPLETE
  +-----+
        |
        v
never-guess check: REACHABLE/EXITED with any UNKNOWN hop -> INCOMPLETE
        |
        v
TraceResult  --to_dict()-->  output.emit()  (table | json | text, --query)   and   output.exit_code()
```

Optional second pass (`--return`): `Tracer.trace_with_return` runs the loop again from the destination back to the
source, then `symmetry.compare` builds the `Return` section.

### Positions

A position says where the traffic is. The engine never inspects a device itself; it hands the position to the driver
for that kind of place.

| Position | Meaning | Handled by |
|---|---|---|
| `DeviceAt(device, arrival_ip, arrival_interface, vrf, gwlb_endpoint, resume)` | Traffic arrives at an inventory device. | `cisco_iosxe.step` or `panos.step` |
| `AwsAt(kind, account, region, resource_id, ip)` | A point inside AWS: `source_eni`, `subnet`, `tgw_attachment`, `vgw`, `appliance_egress`. | `AwsWalker.walk` |
| `PrismaAt(entry, name)` | Entering Prisma Access as a source or from a service connection. | `prisma.step` |

Positions are frozen dataclasses. The loop-detection key uses `repr(position)`, so keep them hashable and plain.

### StepResult

A driver returns a `StepResult`: the new hops, the flow after any NAT, and at most one of:

- `outcome` (plus `reason`): the trace ends here.
- `next`: continue at this position (AWS to a device, Prisma to a link, GWLB resume).
- `egress`: the device forwarded the flow out of an interface. The driver does not decide what is on the other side.

Drivers never choose the next device. Topology knowledge lives in the inventory and the engine
(`Tracer._resolve_egress`), so a new driver does not need to know about links. The order in `_resolve_egress` is the
rule, and each case that cannot be sure is INCOMPLETE rather than a guess (D19, D24):

1. A link in the inventory (declared, or learned and allowed by the `topology:` section, D18) on that device and
   interface or next hop. A link Norn only half knows is INCOMPLETE. A far end marked `external` is EXITED, unless the
   destination is inside an inventory network (then INCOMPLETE).
2. The device has an `aws:` block (a VM-Series in EC2): continue in AWS at its egress interface IP.
3. No next hop (the destination is on a connected subnet): REACHABLE.
4. The next hop belongs to an inventory device (static `addresses` or the discovery cache): continue at that device. An
   address claimed by two devices is INCOMPLETE.
5. Otherwise: EXITED only when the next hop is a global address and the destination is also outside every inventory
   network. A private next hop that is not in the inventory is INCOMPLETE ("cannot be verified").

### Status and Outcome

Each hop has a `Status`; the whole trace has an `Outcome`. They are different enums.

| Status (per hop) | Meaning |
|---|---|
| PASS | The component forwards or permits the flow. |
| BLOCK | It drops or denies the flow. |
| WARN | It forwards, but something is off (return path, ECMP, inferred ingress). |
| UNKNOWN | Norn could not evaluate it. Never treated as PASS. |
| INFO | A lookup or hand-off step with no verdict. |

| Outcome (per trace) | Meaning | Exit code |
|---|---|---|
| REACHABLE | The destination was reached and nothing was skipped. | 0 |
| BLOCKED | A component denied the flow, or a forwarding loop was found. | 3 |
| EXITED | The path left the networks Norn knows (internet, an `external` link, a public next hop). | 0 |
| INCOMPLETE | Norn could not finish or could not verify. | 4 |

Errors exit 1 and usage errors exit 2 (D8). There is no `UNKNOWN` outcome: "could not tell" at trace level is
INCOMPLETE, and `UNKNOWN` is a hop status only.

### Why Norn refuses to guess (D6, D24)

A confident wrong answer in a troubleshooting tool is worse than "cannot tell". The rule shows up in the core in
these places:

- After the loop, a REACHABLE or EXITED path that passed any UNKNOWN hop is downgraded to INCOMPLETE, with a warning.
- A driver exception becomes an UNKNOWN `error` hop, the trace ends INCOMPLETE, and the hops found so far are kept.
- EXITED requires the destination to be outside every inventory network (`Inventory.outside_known_networks`). A
  private next hop that is simply not in the inventory is never "left the network".
- IPv6 is UNKNOWN at every driver entry (`steps.ipv6_unknown`).
- A `--return` trace never calls a stateful device's drop "blocked" (it cannot read session tables): see below.

Do not "simplify" this into assume-match or assume-no-match. New code that cannot evaluate something returns UNKNOWN or
WARN with the reason in the hop's `details`.

### Loops, limits, cancel

- Loop key: position, source, destination, protocol and ports. A repeat ends the trace BLOCKED ("forwarding loop").
- `--max-hops` (default 64) caps the number of hops in the result, not driver steps (D19). On the cap the trace is
  INCOMPLETE.
- `Deadline` (in [errors.py](../../src/norn/errors.py)) is the time budget (`--timeout`, else the inventory's
  `trace_timeout`, else 120 s) and carries the `CancelToken`. `Deadline.check()` runs before each hop and before every
  device or API request, and raises `Cancelled` or `DeadlineExceeded`. Nothing is killed: a request already sent
  finishes under its own timeout. Ctrl-C is handled the same way: INCOMPLETE ("cancelled by user"), exit 4, hops kept.
- `Tracer(progress=..., on_event=...)` are for the spinner and the web UI. A raising callback never breaks a trace.

## Key data types ([models.py](../../src/norn/models.py))

| Type | Notes |
|---|---|
| `Flow` | src, dst, protocol, dst_port, src_port, application, user, `reply`. Validates the IPs on creation. NAT makes a new Flow with `with_changes`. `reply` is true only on the return trace (D16, D24). |
| `Hop` | domain (cisco, panos, prisma, aws, engine), node, component, status, summary, ingress, egress, policy, nat, details, evidence, index, location, and optional `elapsed_ms` and `link`. |
| `Evidence` | (source, request, response) for each read-only request sent. Shown with `--verbose`; keep it up in every driver, it is how a user audits a verdict. Responses are truncated to 256 KB. |
| `TraceResult` | flow, outcome, reason, hops, warnings, final_flow (after NAT), cancelled, return_path. |
| `ReturnPath`, `Symmetry` | The optional reverse trace and its comparison. |

`Hop.location` groups hops on the map. All keys are optional: `site`, `cloud`, `account`, `account_name`, `region`,
`vpc`, `vrf`, `zone_from`, `zone_to`, `serial`, `device_group`, `tgw`. The engine sets the base (`device_location`) and
drivers add their own on top.

### The JSON contract

`TraceResult.to_dict()` is what `-o json`, `--query`, saved traces and the path map all read. Top-level keys are
PascalCase (`Flow`, `Outcome`, `Reason`, `Hops`, `Warnings`, `FinalFlow`, `Return`, `Cancelled`); hop fields are
snake_case. Changing or renaming one breaks users' `--query` expressions and saved files. New fields must be additive
and omitted when unset (as `elapsed_ms`, `link`, `reply`, `Return` are).

## Inventory ([inventory.py](../../src/norn/inventory.py))

The inventory is a YAML file. Path, in order: `--inventory/-i`, `$NORN_INVENTORY`, `./inventory.yaml`,
`~/.norn/inventory.yaml`. `load_inventory` validates everything and raises `InventoryError` naming the entry.

| Section | Becomes | Used for |
|---|---|---|
| `devices` | `Device` | Cisco (`cisco_iosxe`, host) and PAN-OS (`panos`, host direct or serial via Panorama). Names the credential variables (`username_env`, `password_env`, `api_key_env`), never the values (D4). |
| `networks` | `Network` | Prefix to gateway device. Finds where a source starts (longest match). |
| `aws.accounts` | `AwsAccount` | Account id, regions, optional `role_arn`, `profile`, `external_id_env`. |
| `links` | `Link`, `LinkEnd` | Joins between domains that cannot be inferred from one side: IPsec/DX to a TGW or VGW, Prisma service connections, `external` ends (D5). |
| `prisma_access` | `PrismaConfig` | Mobile-user pools, remote networks, service connections, zones. |
| `panorama` | `PanoramaConfig` | Host, HA peer, API key variable. |
| `defaults`, `trace_timeout`, `topology` | | Per-platform defaults, time budget, and the learned-link policy (`discovery.md`). |

Points to know:

- `device_by_address` checks static `addresses` first, then the discovery cache (`~/.cache/norn/addresses.json`,
  written by `norn inventory discover`). An IP two devices claim is kept for neither (`ambiguous`), so the engine can say
  so instead of picking one.
- The cache is untrusted input: `_parse_cache` drops bad entries with a warning. `merge_discovered` re-reads under a
  file lock and replaces the file atomically (0600).
- Insecure settings are guarded. `verify_tls: false` or `ssh_strict: false` coming from `defaults:` or `panorama:`
  needs `NORN_ALLOW_INSECURE_TLS=1` or `NORN_ALLOW_INSECURE_SSH=1`; on a single device it is allowed (SSH with a
  warning). A role in another account than `aws.base_account_id` needs `external_id_env`.
- `Link` carries learned-link fields (`origin`, `oper`, `provenance`...). The engine reads links through `TopologyView`
  (see `discovery.md`), not through `Inventory.link_from_device` directly.

## CLI ([cli.py](../../src/norn/cli.py))

`cli` is a click group. Each service is a sub-group with commands under it, in the AWS CLI style:
`norn <service> <command> --flags`. Groups: `trace`, `viz`, `routes`, `inventory`, `topology`, `cisco`, `panos`,
`panorama`, `prisma`, `aws`, `demo`, `configure`, plus the top-level `serve`.

- **Global options**: `--inventory/-i`, `--output/-o table|json|text`, `--query`, `--no-color`, `--debug`, `--demo`
  (env `NORN_INVENTORY`, `NORN_OUTPUT`, `NORN_DEMO`). They live on the root group and are stored in `Ctx`.
- **Hoisting (D7)**: click only accepts group options before the subcommand, so `main()` runs `hoist_global_options`
  on `sys.argv` to move them to the front. That lets `norn trace run ... -o json` work. A new global option must be
  added to `_GLOBAL_WITH_VALUE` or `_GLOBAL_FLAGS`.
- **`Ctx`** is passed to commands with `@pass_ctx`. It holds two consoles (results on stdout, status and warnings on
  stderr, so JSON stays pipeable), a lazy `ctx.inv`, and `ctx.emit(data)`. `--demo` makes `ctx.inv` install the
  simulated lab instead of reading a file.
- **Flow commands** use `@flow_options()` (`-s`, `-d`, `-p`, `--protocol`, `--source-port`, `--application`,
  `--user`) and `make_flow()`, which requires `--port` for tcp/udp.
- **`trace run`** builds the `Tracer`, runs `trace` or `trace_with_return`, prints through `ctx.emit`, optionally writes
  a path map (`--map`, `--open`; evidence stripped unless `--with-evidence`; written 0600), then exits with
  `output.exit_code(result)`.
- **Errors**: `main()` runs click with `standalone_mode=False` and maps `NornError` to exit 1 with a one-line message,
  Ctrl-C to 130, and anything else to exit 1 (`--debug` re-raises).

### Output formats ([output.py](../../src/norn/output.py))

`emit(console, data, fmt, query)`:

1. A `TraceResult` with `table` and no `--query` goes to `render_trace` (rich table, banner, warnings, return block).
2. Otherwise the data becomes plain Python (`to_dict()` for a trace) and `--query` is applied with JMESPath.
3. `json` prints it; `text` prints tab-separated lines (`OUTCOME`, `HOP`, `WARNING`, `RETURN`, `SYMMETRY`...) for
   grep and awk; `table` uses a generic table for lists of dicts.

Everything that came from a device passes through `clean()`, which strips control characters so a device cannot
rewrite the operator's terminal. `-o text` also removes tabs and newlines from each field.

`exit_code` is in the same file: the forward outcome decides (BLOCKED 3, INCOMPLETE 4). Only if the forward trace was
REACHABLE does the return trace matter: return BLOCKED is 3; return INCOMPLETE or symmetry UNKNOWN is 4; ASYMMETRIC is 0
with a warning.

## Return path and symmetry ([symmetry.py](../../src/norn/symmetry.py))

Off by default because it doubles the read-only queries (D16). `trace_with_return` runs the forward trace, and only if
it ended REACHABLE runs the reverse one on the same `Tracer`.

- Forward BLOCKED, INCOMPLETE or EXITED: `Symmetry.status = NOT_RUN`, with the reason. There is no established path to
  compare, or the reverse trace would start from an address Norn cannot locate.
- `return_flow` builds the reverse flow: source = the address the destination really has (after destination NAT),
  destination = the original source, forward destination port becomes the source port, return destination port is the
  forward source port or the assumed ephemeral port 49152 (a note says so). `reply=True` so IOS ACLs and AWS NACLs match
  `established` and echo-reply correctly.
- The return trace gets a fresh `Deadline` of the same length (D19) and `check_return` is off for it (this trace is that
  check). Security groups that passed the request pass its reply at the two endpoint ENIs (`stateful_reply_enis`, D16
  amendment).
- `untraceable_return` skips the return trace for PrivateLink paths and NLBs that replaced the source address (D21).
- `compare` uses structured hop fields only (domain, node, component, ingress, egress, location), never summary text. It
  compares devices and AWS transit elements (TGW by attachments, NAT/internet gateways, VGW, peering, GWLB and VPC
  endpoints). It does not compare NACLs, security groups or subnet route tables.
- Statuses: SYMMETRIC, ASYMMETRIC (a device, interface, zone or HA member differs; stateful ones are named first),
  UNKNOWN (either direction unverified or an UNKNOWN hop: never read as symmetric) and NOT_RUN.
- A return flow blocked at a PAN-OS or Prisma hop is reported INCOMPLETE ("return path unverified"), not BLOCKED, because
  a reply of an established session passes a stateful device whatever its rules say, and Norn does not read session
  tables.

The return hops are numbered after the forward hops, so an index is unique in the result.

## Extension points

**Add a command.** In `cli.py`, add a function under the right group:

```python
@aws_group.command("find-thing")
@click.option("--ip", required=True, callback=_ip)
@pass_ctx
def aws_find_thing(ctx: Ctx, ip: str) -> None:
    """One line of help."""
    rows = [...]            # list of dicts, or a dict, or a TraceResult
    ctx.emit(rows)          # honours -o and --query
```

Rules: go through the existing clients (`Clients`, `AwsEnv`, `CiscoClient`, `XmlApi`, `ScmClient`) so the guard and audit
apply; never open a connection yourself. Use `ctx.status("...")` for a spinner, `ctx.err.print` for warnings, raise
`NornError` for user errors. A new global option also needs hoisting (above). If a command needs a request the allowlists
do not permit, stop: that change needs the owner's approval (`safety.md`).

**Add an output field.** Add it to the dataclass in `models.py` with a default; if it must appear in JSON, make it
additive in `to_dict` (omit it when unset, as `elapsed_ms` is) so existing output is byte for byte unchanged. Then show
it in `output.py` (`_hops_table`, `_text_lines`) if it belongs there, and in the path map (`viz`, see `web-ui.md`) if
the map should draw it. Wrap any device-supplied string in `clean()`.

**Add a driver or a position.** A new position type goes in `steps.py` and a branch in `Tracer._step`; the driver returns
a `StepResult`. See `drivers.md`.

## Gotchas

- `UNKNOWN` is a hop status, not an outcome. Code that maps outcomes (`EXIT_CODES`, `OUTCOME_STYLE`) has four entries.
- A driver must not pick the next device. Return an `Egress` or an explicit `next`.
- `Hop.index` is assigned at the end of the trace (and continues across the return trace). Do not rely on it inside a
  driver.
- The JSON keys are a contract. PascalCase at the top, snake_case in hops.
- `max_hops` counts hops, and one AWS step can add many.
- Hops a driver already returned are never cut by `max_hops`; the cap applies before the next step.
- `Tracer` is single use. The `Deadline` starts at construction.
- `Clients` creates connections lazily and `close()` never raises; a closed client is usable again.
- In `Tracer._trace`, failures and cancels both end the loop with `break`, and the results are decided afterwards. A
  `Cancelled` wrapped by a driver is still a cancel (`_failure_outcome` checks the token).
- Tests that touch the audit log must set `NORN_AUDIT_LOG` (see `safety.md`).
- `Evidence` is the user's audit trail; secrets must be removed before they reach it (AWS VPN answers go through a
  keep-list).
