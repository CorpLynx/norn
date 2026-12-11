# Norn

Read-only, hop-by-hop path tracer for a mixed Cisco IOS-XE / PAN-OS / Prisma Access / AWS network.
Give it a source, destination and port; it asks every component on the path (live) how it would
handle that flow and prints the result in the terminal.

```
Norn trace run --source 10.1.1.10 --destination 10.20.1.50 --port 443
```

```
 #  Status  Where                       In / Out               Lookup / Decision                                   Policy / NAT
 1  INFO    10.1.1.10 engine source                            10.1.1.10 is in 10.1.0.0/16; gateway core-rtr1
 2  PASS    core-rtr1 cisco router      Gi2 / Gi1              10.20.0.0/16 [ospf 1] via 10.0.0.2 Gi1               ACL_IN in: 10 permit tcp any 10.20.0.0 ...
 3  PASS    fw-dc1 panos firewall       ethernet1/1 / tunnel.1 trust -> vpn; default: 10.20.1.50 via 169.254.10.1  allow-aws (allow)
 4  INFO    dc1-vpn engine link                                fw-dc1 tunnel.1 -> tgw-attach-0123...
 5  INFO    tgw-rtb-... aws tgw-route-table                    10.20.0.0/16 -> tgw-attach-0abc... (vpc vpc-...) [propagated]
 6  INFO    rtb-... aws route-table                            10.20.0.0/16 -> local
 7  PASS    acl-... aws nacl                                   subnet-... outbound allowed                          out rule 100 allow 0.0.0.0/0
 8  PASS    acl-... aws nacl                                   subnet-... inbound allowed                           in rule 100 allow 0.0.0.0/0
 9  PASS    sg-... aws security-group   eni-... / -            ingress allowed from 10.1.1.10                       sg-... ingress tcp 443-443 10.0.0.0/8
10  PASS    eni-... aws eni                                    delivered to 10.20.1.50 (i-0abc...)
 REACHABLE   delivered to eni-... (i-0abc...)
```

> **Status:** v0.4.0. Verified only in simulation, not yet run against live devices. PAN-OS firewalls
> are queried through Panorama (or directly). Traces can be drawn as path maps, or explored in a
> local web UI with a built-in demo lab (see [Try it](#try-it-demo-lab-and-web-ui)). For project
> intent, internals, gaps and roadmap, see [AGENTS.md](AGENTS.md) and [docs/](docs/).

## Try it: demo lab and web UI

```bash
Norn demo serve            # serves http://127.0.0.1:8765 against the simulated Acme Corp lab
```

It opens your browser at a one-time login URL (`http://127.0.0.1:8765/?c=...`); nothing to paste. The link works
once and expires after 60 s. Add `--no-open` to only print it (open it within 60 s). If it expired or was used, run
the command again. (`--open` is still accepted and does nothing.)

A blocked trace: the verdict bar says where it stopped and why, the topology marks the blocking device, and the
hop list and inspector show the evidence behind each verdict.

![Norn web UI: a blocked trace](docs/demo-ui.png)

Every trace plays as a packet flow along the path: streams of packets leave the source and move hop by hop to the
destination, coloured by the status of the hop they leave (green pass, amber warn, violet unknown, red block). A
blocked flow stops at the device that denied it, which is marked "blocked here". Below, the "DC user → prod web" scenario at 2x
speed, with the hop list following along:

![Animated packet flow: DC user to prod web across the core router, the DC firewall, the VPN, the Transit Gateway and the prod VPC](docs/demo-packet-flow.gif)

Controls: Space plays or pauses, ← → step, Home and End jump to the first and last hop, `R` replays, and the
speed menu offers 0.5x, 1x and 2x. With reduced motion set in the operating system, nothing auto-plays and the
step controls still work.

**The demo lab** is a simulated hybrid network built to resemble a mixed Cisco / Palo Alto / Prisma
Access / AWS environment:
- **DC1** — an IOS-XE core router (interface ACLs) and a PA-3420 HA pair managed by Panorama. The
  inventory lists the passive member, so you can watch Norn follow HA to the active member.
- **DC1 edge** — a DMZ web server published by destination NAT, and source NAT for internet access.
- **Prisma Access** — mobile users and a branch remote network, joined to DC1 by a service connection.
- **Three AWS accounts** on one Transit Gateway:
  - an inspection VPC with a VM-Series firewall;
  - prod and shared-services VPCs reached through TGW route tables that force traffic through
    the inspection VPC;
  - security groups that reference each other, and a NACL on the database subnet.

Only the transports are simulated (SSH, XML API, SCM HTTP, AWS API). The real drivers, the engine
and the read-only guards all run unchanged. The simulated devices compute their answers (routing,
ACLs, policy and NAT matching, AWS describe filters) from one lab model, `src/norn/demo/lab.py`,
so any source and destination you type gets a real answer, not just the presets.

**The web UI:**
- **Topology canvas.** Device icons, interface labels, tunnels and TGW attachments, grouped into
  sites, accounts and VPCs.
- **Simulation panel.** Run, play, pause, step and rewind; a stream of packets flows hop by hop across the
  topology (pause freezes it; stepping while paused keeps it frozen), as in Packet Tracer's simulation mode. The event list shows every hop with its status,
  and off-path devices are dimmed. While a trace runs, each hop appears in the list and lights up on the topology
  as soon as the engine decides it.
- **Topology detail.** Zoom in for more: device names when zoomed out, then model/subnet lines and interface
  names, then interface addresses (from `norn inventory discover`). **Find** (or <kbd>/</kbd>) jumps to a device
  by name, AWS id, interface or IP. The **Path map** view next to Topology shows the NetBrain-style map from `viz`.
- **Verdict bar.** The outcome, where it stopped, the reason, the exit code, one tick per hop, and the trace's
  warnings (click "N warnings").
- **Inspector** (hidden until you click a device or a step; drag its edge to resize, × to hide):
  - **Hop** — the decision, policy, NAT, location, and every read-only request and answer;
  - **Device** — device facts, its interface addresses, the hops at that device in this trace, and a console;
  - **JSON** — the raw trace.
- **Panels.** The left rail, inspector and playback panel resize from the edge they share with the topology.
  <kbd>?</kbd> shows the legend and every keyboard shortcut.
- **Device console.** Runs read-only commands on the device (simulated in the demo, real in live
  mode). The "try a write ✋" chip shows the read-only guard refusing `configure terminal` or a PAN-OS
  `<request>`.
- **Scenarios and history.** 19 preset scenarios (3 of them trace the return path) with an expected outcome each (see
  `norn demo scenarios`), filterable by outcome, plus a history of recent traces.
- **Deep links.** `#preset=branch-smb&step=last&node=core-rtr1` opens a scenario at a given step
  with a node selected; `#trace=<id>` reopens a trace from history. These work after
  you are logged in; an old `#token=` in a link is ignored.

The Device tab has a read-only console for the simulated device. It lists the allowed commands, refuses the rest,
and logs refusals:

![device console](docs/demo-ui-console.png)

The same lab also works from the CLI. Add `--demo` to any command:

```bash
Norn demo scenarios
Norn --demo trace run -s 10.1.10.25 -d 10.20.1.50 -p 443 -v
Norn --demo trace run -s 100.64.3.7 -d 10.1.20.10 -p 22 --application ssh
Norn --demo panorama list-devices
Norn --demo cisco check-acl --device core-rtr1 --acl SERVERS-OUT -s 10.50.12.40 -d 10.1.20.10 -p 445
```

**Against your real network:** `norn serve` opens the same UI against your inventory. The
topology is generated from the inventory (sites, Prisma Access, AWS accounts, links), and traces
and console commands query the real devices read-only.

How the server is locked down:
- it binds to 127.0.0.1 only;
- every API call needs the per-run session. The printed URL carries a separate one-time login code (single use,
  60 s). It is visible in the browser launcher's argument list, which is why it is single-use and short-lived. The
  server swaps it for an `HttpOnly; SameSite=Strict` session cookie and redirects to a clean URL. API calls
  must also send an `X-Norn-Client: 1` header, and the Host/Origin checks still apply. The browser is started
  without `NORN_*` and `AWS_*` variables (`open` on macOS, `xdg-open` on Linux);
- the console allows one session per device, at most one command per second, closes the session after
  60 s idle, and caps output at 256 KiB;
- after an SSH authentication failure Norn refuses new logins to that device for 5 minutes, so a
  wrong shared password can't lock the account;
- it rejects requests whose Host or Origin header isn't the local server;
- it only accepts JSON request bodies, up to 64 KiB;
- the page loads nothing from the network (strict CSP).

## What it reuses

| Need | Library / API | Notes |
|---|---|---|
| Cisco SSH | [Netmiko](https://github.com/ktbyers/netmiko) | `show` commands only |
| Cisco parsing | [ntc-templates](https://github.com/networktocode/ntc-templates) (TextFSM) | `show ip interface`, `show ip interface brief`, `show ip arp`, `show ip access-lists` |
| PAN-OS | PAN-OS XML API | the firewall evaluates the flow itself: `test routing fib-lookup`, `test nat-policy-match`, `test security-policy-match` |
| Panorama | PAN-OS XML API `target=<serial>` | proxies those firewall queries; supplies managed devices, HA state, device groups |
| Prisma Access | Strata Cloud Manager config API | GET security rules + objects, evaluated by Norn |
| AWS | boto3 | `Describe*`, `Get*`, `SearchTransitGatewayRoutes` (EC2) and six ELB v2 `Describe*` calls for NLBs |
| Output | rich, JMESPath | `--output table|json|text`, `--query` like the AWS CLI |

Tools that were considered and not used as the base: **Batfish** (models saved configs rather than
querying live devices; no Prisma Access; PAN-OS Advanced Routing unsupported), **SuzieQ** (no AWS;
path view doesn't evaluate firewall policy), **AWS Reachability Analyzer** (creates resources and is
billed per analysis, so it isn't read-only; AWS-only).

## Install

```bash
cd tracer
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/norn --help        # or activate the venv and run `norn`
```

For a reproducible install, use the hashed lockfile (every dependency pinned, including transitive ones):

```bash
.venv/bin/pip install --require-hashes --no-deps -r requirements.lock
.venv/bin/pip install --no-deps -e .
```

To refresh the lockfile and check it for known vulnerabilities (use a separate venv for the tools):

```bash
pip-compile --extra central --generate-hashes --strip-extras -o requirements.lock pyproject.toml   # slow: hashes every wheel
pip-audit -r requirements.lock --require-hashes --disable-pip
```

## Configure

### 1. Inventory

Copy `inventory.example.yaml` to `inventory.yaml` (git-ignored) and edit it. Norn looks for, in order:
`--inventory`, `$NORN_INVENTORY`, `./inventory.yaml`, `~/.norn/inventory.yaml`.

| Section | Purpose |
|---|---|
| `panorama` | Panorama host (plus optional HA `peer_host`). PAN-OS devices with a `serial` are queried through it. |
| `devices` | Cisco (`cisco_iosxe`) and PAN-OS (`panos`) devices. A PAN-OS device needs a `serial` (queried through Panorama) or a `host` (`via: direct`). PAN-OS VMs in AWS get an `aws:` block (`instance_id`, and `gwlb_endpoints` + `gwlb_zone` if they sit behind a Gateway Load Balancer). |
| `networks` | On-prem source prefixes and their first-hop device. |
| `aws.accounts` | Every account to search, with the role to assume and regions. |
| `prisma_access` | Mobile-user IP pools, remote-network prefixes, service connections and the prefixes reachable through each. |
| `links` | How the domains connect: device interface / next hop <-> TGW attachment, VGW, Prisma Access service connection, or `external: "Internet (ISP-A)"` (the trace ends there as EXITED). |

Next hops are resolved to devices from `devices[].addresses` and from a cache that
`norn inventory discover` fills by reading interface IPs from every device.

With Panorama, generate the firewall entries instead of typing them:

```bash
Norn panorama list-devices                 # serial, HA state, device group, already in inventory?
Norn panorama generate-inventory >> devices-from-panorama.yaml   # review, then merge into inventory.yaml
Norn inventory discover                    # interface IPs, read through Panorama
```

Each HA pair needs one entry. If the listed serial is the passive member, Norn queries the active
peer (`follow_ha_active: true`, the default) and says so in the hop details.

### 2. Credentials (environment variables only)

| Variable | Used for |
|---|---|
| `NORN_CISCO_USERNAME`, `NORN_CISCO_PASSWORD`, `NORN_CISCO_SECRET` (optional) | Cisco SSH. Override per device with `username_env` / `password_env` / `secret_env`. |
| `NORN_PANORAMA_API_KEY` | Panorama XML API key (`X-PAN-KEY` header). Used for every firewall queried through Panorama. Override with `panorama.api_key_env`. |
| `NORN_PANOS_API_KEY` | PAN-OS XML API key for firewalls queried directly (`via: direct`). Override per device with `api_key_env`. |
| `NORN_SCM_CLIENT_ID`, `NORN_SCM_CLIENT_SECRET`, `NORN_SCM_TSG_ID` | Strata Cloud Manager service account. |
| standard AWS variables (`AWS_PROFILE`, `AWS_ACCESS_KEY_ID`, SSO, ...) | Base credentials used to call `sts:AssumeRole` into each `aws.accounts[].role_arn`. On EKS, Pod Identity and IRSA both work (D26). |
| `NORN_INVENTORY`, `NORN_OUTPUT`, `NORN_CACHE_DIR` | Defaults for `--inventory`, `--output`, discovery cache location. |

Check what's set (values are never printed) and test connectivity:

```bash
Norn configure check
Norn configure check --test-connections
```

### 3. Least-privilege credentials

Norn refuses to send anything that isn't a read (see `src/norn/readonly.py`), but the
credentials should be read-only too:

- **AWS**: create `NornReadOnly` in each account with `iam/norn-readonly-policy.json`
  (or the AWS-managed `ReadOnlyAccess`), trusted by the principal you run Norn as (name the
  principal, not `:root`). Norn assumes it for 900 s (re-assuming once when the session expires),
  passes the same policy file as an inline session policy, and names the session
  `norn-<user>-<host>` so CloudTrail shows who ran it. Set `aws.base_account_id`; a role in any
  other account then needs `external_id_env`. Prefer SSO or short-lived profiles over IAM-user keys.
- **Setting the variables**: don't type `export VAR=secret` (shell history). Use a secret manager
  wrapper (`op run -- norn ...`), the macOS Keychain, or `read -rs VAR && export VAR`.
- **Panorama**: an admin with the built-in *Panorama administrator (read-only)* role, or a custom
  Panorama Admin Role Profile with XML API *Operational Requests* and *Configuration*. Its access
  domain must include the device groups and managed devices you trace through. Check in your
  environment that requests proxied with `target=` may run `test ...-policy-match` on the firewalls.
- **PAN-OS (direct)**: an admin with the built-in *Superuser (read-only)* role, or a custom Admin Role
  Profile with XML API *Operational Requests* (for `show`/`test`) and *Configuration* (used only for
  `get`/`show`, to read rule actions, NAT translations and address objects). Check in your
  environment that the role permits the `test ...-policy-match` commands.
- **Cisco**: a user restricted to `show` commands (TACACS+ command authorization or a privilege level
  that includes `show ip route`, `show ip cef`, `show ip interface`, `show ip arp`, `show ip access-lists`, `show ip nat statistics`, `show zone security`, `show ip inspect interfaces`). When a router has no route, Norn also asks `show ip bgp <dst>`, `show ip bgp summary` and `show ip static route` (the `vpnv4 vrf` forms for a VRF) to explain why; a role without them still works, those lines just say they could not be read.
- **Strata Cloud Manager**: a service account with a view-only role.

## Usage

The structure is `norn <service> <command> [options]`, like `aws <service> <command>`. Global
options (`--output`, `--query`, `--inventory`, `--no-color`, `--debug`) can go anywhere on the line.

```bash
# full trace
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --verbose          # hop details + every request/answer
Norn trace run -s 100.64.3.7 -d 10.20.1.50 -p 22 --application ssh --user alice
Norn trace run -s 10.1.1.10 -d 8.8.8.8 --protocol icmp
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --start-at core-rtr1

# scripting
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --output json
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --output json \
    --query 'Hops[?status==`BLOCK`].{node: node, why: summary, policy: policy}'
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --output text | grep ^HOP

# single-component lookups
Norn cisco show-route --device core-rtr1 -d 10.20.1.50
Norn cisco check-acl --device core-rtr1 --acl ACL_IN -s 10.1.1.10 -d 10.20.1.50 -p 443
Norn panos lookup-route --device fw-dc1 -d 10.20.1.50
Norn panos test-security-policy --device fw-dc1 -s 10.1.1.10 -d 10.20.1.50 -p 443
Norn panos test-nat-policy --device fw-dc1 -s 10.1.1.10 -d 203.0.113.10 -p 443
Norn panorama list-devices --connected-only
Norn panorama show-device --device fw-dc1          # queried serial (after HA), device-group chain
Norn panorama generate-inventory
Norn prisma list-security-rules --folder "Mobile Users"
Norn prisma test-security-policy --folder "Mobile Users" -s 100.64.3.7 -d 10.20.1.50 -p 443
Norn aws find-ip --ip 10.20.1.50
Norn aws describe-route --account app-prod --region us-east-1 --subnet-id subnet-0abc -d 10.1.1.10
Norn aws search-tgw-routes --account network --region us-east-1 --route-table-id tgw-rtb-0abc -d 10.1.1.10

# inventory
Norn inventory list
Norn inventory validate
Norn inventory resolve --ip 10.20.1.50 --aws
Norn inventory discover

# path maps
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --return
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --map trace.html --open
Norn viz render --input trace.json --out-file trace.svg
```

Return path: add `--return` to also trace the way back (destination to source) and compare the two paths. It is off
by default because it doubles the read-only queries. The result gets a `Return` section with a `Symmetry` verdict
(`SYMMETRIC`, `ASYMMETRIC`, `UNKNOWN`, `NOT_RUN`); in the web UI tick **Include return path**. A delivered forward
path whose reply is blocked by a stateless hop (NACL, route) exits `3`; an unverified return exits `4`; an asymmetric
path exits `0` with a warning naming the stateful device that sees one direction only. Norn does not read firewall
session tables, so a deny by a stateful firewall on the return flow is reported as unverified, not as blocked.
The `--map` file shows the forward path only.

Exit codes for `trace run`: `0` reachable or left the known network (internet / unmanaged next hop),
`3` blocked, `4` incomplete (something couldn't be evaluated, including a reachable or exited path
with an UNKNOWN hop), `1` error.

Cancelling: Ctrl-C during `trace run` stops the trace at the next safe point (before the next device or
API request, never mid-request), prints the hops found so far, and exits `4` (INCOMPLETE, reason
"cancelled by user") with no traceback. In the web UI, a running trace shows a **Cancel** button (next to
Trace and in the busy overlay; **Esc** in the overlay also cancels). A device or API request already sent
finishes first, bounded by its own timeout, so the stop is not instant. The result is shown as
Unverified (INCOMPLETE) with the hops found so far, never as reachable.

## Path maps

A NetBrain-style map of a trace: device icons left to right in path order, grouped into boxes for
on-prem sites, Prisma Access, AWS account + region, and VPC. Security groups and NACLs are drawn
as ✓/✕ badges on the link they guard, the way an interface ACL appears on a NetBrain map. Where
the flow stops, the line turns faded and dashed up to a "not reached" destination.

```bash
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --open                 # trace, then open the map
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --map ticket-1234.html
Norn trace run -s 10.1.1.10 -d 10.20.1.50 -p 443 --map ticket-1234.svg  # static image

# from saved traces
Norn trace run ... --output json > a.json
Norn viz render --input a.json --out-file a.html --open
Norn viz render --input a.json --input b.json --out-file both.html     # one page, trace picker
Norn trace run ... --output json | Norn viz render --out-file a.svg
```

Maps are written owner-only (mode 0600) and leave out hop evidence (raw device output) unless you
pass `--with-evidence`; such an HTML map shows a "contains device output: do not share" banner.
`--output json > file` is created by your shell, so `chmod 600` it or set `umask 077`.

- **`.html`** is one self-contained file that works offline (no CDN, fonts or external scripts):
  - drag to pan, scroll to zoom;
  - click any device, SG/NACL badge or link to see that hop's decision, policy, NAT and location,
    plus the raw read-only requests and answers;
  - the page opens on the first BLOCK or UNKNOWN hop;
  - there are buttons to download the SVG or the trace JSON;
  - `#trace=2&hop=10` in the URL opens a specific trace and hop.
- **`.svg`** is a static image for tickets and wikis. It includes the outcome, flow and reason as a
  header, and hovering any element shows its details.

Set `site:` on devices in the inventory to split on-prem into named boxes such as `DC1` or
`Branch-12`. The default is `On-prem`.

## Auto-discovery: `norn discover`

Instead of listing every device, account, network and tunnel in `inventory.yaml`, give Norn seeds and a scope and let
it learn the rest (decision D29, `docs/autodiscovery-spec.md`):

```yaml
panorama: {host: panorama1.mgmt.example.com, api_key_env: NORN_PANORAMA_API_KEY}
discovery:
  scope:
    login_prefixes: [10.255.0.0/16]      # the only addresses Norn may SSH to without Panorama or AWS naming them
  cisco: {seeds: [10.255.0.1], host_keys: pin_on_first_use}
  aws:
    base_account_id: "111111111111"
    organization_role_arn: arn:aws:iam::999999999999:role/NornOrgReader   # optional
    network_accounts: ["111111111111"]
    external_id_env: NORN_AWS_EXTERNAL_ID
  prisma: true
  schedule: 6h                           # Norn Central runs it on this schedule
```

```bash
norn discover run --dry-run      # every subject and request it would send; sends nothing
norn discover run                # ask Panorama, AWS, SCM and the in-scope routers; save the estate
norn discover show --entity devices
norn discover diff               # what changed since the last run; items that need a person first
norn discover export             # the effective inventory as YAML, to read or pin entries (never written for you)
norn discover hostkeys list      # SSH host keys pinned on first use
norn trace run ... --declared-only   # ignore everything learned
```

**What it learns:**
- firewalls from Panorama (HA pairs as one device), and their interfaces and routing engine;
- AWS accounts from Organizations, or from the owners of Transit Gateway attachments, with the regions that have VPCs;
- firewalls and routers running in AWS: their instance, when two of their addresses match it;
- GWLB endpoints;
- Cisco routers, from the seeds and their CDP/LLDP neighbours, logging in only inside `login_prefixes`;
- the gateway of each on-prem subnet;
- Prisma service connections and remote networks;
- tunnels and Direct Connect links, learned only when both ends agree.

**What you still declare:**
- credentials (environment variable names);
- Panorama;
- the Mobile Users pools;
- internet exits.

Anything you declare wins over what is learned. A disagreement is reported, never applied.

**New permissions:**
- `ec2:DescribeRegions` and three Direct Connect read calls, added to `iam/norn-readonly-policy.json` and the StackSet;
- for account listing, the separate `NornOrgReader` role in the management account
  (`deploy/iam/org-reader-role.yaml`), which can call `organizations:ListAccounts` and `DescribeOrganization` and
  nothing else.

## Route tables: `norn routes`

`trace run` follows one flow and asks each device whether it is allowed. `norn routes` answers a different
question: **what does every routing table say about this address or range?** It reads every IOS-XE, PAN-OS
and AWS (VPC and Transit Gateway) table once, through the same read-only clients, guards and audit log, and
then answers from those captures:

```bash
norn routes collect --out-dir captures                   # every table: one file per device or account/region
norn routes lookup 10.20.1.50 captures                   # what owns it, and the best route in every table
norn routes lookup 10.20.0.0/16 captures                 # routes equal to, inside or covering a range
norn routes lookup 10.20.1.50 captures --from core-rtr1  # walk the tables from one of them (or from a host)
norn routes build captures --out-file routes.html --open # one offline page: search, every table, a graph
norn routes diff yesterday/ today/                       # what changed in the routing between two collections
norn --demo routes build --open                          # the demo lab, collected and drawn
```

- **A route walk is not a trace.** It reads saved tables and nothing else: no ACLs, firewall policy, NAT,
  security groups or NACLs. Its outcomes have their own words: `local` (a connected or VPC-local route),
  `leaves` (out a gateway to something not collected), `blackhole`, `no-route`, `loop`, `unresolved`. Every
  walk ends with the `norn trace run` command that asks the devices for real. `routes lookup` exits 0 when it
  answered, 1 on an error and 2 on a usage error; the trace exit codes are for traces.
- **What changed** (`routes diff BEFORE AFTER`): routes added, removed or changed (next hop, protocol, state,
  distance and metric; a route's age is not a change), tables added or removed, and subnets, gateways or TGW
  attachments that moved to another table. Only what both sides collected is compared: an account, region or
  device that one side lacks is reported once as `not-collected`, and a table the collector said it could not
  read is `not-collected`, never `table-removed`. The diff says what changed, not why.
- **What owns an address** (AWS): instances, load balancers, endpoints, NAT gateways, RDS, Lambda and the rest,
  from the ENIs and each instance's Name tag and state (D22). Security groups are listed by name only.
- **Collected:** IOS-XE `show ip route` (and per VRF from `show vrf`); PAN-OS the route table of the device's
  routing engine; AWS per account and region: VPCs, subnets, route tables, TGWs and attachments, the routes of
  every associated TGW route table, VPN connections and gateways, peerings, NAT gateways, VPC endpoints, the
  prefix lists routes use, ENIs and instance names. Nothing new is asked for: every call was already allowed.
- **The page** is one self-contained file (0600) with no network access (`default-src 'none'`, scripts by hash).
  It holds every route and internal address: share it with care. Each table shows when it was collected; the
  header shows the oldest capture.
- **Captures** are plain files (`*.aws.json`, `*.panos.xml`, `*.iosxe.txt`, each 0600) plus
  `manifest.routes.json`, so `build` and `lookup` need no credentials. Saved command output and hand-assembled
  `aws ec2 describe-...` answers load too.
- **Limits:** a TGW route table no attachment is associated with is not shown (Norn's allowlist has no
  `DescribeTransitGatewayRouteTables`); internet gateways are shown by id; Cisco IPv6 tables are not read (no
  `show ipv6 route`). `docs/routes-spec.md` lists these and what each would need.

A larger example, five AWS accounts in two regions with planted mistakes, is in
`tests/fixtures/routes/multi-account/` (`norn routes build tests/fixtures/routes/multi-account/captures --open`).

## How each component is evaluated

**Cisco IOS-XE.** Ingress interface comes from the address the previous hop sent to (or the route back to
the source on the first hop). Norn reads the VRF and ACLs with `show ip interface`, finds the next hop with
`show ip cef [vrf X] <dst>` plus `show ip route` for the protocol, and evaluates the inbound and outbound ACLs
from `show ip access-lists`. On connected subnets it also checks ARP. If an ACL entry can't be evaluated
(object-groups, unparsed lines), it is listed instead of guessed. ECMP follows the first path and warns.

**PAN-OS (on-prem and EC2).** The firewall answers for itself: `show interface all` for zones, then
`test routing fib-lookup` (or `test advanced-routing fib-lookup` with `routing_engine: advanced`), then
`test nat-policy-match`. If there is a destination NAT, Norn redoes the route lookup on the translated
address to get the post-NAT zone, the same way PAN-OS picks the zone for security policy. Last comes
`test security-policy-match`. Without `--application`, a pass means "allowed at layer 4"; App-ID could
still block other applications.

Through Panorama, these same requests go to Panorama with `target=<serial>`, and Panorama forwards
them to the firewall. Panorama is never asked to run a policy test itself. Where it gets details:
- **Managed firewalls and HA state:** `show devices all`.
- **Device group membership:** `show devicegroups`.
- **Device-group parents:** `show dg-hierarchy`.

To show NAT translations and rule actions, Norn looks the matched rule up in three places, in
order: the firewall's local config, then the Panorama-pushed config on the firewall, then
Panorama's device-group chain (device group, its parents, then shared).

**Prisma Access.** Norn reads the folder's security rules (pre, then post) and their address and service
objects from Strata Cloud Manager, then does a first-match evaluation. Criteria it can't evaluate are reported:
App-ID without `--application`, user groups, URL categories, HIP, FQDN and dynamic objects. Prisma Access
routing (to a service connection, remote network, mobile users or the internet) comes from the inventory,
because the config API doesn't expose routing state.

**AWS.** Source/destination ENIs are found across all inventory accounts and regions. Each step is evaluated
in order:
- security groups (stateful, with prefix lists and SG references);
- NACLs at every subnet boundary, including the TGW-attachment-subnet rules from the AWS docs, plus a
  warning-level return-path check (ephemeral port 49152 or `--source-port`);
- subnet route tables (longest prefix match, prefix lists, blackholes);
- Transit Gateway route tables, using the attachment's association and `SearchTransitGatewayRoutes`,
  with AZ affinity and inter-region peering;
- GWLB endpoints, which hand the flow to the inventory VM-Series in inline mode and then resume from
  the endpoint subnet;
- routes to appliance ENIs, checking the source/dest check flag and the ENI's SGs, then the PAN-OS
  hop, then back into AWS from the firewall's egress ENI;
- NAT gateways (the source IP is rewritten), IGWs, VPC peering and VGWs;
- PrivateLink and Network Load Balancers: an interface endpoint (or an NLB's own ENI) is followed to the endpoint
  service's owner account, the NLB, its listener for the protocol and port, the target group and its targets, and
  the flow is rewritten (target address and port; the source becomes the NLB node unless the client address is
  preserved, which PrivateLink never does). Several target groups or targets, no healthy target and cross-zone
  mismatches are WARN; an owner account outside the inventory is UNKNOWN. Internal NLBs with instance or IP targets only.

## Limitations

- Paths are followed one at a time; with ECMP only the first path is traced (and flagged).
- The TGW/VPC side is evaluated from configuration and route tables (like Reachability Analyzer). It
  doesn't use flow logs.
- Cisco: no ZBFW, PBR, or NAT evaluation. Object-group ACL entries are reported as uncertain.
- PAN-OS: the official PAN Ansible collection notes the XML API may not support
  `test advanced-routing fib-lookup` on some versions. In that case the hop shows an error.
  App-ID, URL filtering and threat profiles aren't simulated.
- Prisma Access: config-based evaluation, not a live policy test. The rule order returned by SCM is
  taken as evaluation order.
- IPv4 is the focus. IPv6 routes and SG/NACL entries are matched, but Cisco/PAN IPv6 lookups aren't.
- Not supported yet: ALB/CLB/GWLB listeners and ALB target groups, cross-region PrivateLink, AWS Cloud WAN,
  Local/Carrier gateways, and Direct Connect gateway internals
  (DX attachments are followed through `links`).
