# Auto-discovery: Norn learns the estate instead of reading it from a hand-written YAML

Status: APPROVED (2026-12-09), D29. The owner's decisions are in section 13; the interfaces the work packages build
against are in section 16. It extends D18 (learned links) to
everything the inventory declares today, and amends D5 ("topology comes from a YAML inventory"). Where this text and
`docs/discovery-spec.md` disagree about links, that spec stays in force until section 15's milestone AD5 replaces it.

## 1. Goal, and what "self-healing" means here

Today `inventory.yaml` must name every router and firewall, every AWS account and its role, every on-prem network and
its gateway, every firewall that runs in AWS, the Prisma Access pools and prefixes, and every tunnel and Direct
Connect link. It goes stale the day someone adds a VPC, a firewall or a tunnel, and a stale inventory gives wrong or
incomplete traces.

The goal: the owner writes **seeds, scope and credentials**; Norn learns the rest from the systems themselves, keeps
it current on a schedule, notices what changed, and keeps working from what it learned.

"Self-healing" means Norn's **model** of the network heals:

- A new firewall in Panorama, a new account in the AWS Organization or a new tunnel appears in Norn's estate after the
  next run, without anyone editing YAML.
- Something that disappears is marked missing, then gone, and stops being used. A source that fails to answer never
  counts as "gone" (failure is not absence).
- A trace that runs into an address Norn does not know leaves a **lead**, and the next run looks at it.
- Every change between runs is a reviewable **drift** record.

It never means changing the network. Norn stays read-only (D3), and it never writes `inventory.yaml` (D18). It can
print a YAML export for people who want to pin something.

## 2. Where each hand-written fact comes from

| Inventory today | Learned from | Trust rule (section 4) | New read-only access? |
|---|---|---|---|
| `panorama:` | stays a seed (host, key variable) | | no |
| `devices:` PAN-OS (serial, HA) | Panorama `show devices all` (C11) | registry: one source | no |
| `devices:` PAN-OS details (virtual router, advanced routing, zones) | the firewall itself: `show interface all` (C2), `show system info` (C1) | device's own session | no |
| `devices:` Cisco IOS-XE | seeds plus CDP/LLDP neighbours inside the login scope (6.3) | lead, then device's own session | **yes** (13.1) |
| `devices[].aws:` (firewall or router running in AWS: account, region, instance) | the appliance's interface addresses matched to EC2 network interfaces | join: two independent matches (6.2) | no |
| `devices[].aws.gwlb_endpoints`, `gwlb_zone` | instance -> GWLB target group -> endpoint service -> endpoints; zone of the matching interface | registry chain plus device | no |
| `addresses:` and `norn inventory discover` | every device's interface addresses (as today, every run) | device's own session | no |
| `networks:` (prefix -> gateway) | connected routes in the route tables `norn routes collect` already reads; FHRP for shared subnets | device's own session; ambiguity = UNKNOWN | FHRP commands only (13.1) |
| `aws.accounts`, regions, role ARNs | AWS Organizations, else Transit Gateway attachment owners, else declared; role ARN by naming convention | registry | **yes** (13.2) |
| `prisma_access:` service connections, remote networks and their prefixes | SCM (endpoints already allowed) | registry | no |
| `prisma_access.mobile_users.ip_pools` | SCM Mobile Users settings | registry | **yes** (13.3) |
| `links:` tunnels, AWS VPN, Prisma | D18 joins, unchanged | two sources or nothing | no |
| `links:` Direct Connect | DX virtual interface addresses joined to the router's interface and BGP neighbour | two sources or nothing | **yes** (13.2) |
| `links:` internet exits (`external:` labels) | stay declared in version 1; an undeclared exit still ends EXITED, unlabelled | | no |
| `defaults:` credentials | stay declared (names of environment variables, D4) | | no |

The engine and drivers do not change: they keep reading one `Inventory` object. Discovery builds that object from what
was declared plus what was learned (section 9).

## 3. Rules

Kept, from AGENTS.md and D18: read-only through the existing guards plus a narrower discovery allowlist; credentials
only from environment variables; never guess (ambiguous means UNKNOWN); device output is untrusted text; secrets are
cut by keep-lists before cache, evidence or audit; declared facts win and a disagreement is reported, never applied; a
failed query is not evidence of absence; budgets, caps and a deadline on every run; device slots (`norn.limits`)
shared with traces; no demo branches (the lab plugs in under the transport seams); everything audited, in audit mode
`discover`.

Changed (owner decision 13.A): D18's "no login to a device the inventory does not name" becomes **Norn contacts only
what an authoritative source names (section 4), or an address inside the owner's declared login scope**. A neighbour
advertisement alone never causes a login outside that scope.

New:

- **One discovery run at a time** per store (a lock file; Norn Central's scheduler already serialises jobs).
- **Nothing learned is used until it is complete.** A run writes a new generation; traces switch to it only after it
  is saved whole.
- **Discovery never runs inside a trace.** A trace reads the last saved generation and may leave leads. It never
  sends a discovery request, so trace latency and the trace's request footprint stay as they are.

## 4. Trust model

| Kind of source | Examples | What one answer can establish |
|---|---|---|
| Registry | Panorama's managed devices, the AWS APIs (Organizations, EC2, ELB, Direct Connect), SCM | that its own objects exist, with their attributes |
| Device's own session | an authenticated SSH or XML API session to the device | the device's identity (serial), interfaces, addresses, VRFs, routes, tunnels |
| Lead | a CDP/LLDP neighbour, a next hop no known device owns, a trace that ended EXITED on an unknown address | nothing: it is a reason to look, never a fact |
| Join | two of the above agreeing on both ends | links (D18), an appliance's place in AWS, a Direct Connect link |

Identity comes from authenticated answers only, never from a name a neighbour advertises:

| Entity | Identity key | Display name |
|---|---|---|
| PAN-OS firewall | serial (Panorama or the firewall's `show system info`) | hostname |
| Cisco IOS-XE | serial from `show version` / `show inventory`, read in Norn's own session | hostname |
| AWS account, instance, attachment | account id, instance id, attachment id | `Name` tag, display only (D18) |
| Prisma object | SCM object id | SCM name |

A learned device's inventory name is its hostname in lower case when that matches `[a-z0-9][a-z0-9._-]{0,62}` and
no other device has it; otherwise `<platform>-<serial>` (`panos-013201000101`, `cisco-FDO2231A0BC`). An HA pair is
one device: its key uses the lower of the two serials, so a failover changes nothing. Its name is the two lower-case
hostnames' longest common prefix with trailing `-`, `_` and `.` removed, when that is at least 3 characters (`fw-dc1-a`
and `fw-dc1-b` give `fw-dc1`), else the lower serial's hostname. A declared device with the same identity keeps its
declared name. Identity is the serial. A declared device without a serial is also the same device when its `host` is
the management address discovery logged in at and read the serial from. That holds only when exactly one declared
device of that platform has that host, and only one learned device answered there. Otherwise the two stay separate
and the clash is recorded for review. This keeps an inventory written by hand (routers named by address) from gaining
a learned copy of each router when discovery is turned on. Names are given in a fixed order (declared names first, then learned keys sorted), so they are stable
between runs.

## 5. The estate model

The estate is a set of entities (Device, Address, Network, Account, Region, AwsAppliance, PrismaObject, Link) plus
Leads and Candidates. Each entity carries:

- **Provenance:** for each source, its kind and subject, the run id, and when it was seen. The digest-only rule of
  D18 applies: raw output is never stored.
- **State:** `active`, `stale` (not confirmed for two schedule intervals, 12 h by default; a learned link keeps
  `links.ttl_fresh`, as in D18), `missing` (its source answered and did not list it,
  for fewer than `missing_runs` runs), or `gone` (missing for `missing_runs` runs; kept for `gone_days`, then
  dropped).
- **first_seen, last_seen, last_confirmed** and the generation that last changed it.

Only `active` and `stale` entities reach the effective inventory. Stale ones are marked WARN in trace output, as stale
learned links are today.

Store: `<cache_dir>/estate.json` for the CLI, and `<data_dir>/estate/` for Norn Central. Files are written atomically
with mode 0600 and never followed through a symlink, as `topology.json` is today, and checked against a schema and a
size cap on load. The store keeps the current generation in full plus the drift records of the last 50 runs.
`topology.json` is folded in: its links become the estate's links (migration in AD5).

## 6. Discovery per platform

### 6.1 AWS

1. **Accounts** (decision 13.C):
   - AWS Organizations `ListAccounts`, from the management account or a delegated administrator, through a separate
     role named in the seed. It lists only `ACTIVE` accounts.
   - Without Organizations: the owner accounts of the Transit Gateway VPC attachments in the declared network
     accounts (`DescribeTransitGatewayAttachments`, already allowed), plus any declared accounts.
   - The role in each account follows `role_name` (default `NornReadOnly`), with the external ID variable from the
     seed. An account whose role cannot be assumed becomes a Candidate, "seen, no access", which tells the owner
     where to deploy the StackSet. It is never an error for the run.
2. **Regions:** `DescribeRegions` per account, then the regions where `DescribeVpcs` returns at least one VPC. The
   owner can cap the list with `regions:`.
3. Nothing inside a VPC is stored. Traces read VPCs, subnets, route tables, security groups and NACLs live, as today
   (D2). The estate needs only the account and region list, the appliances, and the link ends.

### 6.2 PAN-OS through Panorama

1. `show devices all` (C11) gives the serial, hostname, management IP, model, HA state and peer, connection state
   and device group. The rules of `panorama generate-inventory` apply: only connected firewalls, and the active
   member stands for its HA pair.
2. Per firewall, through Panorama with `target=<serial>`, or directly with `via: direct`:
   - `show system info` (C1) gives the serial (checked against Panorama's) and whether advanced routing is on, which
     becomes `routing_engine`.
   - `show interface all` (C2) gives interfaces, zones, virtual or logical routers, and addresses.
3. **Firewalls running in AWS** (VM-Series), and Cisco routers running there (Catalyst 8000v):
   - The appliance's interface addresses are matched against EC2 network interfaces in every account and region.
     Its management address is used too when it is a private IP.
   - The mapping is learned only when at least two of the appliance's addresses resolve to network interfaces of
     the same instance. Overlapping private address space is the norm across VPCs, so one match means nothing.
   - Any other result is a Candidate with every match listed, and the device stays on-prem in the effective
     inventory (UNKNOWN where it matters, never a guess).
4. **GWLB:**
   - The instance's target groups (`DescribeTargetGroups` and `DescribeTargetHealth`, both allowed) lead to the
     Gateway Load Balancer.
   - The load balancer leads to its endpoint service (`DescribeVpcEndpointServiceConfigurations`), and the service
     to its endpoints in every account (`DescribeVpcEndpoints` filtered by service name).
   - `gwlb_zone` is the zone of the firewall interface whose address sits on the network interface in the target
     group's subnet.

### 6.3 Cisco IOS-XE (decisions 13.A and 13.B)

There is no registry for routers, so discovery starts from **seeds** (addresses) and walks neighbours, but only
inside `scope.login_prefixes` and never inside `scope.exclude`.

1. For each address to visit: open an SSH session with the platform's default credentials, then read the device's
   identity from `show version` (and `show inventory` if `show version` has no serial).
   - Two addresses that answer with one serial are one device, reached by its first management address.
2. Read `show ip interface brief`, `show vrf` and the tunnel commands (as D18 does), plus the FHRP state (`show
   standby brief`, `show vrrp brief`) and the neighbours (`show cdp neighbors detail`, `show lldp neighbors detail`).
3. **A neighbour's management address** becomes a lead.
   - Inside the scope, it is visited in the same run, up to `max_depth` hops from a seed (default 3) and
     `max_devices` in all.
   - Outside the scope, it is recorded as a Candidate, never visited.
4. **SSH host keys, the main risk** (decision 13.B):
   - A device the crawler logs into receives the read-only credentials. An attacker who can place a host inside the
     scope and get it advertised could collect them.
   - `ssh_strict: true` stays the default, so the host key must already be known.
   - The proposed option is trust-on-first-use inside the scope: Norn pins the key the first time, refuses and raises
     a drift alert if it ever changes, and audits each first use. Section 12 explains the trade-off.
5. Two authentication failures stop the credential for the run, as D18 does today, so discovery cannot lock out the
   estate's accounts.

### 6.4 Prisma Access

SCM endpoints already allowed give the service connections and remote networks, with their subnets. The Mobile Users
IP pools need one more read-only endpoint (13.3). The zones (`users`, `internal`, `internet`) stay declared: they are
naming choices, not facts in SCM.

### 6.5 Networks (where a trace starts)

`networks:` maps a prefix to the device that is its gateway, so a trace knows where traffic from an on-prem address
first hits Norn's view.

1. Every connected route (Cisco `C`, PAN-OS connected) in the route tables that `norn routes collect` reads with the
   existing allowlist. Discovery calls the same collectors.
2. A prefix connected on exactly one device: that device is its gateway, with the VRF the route is in.
3. A prefix connected on more than one device:
   - The FHRP active router (HSRP or VRRP state from 6.3) is the gateway.
   - Without FHRP data, all of them are listed and the network's gateway is UNKNOWN. A trace from inside it asks for
     `--start-at` and names the candidates.
4. Point-to-point transit subnets (/30, /31, /127) are kept for address ownership but marked `transit`. A trace
   rarely starts inside one, and if it does the rule above still applies.
5. AWS owns its subnets: a connected prefix on a device that is an AWS appliance, or inside any learned VPC CIDR, is
   never a learned network. A trace from there starts from the EC2 network interface, as it does today.
6. Host routes (/32, /128), link-local and loopback interfaces are never networks.
7. A declared network wins (section 9), and a learned network inside a declared one is dropped.

### 6.6 Links

The D18 joins are unchanged: a device tunnel to an AWS VPN, to a Prisma service connection, or to another device's
tunnel, learned only when two sources agree. One new join:

- **Direct Connect:**
  - Learned when the virtual interface's customer address (`DescribeVirtualInterfaces`) equals an address on a known
    router's interface, **and** that router has a BGP neighbour at the virtual interface's Amazon address (`show ip
    bgp summary`, already allowed).
  - The far end is the Direct Connect gateway's Transit Gateway attachment (`DescribeDirectConnectGatewayAttachments`
    to `DescribeTransitGatewayAttachments`), or the virtual private gateway.
  - Only one of the two agreeing gives an inferred link, which never forwards a trace.

**Candidates.** An address that is no inventory object is recorded, never contacted: a tunnel peer no known device owns,
and an AWS Site-to-Site VPN none of whose tunnels a device tunnel matched, whose customer gateway address no known
device owns ("AWS has a VPN to 198.51.100.10 and I know no device there"; seen by the AWS subject that read it, with
the tunnels-up count). The links source reports each as a `candidate` fact on its `links:<subject>`, so the Estate page
lists them; the subject covers `candidate`, so one no longer seen moves towards missing, and a failed subject changes
nothing.

Internet exits stay declared in version 1. Labelling an exit "Internet (ISP-A)" is a naming choice, and a default
route alone does not say which ISP is behind it.

## 7. One run

```
1. Lock, load seeds and policy, new run id, audit.mode("discover").
2. Registries, in parallel: Panorama, AWS accounts -> regions, SCM.           (Unanswered on failure)
3. Device sessions: Panorama firewalls, Cisco seeds and in-scope leads
   (breadth first, max_depth, max_devices, device_sessions at a time, device slots, per-device budget).
4. Route tables for network discovery (the routes collectors, same budget).
5. AWS appliance mapping, GWLB chains, Direct Connect.
6. Joins (pure): links, appliance mappings, network gateways.
7. Resolve (pure): new generation = previous estate + observations, with state transitions (section 5);
   a subject that did not answer keeps its previous entities unchanged.
8. Diff (pure) against the previous generation -> drift records.
9. Save atomically; audit "end run=<id> subjects=.. answered=.. added=.. changed=.. missing=.. gone=..".
10. Summary. Exit 0 if every subject answered, 4 if any did not, 1 on error (as `topology crawl`).
```

`--dry-run` stops after step 1 and prints every subject it would contact and every request it would send.

## 8. The self-healing loop

- **Schedule:**
  - In Norn Central, the existing schedule mechanism runs a `discover.run` job, every 6 hours by default and on
    from the start once a `discovery:` section exists. An admin can also press "Run now".
  - From the CLI, `norn discover run` runs once; cron is the owner's choice.
- **Drift:** each run's added, changed, missing and gone entities, new candidates and resolved leads.
  - Shown by `norn discover diff`, on Norn Central's Estate page, and as one audit event per run.
  - Drift that needs a person goes at the top: a changed SSH host key, an appliance mapping that became ambiguous, an
    account that lost access, or a declared fact that disagrees with a learned one.
- **Leads from traces:**
  - A trace that ends EXITED on a next hop owned by no known device records a lead (the address, the device that
    pointed at it, the time) when the address is inside the login scope or in a known AWS account's address space.
  - The next run visits it. The trace itself only says "not in Norn's estate (lead recorded)".
- **Missing and gone:** see the states in section 5. `missing_runs` defaults to 2 and `gone_days` to 30.
- **Pinning and ignoring:**
  - A declared entry pins a fact.
  - `discovery.ignore:` (addresses, prefixes, serials, accounts) keeps something out of the estate and out of every
    login. It is the owner's lever when a device must never be contacted.

## 9. The effective inventory

`load_inventory()` keeps reading the file. When the file has a `discovery:` section and a saved estate exists, it then
builds the effective inventory: the declared entries, plus learned entries whose identity matches nothing declared.

- **A declared entry wins, field by field.** A declared device with a serial absorbs the learned facts it does not set
  (addresses, `aws:` block, routing engine). A learned value that disagrees with a declared one is a drift record.
- **Every learned entry carries its provenance** to output. A trace hop on a learned device says so (`fw-aws-1
  [learned 2h ago]`), and the path map and inspector show where a fact came from.
- **`--declared-only`** on `trace run` (replacing `--no-learned`, which stays as an alias) ignores the estate entirely.
- **Without a `discovery:` section nothing changes:** the inventory is exactly the file, as today. This keeps every
  existing inventory and test valid.

## 10. The inventory file with discovery (seed form)

```yaml
defaults:                         # unchanged: names of environment variables only
  cisco_iosxe: {username_env: NORN_CISCO_USERNAME, password_env: NORN_CISCO_PASSWORD, ssh_strict: true}
  panos: {api_key_env: NORN_PANOS_API_KEY, verify_tls: true}
panorama: {host: panorama1.mgmt.example.com, api_key_env: NORN_PANORAMA_API_KEY}
discovery:
  scope:
    login_prefixes: [10.255.0.0/16]          # the only addresses Norn may SSH to without a registry naming them
    exclude: [10.255.9.0/24]
  cisco:
    seeds: [10.255.0.1, 10.255.0.2]
    max_depth: 3
    host_keys: known_hosts                   # or: pin_on_first_use (decision 13.B)
  aws:
    base_account_id: "111111111111"
    organization_role_arn: arn:aws:iam::999999999999:role/NornOrgReader   # optional (decision 13.C)
    network_accounts: ["111111111111"]       # where Transit Gateways live (account discovery without Organizations)
    role_name: NornReadOnly
    external_id_env: NORN_AWS_EXTERNAL_ID
    regions: auto                            # or a list
  prisma: true                               # read SCM (credentials as today)
  schedule: 6h                               # Norn Central only
  missing_runs: 2
  gone_days: 30
  ignore: [10.255.7.7, "001801000099"]
  limits: {timeout: 1800, max_devices: 500, device_sessions: 4, aws_concurrency: 8, max_accounts: 300}
  links: {use_learned: true, ttl_fresh: 3600, ttl_max: 86400}    # the old `topology:` section (still accepted)
devices: []                                  # optional now: anything here pins or adds
```

## 11. Interfaces

- **CLI:**
  - `norn discover run [--dry-run] [--only aws|panos|cisco|prisma|links]`.
  - `norn discover show [--entity devices|networks|accounts|links|candidates|leads]`, `diff [--run N]`, `export`
    (YAML of the effective inventory, printed, never written over the inventory), and `clear`.
  - `norn topology crawl` stays as an alias of `discover run --only links`, and `inventory discover` as an alias of
    `discover run --only addresses`.
- **Norn Central:**
  - Job kind `discover.run` (admin) and the schedule `discover`.
  - An Estate page: entities with state and provenance, the drift timeline, candidates, leads.
  - On the Trace page's map, learned devices and links are drawn in a distinct style, with their age and stale ones
    dimmed. This also answers the earlier finding that learned links are not drawn.
- **`norn serve`:** reads the estate like the CLI and draws it the same way. It has no discovery trigger, as D18 keeps.

## 12. Security review of the new surface

| Threat | Control |
|---|---|
| A host placed inside the login scope collects Cisco credentials | Login only inside `login_prefixes`. Host keys must be known (`known_hosts`) unless the owner picks pin-on-first-use. With pinning, every first use is audited and shown as drift, and a changed key is refused. Credentials are read-only accounts (Hard rule 4). The owner keeps `login_prefixes` to management networks only. |
| A neighbour advertises a false identity | Identity comes from Norn's own authenticated session (serial). Advertised names are display-only and never used for logic. |
| A registry or device returns hostile text | Parsing is unchanged: control characters stripped, lengths capped, join keys only from IPs and safe tokens, escaped everywhere. |
| Overlapping private address space maps an appliance to the wrong instance | Two independent matches on one instance, or UNKNOWN. |
| A large Organization makes discovery hammer AWS | `max_accounts`, `aws_concurrency`, per-call deadline, region pruning, one run at a time. Describe calls are free; throttling is retried with backoff and is never read as "missing". |
| Lockouts | Two failures stop a credential for the run; per-device cooldown persisted (D18). |
| A wrong learned fact silently changes traces | A declared entry wins. Each learned fact is visible in trace output with its age. Ambiguity gives UNKNOWN. `--declared-only` is always available. A generation is used only when saved whole. |
| Estate file tampered with | 0600, atomic write, no symlinks, schema and size checks on load (as `topology.json`). |
| A discovery run becomes a way in | No web route starts discovery in `norn serve`. In Norn Central only admins can, as a job with fixed argv (C7). |
| Secrets in answers (VPN keys, DX BGP auth keys) | Keep-lists extended to the new AWS answers. `DescribeVirtualInterfaces` returns `authKey`, which the keep-list drops before cache, evidence and audit. |

## 13. Decisions (made 2026-12-09)

| | Decision | Owner's answer |
|---|---|---|
| A | Contact rule | **Yes, within scope**: what Panorama or AWS names, plus addresses inside `login_prefixes` |
| B | SSH host keys for discovered routers | **Pin on first use** inside the scope; first use is drift for review; a changed key is refused |
| C | AWS accounts | **Organizations** through `NornOrgReader`, **Transit Gateway attachment owners** as the fallback |
| D | New read-only access | **13.1 Cisco and 13.2 AWS approved. 13.3 SCM not approved**: Mobile Users IP pools stay declared |
| E | SCM keep-list | **`subnets` kept** for service connections and remote networks (strings only), approved later the same day |

The text of the options as they were put to the owner:

- **A. Contact rule.** Allow logins to devices an authoritative source names (Panorama's firewalls, AWS) and to
  addresses inside `login_prefixes`, replacing D18's "only what the inventory names". Recommended: yes, it is the
  goal, and the scope keeps it bounded.
- **B. SSH host keys for discovered routers.** `known_hosts` only (safest; adding a router also means adding its key),
  or pin-on-first-use inside the scope (self-healing, with the risk in section 12). Recommended: pin-on-first-use
  inside the scope, with first use as drift that needs a person.
- **C. AWS account discovery.** Organizations through an `NornOrgReader` role in the management account (complete; one
  more role to deploy), Transit Gateway attachment owners (no new access; misses accounts not attached to a TGW), or
  declared only. Recommended: Organizations when available, TGW owners as the fallback.
- **D. The new read-only access in 13.1 to 13.3.** Every addition needs the owner's approval (AGENTS.md).

### 13.1 Cisco (discovery allowlist only, never the trace allowlist)

`show cdp neighbors detail`, `show lldp neighbors detail`, `show inventory`, `show standby brief`, `show vrrp brief`.

### 13.2 AWS (allowlist, the packaged session policy, `iam/norn-readonly-policy.json`, StackSet and Terraform)

- `ec2:DescribeRegions`.
- `directconnect:DescribeVirtualInterfaces`, `directconnect:DescribeDirectConnectGateways`,
  `directconnect:DescribeDirectConnectGatewayAttachments`. The keep-list drops `authKey`.
- `organizations:ListAccounts` and `organizations:DescribeOrganization`, only for the separate `NornOrgReader` role
  (decision C), never added to `NornReadOnly`.
- The session policy grows by about 200 characters, to about 1,250 of 2,048.

### 13.3 Strata Cloud Manager

One GET endpoint for the Mobile Users IP pools (the exact path to be confirmed against the SCM API reference before
it is added). **Not approved (2026-12-09):** `prisma_access.mobile_users.ip_pools` stays declared.

## 14. To verify on real equipment

The parsers for the new commands (CDP/LLDP detail, `show inventory`, HSRP/VRRP brief), the `show system info`
advanced-routing field, the Direct Connect answer shapes, the SCM Mobile Users endpoint, and how long a run takes for
a real Organization. As with D18's V20 to V23, the parsers are written to the documented formats and are the first
thing to check against real output.

## 15. Milestones

| | What | Needs |
|---|---|---|
| AD0 | Estate model, store, generations, drift, effective inventory, `discover show/diff/export/clear`, `--declared-only`; the existing link crawl and address cache feed it | nothing new |
| AD1 | Panorama firewalls and their details; AWS appliance mapping and GWLB chains | A |
| AD2 | AWS accounts and regions | A, C, D (13.2) |
| AD3 | Networks from connected routes; FHRP | D (13.1, FHRP part) |
| AD4 | Cisco seeds and neighbour walk, host-key policy | A, B, D (13.1) |
| AD5 | Links: the D18 crawl over learned devices, Direct Connect, learned links mirrored in the estate (`topology.json` stays the store traces read) | D (13.2, DX part) |
| AD6 | Leads from traces; Central `discover.run` schedule, Estate page, learned devices and links drawn on the maps | AD0 |
| AD7 | Prisma service connections and remote networks from SCM (pools stay declared) | nothing new |

Each milestone ends with the demo lab extended to cover it, the never-guess cases tested (ambiguous mapping, two
gateways, a source that fails), and the full suite passing. The golden test of D18 grows to cover the whole estate:
**with every hand-written entry except seeds removed from the lab's inventory, a discovery run rebuilds an effective
inventory under which every demo preset keeps its outcome.**

## 16. Interfaces between work packages

Every package builds against these names. AD0 creates them, with stub source modules that return nothing; later
packages fill in their own source module and nothing else of AD0's, unless a change is listed in their report.

### 16.1 Facts (`src/norn/discovery/estate.py`)

```python
@dataclass(frozen=True)
class Fact:
    kind: str                     # device | address | network | account | appliance | link | prisma | hostkey
                                  # | candidate | lead
    key: str                      # identity within the kind (table below)
    data: Mapping[str, Any]       # JSON-safe; frozen (tuples, MappingProxyType)

@dataclass(frozen=True)
class Observed:
    fact: Fact
    digest: str                   # sha256 hex of the parsed fragment the fact came from (D18: no raw output kept)

@dataclass(frozen=True)
class SubjectResult:
    subject: str                  # what was asked: "panorama", "panos:<serial>", "cisco:<address>",
                                  # "aws-org", "aws:<account>", "aws:<account>/<region>", "scm", "routes:<device>", "join"
    answered: bool
    observed: tuple[Observed, ...] = ()
    covers: tuple[str, ...] = ()  # fact kinds this subject speaks for: a fact of such a kind that this subject
                                  # reported before and not now loses this subject's support (section 5)
    error: str | None = None      # safe one-line reason when not answered
```

| kind | key | data |
|---|---|---|
| device | `panos:<serial>` or `cisco:<serial>` | `platform` (`panos`\|`cisco_iosxe`), `hostname`, `serial`, `mgmt` (IP or None), `via` (`panorama`\|`direct`\|`ssh`), `ha_peer` (serial or None), `ha_state`, `routing_engine` (`legacy`\|`advanced`\|None), `virtual_routers` (list), `vrfs` (list), `model`, `version` |
| address | `<ip>@<device key>` | `ip`, `device` (device key), `interface`, `vrf` (VRF or virtual router, or None), `prefix_len` |
| network | `<prefix>\|<vrf or empty>` | `prefix`, `vrf`, `connected_on` (device keys), `gateway` (device key or None), `transit` (bool), `via` (`connected`\|`fhrp`) |
| account | `<account id>` | `account_id`, `name`, `role_arn`, `regions` (list), `access` (`ok`\|`no_access`), `source` (`organizations`\|`tgw`) |
| appliance | `<device key>` | `device`, `account_id`, `region`, `instance_id`, `gwlb_endpoints` (list), `gwlb_zone` (or None) |
| link | D18 link id | the D18 link as stored in `topology.json` today |
| prisma | `service_connection:<name>` or `remote_network:<name>` | `kind`, `name`, `prefixes` (list) |
| vpc | `<vpc id>` | `vpc_id`, `account_id`, `region`, `cidrs` (list): only to keep AWS subnets out of `networks` (6.5) |
| hostkey | `<address>` | `address`, `key_type`, `fingerprint` (`SHA256:...`), `key` (base64), `pinned_at`, `device` (device key or None) |
| candidate | `<what kind>:<what>` | `what`, `seen_by`, `note` |
| lead | `<address>` | `address`, `from` (device key or None), `origin` (`trace`\|`neighbor`), `at` |

### 16.2 Estate, resolve, diff, store (`estate.py`, `estate_store.py`)

```python
@dataclass
class Entity:
    fact: Fact
    state: str                    # active | stale | missing | gone | expired
    support: dict[str, float]     # subject -> when it last reported this fact
    first_seen: float
    last_confirmed: float
    missing_runs: int
    changed_gen: int

@dataclass
class Estate:
    generation: int
    run_id: str
    at: float
    entities: dict[tuple[str, str], Entity]   # (kind, key)
    drift: list[dict]                         # last 50 runs: run_id, at, added, changed, missing, gone, back, review

def resolve(previous: Estate | None, results: list[SubjectResult], policy: DiscoveryPolicy, now: float,
            run_id: str) -> Estate                                    # pure
def diff(previous: Estate | None, current: Estate) -> dict             # pure; the drift record of this run
def usable(estate: Estate, kind: str) -> list[Entity]                  # active and stale entities of a kind

estate_path() -> Path                     # $NORN_ESTATE, else cache_dir() / "estate.json"
load_estate(path=None) -> Estate | None   # never raises: an unusable file is ignored with a warning
save_estate(estate, path=None) -> None    # atomic, 0600, O_NOFOLLOW, size cap
run_lock(path=None)                       # context manager: one run at a time (fcntl), DeviceError if held
```

State rules (section 5): reported now means `active`; not confirmed for `policy.fresh_for(kind)` (two schedule
intervals; `links.ttl_fresh` for links) means `stale`. A state is also read as of the time it is used
(`estate.state_now`, `usable(estate, kind, policy, now)`): the estate is read for hours after a run, so an active fact
ages to stale or expired at trace time without waiting for the next run. `Entity.state_at` records when the state
last changed (gone and expired entities are dropped `gone_days` after it). A subject that reports a fact always
supports it; `covers` only limits the kinds a subject can mark absent. Each source module exposes `SOURCE`; `GROUPS`
in `sources/__init__.py` maps the `--only` names to sources. If every
subject in `support` answered without the fact, `missing_runs` grows by one and the entity is `missing` until it
reaches `missing_runs` (the policy value), then `gone`. A subject that did not answer changes nothing. Not confirmed
for `unconfirmed_days` (default 14) means `expired`. `gone` and `expired` entities are dropped after `gone_days`.

### 16.3 Policy (`inventory.py` parses `discovery:` into `discovery/policy.py` `DiscoveryPolicy`)

Fields as in section 10: `scope.login_prefixes`, `scope.exclude`, `cisco.seeds`, `cisco.max_depth`, `cisco.host_keys`
(`known_hosts`\|`pin_on_first_use`), `aws.*`, `prisma`, `schedule`, `missing_runs`, `gone_days`, `unconfirmed_days`,
`ignore`, `limits.*`, `links.*` (the old `topology:` section, still accepted at the top level).
`DiscoveryPolicy.may_login(address) -> bool` is the one scope check every source uses. `Inventory.discovery` holds
the policy, or None.

### 16.4 Sources (`src/norn/discovery/sources/`)

```python
@dataclass
class RunContext:
    inv: Inventory                      # the declared inventory
    policy: DiscoveryPolicy
    previous: Estate | None
    run_id: str
    now: float
    deadline: Deadline
    found: dict[str, list[Fact]]        # facts reported so far this run, by kind (later sources read earlier ones)
    leads: list[Fact]                   # open leads (from the previous estate and from traces)

class Source(Protocol):
    name: str
    def plan(self, ctx: RunContext) -> list[str]            # for --dry-run: one line per request it would send
    def run(self, ctx: RunContext) -> list[SubjectResult]   # never raises for a subject's failure
```

Order (`sources/__init__.py` `ORDER`): `panorama`, `aws_accounts`, `prisma`, `panos`, `cisco`, `aws_appliances`,
`networks`, `links` (appliances first: networks needs them, 6.5 rule 5). `sources/run_inventory.py` gives a source the
inventory as this run knows it so far (declared, plus the previous estate and this run's facts). AD0 ships each as a stub module with `plan()` returning `[]` and `run()` returning `[]`.
`addresses` are not a separate source: `panos` and `cisco` report them from the same sessions.

### 16.5 Effective inventory (`discovery/effective.py`)

```python
def effective_inventory(declared: Inventory, estate: Estate | None) -> Inventory
```

- Declared wins field by field (section 9).
- Learned devices get unique safe names (section 4).
- Addresses go into `Inventory.discovered`, or into `ambiguous` when two devices claim one.
- Networks with a gateway become `Network` entries. Ambiguous ones go into the new `Inventory.unresolved_networks`
  (prefix -> device keys), which `engine.locate_source` turns into an error naming the candidates and asking for
  `--start-at`.
- Accounts become `AwsAccount`s and appliances become device `aws:` blocks.
- Prisma facts are added to `PrismaConfig` remote networks and service-connection routes.
- `Inventory.learned` holds `name -> {"state", "last_confirmed", "sources"}` for output.
- Links stay on the existing `TopologyView` path until AD5.
- `load_inventory()` calls it when the file has a `discovery:` section and an estate is saved. `trace run
  --declared-only` (alias `--no-learned`) and `serve --declared-only` skip it.

### 16.6 Allowlists and IAM (done 2026-12-09, before the packages start; tests in `tests/test_autodiscovery_guards.py`)

IDs G1-G11 (the older design doc already uses A3-A7 and B8-B16 for proposals that were never adopted): G1-G5 the
Cisco commands of 13.1, G6 `ec2:DescribeRegions`, G7-G9 the Direct Connect calls, G10-G11 the Organizations calls.

`readonly.py` gains 13.1 in `_CISCO_DISCOVERY`, `ec2:DescribeRegions` and the three Direct Connect calls in
`_AWS_ALLOWED`, and a separate `_AWS_ORG_ALLOWED` (Organizations `ListAccounts`, `DescribeOrganization`) with
`install_aws_org_guard(session)` for the `NornOrgReader` session only. `iam/norn-readonly-policy.json`, the packaged
session policy and the StackSet (`deploy/iam/spoke-role.yaml`) gain the EC2 and Direct Connect actions; the session
policy is 1,212 of 2,048 characters. `iam/norn-org-reader-policy.json` (packaged copy in `norn/data/`) holds the
two Organizations actions: AD2 uses it as the session policy when it assumes `NornOrgReader`. Keep-lists in
`discovery/observe/aws.py` cut `authKey`, `bgpPeers[].authKey`, `customerRouterConfig` and tags from Direct Connect
answers, and `Email`, `MasterAccountEmail` and `Arn` from Organizations answers. Packages never edit `readonly.py`: a missing
entry goes in their report.

## 17. Work packages

Lead (done before any package): this spec, the guard and IAM changes of 16.6, the baseline suite (1,777 passed, 1
skipped). Packages run on Sonnet. Each owns the files listed for it; a file shared with another package is changed
with small Edit calls only, never rewritten whole. Nobody edits `readonly.py`, `iam/`, `deploy/iam/`, `AGENTS.md`,
`docs/decisions.md` or `pyproject.toml`: a need there goes in the package's report. Every package adds tests (tests
set `NORN_AUDIT_LOG`, conftest does this), never contacts real AWS or devices, and ends with the full suite passing.

| Wave | Package | Owns | Lab additions |
|---|---|---|---|
| 1 | AD0 foundation | `discovery/estate.py`, `estate_store.py`, `discovery/policy.py` (adds `DiscoveryPolicy`, keeps `TopologyPolicy`), `discovery/effective.py`, `discovery/run.py`, `discovery/sources/` (stubs, `ORDER`), `inventory.py` (`discovery:` section, `unresolved_networks`, `learned`, `discovery`), the `norn discover` CLI group, `--declared-only` | `lab.SEED_INVENTORY` (section 10 form for the lab) |
| 2 | AD1 PAN-OS | `sources/panorama.py`, `sources/panos.py`, `sources/aws_appliances.py`, their `observe/` parsers | `show system info` advanced-routing field if missing |
| 2 | AD2 AWS accounts | `sources/aws_accounts.py`, the `NornOrgReader` session in `drivers/aws.py`, `deploy/iam/org-reader-role.yaml` (CloudFormation for the management account, actions from `iam/norn-org-reader-policy.json`, pinned by a test) | `sim_aws`: Organizations (the three lab accounts plus one with no role), `DescribeRegions`, VPC CIDRs |
| 2 | AD4 Cisco | `sources/cisco.py`, `discovery/hostkeys.py`, `observe/cisco_neighbors.py` (CDP, LLDP, inventory, HSRP, VRRP) | `sim_cisco` answers for G1-G5; a second router `dist-rtr2` (10.255.0.2, CDP neighbour of core-rtr1, no preset goes through it); an LLDP neighbour outside the scope (a candidate, never contacted); a host-key probe seam |
| 2 | AD7 Prisma | `sources/prisma.py` | `sim_scm` subnets on the service connection and remote network |
| 3 | AD3 networks | `sources/networks.py` (reads route tables with the parsers in `norn/routes/parsers`), the network part of `effective.py` | an HSRP pair if AD4 did not add one |
| 3 | AD5 links | `sources/links.py`: the D18 crawl run over `run_inventory(ctx)` (so learned devices' tunnels are found), writing `topology.json` as today (it stays the link store traces read through `TopologyView`), and each learned link mirrored as a `link` fact for drift and the Estate page; Direct Connect added to the D18 observe/join/merge pipeline. Folding `topology.json` into the estate is left for later | `sim_aws`: a transit VIF from core-rtr1 to a DX gateway attached to the TGW, with no TGW route that changes a preset |
| 4 | AD6 loop | leads from traces, Central `discover.run` job and schedule, Estate page, learned devices and links on both maps, the golden test | |

Host keys (AD4): with `pin_on_first_use`, a router whose address has no pinned key is first probed for its key alone
(a paramiko `Transport`: key exchange, read the server key, close; no authentication is attempted). The key is pinned
in `<estate dir>/known_hosts` (0600, written atomically), audited as `hostkey.pin`, and reported as drift that needs
review. The login then runs with `ssh_strict: true` against that file, so the credentials go only to the key that was
pinned. A changed key is refused, audited and reported; the pin is cleared only by `norn discover hostkeys forget
<address>`. The probe goes through a seam (`hostkeys.probe_override`), which the lab sets.

The golden test (AD6): the lab's seed inventory (`lab.SEED_INVENTORY`: Panorama, `discovery:` with the lab's seeds and
scope, the declared Mobile Users pools and the internet exit link, no devices, networks, accounts or other links) plus
one `discover run` gives an effective inventory under which every preset in `lab.PRESETS` has its expected outcome.

