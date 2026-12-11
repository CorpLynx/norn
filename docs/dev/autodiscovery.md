# Auto-discovery: developer guide

Auto-discovery is how Norn learns the network instead of reading it from a hand-written `inventory.yaml`. The owner
writes seeds, scope and the names of credential variables. A `norn discover run` asks Panorama, AWS, Strata Cloud
Manager and the routers themselves, and keeps what they say in an **estate**. `load_inventory()` then merges the
estate with whatever is still declared into the one `Inventory` the engine and drivers have always read.

Decision: D29 in [decisions.md](../decisions.md), which extends D18 and amends D5. Spec:
[autodiscovery-spec.md](../autodiscovery-spec.md); where this guide and the spec disagree, the spec wins. The link
crawler it builds on is described in [discovery.md](discovery.md). Code: [`src/norn/discovery/`](../../src/norn/discovery/).

## Rules

These come from spec section 3. A change that breaks one is rejected:

- **Read-only.** Every request goes through the existing guards (`readonly.py`). The discovery Cisco and PAN-OS
  clients add a narrower discovery allowlist on top.
- **Who Norn contacts.** Only what an authoritative source names (Panorama's firewalls, AWS) or an address inside
  `discovery.scope.login_prefixes` (`DiscoveryPolicy.may_login`). A CDP/LLDP neighbour outside the scope becomes a
  `candidate`. It is never contacted or even probed.
- **Never guess.** An appliance whose addresses match more than one instance is not mapped. A subnet connected on two
  routers with no HSRP/VRRP active router has no gateway. Both become candidates or UNKNOWN.
- **Failure is not absence.** A subject that did not answer changes nothing in the estate.
- **Declared wins.** Declared entries win field by field. A disagreement is recorded in drift `review`, never applied.
- **No secrets.** Keep-lists cut answers before cache, evidence or audit see them:
  - AWS: `discovery/observe/aws.py` `KEEP` cuts VPN pre-shared keys, Direct Connect BGP keys and Organizations
    email addresses.
  - SCM: `observe/scm.py` keeps only names, tunnel names and subnets.
- **Discovery never runs inside a trace.** A trace may only record a lead, a local file write.

## The access discovery uses

| Id | What | Where |
|---|---|---|
| G1-G5 | `show cdp neighbors detail`, `show lldp neighbors detail`, `show inventory`, `show standby brief`, `show vrrp brief` | `_CISCO_DISCOVERY` only, never the trace list |
| G6 | `ec2:DescribeRegions` | `_AWS_ALLOWED`, IAM policy, session policy, StackSet |
| G7-G9 | Direct Connect `DescribeVirtualInterfaces`, `DescribeDirectConnectGateways`, `DescribeDirectConnectGatewayAttachments` | same |
| G10-G11 | Organizations `ListAccounts`, `DescribeOrganization` | `_AWS_ORG_ALLOWED`, only on the `NornOrgReader` session (`install_aws_org_guard`) |

Two trace-allowlist commands are also sent during discovery, each still checked against that allowlist:
- `show ip route [vrf X]`, by the networks source through a normal `CiscoClient`;
- `show ip bgp summary`, by the links source through `DiscoveryCiscoClient(trace_commands=...)`, as one exact string.

`tests/test_autodiscovery_guards.py` pins all of it, including the IAM files.

## One run

`discovery/run.py` `run_discovery(inv, only=None, dry_run=False, sources=None)`:

1. It takes the run lock (`estate_store.run_lock`; a second run is refused), creates a run id and enters audit mode
   `discover`.
2. It calls each source in `sources/__init__.py` `ORDER`: `panorama`, `aws_accounts`, `prisma`, `panos`, `cisco`,
   `aws_appliances`, `networks`, `links`.
   - Each returns `SubjectResult`s. A source that raises becomes an unanswered subject.
   - Facts each answered subject reports go into `ctx.found`, one per key; a later report replaces an earlier one.
     Later sources read earlier ones from there.
3. `estate.resolve(previous, results, policy, now, run_id)` builds the new generation; it is a pure function.
4. `estate.diff` produces the drift record, and the effective inventory's disagreements are added to its `review`.
5. It saves `estate.json` atomically, mode 0600, never through a symlink, and exits 0, 4 (a subject did not answer)
   or 1.

`--only` takes the group names in `GROUPS` (`aws`, `panos`, `cisco`, `prisma`, `networks`, `links`). `--dry-run`
prints every source's `plan()` and sends nothing.

Helpers every source may use:

- **`sources/run_inventory.py` `run_inventory(ctx)`:** the inventory as the run knows it so far. It combines the
  declared inventory, the previous estate and this run's facts, built with the real `effective_inventory`. Learned
  routers therefore get names, default credentials and pinned keys exactly as a trace would see them.
- **`sources/aws_common.py`:**
  - `run_accounts(ctx)`: declared accounts plus learned accounts with access `ok`.
  - `aws_env(ctx)`: one `AwsEnv` for the run.

### Subjects

A subject name is the key the estate uses to know who vouched for a fact, so names are unique across sources. A
subject's `covers` lists the kinds it can mark absent: if it answered without a fact it reported before, that fact
moves towards `missing`.

| Source | Subjects | Covers |
|---|---|---|
| panorama | `panorama` | device |
| panos | `panos:<serial>` | device, address |
| aws_accounts | `aws-org`; `aws:<account>`; `tgw:<account>/<region>` (fallback); `aws-accounts` (cap note) | account, candidate, vpc |
| prisma | `scm` | prisma |
| cisco | `cisco:<address>` | device, address, hostkey, candidate |
| aws_appliances | `eni:<account>/<region>`, `appliances:join` | appliance, candidate |
| networks | `routes:<device key>` (feeds the join only), `networks:join` | network |
| links | `links:<crawl subject>` | link, candidate |

A join subject (`appliances:join`, `networks:join`) is unanswered when any input it needed failed. A partial view
would otherwise mark things missing.

## The estate

`discovery/estate.py`. A `Fact` is `(kind, key, data)`, with the kinds and fields in spec 16.1:

| Kind | Key |
|---|---|
| device | `panos:<serial>`, `cisco:<serial>` |
| address | `<ip>@<device key>` |
| network | `<prefix>\|<vrf>` |
| account | account id |
| appliance | device key |
| link | D18 link id |
| prisma | `service_connection:<name>`, `remote_network:<name>` |
| vpc | VPC id |
| hostkey | address |
| candidate | free-form |
| lead | address |

An `Entity` wraps a fact with `support` (subject to the time it was last seen), `state`, `first_seen`,
`last_confirmed`, `missing_runs`, `changed_gen` and `state_at`.

States:

- **`active`:** reported this run.
- **`stale`:** not confirmed for `policy.fresh_for(kind)`. That is two schedule intervals (12 h by default), except
  links, which keep `links.ttl_fresh`.
- **`missing`, then `gone`:** every supporter answered without the fact, for `missing_runs` runs.
- **`expired`:** not confirmed for `unconfirmed_days`.
- `gone` and `expired` entities are dropped `gone_days` after `state_at`.

`state_now(entity, policy, now)` re-ages a state at the time it is used. The estate is read for hours after a run,
so `usable(estate, kind, policy, now)` (active and stale) is what reaches traces.

Drift: the last 50 runs, each with `added`, `changed`, `missing`, `gone`, `back` and `review`. `review` lists what
needs a person: a new or changed host key, an account that lost access, an ambiguous appliance mapping, and a
declared fact that disagrees with a learned one.

## The effective inventory

`discovery/effective.py` `effective_inventory(declared, estate, now=None)`. `load_inventory()` calls it when the file
has a `discovery:` section and an estate is saved, unless `declared_only=True`. The CLI exposes that as
`--declared-only` on `trace run` and `serve`; `--no-learned` is an alias.

- **Devices:**
  - A declared device absorbs learned facts matched by serial; its own values win. A declared device without a
    serial is matched by its `host` when that is the one address the learned device was logged in at
    (`_declared_by_host`), so turning discovery on for a hand-written inventory adds no duplicates. The golden test
    checks this too (`migrated`).
  - A learned device is named from its lower-case hostname. If that is unsafe or taken, the name is
    `<platform>-<serial>`.
  - An HA pair (one fact per serial, `ha_peer` on both) is one device, named by the hostnames' common prefix
    (`fw-dc1-a` and `fw-dc1-b` give `fw-dc1`). Its routing details come from the member that reported them.
- **Addresses** go to `Inventory.discovered`. An address two devices claim goes to `ambiguous`.
- **Networks** with a gateway become `Network` entries. One without a gateway goes to `unresolved_networks`, and
  `engine.locate_source` then asks for `--start-at`, naming the candidates.
- **Accounts** become `AwsAccount`s, and **appliances** become the `aws:` block of their device.
- **Prisma** facts become service-connection routes and remote-network prefixes. Mobile Users pools stay declared.
- **Pinned keys:** in `pin_on_first_use` mode every Cisco device gets `Device.pinned_keys`. The trace client adds
  that file to what Netmiko trusts, read-only.
- **Provenance:** `Inventory.learned[name]` records each learned device's state, last confirmation and sources.

Links stay in `topology.json` (D18), read through `TopologyView`. The links source runs the D18 crawl over
`run_inventory`, so tunnels on learned devices are found. It also copies each learned link into the estate as a
`link` fact, for drift.

## SSH host keys

`discovery/hostkeys.py`, decision B. With `discovery.cisco.host_keys: pin_on_first_use`, inside the scope only:

1. `probe(address)` reads the device's key with a paramiko `Transport` (key exchange only, no authentication), then
   closes.
2. With no pin yet, the key is pinned in `<estate dir>/known_hosts` and audited as `hostkey.pin`. A `hostkey` fact
   puts it in drift `review`.
3. The login runs with `ssh_strict: true` against that file. A changed key is refused before any credential is sent.
   It is audited as `hostkey.changed` and flagged for review, and its subject is unanswered.
4. A person clears a pin with `norn discover hostkeys forget <address>` after checking the key out of band.

The default, `known_hosts`, never probes or pins.

## Direct Connect

A transit or private VIF becomes a learned link only when two things agree:
- a router's interface address equals the VIF's customer address;
- that same router has a BGP neighbour at the VIF's Amazon address.

One of the two gives an inferred link, which never forwards a trace. The far end is the DX gateway's Transit Gateway
attachment, so the engine follows it exactly like a VPN link. PAN-OS ends stay inferred, because no PAN-OS BGP read is
on the discovery allowlist. Redundant VIFs on one DX gateway attachment are marked conflicting by D18's
end-ambiguity rule, so both stay inferred.

## The demo lab and the golden test

`norn.demo.lab.SEED_INVENTORY` is the lab in seed form. It declares Panorama, the `discovery:` section, the Mobile
Users pools and the internet exit, and nothing else. The simulators answer every discovery request:
- Organizations and regions;
- CDP/LLDP, inventory and HSRP/VRRP;
- a learned router, `dist-rtr2`, with a Direct Connect VIF;
- an out-of-scope LLDP neighbour, `lab-switch`, which must stay a candidate;
- a host-key probe seam.

`tests/test_autodiscovery_golden.py` runs one discovery from the seed. It checks that all 19 presets keep their
outcomes, and that a cross-site trace crosses a learned link.

## Tests

- **Each source:** `tests/test_discovery_sources_*.py`, on the lab and on fakes.
- **The estate and the merge:** `tests/test_estate.py`, `tests/test_effective_inventory.py`,
  `tests/test_discover_cli.py`. In the CLI tests `stubs()` replaces every source with a fake that asks nothing.
- **Host keys:** `tests/test_hostkeys.py`, which includes a real paramiko server on 127.0.0.1. It shows that a wrong
  pinned key is rejected with zero authentication attempts.
- **Pauses:** sources pause between commands. Tests replace `sources.cisco.SLEEP`, `sources.links.SLEEP` and
  `sources.panos._sleep`.
