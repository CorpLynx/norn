# The demo lab

For someone changing `src/norn/demo/`. The demo lab is a simulated "Acme Corp" hybrid network that Norn can trace end to
end with no devices, credentials or network. It is how the UI is shown, how the tests run, and the quickest check after
a driver change. Other guides: core.md, safety.md (the seams and the read-only guards), drivers.md, web-ui.md, testing.md.
Why: D12.

## What it simulates

One model, [lab.py](../../src/norn/demo/lab.py), is the single source of truth for the simulators, the demo inventory, the
topology drawn in the web UI and the preset scenarios:

- **DC1**: `core-rtr1` (IOS-XE: interfaces, routes, ARP, ACLs, a guest VLAN with NAT, an IPsec tunnel to Prisma Access) and
  `fw-dc1` (PA-3420 HA pair, managed by Panorama, with security and NAT rules).
- **Panorama** (`panorama-01`): device groups, HA state, device list.
- **Prisma Access** (Strata Cloud Manager): mobile users `100.64.0.0/16`, remote network `branch-12`, service connection
  `SC-US-East`, rules.
- **AWS us-east-1**, three accounts: `network` (Transit Gateway, inspection VPC with VM-Series `fw-aws-1`, IGW, NAT
  gateway), `app-prod` (web01, db01, interface endpoint), `shared-services` (dns01, the "tools" NLB, target group and
  endpoint service for PrivateLink).

Everything is plain dicts in `lab.py` (`CISCO`, `PANOS`, `PANORAMA`, `SCM`, `AWS` built by `_aws_model()`). AWS ids come from
`rid()`, which hashes a name, so ids are stable between runs and in screenshots.

## How it plugs in

`lab.install()` sets four class attributes, the **transport seams** (AGENTS.md rule 6), each *below* the read-only guards:

| Seam | Set to | Stands in for |
|---|---|---|
| `CiscoClient.connection_override` | `sim_cisco.connect` | the Netmiko SSH connection |
| `XmlApi.session_override` | `sim_panos.session` | `requests.Session` to a firewall or Panorama |
| `ScmClient.transport_override` | `sim_scm.get` | the SCM HTTPS GETs |
| `AwsEnv.backend_override` | `sim_aws.backend` | boto3 clients |

So the real drivers, engine, parsers (ntc-templates for Cisco, the XML parsers for PAN-OS), the allowlists and the audit
log all run unchanged. Driver, engine and guard code must never branch on "demo". `AwsEnv` with a backend still calls
`check_aws_operation`, so a simulated call must be on the same allowlist as a real one.

The simulators answer in the real device formats on purpose (IOS-XE abbreviations such as `show run`, PAN-OS XML shapes, EC2 and
ELB v2 response fields, the wrong-form TGW search answering empty). When a driver's real parsing changes, change the
simulator too.

`install()` also:

- sets placeholder credential variables (only if unset), so the drivers' credential lookup succeeds;
- points `NORN_CACHE_DIR` at a fresh temp directory, so the demo never reads or writes the real discovery cache;
- writes `INVENTORY` (a YAML string in `lab.py`) to that directory and loads it with the normal `load_inventory`;
- sets `inv.discovered` from `discovered_addresses()`, what `norn inventory discover` would have learned;
- calls `audit.mark_demo()`.

It is idempotent and process-wide. Nothing undoes the seams or the flag, so a test that needs real behaviour afterwards
must reset them itself (see how `tests/test_central_seams_norn.py` resets `audit._demo`).

### The `demo` flag in audit records

`audit.mark_demo()` sets a module flag; from then on `audit.log` adds `"demo": true` to every record. A reader of
`~/.local/state/norn/audit.log` can therefore tell simulator traffic from real device activity. The records are otherwise
the same (requests only, never responses). `tests/test_audit_console.py` checks that the record keys are the usual ones
plus `demo`.

### Where the demo is used

- `norn --demo <anything>` (`NORN_DEMO=1`): `cli.Ctx` calls `install()` and uses the demo inventory.
- `norn demo serve` and `norn --demo serve`: the web UI. `App(demo=True)` uses `lab.TOPOLOGY` and `lab.PRESETS` instead of
  the inventory's topology (web-ui.md).
- `norn demo scenarios`: prints each preset with the CLI command for it.
- `norn --demo routes collect / build` (routes.md) and the topology crawler tests (discovery.md).
- Tests: `tests/test_demo_presets.py` (every preset gives its `expect` outcome), and any test that needs devices.

## Scenarios (presets)

`lab.PRESETS` is a list of dicts: `id`, `title`, `expect` (REACHABLE, BLOCKED, EXITED or INCOMPLETE), `story` (why, in one
or two sentences), and `flow` (`src`, `dst`, `port`, `protocol`, optional `application`, `user`, `start_at`, `return`).
There are 19 now. They cover the happy path, a firewall deny, a security-group miss, a NACL deny, an App-ID deny, NAT, an
exit to the Internet, IPv6 (UNKNOWN), a NAT'd guest VLAN (UNKNOWN), the three return-path outcomes, and PrivateLink with and
without an NLB listener.

The `expect` value is a test contract: `tests/test_demo_presets.py` asserts the outcome and `test_preset_count` asserts the
number. The web UI shows each as a scenario card, `norn demo scenarios` as a command.

## Adding things

**A scenario**: first make the lab produce the case (usually a rule, route, ACL or SG in `lab.py`), then add a dict to
`PRESETS`. Use a story that says why the outcome is what it is. Run the lab, check the outcome and the reason really are the
ones you meant (a preset that passes for the wrong reason is worse than none), then update the count in
`test_preset_count`. Adding a rule can change other presets, so run the whole preset test. If a scenario needs a new
topology node, add it to `TOPOLOGY` (below).

**A rule, route or resource**: edit the matching dict in `lab.py`. For AWS, `_aws_model()` builds subnets, route tables,
NACLs, security groups, ENIs, gateways and the load balancer pieces; add the object with an `OwnerId`. `sim_aws` shows
VPC-scoped resources only to their owner account (as AWS does) and Transit Gateway resources to all lab accounts.

**A Cisco, PAN-OS or AWS command or API call the simulator does not know**: Cisco, add the keyword to `_KEYWORDS` in
`sim_cisco.py` and a handler in `send_command`'s table; unknown commands answer "% Invalid input". PAN-OS: `Firewall.op`
in `sim_panos.py` (Panorama-level commands in `_panorama_op`; a policy test sent without `target=` is refused, as on a
real Panorama). AWS: an `op` branch in `Backend.call` in `sim_aws.py`; an unsimulated operation raises `SimAwsError`, and
`_EMPTY` holds what other regions answer. Remember the operation must also be on the real allowlist in `readonly.py`.

**A device**: add it to `CISCO` or `PANOS` (PAN-OS needs `serials` and a `device_group`; Panorama's `hostnames`, `mgmt`, and
`ha` maps list serials), add it to the `INVENTORY` YAML, add a node to `TOPOLOGY` with `devices: [name]` (so hops land on
it; `annotate_addresses` then lists its interface addresses from `discovered_addresses()`), and a link. A different
platform (a new simulator module) means a new seam in the driver first; see drivers.md. Update `connect()` or
`session()` to know the new device name (an unknown device raises "not part of the demo lab").

**The topology**: `TOPOLOGY` is hand-placed like a saved lab: `groups` (boxes, nestable), `nodes` with `x`, `y`, `group` and
match keys (`devices`, `ids`, `vpcs`, `cidrs`), and `links`. Check a scenario's path lights the nodes you expect in the
UI (`norn demo serve`).
