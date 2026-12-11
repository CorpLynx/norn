# Developer guide

Start here if you are new to Norn. These guides describe the code as it is, what each part is for, and why it was
built that way. The rules every change must keep are in [AGENTS.md](../../AGENTS.md); the reasons behind them are in
the decision log, [decisions.md](../decisions.md), cited throughout as D1, D2, ...

## What Norn is, in one paragraph

Norn answers "can this traffic get from A to B, and if not, where does it stop?" across Cisco IOS-XE routers,
Palo Alto firewalls (direct, through Panorama, and Prisma Access) and AWS. It does not simulate from a model: it asks
each device, hop by hop, what it would do with the packet (route lookup, security policy, NAT), and follows the
answer to the next device. It only ever reads (enforced in code), records every request in an audit log, and says
UNKNOWN rather than guess. It runs as a command line tool (`norn`), a single-user web page (`norn serve`), and a
shared team server (Norn Central). A simulated network, the demo lab, lets all of it run without devices.

## Reading order

| # | Guide | Read it to learn |
|---|---|---|
| 1 | [testing.md](testing.md) | Set up a checkout, run the demo and the tests, the repository's rules and common recipes |
| 2 | [core.md](core.md) | How one trace runs: the CLI, the inventory, the engine loop, positions, outcomes, output |
| 3 | [safety.md](safety.md) | Why Norn cannot change a device: the read-only guards, the audit log, credentials, device slots |
| 4 | [drivers.md](drivers.md) | How each platform is asked one hop: AWS, PAN-OS/Panorama, Prisma Access, Cisco IOS-XE |
| 5 | [demo-lab.md](demo-lab.md) | The simulated network, and how it plugs in under unchanged drivers |
| 6 | [web-ui.md](web-ui.md) | `norn serve`, the page, path maps, the AWS map and topology |
| 7 | [routes.md](routes.md) | `norn routes`: every route table read once, searched and compared offline |
| 8 | [discovery.md](discovery.md) | How links between devices are learned rather than written by hand |
| 8a | [autodiscovery.md](autodiscovery.md) | How Norn learns every component (devices, accounts, networks, links) into an estate, and merges it with the inventory (D29) |
| 9 | [central.md](central.md) | Norn Central: the multi-user server, sign-in, roles, jobs, schedules |
| 10 | [deployment.md](deployment.md) | The container, Kubernetes manifests, IAM and Terraform for EKS |

Guides 1 to 3 are for everyone. After that, read the ones for the part you are changing.

## The code at a glance

```
src/norn/            the tracer
  cli.py               every `norn ...` command (click)               -> core.md
  engine.py, steps.py  the trace loop and positions                   -> core.md
  inventory.py         loading and checking inventory.yaml            -> core.md
  readonly.py, audit.py, limits.py   guards, audit log, device slots  -> safety.md
  drivers/             one module per platform                        -> drivers.md
  demo/                the simulated lab                              -> demo-lab.md
  web/, viz/           `norn serve` and path maps                     -> web-ui.md
  routes/              `norn routes`                                  -> routes.md
  discovery/           learned topology and the estate                -> discovery.md, autodiscovery.md
src/norn_central/    the shared server                                -> central.md
deploy/              image, Kubernetes, IAM, Terraform                -> deployment.md
tests/               about 1,750 tests; they run against the demo lab -> testing.md
docs/                specs, decisions, design guide, roadmap
```

## Other documents

| Document | What it is |
|---|---|
| [README.md](../../README.md) | For users: what Norn does and how to run it |
| [AGENTS.md](../../AGENTS.md) | The rules for anyone (person or AI agent) changing the code; they win over everything else |
| [decisions.md](../decisions.md) | Why things are the way they are, newest first |
| [architecture.md](../architecture.md) | The trace loop and per-platform hop logic in compact form |
| [design-guide.md](../design-guide.md) | Words, colours and layout for every page |
| [routes-spec.md](../routes-spec.md), [central-spec.md](../central-spec.md), [discovery-spec.md](../discovery-spec.md) | The specs features were built from; each records where the build differs |
| [central-saml-plan.md](../central-saml-plan.md) | Plan for Entra sign-in by SAML (not approved) |
| [engine-review-open.md](../engine-review-open.md), [gaps-and-roadmap.md](../gaps-and-roadmap.md) | Known gaps and open findings |

## Glossary

| Term | Meaning |
|---|---|
| Flow | The traffic being traced: source, destination, protocol, port, optionally application and user |
| Hop | One device's answer for the flow: what it matched, its status, and the evidence |
| Position | Where the flow is now: at a device (`DeviceAt`), inside AWS (`AwsAt`) or entering Prisma (`PrismaAt`) |
| Step | One call to a driver for one position; returns hops, maybe a rewritten flow (NAT), and where to go next |
| Outcome | How a whole trace ended: REACHABLE, BLOCKED, EXITED (left what Norn knows) or INCOMPLETE |
| UNKNOWN | A hop status meaning Norn could not tell; it is reported, never replaced by a guess (D24) |
| Evidence | The raw device output a hop was decided from; capped, and left out of shared maps unless asked for |
| Inventory | `inventory.yaml`: the devices, networks, links and AWS accounts Norn may ask; names of credential variables, never values |
| Link | A declared or learned connection between two devices' interfaces (tunnels, VPN, Prisma attachments) |
| Egress | The interface and next hop a device sends the flow out of; the engine works out what is on the other side |
| VRF / virtual router / route table | The routing context a lookup happens in, per platform (Cisco, PAN-OS, AWS) |
| TGW, GWLB, ENI, NACL, SG | AWS Transit Gateway, Gateway Load Balancer, network interface, network ACL, security group |
| Panorama | Palo Alto's manager; Norn can reach firewalls through it |
| Guard | Code that refuses any device request not on a read-only allowlist (safety.md) |
| Audit log | One JSON line per device request, with who asked; tests always point it at a temporary file |
| Device slot | A cross-process limit on concurrent sessions per device (`limits.py`) |
| Demo lab | The simulated "Acme Corp" network behind `--demo`; real drivers, simulated transports |
| Transport seam | The point where a driver's connection is made, replaceable by the demo lab and tests |
| Snapshot | One `norn routes collect`: every route table as read at one time, saved to files |
| Job kind | A Norn Central task with fixed `norn` arguments and checked parameters (central.md) |
| Role | Norn Central's viewer, operator or admin |
