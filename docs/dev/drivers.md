# Drivers

Source: [src/norn/drivers/](../../src/norn/drivers/). A driver answers one question: what does this component do with this
flow? It reads live state through a read-only client, evaluates one hop, and returns a `StepResult`. The engine decides
what comes next (see core.md); the guards that every request passes are in safety.md; the simulators that stand in for
real devices are in demo-lab.md; how tests plug in is in testing.md.

| File | Role |
|---|---|
| [cisco_iosxe.py](../../src/norn/drivers/cisco_iosxe.py) | `CiscoClient` (Netmiko SSH) and `step()` for IOS-XE routers |
| [cisco_acl.py](../../src/norn/drivers/cisco_acl.py) | first-match evaluator for `show ip access-lists` |
| [cisco_routing.py](../../src/norn/drivers/cisco_routing.py) | "why is there no route" evidence from BGP and static routes (D17) |
| [panos.py](../../src/norn/drivers/panos.py) | `XmlApi`, `PanosClient`, `PanoramaClient`, `make_client()`, `step()` |
| [panos_routing.py](../../src/norn/drivers/panos_routing.py) | the same no-route evidence for PAN-OS |
| [prisma.py](../../src/norn/drivers/prisma.py) | `ScmClient` and a config-based rule evaluator for Prisma Access |
| [aws.py](../../src/norn/drivers/aws.py) | `AwsEnv` (sessions, cached reads) and `AwsWalker` (the AWS walk) |
| [ntc.py](../../src/norn/drivers/ntc.py) | ntc-templates wrapper; a parse failure raises, it never returns "no rows" |
| `__init__.py` | empty |

## What every driver has in common

- **Position and flow in, hops out.** The engine calls `step(client, position, flow)` (`AwsWalker.walk(position, flow)`
  for AWS). The result carries `hops`, the flow (rewritten if the driver did NAT), and exactly one of: an `outcome` (the
  trace ends), an `egress` (a device forwarded out an interface; the engine finds what is on the other side), or a `next`
  position (AWS to a device, Prisma to a link, GWLB resume). Drivers never choose the next device: topology belongs to the
  inventory and the engine.
- **Never guess (D6, D24).** A criterion a driver cannot evaluate gives `UNKNOWN` (hop) and `INCOMPLETE` (outcome), or a
  line in an `uncertain` list. A query the device failed to answer is not "nothing configured". Parsers raise
  `DeviceError` on output they do not recognise. An exception from a driver becomes an UNKNOWN hop in the engine, with the
  hops so far kept. `steps.ipv6_unknown` is the first call in every entry point: IPv6 is UNKNOWN before any command is sent.
- **Read-only, enforced in code (D3).** Each client passes every request through a check in
  [readonly.py](../../src/norn/readonly.py) before sending it, audits it (`audit.log`, or `audit.refused` for a refusal), and
  calls `deadline.check()` first so the trace budget and Ctrl-C/cancel are honoured.
- **Credentials from environment variables only (D4).** The inventory names the variable (`*_env`); the driver reads it
  with `credentials.env_value` at the moment it connects. Values are never printed or put in evidence.
- **Evidence.** Each request is recorded as `Evidence(source, request, response)`; a hop carries the slice made while it was
  built. Caps: Cisco 4000 characters per command, PAN-OS 4000 per reply, AWS 1500 per call (the cached result is complete,
  only the evidence copy is cut), SCM stores only an item count per listing, and any `Evidence` is cut at 256 KiB
  (`models.MAX_TEXT`). `truncate()` marks a cut with `[truncated]`.
- **Per-run cache.** Cisco caches by command, PAN-OS by sorted request parameters, SCM by endpoint and parameters, AWS by
  account, region, operation and parameters. Nothing is cached across runs.
- **Transport seams (AGENTS.md rule 6).** Each transport has one class-level override that the demo lab and tests set
  *below* the guards, so simulated traffic is still checked and audited. Driver code never branches on "demo".

| Seam | Replaces | Installed by |
|---|---|---|
| `CiscoClient.connection_override(device)` | the Netmiko connection | `demo.lab.install()`, tests |
| `XmlApi.session_override(api)` | the `requests.Session` for PAN-OS and Panorama | same |
| `ScmClient.transport_override(endpoint, params)` | the HTTPS GET (the OAuth token request is skipped) | same |
| `AwsEnv.backend_override(env)` | boto3; `AwsEnv.call` still runs `check_aws_operation` | same |

## Cisco IOS-XE (`cisco_iosxe.py`, `cisco_acl.py`, `cisco_routing.py`)

**Talks to.** The router over SSH with Netmiko `cisco_xe`, one session per device per run, port from the device or 22,
15 s connect timeout, 60 s per command. Auth: `username_env` and `password_env` (defaults `NORN_CISCO_USERNAME`,
`NORN_CISCO_PASSWORD`), and optional `secret_env` (`NORN_CISCO_SECRET`), which only enables privilege level, never config
mode. SSH host keys are verified (`ssh_strict`, `system_host_keys`); a missing or changed key is a `DeviceError` that says
to verify out of band. After an authentication failure the device is refused for 5 minutes (`AUTH_COOLDOWN`), shared by
trace and console clients, so a wrong shared password cannot lock the account. A cross-process slot limit
(`limits.device_slot`) bounds concurrent sessions per host.

**Commands.** `CiscoClient.show()` checks `readonly.check_cisco_command` (a full-word allowlist; IOS accepts abbreviations,
so a deny list could not work), audits, runs, and rejects any `% ` error line or `--More--` (cut-off output) as a
`DeviceError`, except `% Network not in table`, which is a normal BGP answer. The topology crawler uses a separate client
subclass with its own allowlist (`DiscoveryCiscoClient`, see discovery.md).

**One `step()`** (inputs: `DeviceAt(device, arrival_interface | arrival_ip, vrf)` and the flow):

1. Ingress interface: `arrival_interface`, else the interface holding `arrival_ip` (`show ip interface brief`), else the
   first CEF next-hop interface towards the source. The last case is marked inferred and gives a WARN (asymmetric routing
   or ECMP could make the real ingress differ). No ingress at all is UNKNOWN: the inbound ACL cannot be read.
2. `show ip interface <if>` gives the VRF and the inbound and outbound ACL names.
3. Inbound ACL, evaluated by `cisco_acl.evaluate_acl`. A certain deny is BLOCK; a deny with uncertain entries above it is
   UNKNOWN.
4. Policy routing: if the ingress interface has a route-map, the route-map is not evaluated, a "no route" or discard becomes
   UNKNOWN instead of BLOCK (PBR could still forward it), and the hop is WARN.
5. Forwarding lookup: `show ip cef [vrf V] <dst>` (parsed by `parse_cef`, since ntc has no template for one lookup) and
   `show ip route [vrf V] <dst>` for the protocol label ("bgp 65001", "connected", a floating static). A reply that
   names no prefix and no entry raises rather than meaning "no route".
6. No entry: `cisco_routing.explain_missing_route` adds BGP and static-route evidence (at most three extra commands). It
   never turns a BLOCK into a PASS. If BGP or the static table shows a usable route while CEF has none, the sources
   disagree and the hop is UNKNOWN (`RouteDiagnosis.contradiction`, D17). Unreadable output is "not interpreted".
7. Receive entry means the destination is the router itself: REACHABLE. Several next hops is ECMP: the first is followed,
   all are listed, status WARN (D15).
8. Outbound ACL on the egress interface, as in step 3.
9. Unevaluated features (D15): NAT, a zone-based firewall or `ip inspect` on the ingress or egress interface makes the hop
   UNKNOWN. The three probe commands treat "% Invalid input" as "this image does not have the feature"; any other failure
   raises.
10. Attached destination: `show ip arp`; no entry is a WARN.

**Outputs.** One hop (component `router`, location carries the VRF), the unchanged flow, and an `Egress(device, interface,
next_hop, vrf)`. A Cisco hop never rewrites the flow.

**ACL evaluation** (`cisco_acl.py`). `show ip access-lists <name>` is parsed with the ntc template, and a second regex
(`_ACE_LINE`) reads the same output independently; an entry one sees and the other does not is "could not parse" and
uncertain. Each ACE gives True, False or None per criterion (protocol, source, destination, source and destination
ports, TCP flags, ICMP type); one False rules the ACE out, otherwise one None makes it uncertain, otherwise it matches.
Evaluation is first match in sequence order. `established`, a lone `ack` or `rst` never match a new flow (a SYN has
neither) and match a reply on the return trace (`Flow.reply`, D24). Object-groups, several flags, `match-any/all`,
`precedence` and `tos` are uncertain. An ACL name that is referenced but not defined means permit all (IOS behaviour) and
is stated on the hop. Falling off the end is the implicit deny.

## PAN-OS and Panorama (`panos.py`, `panos_routing.py`)

**Talks to.** The XML API over HTTPS. `XmlApi.request()` is the only way out: `check_panos_request`, a per-run cache, one POST
to `/api/` with the key in `X-PAN-KEY`, and `audit.log`. Redirects are never followed (a 3xx is a `DeviceError`, so the key
only goes to the configured host). A timeout is retried once, which is safe because only reads pass the guard. The reply is
parsed with defusedxml; a non-XML reply or `status != success` is a `DeviceError`. Timeout 30 s.

| Reached | Class and key | Notes |
|---|---|---|
| directly (`via: direct`, `host`) | `PanosClient` on its own `XmlApi`, key `api_key_env` (default `NORN_PANOS_API_KEY`) | `verify_tls` per device |
| through Panorama (`serial` plus a `panorama:` section, the default) | `PanosClient` on Panorama's `XmlApi`, key `panorama.api_key_env` (default `NORN_PANORAMA_API_KEY`), every request adds `target=<serial>` | D10: Panorama proxies, the firewall decides |

`make_client()` picks the mode. For a via-Panorama device `PanoramaClient.resolve_target` runs `show devices all` once per run
(plus `show devicegroups`), raises `DeviceError` if the serial is unmanaged or not connected, and when the firewall is an HA
passive member (and `follow_ha_active` is on) redirects to the connected active peer. Each decision becomes a line in
`PanosClient.notes`, shown first in the hop details. Panorama can have two hosts (`peer_host`): the second URL is tried only
when the first gives no HTTP response at all. All firewalls behind one Panorama share its `XmlApi`, so they share one evidence
list (each hop slices from its start index) and the label ends `[via Panorama, target=<serial>]`.

`<test>` commands are never sent to Panorama itself: the guard refuses them unless `target` is present (rule in
AGENTS.md). Only `security-policy-match`, `nat-policy-match` and `routing` / `advanced-routing` with `fib-lookup` are allowed
inside `<test>`.

**One `step()`.** Two modes.

*Routed mode* (inputs: `DeviceAt` and the flow):

1. `show interface all` gives interface to zone, router (`vr:` or `lr:`) and IP.
2. Ingress: `arrival_interface`, else `arrival_ip`, else a FIB lookup back to the source (noted as inferred).
3. `test routing fib-lookup` (legacy, virtual router) or `test advanced-routing fib-lookup` (logical router), chosen by the
   device's `routing_engine`. An empty `<result>` or a discard next hop is "no route"; any other unexpected shape raises.
   No route is BLOCK, with `panos_routing.explain_missing_route` adding the static-route config and BGP peer state as evidence
   only (D17).
4. Zones of the ingress and the FIB egress interface. A missing zone is UNKNOWN.
5. NAT: `test nat-policy-match` with the pre-NAT zones names the rule; the rule's configuration (`config get` or `show`)
   gives the translation (`_nat_translation`). The test names only the rule, so a rule that cannot be read, a translated
   pool or subnet (chosen per session), or an unresolved address object raises (D24). An interface-address translation is
   the interface's own address. A bi-directional static rule hit by inbound traffic to the translated address is the reverse
   translation; an ambiguous case raises.
6. Destination NAT: a second FIB lookup on the translated destination gives the real egress interface and zone. Source NAT
   changes nothing here; the security rule sees the original source.
7. `test security-policy-match` with from/to zone, source, destination, protocol, port, and application and user when given.
   `parse_policy_match` accepts the three reply shapes seen across versions and raises on anything else. If the rule name
   comes back without an action, the action is read from the rule config.
8. No rule matched: PAN-OS defaults apply, intrazone allows (WARN), interzone denies (BLOCK). An action other than `allow`
   is BLOCK, an unreadable action UNKNOWN. A match without `--application` is PASS with a detail that App-ID may still
   block a different application.

*Inline mode* (`at.gwlb_endpoint` set): a VM-Series behind an AWS Gateway Load Balancer. There is no routing. The zone comes from
`aws.gwlb_zone_map[endpoint]` or `aws.gwlb_zone` in the inventory (none: UNKNOWN), the policy is tested zone to the same zone,
and the result's `next` is `at.resume`, which puts the trace back in AWS at the endpoint's subnet.

**Outputs.** One hop (component `firewall`, location has serial, device group, zones, router), the flow rewritten by NAT
(`with_changes` on src, dst, dst_port), the `nat` description string, and an `Egress(device, interface, next_hop, vrf)`
using the post-NAT egress.

**Config lookups** (`PanosClient._lookup`, for rules, address objects): the firewall's local config, then Panorama-pushed
config on the firewall under `/config/panorama` (`show`, the running config, then `get`), then the Panorama device-group chain
and shared (`dg_chain_xpaths`, from `show dg-hierarchy`). A source that cannot answer is remembered; if no source finds the
entry the lookup raises "could not answer" rather than returning "not configured".

## Prisma Access (`prisma.py`)

**Talks to.** The Strata Cloud Manager configuration API, GET only. Auth: OAuth2 client credentials from
`NORN_SCM_CLIENT_ID`, `NORN_SCM_CLIENT_SECRET`, `NORN_SCM_TSG_ID` (all required), token URL `NORN_SCM_TOKEN_URL` and API
URL `NORN_SCM_API_URL` (both must be https). The token POST is the one non-GET request and is audited by hand; it does not
follow redirects. `ScmClient` never uses a persistent session. Endpoints go through `check_scm_endpoint` and the method
through `check_http_method`. Listings are paged (limit 500, advancing by what arrived, stopping at `total`, an empty page or
a short page, error beyond 200 pages). A page without a `data` list raises (D24).

**Why config, not live.** Prisma Access has no `test security-policy-match` equivalent (D2), so `step()` reads the folder's
pre and post rules and evaluates them in order. The hop says "config, not a live policy test".

**One `step()`** (inputs: `PrismaAt(entry="source"|"service_connection")` and the flow):

1. Folder: `Mobile Users` or `Remote Networks` from the source or destination, using `inv.prisma_location`. None is UNKNOWN.
2. Zones: from is the user zone when entering from a Prisma client, else the internal zone. To comes from inventory routing:
   a Prisma client gets the user zone, the service connection with the longest matching route prefix gets the internal zone,
   anything else the internet zone. Two service connections tying on prefix length is UNKNOWN (never silently pick one). An
   internal destination with no service-connection route is UNKNOWN (D24).
3. `evaluate_rules` goes through the rules in order. Each criterion is True, False or None: address (objects, static groups,
   ranges, nested to 10 levels; FQDN, dynamic groups and EDLs are None), service (predefined, custom, groups, source port;
   `application-default` is None because Norn does not know App-ID default ports), application (None unless a name is given),
   user (exact match only), URL category, schedule and HIP (always None). One False skips the rule; unknowns put it in the
   `uncertain` list and evaluation continues.
4. An allow or deny reached below an uncertain rule is UNKNOWN, because the uncertain rule might have caught the flow first.
   No rule: UNKNOWN if anything was uncertain, intrazone allow (WARN), interzone deny (BLOCK). An empty rulebase is UNKNOWN.
5. Then the matching service connection's link in the inventory (through the topology view) gives a `next` position (device or
   TGW attachment), or EXITED when there is no link and the destination is outside known networks.

The flow is never rewritten. The Prisma Access architecture (Panorama or SCM managed) is unsettled (roadmap R2); the code
assumes SCM.

## AWS (`aws.py`)

**Talks to.** boto3, EC2 and ELB v2 reads only. `AwsEnv` is per run:

- **Sessions.** The base identity is `boto3.Session()`, guarded by `install_aws_base_guard`, which also allows the single
  `AssumeRoleWithWebIdentity` exchange for EKS IRSA (D26). Per inventory account: `role_arn` gives `sts:AssumeRole` for 900 s
  with the packaged read-only policy (`norn/data/norn-readonly-policy.json`) as the inline session `Policy`, so the session is
  read-only even if the role is broader. It fails closed: no policy or over 2048 characters is a `CredentialError` unless
  `NORN_ALLOW_NO_SESSION_POLICY=1`. The session name is `norn-<user>-<host>` (or `norn-<actor>` in Norn Central) for CloudTrail.
  `external_id_env` supplies an ExternalId. Else a named `profile`, else the base identity. Every session except the base gets
  the strict before-call guard (`install_aws_guard`). An `ExpiredToken` re-assumes once. The AssumeRole call itself is not
  audited (open item in D24).
- **Calls.** `AwsEnv.call(account, region, op, service="ec2", **params)`: cache, `deadline.check()`, the guard (the botocore hook,
  or `check_aws_operation` on the simulation backend), `keep_fields` (drops VPN pre-shared keys before the cache, evidence or
  audit see them), then `_record` (cache, audit, evidence). Pagination is merged. Clients use `boto_config()`: 5 s connect, 20 s
  read, standard retries x3.
- **`find_eni(ip)`** probes every inventory (account, region) in parallel (up to 16 threads, each in a copy of the caller's
  context so audit labels carry over), by private address then by public address. The same ENI from two accounts (shared
  subnets) counts once. Several different ENIs raise `AmbiguousEni` (D20, D24); Norn will not pick one. `vpc_id` narrows the
  search.

**API calls the walk makes** (all `ec2` unless noted; each is on the allowlist in readonly.py and in
`iam/norn-readonly-policy.json`):

| Operation | Used for |
|---|---|
| `DescribeNetworkInterfaces` | find ENIs by IP, subnet or instance; source/dest check, groups, description |
| `DescribeSubnets`, `DescribeRouteTables` | subnet, AZ id, the subnet's table (explicit association, else the VPC's main), edge tables for a VGW |
| `DescribeNetworkAcls`, `DescribeSecurityGroups`, `GetManagedPrefixListEntries` | NACLs, security groups, prefix lists in routes and rules |
| `DescribeTransitGateways`, `DescribeTransitGatewayVpcAttachments`, `DescribeTransitGatewayAttachments`, `DescribeTransitGatewayPeeringAttachments`, `SearchTransitGatewayRoutes` | the TGW stage |
| `DescribeNatGateways`, `DescribeVpcEndpoints`, `DescribeVpcPeeringConnections`, `DescribeVpnGateways` | NAT, endpoints (including GWLB), peering, VGW |
| `DescribeVpcEndpointServices`, `DescribeVpcEndpointServiceConfigurations` | PrivateLink: service owner, then its NLB (D21) |
| `elbv2`: `DescribeLoadBalancers`, `DescribeListeners`, `DescribeTargetGroups`, `DescribeTargetHealth`, `DescribeTargetGroupAttributes`, `DescribeLoadBalancerAttributes` | NLB, listener, target group, target (D21) |
| `sts:AssumeRole` | per-account sessions |

`DescribeInstances` (web map, D22), `DescribeVpnConnections` and `DescribeCustomerGateways` (topology crawler) are on the allowlist
but are called from other modules (`web/aws_map.py`, `aws_read.py`), not by the walk. Reachability Analyzer and Network
Access Analyzer are never used: they create resources and cost money (D2, D3).

**The walk** (`AwsWalker.walk(AwsAt, flow)`). Start positions: `source_eni`, `appliance_egress` (re-entry after a firewall,
found by the firewall interface's IP), `subnet` (after a GWLB firewall), `tgw_attachment` and `vgw` (from an inventory link).

| Stage | What it does |
|---|---|
| source ENI | egress security groups (with the peer ENI, for group references), then the subnet's route table |
| route table | `lookup_route`: longest prefix over CIDRs and prefix-list CIDRs; `local` is the VPC CIDR; a blackhole is BLOCK; no route is BLOCK. `route_target` names the target kind |
| `local` | `_deliver_local`: find the destination ENI in the VPC (same account, then other accounts in the region for shared subnets), NACLs between subnets, ingress security groups, REACHABLE. An endpoint or NLB node ENI continues into PrivateLink/NLB |
| TGW | the VPC's available attachment to that TGW; the attachment subnet in the source AZ (by AZ id); NACLs; the TGW owner account (must be in the inventory); the table the ingress attachment is associated with; `search_tgw_routes` (longest prefix; an empty answer is confirmed with `supernet-of-match` because real AWS answers the wrong filter form with an empty list, D20); blackhole is BLOCK; ECMP follows the first and lists all. Next attachment: `vpc` enters that VPC in the same AZ, `peering` switches TGW, region and owner (depth-limited), anything else (VPN, Direct Connect, Connect) goes to `_leave_via` |
| NAT gateway | NACLs; SNAT to the gateway's private address (its public IP is remembered for the internet gateway check); continue from the NAT subnet's table |
| internet gateway | EXITED only if the destination is outside every inventory network and the source has a public IP or EIP (else BLOCK; an unfindable ENI is UNKNOWN). A NAT gateway's public IP counts for traffic it translated (D24) |
| GWLB endpoint | a device listing the endpoint in `aws.gwlb_endpoints` gets `DeviceAt(gwlb_endpoint, resume)`; none is UNKNOWN with a warning and the walk continues without policy. Other VPC endpoint types end EXITED to the AWS service |
| ENI or instance target | an appliance route: NACLs, source/dest check (enabled is BLOCK), ingress group, then the inventory device by `aws.instance_id` or IP; the engine returns via `appliance_egress` |
| VPC peering | must be `active`; NACLs; the crossing is remembered so security-group references across it are honoured; delivered in the peer VPC (the peer account must be in the inventory) |
| VGW | an edge route table on the gateway can steer to an appliance or GWLB endpoint; otherwise delivered in the attached VPC. Leaving via a VGW or a TGW VPN/DX attachment is `_leave_via` |
| `_leave_via` | what is on the far side comes only from inventory links (declared, and learned when the `topology:` section allows, D18). A link gives a `next` device or Prisma service connection; none gives EXITED for a public destination and UNKNOWN for an internal one (D24). Several candidate links are UNKNOWN. VPN tunnel state is not read |
| interface endpoint, NLB | endpoint, service, owner account, NLB, listener (protocol and port), target group, target health, then DNAT to the target and SNAT to the node unless the client IP is preserved (never for PrivateLink); then the NLB-to-target security group and NACL checks and delivery. Several NLBs, weighted groups or targets follow the first and WARN. Details and what was verified live are in D21 |

**Security groups and NACLs.** `evaluate_sg`: the first allowing rule wins, over protocol, port, CIDR, prefix list and group
references. A reference to another group counts only inside one VPC or across an active peering the walk crossed; anything else
(including across a TGW) is UNCERTAIN, and `walk()` turns a BLOCK that rests only on that into INCOMPLETE (D24). `evaluate_nacl`:
rules of one direction in number order, first match decides, implicit deny. A NACL is stateless, so after a forward PASS the
reply (ephemeral port 49152 or `--source-port`) is checked too; a failure there is WARN, never BLOCK (D16). Boundaries follow the
AWS TGW NACL documentation: leaving a subnet checks its outbound rules against the destination, entering one checks its inbound
rules against the source, and a TGW attachment in the source's own subnet also applies inbound. On a return trace
(`stateful_replies`), the forward source ENI's groups and the destination ENI's groups (when no source NAT happened) pass the
reply as a recorded stateful PASS (D20).

**Outputs.** Hops with `domain=aws` and a component (`route-table`, `security-group`, `nacl`, `tgw`, `tgw-route-table`,
`nat-gateway`, `internet-gateway`, `gwlb-endpoint`, `vpc-peering`, `vgw`, `exit`, `interface-endpoint`, `nlb`, `target-group`,
`eni`, `vpc`), location with account, region and VPC (regional components get no VPC), a rewritten flow for NAT, and an
outcome or a `next` position. Loop guards: `MAX_AWS_STEPS` for route re-entry, TGW peering depth, `_tgw_entries` for TGW to VPC to
TGW, `_lb_seen` for NLB chains.

## Error handling

| Situation | Result |
|---|---|
| guard refuses a request | `ReadOnlyViolation`, audited as refused; the engine records an UNKNOWN hop |
| device unreachable, auth failure, bad reply | `DeviceError` (UNKNOWN hop, trace INCOMPLETE) |
| parse failure | `DeviceError`; never an empty result |
| deadline or cancel | `DeadlineExceeded` / `Cancelled` propagate through every driver (no `except Exception` swallows them: `NornError` is re-raised in the AWS lookups); the trace ends INCOMPLETE with hops so far |
| criterion the driver cannot evaluate | UNKNOWN hop or `uncertain` entry; the engine downgrades REACHABLE/EXITED to INCOMPLETE when any hop is UNKNOWN |
| ambiguous AWS address | `AmbiguousEni` |

## Adding a driver

The checklist in architecture.md applies. In more detail:

1. Write a client class with one request method that calls a `readonly.py` check, `audit.log` / `audit.refused`, and
   `deadline.check()`, then records `Evidence` and caches. Add a class-level seam only if the transport needs one, and set it
   in `demo.lab.install()`.
2. Add `step(client, position, flow) -> StepResult`: first `ipv6_unknown`, then evaluate, return an outcome, an `egress` or a
   `next`, never decide the next device. Use UNKNOWN for anything unreadable or unmodelled.
3. Register the platform (`inventory.PLATFORMS`, `DEFAULT_ENV`), dispatch in `engine.Clients.device` and `Tracer._step`, add
   `discover_addresses` if the platform has interfaces, and add the allowed requests to `readonly.py` and its tests.
4. Add a simulator to `demo/` and a preset, plus tests that mock at the seam.

## Adding an AWS resource type

1. Add the operation to `_AWS_ALLOWED` in readonly.py, to `iam/norn-readonly-policy.json` (the packaged copy in `norn/data/`
   must match; the session policy is capped at 2048 characters), and to the allowlist test. Note that botocore's service name
   can differ from the IAM prefix (`elbv2`, D21).
2. Read it with `self.env.call(...)`, never boto3 directly (or via a small helper such as `_elb`).
3. Add a route-target kind to `route_target` if the resource is a route target, and a branch in `_route_from_subnet`. Write a
   `_via_<thing>` method that checks NACLs with `_cross`, reads the resource, appends a hop with a component name, and returns a
   `StepResult` or continues the walk. Treat every unsupported state as UNKNOWN.
4. Add the resource and the operation to `demo/sim_aws.py` (it must answer filters as real AWS does) and to the demo lab, then a
   test. Add the component to `symmetry.TRANSIT_COMPONENTS` only if it is a routed hop both directions cross (D21 explains why
   NLB hops are not).

## Where docs and code differ

- architecture.md says Panorama errors in the device-group lookup are swallowed (best effort). The code collects each source that
  could not answer and raises "config lookup incomplete" if no source found the entry (D24).
- architecture.md says address objects resolve to their first IP. The code resolves only a single address; a pool, subnet or range
  raises (D24).
- Known open items from D24 still true: `parse_cef` treats "no route" text as a discard route. (AssumeRole is now audited; see safety.md.)
