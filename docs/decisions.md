# Decision log

Short records of choices made while building norn. Each one says why it was made, so a later
change can be judged against the original reason. Newest first.

## D29. Norn learns the estate; the inventory becomes seeds and scope (2026-12-09)

The owner's goal is a tool that keeps its own picture of the network current instead of relying on a hand-written
YAML that goes stale. Spec `docs/autodiscovery-spec.md`. It extends D18 from links to everything the inventory
declares, and amends D5:
- Norn contacts what an authoritative source names (Panorama's firewalls, AWS) and addresses inside the owner's
  `discovery.scope.login_prefixes`. A CDP/LLDP neighbour is a lead, never a fact, and never a login outside that
  scope. This replaces D18's "no login to a device the inventory does not name".
- SSH host keys of discovered routers are pinned on first use, inside the scope only. The key is fetched alone before
  any login, so credentials go only to the pinned key; first use is drift for review; a changed key is refused.
- AWS accounts come from Organizations through a separate `NornOrgReader` role whose guard allows two calls, with the
  owners of Transit Gateway attachments as the fallback.
- New read-only access G1-G11 (Cisco CDP/LLDP/inventory/HSRP/VRRP, `ec2:DescribeRegions`, three Direct Connect calls,
  two Organizations calls) approved. The SCM Mobile Users endpoint was not: those pools stay declared. The SCM
  keep-list keeps `subnets` (prefix strings only) for service connections and remote networks (approved later).
- What is learned is kept in an estate with provenance, states (active, stale, missing, gone) and drift between runs.
  Declared entries still win field by field and are never rewritten; `--declared-only` ignores the estate. A source
  that fails is never evidence that something is gone. Discovery never runs inside a trace.
- A device's identity is its serial. A declared device without a serial is also matched by its `host`, when that is
  the one address a single learned device was logged in at. Otherwise turning discovery on for a hand-written
  inventory would add a learned copy of each router and make its addresses ambiguous (found while checking AD6).
- Norn Central reloads its inventory when the saved estate changes: checked at each trace start and every minute.
  A partial run (exit 4) or a run from the command line reaches Central's traces and map without a restart.

## D28. Norn Central signs people in with a name and password for the proof of concept (2026-12-09)

The owner chose name and password for the proof of concept, with Entra to follow by SAML. Norn Central now checks
passwords itself in a `local` mode (spec section 16): scrypt hashes in a Secret, server-side sessions behind an
HttpOnly cookie, lockouts per name and per address, and one answer for every failed sign-in. With no sidecar in
front, the pod must listen beyond loopback, so rule C3 gains its one exception (`listen: 0.0.0.0` in local mode,
the NetworkPolicy admitting only the VPC). The session layer is written for SAML to reuse; the plan is
`docs/central-saml-plan.md`, not yet approved. `proxy-oidc` stays: Entra OIDC needs no new code if SAML turns out
not to be required.

## D27. Norn Central: one shared Norn for a team (2026-12-09)

The owner asked for a version of Norn that several people use at once from a central UI. It is a second program in
this repository, `norn-central` (`src/norn_central/`, spec `docs/central-spec.md`), not a mode of `norn serve`:
- `norn serve` keeps rule 7 (single user, loopback, one-time code). Norn Central replaces rule 7 with rules C1-C12
  (AGENTS.md): oauth2-proxy sidecar, a verified signed token on every request, roles, owners and sharing.
- Traces and the console run in-process through `norn.web.server.App`, which already runs traces in threads. Every
  other command runs as a `norn ... -o json` subprocess job with a fixed argv template: exact parity with the CLI,
  isolation, and a safe stop (reads only). Each job writes its own audit file, merged into the main log by the one
  central process, because the rotating audit handler is not safe with several writers.
- Norn gains four seams that leave single-user Norn unchanged: device slots across processes (`norn.limits`), the
  actor in audit records, the actor in the AWS session name, and an `on_trace` hook plus a central mode in `app.html`.
- `docs/auth-spec.md` (sign-in design) is folded in; Entra stays the assumed identity provider, verified as generic
  OIDC. New dependency for Norn Central only: `PyJWT` (the `central` extra).
- One replica in version 1 (SQLite, in-memory run state).

## D26. The base identity may come from a web identity token (EKS IRSA) (2026-12-09)

Approved by the owner. On EKS with IRSA, botocore turns the pod's web identity token into the base credentials with
`sts:AssumeRoleWithWebIdentity`. Norn's guard refused that call, so Norn could not start there. EKS Pod Identity
needed no change: its credentials come over HTTP from the node agent, which is not an API call.
- The base session gets its own guard (`readonly.install_aws_base_guard`): the read-only allowlist plus that one
  call. Per-account sessions (AssumeRole or a profile) keep `install_aws_guard`, which refuses it.
- An account with no `role_arn` or `profile` reads with the base session itself, so it keeps the base guard.
- The exchange is audited after it happens (`device: base`, `ok` or `error`), never with its token or parameters.
- `_AWS_ALLOWED` and the IAM policy files are unchanged: the call is authorized by the hub role's trust policy, not
  by `NornReadOnly`.

## D25. `norn routes`: every route table, read once, searched offline (2026-12-09)
route-viewer (a separate tool that already collected through Norn's clients) is folded into Norn as `norn routes`
(`src/norn/routes/`, spec in `docs/routes-spec.md`). It answers what every table says about an address or range,
which no trace does: a lookup in every table, a prefix search, a route walk from any table, and one offline page.
- **A walk is not a trace.** It reads saved tables only. Its outcomes are `local`, `leaves`, `blackhole`, `no-route`,
  `loop`, `unresolved` (never PASS/BLOCK/REACHABLE/EXITED), it has no verdict exit codes, and it ends with the
  `norn trace run` command that asks the devices. Captures never feed the engine (tested).
- **Owners, not rules.** Hosts come from ENIs and the D22 instance fields. Security groups are names only; the routes
  collector no longer reads `DescribeSecurityGroups`. Rules belong to the trace and the AWS map.
- **No guard changes.** Every request was already allowed and goes through the usual clients, audit (mode `routes`)
  and keep-lists. The gaps this leaves (unassociated TGW route tables, internet gateway names, exact VPN tunnel joins,
  Cisco IPv6) are listed in the spec, section 7, each needing its own approval.
- **Page rules.** Rule 10 holds: `default-src 'none'`, every script by SHA-256 hash (no `'unsafe-inline'` script),
  JSON escaped for `<`, `>`, `&`, U+2028/9, no external URLs, no storage APIs. Written 0600 (rule 9). The page is a
  separate offline file, like the path maps, not a view in `norn serve`: the design guide admits UI only for the
  trace's questions. It carries three vendored libraries (cytoscape MIT, klay EPL-1.0, cytoscape-klay MIT; licenses
  beside them in `routes/static/vendor/`), Norn's first third-party JavaScript.
- **Not brought over:** route-viewer's security group rule display, its AWS CLI collection script (it runs outside
  Norn's guards; its files still load) and its moto-based tests. The route-viewer folder was then removed: Norn is the
  only copy. Notices for the vendored libraries are in `THIRD_PARTY.md`.

## D24. Engine review: confident answers where Norn should say UNKNOWN (2026-12-04)
A review of every engine (seven parallel reviews, each finding checked against the code and most reproduced) found no way to
change device state or bypass a guard, but several places that gave a confident verdict on a guess. Fixed:
- **EXITED needs the destination outside every known network** (`Inventory.outside_known_networks`: global, not multicast,
  in no inventory network), not only the exit point. Applies to a public next hop (engine), an AWS internet gateway, a
  VGW/VPN exit with no link, and Prisma Access with no service-connection route (now UNKNOWN for an internal destination).
  A declared `external` link (ISP, carrier, partner) may carry private destinations, so it is INCOMPLETE only for a
  destination inside an inventory network.
- **Internet gateway:** AWS forwards only from a source with a public IPv4 or EIP: none is BLOCK, an ENI that cannot be
  found is UNKNOWN. A NAT gateway's public IP counts for the traffic it translated.
- **Failed reads:** an AWS prefix list that cannot be read raises (it used to be "no entries", and swallowed deadline and
  cancel); an SCM page without a `data` list raises; an empty SCM rulebase is UNKNOWN, not "interzone default denies";
  SCM paging follows `total`.
- **Return flow:** `Flow.reply` marks the return trace. IOS ACL `established` / lone `ack` match a reply (never a new flow),
  ICMP is echo-reply for a reply in IOS ACLs and AWS NACLs. A return trace that EXITED is symmetry UNKNOWN (exit 4).
- **IOS ACL entries** with several TCP flags or match-any/match-all, or a precedence/tos qualifier (any protocol), are
  uncertain.
- **AWS SG references** match within one VPC or over an active peering the walk crossed; anything else (including across a
  Transit Gateway, whose referencing option Norn does not read) is UNKNOWN. A CIDR allow still wins.
- **Prisma:** `application-default` is uncertain (Norn does not know App-ID default ports; the demo's ssh deny rule now
  names tcp/22). Service source ports are checked. Tied service connections are UNKNOWN. An IPv6 address range no longer
  crashes the hop.
- **PAN-OS NAT:** a bi-directional static rule matched by an inbound flow to the translated address is the reverse
  translation (DNAT to the original address); an unresolvable or ambiguous case is UNKNOWN. A translated pool or subnet is
  UNKNOWN (the address is chosen per session); an interface-address `ip` is the interface's own address (mask dropped).
  A post-NAT egress interface without a zone is UNKNOWN.
- **Loop key** includes protocol and ports. The demo's fw-aws-1 now source-NATs internet-bound traffic to its untrust
  interface, whose ENI has an Elastic IP (the internet gateway check needs it, as real AWS does).
Still open from the review (not fixed here; details, effort and order in `docs/engine-review-open.md`): Cisco CEF "no route" parsed as a discard route, NAT detection on early BLOCKs
and abbreviated interface names, incomplete ARP as PASS, the per-check peer-ENI lookup that can raise AmbiguousEni, NACLs
that are not returned, AssumeRole not audited, inventory host/port validation, and the discovery items.

## D23. Renamed to Norn (2026-11-24)
The tool was `nettrace` in code and docs while the UI was already branded Norn. One name now, everywhere. This is a clean
break: there are no users yet, so there are no `nettrace` aliases, no fallback environment variables and no deprecation
shims. A second script or an `NETTRACE_*` fallback would be one more thing to keep working, and one more place a stale name
could hide. Older entries in this log use the new names (the identifiers they mention are the current ones).
- **Package and command:** `src/nettrace/` -> `src/norn/`, imports `nettrace.*` -> `norn.*`, project and console script
  `nettrace` -> `norn` (no second script), `NetTraceError` -> `NornError`, logger and server banner `nettrace` -> `norn`.
- **Environment:** every `NETTRACE_*` -> `NORN_*` with the same suffix (`NORN_INVENTORY`, `NORN_AUDIT_LOG`,
  `NORN_CACHE_DIR`, `NORN_ALLOW_INSECURE_TLS`, `NORN_ALLOW_INSECURE_SSH`, `NORN_ALLOW_NO_SESSION_POLICY`,
  `NORN_AWS_EXTERNAL_ID`, the `NORN_*_API_KEY` / `_USERNAME` / `_PASSWORD` / `_SECRET` examples, and the rest). The browser
  launcher now drops `NORN_*` (still `AWS_*` and credential-like names).
- **HTTP:** `X-Nettrace-Token` -> `X-Norn-Token`, `X-Nettrace-Client` -> `X-Norn-Client`, cookie `nettrace_session` ->
  `norn_session` (`__Host-nettrace_oauth` -> `__Host-norn_oauth` in the auth spec). The checks are unchanged.
- **Paths:** `~/.local/state/nettrace/audit.log` -> `~/.local/state/norn/audit.log`, `~/.cache/nettrace/` ->
  `~/.cache/norn/`, `~/.nettrace/inventory.yaml` -> `~/.norn/inventory.yaml`.
- **AWS:** STS session name `nettrace-<user>-<host>` -> `norn-<user>-<host>`; `iam/nettrace-readonly-policy.json` ->
  `iam/norn-readonly-policy.json` and `src/norn/data/nettrace-readonly-policy.json` ->
  `src/norn/data/norn-readonly-policy.json` (content unchanged); role name `NetTraceReadOnly` -> `NornReadOnly`.
- **Consequence:** an existing audit log, discovery cache or `~/.nettrace/` inventory is not read at its old path; move it by hand.

## D22. The live AWS map reads instance names with `ec2:DescribeInstances` (2026-11-15)
`norn serve` (with `aws:` accounts in the inventory) and `norn aws map` draw the real AWS network: accounts > VPCs >
subnets > hosts, NAT and internet gateways, VPC endpoints, NLBs with targets and health, and the Transit Gateway
(`web/aws_map.py`; `--no-aws-map` turns it off). It reads once at startup (a restart rebuilds it; there is no refresh route) with
calls that already existed (VPCs, subnets, ENIs, security groups, route tables, NAT gateways, endpoints, TGW, ELB v2 reads) and
**one new one: `ec2:DescribeInstances`**, because an instance's `Name` tag and state are not on its ENI.
- **What is read and kept.** Only `InstanceId`, `State.Name` and the `Name` tag survive the call (the rest of the response is
  dropped in `_read_region`). DescribeInstances never returns user data (that is `DescribeInstanceAttribute`, which stays
  refused), and nothing else (other tags, key names, profiles) is used. Security groups are shown as rule summaries on a
  node's details, not as nodes. Internet gateways are named by the route tables (no `DescribeInternetGateways`).
- **Never guess.** A call that fails (or an account that cannot be read) is listed on the account node as "could not read:
  <reason>"; nothing is silently left out, and a failure never stops the server (the plain inventory view is the fallback).
- **Untrusted text.** Names and descriptions are control-character-stripped and length-capped in Python and escaped again by
  `esc()` in the UI (rule 10); the page stays free of external URLs.
- **Policy.** The allowlist, both policy JSON copies and the simulator got the one action; the compact session policy is 990
  of 2048 characters (tested). Every call goes through `AwsEnv.call` (allowlist, audit, deadline, cache).
- **Hop to node.** `web/topology.py` maps AWS hops by structured fields only: an ENI/source/security-group hop to its instance
  (or inventory device), `nat-gateway`/`internet-gateway`/endpoint/`nlb`/`target-group`/`tgw` hops to their node, otherwise the
  VPC router node. A host address claimed by two nodes is never attributed to either.
- **Layout (2026-12-03).** The Internet node has its own row above the accounts, centred over the internet gateways (at the far
  right its links crossed every account). An account's default VPC does not draw its empty subnets; its meta line counts them
  ("6 empty subnets not drawn"). Subnets with hosts, and every subnet of a non-default VPC, are always drawn. The UI bends any
  link (and trace segment) whose straight line would run over an unrelated device, so a line never reads as a path through it.

## D21. PrivateLink and Network Load Balancers are followed to the real target (2026-11-15)
A flow to an interface endpoint ENI or an NLB node ENI used to end "delivered to the ENI". It now continues: endpoint ->
endpoint service (owner account) -> NLB -> listener -> target group -> target -> target ENI, with the NACL and
security-group checks of D16 at each boundary. Hops use the components `interface-endpoint`, `nlb` and `target-group`
(structured `ingress`/`egress`/`policy`; `nat` on the target-group hop). Eight read-only calls were added, each through
`AwsEnv.call` (deadline, cancel, audit): `elbv2` `DescribeLoadBalancers`, `DescribeListeners`, `DescribeTargetGroups`,
`DescribeTargetHealth`, `DescribeTargetGroupAttributes`, `DescribeLoadBalancerAttributes`, and `ec2`
`DescribeVpcEndpointServices` (consumer side: the service owner) and `DescribeVpcEndpointServiceConfigurations` (owner side:
the NLB ARNs). Reachability Analyzer and Network Access Analyzer are still not used (D2/D3 reasons).
- **Service naming.** botocore names the service `elbv2` (the name the before-call hook sees); the IAM prefix is
  `elasticloadbalancing`. `readonly._AWS_ALLOWED` uses the first, both policy JSON files the second, `readonly.AWS_IAM_PREFIX`
  maps one to the other, and `tests/test_aws_privatelink_nlb.py` checks the two agree and that the botocore guard accepts
  exactly these calls (Stubber, no network). The compact session policy is 966 characters of the 2048 allowed (tested).
- **What the code relies on** (AWS documentation: *Elastic Load Balancing, Network Load Balancers: target groups, client IP
  preservation, security groups*; *AWS PrivateLink: concepts, endpoint services, interface endpoints*; EC2 API reference
  for `DescribeVpcEndpointServices` / `DescribeVpcEndpointServiceConfigurations` and the ELB v2 API reference; recalled from
  those documents, not re-read during the build, and then checked against real accounts and real traffic, see below):
  - The interface endpoint ENI has `InterfaceType` `vpc_endpoint` and the description `VPC Endpoint Interface vpce-...`; an NLB
    node ENI has `network_load_balancer` and `ELB net/<name>/<id>`. `DescribeVpcEndpointServices` returns `Owner` (an account id,
    or `amazon` for AWS services) and `ServiceId`; the owner's `DescribeVpcEndpointServiceConfigurations` returns
    `NetworkLoadBalancerArns` / `GatewayLoadBalancerArns` and `ServiceState`.
  - Through PrivateLink the service sees the NLB node's private address as the source, not the client, for instance and IP
    targets alike. Client IP preservation is not honoured for PrivateLink traffic even where the target group attribute
    `preserve_client_ip.enabled` is `true`, so PrivateLink always rewrites the source to the node. Without PrivateLink,
    `preserve_client_ip.enabled` decides (it is read, never defaulted; absent is UNKNOWN).
  - The target is reached on its own port (the registered port, else the target group's port); an instance target is its primary
    network interface's primary private IPv4 address.
  - The NLB node for PrivateLink traffic is the one in the endpoint's AZ (`LoadBalancerAddresses[].PrivateIPv4Address` of the
    internal NLB); direct traffic uses the node whose ENI owns the destination IP.
  - Listener match: TCP/TLS/TCP_UDP/TCP_QUIC for tcp, UDP/TCP_UDP/QUIC/TCP_QUIC for udp, on the destination port. None is a BLOCK
    ("no listener on <proto>/<port>"). NLB listeners have a single forward default action.
  - NLB security groups: evaluated (ingress on the node ENI, and egress to the target) for direct traffic. For PrivateLink the
    load balancer field `EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic` (`on`/`off`) decides whether inbound rules apply;
    `off` skips them (stated on the hop), `on` evaluates them (see the traffic test below: they see a consumer-side address),
    and a missing field when the NLB has security groups is UNKNOWN. Outbound rules are assumed to apply to traffic towards
    the target either way.
  - Target health: only `healthy` targets are preferred. With none healthy the NLB fails open (sends to all targets), so the trace
    follows the first target and WARNs. No registered target is a BLOCK.
  - Cross-zone: with it off a node sends only to targets in its own zone; a target in another zone is a WARN (and says if the NLB
    has no subnet there). The setting is the target group's `load_balancing.cross_zone.enabled`, else the NLB's attribute.
- **Checked live (2026-11-15, throwaway probe in one account, us-east-1; fixtures in `tests/fixtures/aws_live/privatelink/`,
  replayed by `tests/test_aws_live_privatelink.py`).** Confirmed: ENI `InterfaceType` `vpc_endpoint` / `network_load_balancer` and
  the descriptions `VPC Endpoint Interface vpce-...` / `ELB net/<name>/<id>`; `DescribeVpcEndpointServices` `Owner` (account id
  string) and `ServiceId`; `DescribeVpcEndpointServiceConfigurations` `NetworkLoadBalancerArns` and `ServiceState` `Available`;
  `EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic` is present on the load balancer and is `on` for an NLB with security
  groups; `preserve_client_ip.enabled` is present in the target group attributes and is `true` by default for instance targets;
  the listener, target group and target health shapes; the flows REACHABLE (port 80), BLOCKED no listener (81), BLOCKED by the
  target's security group (82), `--return` NOT_RUN for PrivateLink. **Wrong, fixed:** `AvailabilityZones[].LoadBalancerAddresses`
  is an empty list for an internal NLB without static private IPs, so the node address was never found and every PrivateLink
  trace ended INCOMPLETE. The node is now the NLB's own ENI in the endpoint's subnet (found by `subnet-id` and the `ELB net/<name>/`
  description; ambiguous or none is UNKNOWN); `LoadBalancerAddresses` is still used when AWS reports it. The demo lab and
  simulator now answer the empty list too. The questions that needed traffic are answered in the next item.
- **Checked with real traffic (2026-11-15, second throwaway probe, same account, 20 minutes live, three `t4g.nano` instances).**
  Provider VPC 10.240.0.0/24, consumer VPC 10.241.0.0/24, no internet. A target (Python server on 8080/8081 logging each
  peer address to the serial console), an internal NLB with its own security group (ingress 80-82 from both VPCs, 83 from the
  consumer VPC only, 84 from the provider VPC only; egress to the provider VPC), instance target groups behind listeners 80
  (`tg-pre`, preserve client IP on), 81 (`tg-nopre`, off), 83 (`tg-83`) and 84 (`tg-84`), the target's security group allowing
  8080-8081 only from the NLB's security group, an endpoint service, an interface endpoint in the consumer VPC, a client A in
  the provider VPC (az2) and a client B in the consumer VPC. Results come from `get-console-output` only; fixtures and the
  console lines are in `tests/fixtures/aws_live/privatelink{,_console}/`, replayed by `tests/test_aws_live_privatelink.py`.
  - **Q1** (direct to an NLB, preservation on, target allows only the NLB's group): A to port 80 got `200` in 15 of 15 rounds,
    and the target logged every request. Norn said BLOCKED at the target's security group: **wrong**. A security-group rule that
    references the NLB's group is honoured although the target sees the client's address. Fixed: the target's ingress is judged
    on the client address as before and also by reference to the NLB's groups (PASS, stated on the hop). A deny that only the
    NLB node's address would satisfy (a CIDR) is not proven, so it is UNKNOWN; nothing allowing either is BLOCK.
  - **Q4** (direct, preservation on): the 15 requests reached the target with `src=10.240.0.174`, client A's own address. Norn's
    "client address preserved" was right.
  - **Control** (port 81, preservation off): `200` in 15 of 15 rounds, target `src=10.240.0.153`, an NLB node (A's own zone).
    Norn's SNAT to the node was right.
  - **Q2** (PrivateLink, source seen by the target): B to port 80 got `200` in 11 of 11 rounds and the target saw
    `src=10.240.0.153`, an NLB node, never B (`10.241.0.7`) and never the endpoint ENI. The code already did this; now confirmed.
    The target never logged the other node (`10.240.0.37`) in 52 requests, so which node serves which endpoint zone is not
    settled (B resolved the endpoint's regional name and may have used either ENI; the code keeps the endpoint's own zone).
  - **Q3** (PrivateLink, address the NLB's inbound rules see): port 83 (rule for the consumer CIDR only) `200` in 11 of 11;
    port 84 (rule for the provider CIDR only, where the nodes are) `000` in 11 of 11. So the rules see a consumer-side address:
    not the node's and not a provider-side one. **Not told apart:** the endpoint ENI's address (10.241.0.73/.203) or the
    client's (10.241.0.7), both in 10.241.0.0/24. Decision: judge both. Allowed by both is PASS; denied by both is BLOCK, but only
    when the client is in the endpoint's own VPC (the only case measured); anything else, including one candidate allowed and
    the other denied, stays UNKNOWN. Before, every deny was UNKNOWN ("not documented"). Norn's B to 84 was INCOMPLETE and is now
    BLOCKED; B to 83 stays REACHABLE.
  - Still unproven, so still UNKNOWN: a client in another VPC or account reaching the endpoint (peering, TGW), a target rule
    that only matches the node's address by CIDR, NACLs on the NLB subnet for the PrivateLink leg, IP-type target groups,
    several targets or zones.
- **Never guess, here.** Several NLBs behind a service, several weighted target groups, several targets: follow the first, WARN
  listing all (hop status WARN, `warnings`), same as TGW ECMP. An owner account outside the inventory, a gateway load balancer
  service, an `alb`/`lambda` target group, an IP target outside the VPC (`AvailabilityZone` `all`), a non-TCP/UDP protocol, no
  destination port, IPv6 targets, a failed read: UNKNOWN, so the trace ends INCOMPLETE. An AWS-owned service ends at the
  endpoint (REACHABLE, nothing of ours behind it).
- **Return path.** `interface-endpoint`, `nlb` and `target-group` are deliberately NOT in `symmetry.TRANSIT_COMPONENTS`: they are
  connection-level, not routed hops, so the reply never crosses them and listing them would make every such path ASYMMETRIC.
  Instead `symmetry.untraceable_return` makes `--return` NOT_RUN (with the reason) when the path crosses PrivateLink or an NLB
  replaced the source address: the reply goes to the NLB node, the client address may not be routable from the provider VPC, and
  a trace to the original client would follow a path no packet takes. An NLB that preserved the client address is traced normally.
- **Not modelled.** ALB targets and ALB/CLB/GWLB listeners; cross-region PrivateLink; endpoint policies and private DNS; the NACL on
  the NLB subnet for the client-to-NLB leg of PrivateLink traffic (the address it sees is undocumented; the hop says so); the
  NLB-to-target NACLs and security groups are evaluated; TLS termination and ALPN; stickiness; client IP hairpinning when the
  target is the client; which of several NLBs/targets a connection really lands on; the draining/initial nuances of target
  states; endpoint service allow-lists and acceptance beyond the endpoint's own `State`; connection-level limits (idle timeout,
  port allocation). Cross-account ENIs in RAM-shared subnets are looked up in the NLB owner's account.
- **Cancel.** A cancel or deadline during these calls ends the trace INCOMPLETE like any other: the hops of earlier steps are kept,
  the step in progress is abandoned (as for every driver).
- **Demo lab.** web01 (app-prod) -> endpoint `10.20.3.20` -> service owned by shared-services -> internal NLB `10.30.2.10` (TCP 443,
  inbound-rule enforcement for PrivateLink off) -> target group `tools-tg` (port 8443) -> instance tools01. Presets
  `prod-to-tools-privatelink` (REACHABLE) and `prod-to-tools-no-listener` (BLOCKED: port 8080 passes the endpoint's security group,
  the NLB has no listener).

## D20. First run against real AWS and a real VM-Series: three fixes (2026-11-14)
Norn's first live run: the aws-networking-lab (four accounts, one Transit Gateway with per-VPC route tables, a PAYG
VM-Series 11.1 in routed mode, reached `via: direct` with a read-only `superreader` API admin). Each check of the lab's
expected-reachability matrix was traced and compared; after these fixes all 23 traceable checks match (DNS checks skipped).
- **TGW route search (V9 refuted as written).** Real AWS wants different value forms per filter and answers the wrong form
  with an empty list, not an error: `route-search.longest-prefix-match` takes a bare address (`10.0.20.113/32` finds
  nothing), `route-search.supernet-of-match` takes a CIDR (`10.0.20.113` finds nothing). Norn sent `/32` to the
  longest-prefix filter, so every TGW hop was "no route": a false BLOCK on every cross-VPC flow. Now: longest-prefix with
  the bare address; an empty answer is confirmed with supernet-of-match (`/32`) before it can mean "no route"; any
  `NornError` (refusal, deadline, cancel) still propagates. `demo/sim_aws.py` now answers both filters exactly like
  AWS, so a regression fails the tests (`tests/test_aws_live_findings.py`).
- **Return path: a security group passes the reply of the request it passed (amends D16).** D16 reported every stateful
  deny on the return flow as INCOMPLETE. On AWS that made every `--return` trace INCOMPLETE at the source's own security
  group (the reply was evaluated as a new inbound session). Security groups are stateful per ENI by documented AWS
  behaviour, so a group that allowed the request allows its reply; that is not a session-table guess. Scope, kept
  narrow so it stays exact: only the forward **source ENI** (its egress PASS before the first route lookup, before any NAT)
  and the **destination ENI** (its ingress PASS, and only without source NAT, because with SNAT the real reply goes to the
  translated address). The return hop is a PASS that names the forward hop (`stateful reply (forward hop N ...)`); every
  other security group, and PAN-OS / Prisma, are still evaluated as a new session and a deny there is still INCOMPLETE.
- **Symmetry compares a TGW by its attachments, not its route tables.** A TGW picks the route table by the attachment
  traffic enters from, so the request and its reply normally use different tables (dev's table one way, shared's the other).
  Comparing tables called every cross-VPC flow ASYMMETRIC. The TGW hop now carries `ingress`/`egress` attachments and
  `location.tgw`, and the comparison keys on the TGW: same attachments both ways is symmetric; a reply that leaves by
  another attachment (around an inspection VPC) is still ASYMMETRIC (demo preset `return-asymmetric` unchanged).
- **Verified on the live systems (see gaps-and-roadmap section 1):** V9 (with the fix), V10, V11, and on PAN-OS 11.1 with
  legacy routing over the direct XML API: V1, V3, V4. Not exercised: Panorama (V5, V12-V15), advanced routing (V2), Prisma,
  Cisco. Load balancers and PrivateLink could not be tested: AWS refused `CreateLoadBalancer` in the new lab accounts
  ("This AWS account currently does not support creating load balancers"), so G13's NLB/PrivateLink work waits for that.

## D19. Engine: an unknown internal next hop is INCOMPLETE; return trace has its own budget; max_hops counts hops (2026-11-12)
- **Unknown next hop.** A next hop that is not in the inventory used to end EXITED (exit 0), the same as a declared
  `external` link. Now it ends EXITED only when the next hop is a global address outside every inventory network
  (an INFO `next-hop` hop shows where it left). A private or non-global address, one inside an inventory network, or
  text that is not an IP ends INCOMPLETE (exit 4) with an UNKNOWN `next-hop` hop. **Why:** an un-inventoried internal
  router or a stale discovery cache is not "left the known network"; calling it success was a guess (rule 3).
- **Egress resolution failures** (for example reading the egress interface IP of a VM-Series) become an UNKNOWN
  `error` hop, like a driver failure, instead of INCOMPLETE with no hop.
- **Return trace budget.** `trace_with_return` gives the reverse trace a fresh `Deadline` of the same length and the
  same cancel token (was: what the forward trace left). **Why:** a slow forward trace made a good path end "return
  unverified". Cost: a `--return` trace can take up to twice `--timeout`.
- **`max_hops` counts hops in the result**, not driver steps (one AWS step can add many hops). The default rose from 30
  to 64 so paths that fitted under the old step count still fit. Hops a driver already returned are never truncated.
- **Additive output.** `Hop.elapsed_ms` (first hop of each driver step, and link hops) appears in JSON only when set.
  `Tracer(on_event=...)` receives `step_start` / `hops` / `end` dicts; nothing consumes it yet (a `--return` trace
  emits `end` twice). A raising `progress` or `on_event` callback never breaks a trace.
- **`Clients.close()`** now closes PAN-OS, Panorama, SCM and AWS clients too. Each closes only what it created; a
  session or backend supplied through a transport seam is left alone, and every client stays usable after `close()`.

## D18. Learned links amend D5: tunnel and attachment joins only, two sources or nothing (2026-11-12)
- **Why:** every tunnel, TGW VPN attachment and Prisma service connection must be written by hand under `links:`
  today. The facts already sit in Panorama, the EC2 API, SCM and the devices' own tunnel tables.
- **Amends D5.** Topology still comes from the inventory. A crawler may add links, but only of the kinds in
  `docs/discovery-spec.md` section 9 (device tunnel to AWS VPN, to Prisma service connection, to device tunnel).
  No CDP/LLDP/IGP adjacency, and no login to a device the inventory does not name.
- **Two sources or nothing.** A link is `learned` only when two observations from different sources agree on both ends.
  One source is `inferred`, and an inferred, expired, ambiguous or conflicting link never forwards a trace: the hop is
  UNKNOWN and the trace INCOMPLETE (D6).
- **The inventory wins.** A declared link is always used; a learned link that disagrees is stored and reported,
  never applied. The crawler never writes `inventory.yaml` (`topology show --as-inventory` prints YAML to paste).
- **Accepted defaults (spec section 12):** learned links on once a `topology:` section exists, `--no-learned` to opt out
  (5); a stale link is used with WARN (6); new exit code 5 for `topology diff`, crawl exits 4 when a subject did not
  answer (8); store at `<cache_dir>/topology.json` (9); fresh 1 h, max 24 h, cooldown 15 min, 200 devices, 4 sessions (10).
- **Approved 2026-11-12 (decisions 2 and 3):** every guard addition (B6, B7, C1, C2, C4, C11, A1, A2, D1 to D5), and the AWS
  role reading VPN pre-shared keys, which Norn cuts with a field keep-list before cache, evidence and audit (IAM cannot).
  Decision 7 (Prisma via SCM or Panorama) is still open; the SCM observer assumes SCM and is replaced if that changes.
- **Built:** M0 to M4. `src/norn/discovery/` (model, policy, store, join, merge, view, plan, observe/, clients, crawl),
  the discovery allowlists in `readonly.py` (a separate Cisco list used only by `DiscoveryCiscoClient`; exact PAN-OS
  trees; an SCM endpoint allowlist that also covers the trace's own reads), the keep-lists wired into `AwsEnv.call` and
  `ScmClient`, `norn topology crawl | show | diff | clear`, `trace run --no-learned`, and the engine hook in
  `_resolve_egress`, `AwsWalker._leave_via` and `prisma.step`. Without a `topology:` section no store is read and no
  trace result changes. Golden test: with the lab's two learnable links removed, a crawl learns them and every demo
  preset keeps its outcome; with the links expired, presets that cross them end INCOMPLETE.
- **First live run (2026-11-15, aws-networking-lab):** all 5 subjects answered, 0 links (the lab has no VPN or tunnel).
  Every parser format is still unverified (V20 to V23).
- **SCM keys too.** `ike-gateways` (D4) returns the IKE pre-shared key, so the SCM answer gets a keep-list like AWS.
- **Two tunnels to one device** (every AWS VPN) give a far end that names the device only; the ingress is then inferred
  (WARN), never picked.

## D17. A hop with no route explains itself: BGP and static-route evidence; it never turns a BLOCK into a PASS (2026-11-11)
- **Why:** "no route to X" was true but useless. The next question is always whether BGP never learned it, a
  neighbor is down, or a static route exists but is not installed.
- **Only on the failure path.** The evidence commands run after the router/firewall already said there is no route.
  At most 3 extra Cisco commands (BGP host lookup, BGP summary, static table). PAN-OS: one config `show` of the static-route
  table and one BGP peer `show`. Nothing extra is sent when a route exists.
- **Evidence never changes the verdict, with one exception.** BLOCK stays BLOCK. If BGP shows a best path, or the static table
  marks a matching route active, while the forwarding lookup found none, the sources disagree and Norn cannot tell which
  is right: the hop is UNKNOWN and the trace INCOMPLETE (rule 3). A policy-routing hop was already UNKNOWN.
- **Unreadable output is "not interpreted", never "no routes".** A command the device rejects (BGP not running, command
  missing on the image) is a detail line. A deadline or cancel is not swallowed.
- **Allowlist (Cisco):** `show ip bgp <ipv4>`, `show ip bgp summary`, `show ip bgp vpnv4 vrf <name> <ipv4>`,
  `show ip bgp vpnv4 vrf <name> summary`, `show ip static route [vrf <name>]`. Not allowed: the bare `show ip bgp` (whole table),
  `show ip bgp neighbors`, received/advertised routes. VRF traces use the vpnv4 forms.
- **Floating statics:** when the route in use is a static with distance other than 1 the label reads `static (distance N)`
  and a detail line says it is a backup route in use.
- **Unverified formats (V17 to V19 in `docs/gaps-and-roadmap.md`).** The static-table reply, the vpnv4 forms and the PAN-OS BGP
  peer reply were written from documentation and memory. The demo simulator answers in the same assumed format, so a green
  test run proves the parsers match the assumptions, not the devices.
- **Demo lab:** the simulator answers the new commands, but the lab routers all have default routes, so no preset reaches the
  no-route branch. Tests drive it with scripted replies that pass through the real read-only guards.

## D16. Return-path trace is opt-in; a blocked return exits 3; NACLs are not "stateful" (2026-11-11)
- **Why:** "why can't A reach B" is often the way back: asymmetric routing through a stateful firewall, or a stateless
  filter that drops the reply (G15).
- **Default off.** It doubles the read-only queries to devices, Panorama and AWS, so it is a flag (`--return`), a checkbox
  and a JSON field, never implicit. The forward JSON and exit codes are unchanged without it.
- **Only after a REACHABLE forward trace.** Otherwise there is no path to compare (NOT_RUN). EXITED is excluded because the
  destination is outside the known networks and the reverse trace would have to start from an address Norn cannot place.
- **Exit codes:** forward BLOCKED stays 3. Forward REACHABLE + return BLOCKED by a stateless hop is 3 ("return path
  blocked"): the request arrives and the reply is dropped, which is a failed connection. Return INCOMPLETE, or an UNKNOWN
  symmetry, is 4. ASYMMETRIC is 0 with a warning: the traffic is delivered, but a stateful firewall that sees one direction
  drops it in real life, so the warning names the device.
- **A stateful deny on the return flow is not a block.** PAN-OS, Prisma Access and security groups let the reply of an
  established session through whatever their rules say. Norn matches policy for a new session and does not read session
  tables, so a deny there is reported as INCOMPLETE (symmetry UNKNOWN, exit 4) with the reason spelled out. Only stateless
  hops (NACLs, route lookups, Cisco ACLs) produce a return BLOCKED.
- **NACLs and Cisco ACLs are stateless, so they are not part of the comparison.** A packet is judged on its own at each
  one; which NACL it meets does not depend on what the other direction did. Security groups are stateful but attached to the
  ENI, so both directions meet the same ones.
- **The comparison uses structured fields only** (device, interface, zone, HA serial, component), never summary text, and
  any UNKNOWN makes the symmetry UNKNOWN.
- **Not done:** session-table check, NAT of the return flow beyond what drivers report, ECMP all-paths (G15).
- **Demo lab:** three presets. The lab firewalls got explicit rules for the reply direction because the return flow is
  matched as a new session; a TGW static route sends replies to 10.1.20.0/24 around the inspection VPC (asymmetric); a NACL
  outbound deny to the branch prefix drops the reply (blocked).

## D15. Unmodelled Cisco features are UNKNOWN, not PASS (2026-11-10)
- **Why:** a router hop that printed PASS while NAT, a zone firewall or IPv6 was in play claimed more than Norn
  checked (G11, G20). Never-guess (AGENTS.md rule 3) says to report what is not evaluated.
- **NAT, zone-based firewall, `ip inspect` on the ingress or egress interface: UNKNOWN, not WARN.** WARN means
  "forwards, but look at this"; here the verdict itself can be wrong. NAT rewrites the addresses the ACLs and
  routes were evaluated against, and a zone policy or inspection rule can drop a flow Norn passed. UNKNOWN also
  makes the engine downgrade REACHABLE/EXITED to INCOMPLETE, which is the honest result. A feature on an interface
  that is neither ingress nor egress cannot touch the flow and is ignored. A hard ACL deny still ends BLOCKED (the
  deny is a fact about the packet as Norn saw it; with NAT it may have been evaluated against pre-NAT addresses,
  see "left open" below).
- **Detection uses three new read-only commands**, added to the exact allowlist (`readonly.py`) with tests and
  answered by `sim_cisco.py`: `show ip nat statistics` (interface roles only; never `show ip nat translations`, which
  exposes live host addresses), `show zone security`, `show ip inspect interfaces`. No arguments. `show ip interface`
  does not name inside/outside reliably, so it is not used for NAT.
- **A failed probe is not "feature absent".** `% Invalid input`/`Incomplete command` (image without the feature)
  counts as absent; any other error or unparseable output raises `DeviceError`, so the hop is UNKNOWN. Empty output
  from `show zone security`/`show ip inspect interfaces` means none configured; empty `show ip nat statistics` too.
- **IPv6: UNKNOWN at every entry point** (`steps.ipv6_unknown`: Cisco, PAN-OS, AWS, Prisma), before any command is
  sent. The drivers match IPv4 only (`/32` hosts, wildcard masks, `CidrBlock` without `Ipv6Ranges`), so running them
  on IPv6 would mean guessing. The ACL evaluator raises for IPv6 as a second line of defence.
- **Demo lab:** `GigabitEthernet4` (guest VLAN 40, `ip nat inside`) and presets `guest-nat` and `ipv6-not-evaluated`
  (both expect INCOMPLETE); the original 12 presets are unchanged because only the guest VLAN uses the feature.
- **Left open:** NAT on the outside interface can also change which ACL entry matches an inbound deny; ECMP, PBR,
  uRPF and tunnel protection are unchanged (see the report in G11).

## D14. Web UI login: one-time code, then an HttpOnly session cookie (2026-11-09)
- **Why:** pasting a token (or opening a `#token=` URL by hand) made `serve` awkward, so `--open` was off by default.
  Now `serve` opens the browser by default at `http://127.0.0.1:PORT/?c=<code>`; `--no-open` only prints it.
- **Two secrets.** The long-lived session secret never leaves the server, the cookie and the `X-Norn-Token`
  header (kept for tests and scripts). The login code is a separate random value: single use, 60 s, compared in
  constant time, memory only. It does appear in argv (`ps`), which is why it is single-use and short-lived.
  No route mints codes, so an expired code means restarting the command.
- **Cookie:** `norn_session=...; HttpOnly; SameSite=Strict; Path=/`. No Domain or Max-Age (session cookie), no
  Secure (plain http on loopback). The redirect response sends `Referrer-Policy: no-referrer` and `no-store`; the
  query string is never logged.
- **CSRF reasoning.** A cookie is sent automatically, so three independent layers keep another site from using it:
  `SameSite=Strict` (not sent on cross-site requests), the existing Origin/Host checks, and the required custom
  header `X-Norn-Client: 1`. A cross-site page cannot add a custom header without a CORS preflight, and the
  server never answers preflights or sends CORS headers. POST bodies stay JSON-only. A cookie request without the
  header is refused (403); a token in the query string is still refused.
- **Rejected:** `localStorage`/`sessionStorage` (readable by page script), a token in the URL fragment (the old
  paste flow), and an endpoint that issues fresh codes (it would be an unauthenticated route).

## D13. Never-guess gaps closed, bounded waits, SSH/TLS edges (2026-11-08)
- **An unanswered question is not "no".** `PanosClient.config_get` returns `Unavailable(reason)` when the
  device errors or times out, and `None` only when the device answered "not configured". `_lookup`
  raises `DeviceError` (hop UNKNOWN, trace INCOMPLETE) when nothing was found and any query went
  unanswered. A hit after a failed query still wins.
- **Prisma:** a deny reached below rules Norn could not evaluate is UNKNOWN, not BLOCK (an earlier
  rule might have allowed it). An app that is not listed in a rule is uncertain when the rule lists an
  application group or filter, or when those objects can't be read. Known assumption kept:
  `application-default` with `--application` is taken to mean the app's standard port.
- **Cisco:** ECMP (several CEF next hops) is WARN and lists every path; only the first is followed.
  Policy routing on the ingress interface (`Policy routing is enabled, using route-map X` in
  `show ip interface`, which the ntc template drops) is WARN, and a no-route/discard result there is
  UNKNOWN, since PBR may rescue it. Route-maps are not evaluated.
- **Time budget:** one `Deadline` per trace (default 120 s; inventory `trace_timeout`, CLI `--timeout`).
  Every request path checks it before sending; expiry raises `DeadlineExceeded`, which the engine turns
  into an UNKNOWN hop plus INCOMPLETE, keeping the hops so far. A request already in flight is bounded
  by its own timeout, not interrupted. botocore uses connect 5 s, read 20 s, standard retries x3.
  PAN-OS POSTs and SCM GETs retry once, on a timeout only (everything is read-only, so a retry has no
  side effects; the token POST is never retried).
- **Overlapping IP space:** `find_eni` takes an optional `vpc_id` filter. Several distinct ENIs for one
  IP raise `AmbiguousEni` listing them (the same ENI seen from two accounts counts once); Norn does
  not pick one.
- **SSH:** a paramiko `SSHException` from the host-key check becomes a `DeviceError` (not in known_hosts:
  ssh once to verify; changed key: possible spoofing). `ssh_strict: false` is still not advised.
- **TLS:** `verify_tls: false` under `defaults:` or `panorama:` is refused unless
  `NORN_ALLOW_INSECURE_TLS=1`; per-device `false` still works (with the warning). A string must be
  an existing CA bundle path at inventory load.
- **Cisco commands are an allowlist, not a deny list (re-audit R1):** IOS accepts abbreviations (`show run`),
  so `readonly.check_cisco_command` matches only full-word commands (a short fixed set plus IP / `safe_token`
  arguments) and the web console uses the same guard. The demo simulator expands abbreviations like IOS.
- **The AWS session policy fails closed (R6):** it ships as package data (`norn/data/`, equal to `iam/`;
  a test checks it) and AssumeRole is refused if it cannot be loaded or exceeds 2048 characters, unless
  `NORN_ALLOW_NO_SESSION_POLICY=1`.

## D12. Demo lab simulates transports; web UI is a local stdlib server (2026-11-08, v0.4.0)
The owner asked for a demo architecture to show the tool off, with a live localhost UI in the
style of Packet Tracer, CML or NetBrain.
- **Simulate below the guards, not above them.** Four seams were added: the Cisco connection, the
  XML API session, the SCM page fetch and the AWS backend. Everything above them (drivers, engine,
  read-only guards, Panorama HA follow, NAT lookup chain) is the production code. The demo exercises
  it rather than a parallel fake, and a console "write" in the demo is refused by the real guard.
- **Simulators compute from one model, not canned replies.** Routing, ACLs, PAN-OS rule and NAT
  matching and AWS filters are all evaluated from `demo/lab.py`, so arbitrary flows work and
  the presets don't drift from the model.
- **The AWS simulator replaces moto for the demo.** moto can't do cross-account TGW, leaves
  `TransitGatewayAttachments` empty in route searches, and lacks some ENI filters (see G17
  notes). The lab needs three accounts on one TGW. A small Describe/Search responder with
  per-account visibility is about 150 lines and deterministic. moto is still fine for unit-style tests.
- **stdlib `http.server`, no web framework or front-end build.** This adds no dependencies and keeps
  the attack surface auditable. The page is a single HTML file with inline JS and SVG and works
  offline.
  - The server binds to localhost only and requires a per-run session on every API call (see D14).
  - It checks the Host header against DNS rebinding and the Origin header against cross-site requests.
  - Bodies must be JSON (which rules out form-post CSRF), and are size-limited.
- **Hand-placed topology for the demo, generated grid for real inventories.** A readable NetBrain or
  CML style canvas needs positions. Real inventories get a wrapped grid until saved layouts exist
  (roadmap R10).

## D11. Path maps are rendered from trace JSON, as offline files (2026-11-08, v0.3.0)
The user asked for a NetBrain-style visualizer. Choices:
- **Input is the saved trace JSON.** The renderer reads `TraceResult.to_dict()`, not live objects.
  A trace saved today renders identically later, traces can be shared and rendered on another
  machine, and the map can't trigger new device queries.
- **Static files, not a server.** The output is one `.html` (or `.svg`) with no CDN, web fonts or
  external scripts, plus a restrictive CSP. This works on air-gapped jump hosts, can be attached to
  tickets, and can't leak trace data (device configs, IPs) to third parties. A local server is
  roadmap R9.6, and it needs auth even on localhost.
- **No graph library.** The path is a sequence, so a deterministic single-row layout is enough and
  keeps the output stable between runs. A general graph layout (dagre, ELK, Graphviz) only becomes
  worth it with ECMP branches or topology context (R9.5, R9.7).
- **Checks are badges on links, not nodes.** SGs and NACLs filter traffic on a link rather than
  forwarding it. Drawing them as nodes doubled the node count and hid the forwarding path, which is
  what NetBrain users read first.
- **Hop locations were added to the data model** (`Hop.location`), instead of parsing strings like
  `account network (1111)` out of hop details. Grouping by site, account and VPC needs structured
  data. The field is additive and optional, so older trace JSON still renders, just without boxes.

## D10. Panorama as a proxy, firewall as the authority (2026-11-06, v0.2.0)
Firewalls are queried *through* Panorama (`target=<serial>`), not modelled from Panorama's
configuration. Reasons:
- **Live and authoritative.** The firewall still answers the policy, NAT and FIB tests itself. Its
  dynamic routes, pushed policy and local overrides are all included, as in D2.
- **Fewer moving parts.** One API key and one reachable endpoint replace a management path and key
  for every firewall.
- **One trustworthy source of HA state.** Panorama's `show devices all` reports it, so a passive member
  can be swapped for the active peer. The trace then reflects the box that actually forwards.

Policy tests are never sent to Panorama without `target`. Panorama's own "Test Policy Match" has a
documented failure mode (PAN KB: "Server error" when a source zone is given), and it can't see
firewall-local state anyway.

Panorama's device-group config is used only as a lookup fallback, to display NAT translations and
rule actions when the firewall's own config doesn't show the rule. It never decides a verdict.

`via: direct` stays supported for firewalls that aren't on Panorama or for troubleshooting Panorama
itself. `via` defaults to `panorama` whenever a serial and a `panorama:` section are both present.

## D9. Panorama exists but wasn't available during the build (2026-11-06)
The owner has a Panorama. "No live one to check against" meant none was reachable while building,
not that none exists. v0.1.0 was built direct-to-firewall on the mistaken reading that there was no
Panorama. v0.2.0 added Panorama support (see D10). The Panorama code was tested only against a
simulated Panorama whose XML shapes come from PAN docs and pan-os-python. Items V12–V16 in
`docs/gaps-and-roadmap.md` list what to confirm on the real one.

## D8. Exit codes encode the verdict
`trace run` exits 0 for REACHABLE/EXITED, 3 for BLOCKED, 4 for INCOMPLETE, 1 for errors and 2 for
usage errors. This lets scripts and CI gates use Norn without parsing output. EXITED counts as
success because "left our network toward the internet / unmanaged hop" isn't a failure of anything
Norn checks. Neither counts as success when the path crossed an UNKNOWN hop: the engine then
reports INCOMPLETE (exit 4), because a component Norn skipped is not a verified pass.

## D7. Global options can go anywhere (AWS CLI parity)
The owner asked for AWS-CLI-like syntax. In the AWS CLI, `--output` and `--query` can follow the
subcommand. Click only accepts group options before the subcommand, so `cli.hoist_global_options`
moves `--output/-o`, `--query`, `--inventory/-i`, `--no-color` and `--debug` to the front.
`--query` uses JMESPath on the JSON form, as the AWS CLI does.

## D6. Uncertain is a first-class result
Firewall and ACL verdicts that depend on things Norn can't see (App-ID, user groups,
object-groups, FQDN/dynamic objects, URL categories, HIP) are reported as UNKNOWN or WARN with the
reason. A confident wrong answer in a troubleshooting tool is worse than "can't tell". Don't "simplify"
this into assume-match or assume-no-match.

## D5. Topology comes from a YAML inventory plus discovery, not from L2/LLDP
The owner chose a YAML inventory. Next-hop -> device mapping uses static `addresses` and a discovery
cache filled by `inventory discover` (interface IPs read via show commands). Domain boundaries (IPsec
or DX to a TGW, Prisma service connections) are explicit `links`, because those can't be inferred
reliably from one side.

## D4. Credentials only from environment variables
The owner chose env vars. The inventory names the variable for each device (`*_env`) so different
devices can use different keys. For AWS, standard credential resolution provides the base identity,
which then assumes a per-account read-only role.

## D3. Read-only enforced in code, not only by credentials
Credentials can be over-privileged by mistake. `readonly.py` adds an independent guard per
transport. For AWS it is a botocore `before-call` hook, so even a coding mistake that calls a
mutating API is stopped before the request is signed. Reachability Analyzer and Network Access
Analyzer are excluded on purpose: they create `NetworkInsightsPath` / `Analysis` resources and are
billed per analysis, so they fail the read-only requirement.

## D2. Live queries per hop, with the device as the authority where possible
The owner wants current state ("pull from every part of the path"), not a model of saved configs.
- PAN-OS hops ask the firewall: `test routing fib-lookup`, `test nat-policy-match`,
  `test security-policy-match`. This captures Panorama-pushed policy, dynamic routes and the
  firewall's own match logic.
- Cisco hops use `show ip cef` (the forwarding table, not just the RIB) plus ACL evaluation.
- AWS is evaluated from Describe/Search calls, because the AWS control plane *is* configuration.
- Prisma Access is evaluated from config because no live policy-test API was found.

## D1. Build on libraries, not on an existing path-analysis platform
Existing tools were evaluated before building:
- **Batfish**: supports Cisco, PAN-OS and AWS configs and has a traceroute question. Rejected as the
  core because it models saved configs instead of querying live devices, doesn't cover Prisma Access,
  lists PAN-OS Advanced Routing as unsupported, and needs a heavyweight service (Docker, 8–32 GB RAM).
  It is still a candidate for a future offline "what-if" mode.
- **SuzieQ**: live polling of IOS-XE and PAN-OS with a `path show`, but no AWS, its path view ignores
  firewall policy, and it needs a constantly running poller.
- **AWS Reachability Analyzer**: AWS-only, same-region source and destination, and not read-only (see D3).
- **AHEAD-Ansible/ansible-nautobot-network-path-troubleshooting**: a similar hop-walker design, but it
  has no license file and is tied to Nautobot. Used only as a design reference; no code was copied.
- **Palo Alto's `pan-os-ansible` / `ansible_panos_policy_orchestration`**: used as references for the
  `test ...-policy-match` and fib-lookup XML formats (including the PAN-OS 8.1 `msg/line` response
  shape).
- **`pan-scm-sdk`**: used as a reference for SCM endpoints, paging and field names. Not taken as a
  dependency, to keep the GET-only surface small and auditable.

What was used: Netmiko (SSH), ntc-templates/TextFSM (Cisco parsing), boto3, requests + defusedxml,
click, rich and jmespath.
