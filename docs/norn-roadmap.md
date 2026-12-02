# Norn roadmap: from a network-team tool toward workload self-service

Status: PROPOSAL. Written 2026-11-12. Norn (package and CLI still `nettrace`) has run only against the demo lab and
tests. It has never run on real devices, Panorama, Prisma Access or AWS accounts. Every phase below is gated on that
changing first.

Phase 3 is conditional. The plan commits to Phases 0 to 2.5; Phase 3 is built only if the data from the earlier phases says
it is worth it and safe (section 6). Stopping at Phase 2.5 is a successful outcome, not a failure.

Companion material: `docs/norn-roadmap-deck.html` (slides), `docs/value-proposition.md` (why not buy), `docs/auth-spec.md`
(sign-in and roles), `docs/ai-safe-export-spec.md` (redacted copies), `docs/gaps-and-roadmap.md` (unverified assumptions).

## 1. The plan in phases

| Phase | Who uses it | What they get | Entry gate |
|---|---|---|---|
| 0. Prove it | Builders only | Real-device validation, read-only accounts, Kubernetes deploy behind Entra | now |
| 1. Network team pilot | Network staff only | One pane for path troubleshooting when a workload team calls | Phase 0 exit |
| 2. Change requests | Network staff | File a ServiceNow change from a block Norn found | Phase 1 exit |
| 2.5. Result card | Network staff send; workloads receive | A short plain answer staff hand back to the workload team: allowed, blocked or could not confirm | Phase 2 exit |
| 3. Workload self-check (conditional) | Workload teams (Entra entitled) | A simple "connected or not" screen for their own flow | Go decision from Phase 1 to 2.5 data + security review |

Each phase ends with a decision: expand, fix or stop. No phase starts on a date; it starts when its gate is met.

## 2. Phase 0: prove it works on real equipment

Nothing else is worth building until the answers are right on real devices.

- Run the unverified items V1 to V19 in `docs/gaps-and-roadmap.md` against a lab slice, starting with: the read-only
  PAN-OS role can run `test security-policy-match` and `fib-lookup`; IOS-XE `show ip cef` output matches the parser; the
  static-route, vpnv4 and PAN-OS BGP formats added in D17; AssumeRole into every account.
- Capture real device output (masked) into a golden-file test folder, so the parsers are tested on real text.
- Answer the Prisma Access question: managed by Panorama or by Strata Cloud Manager (roadmap item R2). The code assumes SCM.
- Create read-only accounts on every system (AWS IAM role, Cisco `show`-only, PAN-OS custom role, SCM view-only).
- Deploy to the internal Kubernetes cluster with the oauth2-proxy sidecar (`docs/auth-spec.md`). Credentials come from
  Kubernetes Secrets as environment variables, as the code already expects.
- Compare Norn with a manual trace on at least 20 known flows, half passing and half failing.

Exit: at least 90 percent agreement with the manual answer on those flows, and every disagreement is either fixed or
reported as UNKNOWN (never a confident wrong answer). Zero requests outside the allowlist in the audit log.

## 3. Phase 1: network team pilot (single pane of glass)

Purpose: when a workload team contacts the network team with "A cannot reach B on port X", an engineer pastes the flow
into Norn and sees every hop and where it stops, instead of logging into five consoles.

What is in it:
- Trace across Cisco, Palo Alto (through Panorama), Prisma Access and AWS (security groups, NACLs, route tables, Transit
  Gateway), shown as a per-hop PASS/BLOCK table and a path map. Optional return-path check.
- Honest results: PASS, BLOCK, WARN, UNKNOWN. A trace with any UNKNOWN hop ends INCOMPLETE and never says reachable.
- Evidence behind every hop: the command, the rule, the route. The engineer can check it against the device.
- No-route explanations (BGP, static routes; D17) and the read-only device console.
- Access: Entra sign-in through oauth2-proxy; roles `viewer`, `pilot`, `admin`; audit log by user.
- New features land here first, with the pilot group giving feedback.

Not in it: any write, any ticketing, any access by non-network staff.

Success measures (collect from day one): median minutes per connectivity ticket against a baseline taken before the
pilot; share of traces that end INCOMPLETE (the main quality number: too many means Norn is not useful yet); agreement with
engineers' own findings; escalations between network, firewall and cloud teams; user feedback.

Exit: measured time saved, INCOMPLETE rate under an agreed ceiling, the security team has reviewed the deployment, and the
audit log has been checked for anything outside the allowlist.

## 4. Phase 2: change requests from a block

Purpose: when Norn shows a block (a firewall rule, a route, a security group, an ACL), the engineer files the change in
ServiceNow from the same screen instead of re-typing the facts.

How it works:
1. Norn shows a BLOCK with the blocking component and rule.
2. The engineer clicks "Request change". Norn opens a preview with the fields filled in: source, destination, port and
   protocol, the blocking component and rule (or the missing route), the trace ID and a summary of the evidence, the
   requesting workload contact, and the suggested assignment group (from inventory tags: who owns that device or account).
3. The engineer edits and confirms. Norn creates the request in ServiceNow. Approval, CAB review and implementation all
   happen in ServiceNow as today. Norn never changes a device.
4. The ticket number is stored on the trace and shown next to the block. Retracing later shows whether the block is gone.

Rules:
- **One new write path, and only one.** It goes to ServiceNow, with its own credential, on an explicit click. It never
  reaches a network device or cloud control plane. This amends hard rule 1 in `AGENTS.md` (which speaks of everything
  nettrace sends). A new decision record must say so before code is written.
- **Only for BLOCKs nettrace is sure of.** An UNKNOWN or INCOMPLETE result offers "Open an investigation request"
  instead, never a change request. (Never-guess, rule 3.)
- **No duplicates.** A hash of flow plus blocking component stops the same request being filed twice; the second click
  links to the first ticket.
- **Least privilege in ServiceNow.** A service account that can only create the one request type or template, in the
  chosen table, and read back the number and state. No update or close.
- **Roles.** `pilot` and `admin` may submit; `viewer` may not. Every submission is audit logged with the user.
- **Evidence in the ticket** is the same data the engineer sees. If the ticket system is outside the trusted boundary, use
  the redacted copy (`docs/ai-safe-export-spec.md`).
- Rate limits per user and per day.

Needs from the ServiceNow owner (nothing here is verified): the request type (change request, standard change template or
catalog item), the table and fields, the assignment-group mapping, the authentication method for the service account, and
whether a sandbox instance is available for testing.

Trace storage becomes necessary here. Today traces live in memory. A ticket must link to a trace that still exists, so a
persistent store with a retention period is part of this phase.

Exit: requests filed from Norn are accepted by the change team without rework, and duplicate and rejected rates are low.

## 5. Phase 2.5: the result card

Purpose: give workload teams a fast, plain answer without giving them the tool. After tracing a flow, the engineer sends
the workload a short card. Most of the back-and-forth ("is it the network?") ends there, and nothing new is exposed.

What the card holds (a projection of the trace, made on the server when the engineer clicks "Send result card"):
- the flow exactly as asked: source, destination, port and protocol;
- one of three outcomes: "The network allows this connection", "The network blocks this connection" or "We could not
  confirm this" (the same three answers Phase 3 would show);
- the time of the check, who ran it, and the ticket number if there is one;
- one line on what is not checked (the application, host firewalls, DNS, load balancers);
- the next step: for a block, the Phase 2 request that was filed; for "could not confirm", that the network team is looking.

What it never holds: hop names, device names, rule names, zones, accounts, route detail, evidence or the path map. The
engineer may add a free-text note; what they type is their choice and is not checked.

How it is delivered: copyable text, and a note added to the ServiceNow ticket through the Phase 2 integration. No new
web page, link or login. Delivery by an expiring link behind Entra sign-in is a later option, not part of this phase.

Why it is a phase of its own:
- It builds the projection layer (full trace in, one of three outcomes out) that Phase 3 needs, and tests it on real
  traces with an engineer reading every card before it goes out.
- It shows whether workload teams find the plain answer useful, which is the question Phase 3 depends on.
- It records how often the answer is "could not confirm", the number that decides Phase 3.

Exit: workload teams report the cards are clear, the ticket back-and-forth drops against the Phase 1 baseline, and no card
has leaked a detail it should not have (sample review).

## 6. Phase 3 (conditional): workload-facing self-check

Purpose: let a workload team check, in seconds, whether the network allows a connection, without opening a ticket first.
A workload pastes a source and a destination (and port) and gets one simple answer. Access is by Entra entitlement.

**Build it only if all of these hold** (owners set the numbers before Phase 1 starts, so the result is not argued after):
1. A large share of tickets are simple "is it allowed" cases, taken from Phase 1 and 2.5 data.
2. The "could not confirm" rate is under the agreed ceiling, so most answers are definite.
3. Workload teams asked for direct access after using result cards.
4. A trusted source of workload ownership exists (Entra groups, CMDB or AWS tags).
5. The load plan holds (cache, queue, limits) and the network team accepts the added query volume on devices.
6. The security team approves the surface after a review of the projection layer and the scope mapping.

If any of these fails, stop at Phase 2.5. The result card already delivers most of the value.

What a workload sees (and nothing else):

| Norn result | Screen says | Next step offered |
|---|---|---|
| REACHABLE | "The network allows this connection." | Reminder that the app, host firewall and DNS are not checked |
| BLOCKED | "The network blocks this connection." | "Request access" (opens a Phase 2 request in the workload's name) |
| INCOMPLETE / UNKNOWN / EXITED | "We could not confirm this. The network team can check." | "Ask the network team" (opens an investigation request) |

It never shows hop names, device names, rule names, zones, accounts, route detail, evidence, or the map. It shows the
addresses the user typed and nothing else.

The hard design points:

1. **A projection layer, not a hidden panel.** The engine still builds the full trace on the server. A separate step turns
   it into one of the three outcomes. The full trace is never serialized to the workload's browser. Hiding fields with
   CSS or JavaScript is not acceptable.
2. **Scope by ownership.** A workload may only check flows where the source or destination belongs to something they own.
   Without this, the tool becomes a way to map the whole network by trial and error. Ownership comes from Entra group to
   CIDR, AWS account or tag mapping, or the CMDB. This mapping needs an owner and a source of truth.
3. **Side channels.** Different messages, or different response times, for "no route" and "blocked by firewall" tell a
   curious user about the network. The projection returns only the three outcomes, with similar timing. Rate limit per user,
   with a lockout for scanning patterns (many destinations in a short time).
4. **Separate deployment.** A different Kubernetes Deployment and route set with its own role (`norn.workload`), no console,
   no history of other users' traces, no admin routes. A bug in the workload surface must not expose the staff surface.
   The device credentials are still read-only, but the blast radius of the pod is the same, so network policy and RBAC matter.
5. **Honest wording.** Norn checks network policy for a new connection. It does not check that the application listens,
   host firewalls, DNS or load balancers. "The network allows this" is accurate; "this will work" is not. INCOMPLETE is
   common because Norn reports NAT, zone firewalls and IPv6 on Cisco as UNKNOWN. If most answers are "could not confirm",
   this phase is not ready (the INCOMPLETE rate from Phase 1 is the gate).
6. **Load.** Each trace sends live read-only queries to devices, Panorama and AWS. Cisco SSH is one session per device with
   a 1 second gap. Hundreds of workload users can overwhelm that. Needs a short-lived result cache, a queue, global and
   per-user limits, and a plan for devices that cannot take the load (for example reading from a periodic snapshot).
7. **Entitlement.** Entra entitlement package or access review for `norn.workload`, owned by someone who reviews it.
8. **Privacy and audit.** Log who checked what, kept for a defined period.

Exit: security review passed; scope mapping live for the pilot workloads; load tested; the share of definite answers
(REACHABLE or BLOCKED) is high enough that workloads stop opening tickets for simple cases.

## 7. Risks

| Risk | Phase | Why it matters | Mitigation |
|---|---|---|---|
| Wrong confident answer | all | Trust is lost quickly | Never-guess rules, evidence, golden-file tests, stop condition in Phase 0 |
| High INCOMPLETE rate | 1, 3 | The tool says "could not confirm" too often | Measure it; reduce unmodelled features (NAT, zone firewall, IPv6); gate Phase 3 on it |
| Read-only guard bypass | all | A bug could send a write | Allowlist guards plus read-only accounts, audit log review |
| Credential pod compromise | all | One pod holds creds for routers, firewalls and AWS | Read-only roles, NetworkPolicy, RBAC on exec and Secrets, short-lived creds where possible |
| ServiceNow write misuse | 2 | New write path | Create-only account, explicit click, dedupe, rate limit, audit |
| Result card leaks a detail | 2.5 | A projection bug or a free-text note shows network detail | Engineer reviews each card; sample review; free text is the sender's responsibility |
| Recon through the workload view | 3 | Anyone can map the network | Ownership scope, three-outcome projection, rate limits, scanning detection |
| Device overload | 3 | Live queries at scale | Cache, queue, limits, snapshot fallback |
| Support burden | all | The internal team is the vendor | Two named owners, docs, CI, pinned dependencies |
| Inventory drift | all | Links come from a hand-kept YAML file | Inventory discovery (spec in `docs/discovery-spec.md`) and a check in CI |

## 8. Decisions needed from leadership and owners

1. Approve Phase 0 on a lab slice and name two owners for the project.
2. Who provides read-only accounts on Cisco, Panorama, Prisma and AWS, and by when?
3. Is Prisma Access managed by Panorama or Strata Cloud Manager?
4. Security review owner and timing, for the pilot and again before Phase 3.
5. ServiceNow owner, sandbox access, request type and assignment-group mapping (Phase 2).
6. Source of truth for workload ownership (Entra groups, CMDB or AWS tags) (Phase 3).
7. Success numbers: baseline minutes per ticket, the INCOMPLETE ceiling, and the stop conditions.
8. The Phase 3 go numbers (section 6): the share of simple tickets that justifies it, and the "could not confirm" ceiling.
9. Whether redacted copies may go to an AI tool at all (`docs/ai-safe-export-spec.md`).

## 9. What changes in the code and docs

- Phase 0: golden-file tests, parser fixes, read-only account docs, Kubernetes manifests.
- Phase 1: oauth2-proxy sidecar, token verification, roles, audit by user (`docs/auth-spec.md`).
- Phase 2: a ServiceNow client behind its own guard, trace store, "Request change" UI, a decision record amending rule 1.
- Phase 2.5: the projection layer (full trace in, three outcomes out), a "Send result card" action, a ServiceNow work-note
  post, tests that no device, rule or account name can appear in a card.
- Phase 3, only on a go decision: ownership scope, workload role and deployment, rate limiter and cache, simple-result
  screen, a decision record amending rule 7 (the web server stays local and authenticated) for a second, narrower surface.
