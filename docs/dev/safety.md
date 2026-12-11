# Read-only guarantees

Norn only reads. It runs against production networks, so "does not change anything" is enforced in code, not left to
the credentials (D3). This guide lists each guard, where it lives and why it exists. The rule for changing any of
them is at the end.

## Layers

1. **Credentials should be read-only** (README, "Least-privilege credentials"; `iam/norn-readonly-policy.json`).
2. **Code guards** in [readonly.py](../../src/norn/readonly.py), applied at the one place each transport sends a
   request. Credentials can be over-privileged by mistake; the guard does not depend on them (D3).
3. **The audit log** ([audit.py](../../src/norn/audit.py)) records every request sent or refused, so a user can check
   what Norn did.
4. **Per-device limits** ([limits.py](../../src/norn/limits.py)) keep Norn from exhausting a device's sessions.

Every new request path must go through the matching check and call `audit.log` / `audit.refused`.

## Cisco IOS-XE

`check_cisco_command` allows a command only if it matches an allowlist pattern in full (`re.fullmatch`). The patterns
are full-word `show` commands, with arguments limited to an IPv4 address or a safe name token. Examples: `show ip route`,
`show ip cef <ip>`, `show ip access-lists [name]`, `show ip interface <name>`, `show version`.

Why an allowlist and not a deny list or a "starts with show" rule: IOS accepts abbreviations (`sh run`, `show run`
works as `show running-config`), and IOS accepts pipes and other tricks, so a deny list always misses something. Words
are matched exactly, case-sensitively, single-spaced; pipes, `;`, `?` and newlines cannot match. The command is ASCII
only, at most 400 characters, and every IPv4 literal must parse. `safe_token` validates names (ACL, VRF, interface)
before a driver puts them in a command.

Some commands are deliberately narrow. `show ip nat statistics` is on the list (interface roles) but `show ip nat
translations` is not. BGP is limited to one host lookup or the summary, never the full table.

The same check protects the web console, which accepts an exact command list only. Netmiko sends `terminal length 0`,
`terminal width 511` and `enable` itself during login, outside the guard; the Cisco client logs them in the audit log.

The topology crawler has a separate, shorter list (`check_cisco_discovery_command`, D18) that only its own client
uses, so a trace or console command can never reach it.

## PAN-OS and Panorama

`check_panos_request` validates every XML API request before it is sent:

- `type=op`: the `cmd` must be one well-formed XML element whose root is `<show>` or `<test>`. A `<test>` may only contain
  `security-policy-match`, `nat-policy-match`, or `routing` with `fib-lookup`. `<test>` is active (it can start tunnels or
  send credentials to AAA), which is why it is narrowed to three read-only functions.
- `type=config`: `action` must be `get` or `show`, and the xpath must match a strict pattern under `/config/devices`,
  `/config/shared` or `/config/panorama`. No `..`, `|`, `*`, `//` or functions, so it can never reach
  `/config/mgt-config`.
- Never `set`, `edit`, `delete`, `commit` or `request`.
- Only the parameters `type, cmd, action, xpath, target, vsys` are allowed. `target` must be a plain serial.
- On Panorama itself, `<test>` is refused unless it carries `target=<firewall serial>` (D10). Panorama's own policy
  test has a documented failure mode and cannot see firewall-local state, so tests always go to the firewall.

The client also refuses redirects (a 3xx is a `DeviceError`), so the API key goes to the configured host only.
`check_panos_discovery_request` is the separate, exact-command list for the crawler (D18).

## Strata Cloud Manager (Prisma Access)

HTTP GET only (`check_http_method`), against an exact list of paths (`check_scm_endpoint`). The OAuth token POST is
the one exception, and it is audited. Redirects are not followed.

## AWS

AWS is guarded by a botocore `before-call` hook (`install_aws_guard`). The hook runs before the request is signed or sent,
so even a coding mistake that calls a mutating API is stopped inside the process (D3). It allows only an exact set of
`(service, operation)` pairs (`_AWS_ALLOWED`): the EC2 Describe and Search reads in `iam/norn-readonly-policy.json`, the
PrivateLink and ELB v2 reads (D21), `DescribeInstances` for the map (D22), the VPN reads for the crawler, and
`sts:AssumeRole`. botocore calls Elastic Load Balancing v2 `elbv2` while the IAM prefix is `elasticloadbalancing`; the
guard uses the first, the policy JSON the second (`AWS_IAM_PREFIX` maps them; a test checks they agree).

Other AWS rules:

- **No Reachability Analyzer or Network Access Analyzer.** They create resources and cost money per run, so they are not
  read-only (D2, D3). Do not add them.
- **Session policy.** `AssumeRole` passes the read-only policy as an inline session policy (`drivers/aws.py`), so the
  assumed session cannot do more even if the role can. It fails closed: if the packaged file cannot be loaded or exceeds
  2048 characters, AssumeRole is refused unless `NORN_ALLOW_NO_SESSION_POLICY=1`. Sessions last 900 s and are re-assumed
  once on `ExpiredToken`. The session name is `norn-<user>-<host>` (or `norn-<actor>` in Norn Central) for CloudTrail.
- **External id.** A role in a different account than `aws.base_account_id` needs `external_id_env`.
- **Secrets in answers.** `DescribeVpnConnections` returns pre-shared keys. `AwsEnv.call` cuts every answer to a keep-list
  before the cache, evidence or audit sees it.

### The base identity guard (D26)

There are two guards. Each per-account session (an assumed role or a profile) gets `install_aws_guard`: the allowlist
only. The base session, the credentials Norn starts from, gets `install_aws_base_guard`: the same allowlist plus one
call, `sts:AssumeRoleWithWebIdentity`.

Why: on EKS with IRSA, botocore itself exchanges the pod's web identity token for the base credentials with that call.
The strict guard refused it, so Norn could not start there. The exception is limited to the base session, so a
per-account session can never use it, and the call is not added to `_AWS_ALLOWED` or the IAM policy (the hub role's
trust policy authorizes it, not `NornReadOnly`). An account with no `role_arn` or `profile` reads with the base session
and so keeps the base guard. The exchange is written to the audit log after it happens (`device: base`, `ok` or `error`),
never with the token or parameters.

## Credentials come only from environment variables (D4)

The inventory names the variable for each device (`username_env`, `password_env`, `secret_env`, `api_key_env`,
`external_id_env`); [credentials.py](../../src/norn/credentials.py) reads them with `env_value`. Nothing is written to
disk, and secrets never appear in the inventory, evidence, audit log or path maps. Why variables: the owner chose them, and
different devices can use different keys. For AWS, the standard credential chain gives the base identity, which then assumes
a per-account read-only role.

Related switches that weaken a check are explicit environment variables, never inventory defaults:
`NORN_ALLOW_INSECURE_TLS`, `NORN_ALLOW_INSECURE_SSH`, `NORN_ALLOW_NO_SESSION_POLICY`.

## The audit log ([audit.py](../../src/norn/audit.py))

One JSON object per line in `~/.local/state/norn/audit.log`. Override the path with `NORN_AUDIT_LOG`. It rotates at 5 MB
with 5 backups. Why: a user running Norn against production must be able to see exactly what was sent, and what was
refused.

| Field | Meaning |
|---|---|
| `ts`, `pid`, `user` | Time, process, OS user. |
| `mode` | `trace` (default), `console`, `crawl`, `routes`. Set with `audit.mode(name)`. |
| `device` | Device name, account id, `strata-cloud-manager`, `base`, or `-`. |
| `kind` | `ssh`, `panos`, `scm`, `aws`, `trace` (web), `crawl`, `central`. |
| `request` | The command, XML or API call, cut to 1000 characters. |
| `status` | `ok`, `error`, `refused` (`cancelled` for a web trace cancel). |
| `direction` | `forward` or `return`, only when a return trace was asked for. |
| `demo` | `true` for demo-lab runs, so they are not read as real device activity. |
| `actor`, `actor_id`, `role`, `job` | Who asked (Norn Central). From `audit.actor(...)` or `NORN_AUDIT_ACTOR`, `NORN_AUDIT_ACTOR_ID`, `NORN_AUDIT_ROLE`, `NORN_AUDIT_JOB`. |

Rules:

- **Requests only.** Never responses, credentials or tokens (D3, D4).
- **Best effort.** A logging failure never breaks a trace (`log` swallows errors), but a failure to write is silent, so
  do not rely on the log as the only evidence.
- **Private.** The file is created 0600 and tightened if older and wider, the directory 0700. A symlinked log or
  directory is never followed (`O_NOFOLLOW`).
- **Refusals are logged once.** `audit.refused` marks the exception (`audited`), so a violation caught at the choke
  point and again higher up is one record.
- **Every request path logs.** That includes the SCM token POST, Netmiko's login prep and `sts:AssumeRole`, the one
  call that mints credentials. Its record holds the role ARN, session name and duration, and whether an external ID
  and the session policy were sent, never the external ID's value or the policy text (`AwsEnv._new_session`).
- **Tests must set `NORN_AUDIT_LOG`.** Otherwise a test run writes to the developer's real log. `tests/conftest.py` sets
  a temporary path for the session and a per-test path in a fixture; a test that sets its own must keep that.

## Device slots ([limits.py](../../src/norn/limits.py))

IOS has few vty lines, and a firewall has a small API pool, so several traces asking one device at once must queue
(Norn Central, D27). `device_slot(kind, key, deadline)` holds one of N `flock`ed lock files per device for as long as the
session or request lasts.

- Active only when `NORN_DEVICE_LOCK_DIR` is set; otherwise it does nothing and Norn behaves as before.
- Defaults: `ssh=2`, `panos=4`. Override with `NORN_DEVICE_SLOTS="ssh=2,panos=4"`; anything invalid means the defaults.
- `flock` is per open file, so it works across threads and processes, and the kernel frees it if a process dies.
- While waiting, `deadline.check()` ends the wait (time budget or cancel). With no deadline the wait gives up after 60 s
  with `DeviceError`.
- The lock directory is 0700 and a symlinked one is refused. Without `fcntl` (Windows) it logs one warning and does not
  limit.

The Cisco client holds a slot from before connecting until `close()`; the PAN-OS client holds one for each request.

## Changing any of this requires the owner's approval

Do not change an allowlist, add a request type, loosen a guard or add an exception without the owner's explicit approval:

- `_CISCO_ALLOWED` and the discovery list; `_PANOS_*`, `_SCM_ENDPOINTS`, `_AWS_ALLOWED`, `_AWS_BASE_IDENTITY`.
- `iam/norn-readonly-policy.json` and the copy in `src/norn/data/`; they must agree with `_AWS_ALLOWED`.
- Anything that makes the audit log, TLS or SSH checks weaker.

Why: these lists are the product's promise that it cannot change a network. A well-meant addition (one more `show`
command, one more AWS call) is how a read-only tool stops being one. D26 shows the process: the owner approved the base
identity exception, and the decision record says exactly what it allows. If you need a new request, propose it with the
request, why the trace needs it, and what it returns, then record the decision in `docs/decisions.md` once approved.
Add tests for both sides: the new request is allowed, and its mutating neighbours are still refused
(`tests/test_readonly.py`, `tests/test_aws_base_identity.py`).
