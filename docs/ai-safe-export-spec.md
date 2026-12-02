# AI-safe export spec

Status: DRAFT 1, not built. Needs a new decision record in `docs/decisions.md` first (D16 and D17 are taken; use the next
free number). Nothing here sends data anywhere. It makes a copy of a trace that can be pasted into a generative AI tool.
Whether your security team allows that is their call. This lowers the risk. It does not remove it.

## 1. Goal

Turn a trace into a copy where every address, name and ID is replaced by a consistent fake, with the network's shape
intact (same subnets, same route coverage, same PASS/BLOCK story). The owner can send that copy to an AI for help, then
turn the AI's answer back into real values locally. The real values never leave the machine.

Not a goal: hiding the shape of the network, hiding the vendor mix, or protecting against someone who holds both the key
and the copy.

## 2. What a real demo trace leaks (measured)

Run on 2026-11-12: `trace run -s 10.1.10.25 -d 10.20.1.50 -p 443 --return -v -o json` on the demo lab (66,832 characters,
20 hops), then every IP rewritten with `ipredact` (key fixed, text mode). Output was still valid JSON.

| Item | In the raw trace | After ipredact |
|---|---|---|
| IPv4 addresses | 26 distinct | 5 left: `0.0.0.0`, `0.0.0.255` (a wildcard), `255.255.255.255`, and two tunnel addresses `169.254.10.1` / `.2` |
| AWS resource IDs (`eni-`, `vpc-`, `tgw-`, `i-` ...) | 28 distinct, 302 hits | all left |
| AWS account IDs | 5 distinct, 122 hits | all left |
| PAN-OS serials | 3 distinct, 26 hits | all left |
| Device names (`core-rtr1`, `fw-dc1`, `fw-aws-1` ...) | 7, 49 hits | all left |
| Company name in a description | 4 hits | left |
| Rule, ACL and zone names (`allow-corp-to-aws`, `USERS-IN`, `trust`) | 8 distinct, 26 hits | all left |
| MAC address | 1 | left |
| Raw device requests and replies (`request` + `response` fields) | 28,480 of 66,832 characters (43%) | IPs only changed |

What this proves: with its defaults `ipredact` does the address job well (masks and wildcards stay valid, containment
stays true) and changes nothing else. A second pass for names and IDs is required. The five leftover addresses are the
reason it needs a mask-aware wrapper (section 4, rule 3), because turning its exclusions off also breaks masks.
Not tested: IPv6 in a real trace, a trace with a user name, and the web map and console surfaces.

## 3. What gets replaced

| Class | Examples | Done by | Fake looks like |
|---|---|---|---|
| IPv4 / IPv6, every one | `10.1.10.25`, `2001:db8::1`, `ip-10-1-10-25`, plus loopback (`127.0.0.1`, `::1`), link-local (`169.254.x.x`, `fe80::`), broadcast (`255.255.255.255`), multicast, `0.0.0.0` as a host | `ipredact` with its default exclusions turned off, plus a mask-aware wrapper (section 4, rule 3) | a different address, same host part |
| Device names, fully | `core-rtr1`, `CORE-RTR1#`, `fw-dc1-a`, hostnames from `show version` and Panorama | name map, section 3.1 | `dev-7f3a`: no kind, no length, no part of the real text |
| AWS IDs and account IDs | `eni-07f1...`, `111122223333` | ID map from `topomapper/anonymize.py` | same prefix and length |
| PAN-OS serials | `013201000101` | ID map | same length |
| Descriptions, tags, company words | `GUEST vlan 40`, `ACME-NY` | name map | `desc-01` |
| ACL, route-map, rule, zone, VRF names | `USERS-IN`, `allow-corp-to-aws` | name map | `acl-01`, `rule-01`, `zone-01` |
| MAC addresses, user names, emails | `0050.56a1.0a19`, `alice` | ID map | same format |

Kept as they are: status words, protocols, ports, rule actions, PASS/BLOCK reasons, command names (`show ip route`), AWS
service names, region names, interface names (`GigabitEthernet1`), netmasks, wildcard masks.

### 3.1 Device names: full obfuscation

- Every device name becomes a label like `dev-7f3a`. The label has no kind (not `fw-` or `rtr-`), no length match, and no
  part of the real text. It is a keyed hash of the real name, so the same device gets the same label in every trace made
  with the same key, and two traces line up. A clash lengthens the label.
- The names to replace come from the inventory (`name`, `host`, `serial`) and from what devices report about themselves
  (hostname in `show version`, the CLI prompt `CORE-RTR1#`, Panorama's hostname for a serial, banner text). Matching is
  case-insensitive, longest first (`fw-dc1-a` before `fw-dc1`), and also inside dashed or dotted forms.
- Each distinct name gets its own label. An HA pair (`fw-dc1-a`, `fw-dc1-b`) therefore becomes two unrelated labels. The
  pair relation stays in the structured HA fields, not in the name.
- The hop's `component` (router, firewall) and the map icons stay, because the AI needs "a firewall blocked this". If you
  want that hidden too, say so (open decision 6).

Reuse, do not rewrite: `plugins-and-tools/tools/ip-redactor` (no dependencies for text) and the ID and name logic in
`plugins-and-tools/tools/topomapper/topomapper/anonymize.py`. Pin both by commit. Both must be reviewed for the
AGENTS.md rules before they are vendored.

## 4. Safety rules

1. **Output only.** Redaction happens after a trace finishes. Devices and AWS always get real values. Rule 1 (read-only)
   is untouched.
2. **Fail closed.** After redacting, scan the result for every real value the trace and inventory contain (each IP, each
   name, each ID). If one is still there, refuse: no copy, no file, the GUI stays masked (section 6). The exporter must
   never lower the bar to make a copy "work".
3. **Every address is replaced; masks are not addresses.** Loopback, link-local, broadcast, multicast and `0.0.0.0` as a
   host are all redacted. `ipredact` needs its default exclusions off for that, and then it also rewrites netmasks and
   wildcard masks, which breaks ACLs and routes. Measured with exclusions off (key fixed):

   | Input | Output | Problem |
   |---|---|---|
   | `127.0.0.1` | `127.136.0.1` | changed; first octet stays 127 |
   | `169.254.10.1` | `175.110.10.1` | changed |
   | `255.255.255.255` as broadcast | `255.19.255.255` | changed; first octet stays 255 |
   | `255.255.255.0` as a mask | `255.19.255.0` | **mask broken** |
   | `0.0.0.255` as a wildcard | `0.211.0.255` | **wildcard broken** |
   | `ip route 0.0.0.0 0.0.0.0 10.0.0.2` | `0.211.0.0 0.0.0.0 77.172.0.2` | **default route broken** |

   All ten test inputs mapped one to one (no two shared an output). So the wrapper must tell a mask from an address by
   position: a value is a mask, and kept, only if it is a valid contiguous netmask or wildcard AND it follows an
   address in the same statement, follows `mask`, `netmask`, `wildcard` or `subnet-mask`, or sits in a structured mask
   field. `255.255.255.255` after an address is a host mask (kept); on its own it is a broadcast address (redacted).
   The leak scan (rule 2) counts only structured address fields and free-standing addresses, never kept masks.
   Open decision 1 covers `0.0.0.0/0`.
4. **The key is the secret.** From `NETTRACE_REDACT_KEY` or a 0600 key file, never argv, never a URL, never a log, never
   printed (rule 4 style). If none is set, a random key lives in server memory for the run only (no restore later).
5. **The mapping table is more sensitive than the trace.** Written only on request, 0600, never into an artifact.
6. **Evidence is dropped** from an AI-safe copy unless asked (`--with-evidence`), because it is raw device text (43% of
   this trace). If kept, it goes through the same redaction and the same scan.
7. **Audit.** Each export adds one record (`status=redact`, counts only, key id not key, never values).
8. **No new network paths.** The redactor never opens a connection.
9. Rule 10 (device output is untrusted) still applies to the fake text. It goes through `html.escape` and `esc()`.

## 5. Surfaces

| Surface | Behaviour |
|---|---|
| CLI | `trace run ... --redact` (also `--redact-key-file F`). Table, text, JSON and maps are all redacted. `nettrace redact FILE` redacts a saved trace. `nettrace redact -r` restores values in an AI reply with the same key. |
| Web | A switch in the top bar, "AI-safe view" (section 6). A "Copy for AI" button, enabled only after a clean scan. |
| Maps | `--map x.html --redact` writes a redacted map. The page shows a banner "Redacted copy". |
| Console | Off in AI-safe mode (raw device text). |
| Copy text | Starts with two lines: what was replaced, and that the replaced values are not real. |

## 6. GUI: what the user sees while it runs

The aim: the screen itself shows the redaction happening, so nobody has to trust that it worked. Real text goes to `*`,
then fake text appears where the redactor answered.

### 6.1 Controls

- **AI-safe view** switch in the top bar, beside the mode badge. Off by default. Label has a shield glyph and the words
  "AI-safe view". When on, the badge reads "AI-safe view: values replaced" with the count ("142 replaced").
- **Copy for AI** button next to it. Disabled and labelled "Waiting for redaction" until the scan is clean.
- **Show real values** link in the badge menu. Asks to confirm, then re-fetches the real trace. The page never keeps
  real values once AI-safe is on.
- A small legend: `*` masked, tinted text = replaced value, plain text = unchanged.

### 6.2 What animates

Everything that came from the trace: addresses, interfaces, node names and labels on the canvas, hop summaries and
details, policy and rule names, the event list, the inspector pane, and evidence blocks. Page chrome (buttons, headings,
badges) never changes.

### 6.3 Timeline (switching it on for a trace already on screen)

| Step | What happens | Time |
|---|---|---|
| 1. Mask | Every trace-derived text node sweeps left to right, each character turning into `*`, in monospace. Real characters are gone from the screen at the end of this step. | 0 to 600 ms |
| 2. Wait | The request goes to `POST /api/redact`. All masked text sits as `*`. A soft pulse (opacity only) shows it is waiting. The status line says "Redacting…". | until the reply |
| 3. Reveal | The redacted trace arrives. Each text node reveals left to right from `*`: unchanged words (PASS, tcp, ports) return fast, replaced values appear as the fake text. | 300 to 900 ms |
| 4. Settle | Replaced values get a tint and a dotted underline. The count appears in the badge. "Copy for AI" turns on. The status line says "142 values replaced". | at the end |

Example, one address (character times at about 25 ms each):

```
t0     10.1.10.25      real value on screen
t1     ***.*.**.**     sweep left to right, ends at 600 ms
t2     ***********     waiting for the redactor, pulsing
t3     68.2*.**.**     reveal starts when the reply lands
t4     68.232.10.25    fake value, tinted, underlined
```

The fake keeps the host part (`.10.25`), so only the leading characters visibly change.

### 6.4 When AI-safe is already on and a new trace arrives

The server redacts before sending. The browser never receives real values. The animation is only steps 2 to 4: the new
trace appears as `*` on arrival, then reveals as fakes. Packet playback runs on the redacted trace.

### 6.5 Speed and size rules

- Each token animates at about 25 ms a character, but a whole wave is capped at 1.8 seconds, however much is on screen.
  Large pages speed up per character, they never run longer.
- Order: what is visible on screen, top to bottom, with a short stagger between elements. Text off screen swaps with no
  animation.
- Evidence blocks (up to 4,000 characters) mask whole blocks in a few steps, then reveal only the tokens that changed.
  They do not run character by character across the whole block.
- Canvas labels (SVG text) follow the same steps. Their node tiles do not move.

### 6.6 Safety rules for the animation (the animation is not the safety control)

The control is the server-side scan. The animation is only a view of it. Even so:

1. A frame may show only `*`, a fake character, or a character the redactor said is unchanged. A real character, once
   masked, never returns to the screen from the old trace.
2. Step 3 reads the redacted trace only. Unchanged text comes back because the redacted trace contains it, not because
   the client remembered it.
3. If the request fails, times out or the scan refuses, everything stays `*`. A banner says "Could not make a
   safe copy. Nothing was copied." "Copy for AI" stays disabled. Retry is offered. Never fall back to real text.
4. The browser holds the real trace only until the sweep ends; it is dropped from page state at step 1.
5. The animation sets the visible text of page elements, and that text came from devices, so it is untrusted (rule 10).
   Today's animations only move shapes using numbers, so they never handle device text. This one must. It therefore
   writes with `textContent` only (the string `*`, or the server's fake text), never `innerHTML`, so a device name such
   as `<img onerror=...>` shows up as plain letters and cannot run. The design guide currently says animation code
   never writes trace text; this one stated exception amends it (open decision 3).

### 6.7 Accessibility and reduced motion

- Under `prefers-reduced-motion: reduce` there is no sweep and no reveal. Text is masked in one step, then replaced in
  one step. The status line and badge carry the news.
- Screen readers hear two announcements only, via `role="status"` / `aria-live="polite"`: "Redacting" and "142 values
  replaced". Individual characters are never announced. Animating nodes use `aria-busy="true"`.
- Replaced values are marked by tint, an underline and a `title` "Replaced; real value hidden". Colour is never the only
  signal. Contrast stays at 4.5:1 or more in both themes.
- The switch, button and legend are keyboard reachable with a visible focus outline.

### 6.8 Token use

Reuse `--mono`, `--accent` at low alpha for the tint, `--fast` / `--med` for colour changes. The reveal timing is set in
CSS custom properties (`--redact-char`, `--redact-wave`) so the single reduced-motion rule turns it off.

## 7. API

`POST /api/redact` `{id, with_evidence?}` returns `{trace, replaced, map_id}` for the stored trace `id`. Authenticated like
every other route, JSON only, 64 KiB bodies, audit logged, no device contact. `GET /api/redact/<map_id>/reverse` is not
provided: restoring values is a CLI-only action so the browser can never ask for the real mapping.
When the "AI-safe view" switch is on, `/api/trace` and `/api/traces/<id>` return redacted bodies.

## 8. Tests

- No real value survives: for each of the 17 demo presets, collect every IP, name and ID in the raw result and assert none
  appears in the redacted JSON, text, table, SVG and HTML map.
- Fail closed: a planted leak (a token the redactor cannot see, such as an IP split across two XML attributes) makes the
  export refuse.
- Round trip: redact then restore equals the original, for JSON and text.
- Structure: PASS/BLOCK, hop order, subnet containment and exit code are identical before and after.
- Every address class is replaced: loopback, link-local, broadcast, multicast, `0.0.0.0` as a host, and the IPv6
  equivalents. The ten measured inputs in section 4, rule 3 map one to one.
- Masks and wildcards survive in mask position (`ip address A 255.255.255.0`, `permit A 0.0.0.255`, `ip route A M NH`);
  the same bytes standing alone as an address are replaced.
- Device names: for each of the 17 presets, no inventory name, hostname, serial-based name or prompt appears in any
  output, in any letter case, inside any dashed or dotted form. Labels are stable across two traces with one key.
- Hostile text: HTML in a device name is escaped after redaction.
- GUI (headless browser or DOM test): no real character appears in any frame after the sweep; failure leaves `*`;
  reduced motion has no intermediate frames; announcements are two.
- Key never appears in argv, env of the browser, a URL, a log or an artifact.

## 9. Build phases

1. Decision record. Vendor or depend on `ipredact` and the anonymizer. Name and ID maps. Leak scan. CLI `--redact`. (medium)
2. `POST /api/redact`, redacted `/api/trace`, "Copy for AI". No animation yet. (small)
3. The sweep and reveal animation, legend, badge, reduced motion. (medium)
4. Redacted maps, restore from the web paste box (CLI path first). (small)
5. Review by security before any data is pasted into an AI tool. (small)

## 10. Open decisions

1. Decided: all addresses are replaced, including loopback, link-local and broadcast. Still open: `0.0.0.0/0` (the
   default route, "any"). It names no host, but redacting `0.0.0.0` turns it into a route to a made-up network (measured:
   `0.211.0.0 0.0.0.0`). Proposed: keep a zero address only when its mask is `0.0.0.0` or its prefix is `/0`. Also open:
   `ipredact` keeps the first octet of 0, 127 and 255 addresses (`127.0.0.1` becomes `127.136.0.1`), so a fake loopback still
   looks like a loopback. Change `ipredact` to move that octet too, or accept it?
2. Should region names, AWS service names and public IPs such as `8.8.8.8` be kept? Public IPs are not secrets but still
   identify what the user is doing.
3. Allow the animation to write text, as in section 6.6 item 5, and amend `docs/design-guide.md`.
4. Is the shape of the network itself acceptable to send? Prefix-preserving fakes keep who-shares-a-subnet visible.
5. Which AI tools are allowed, and who approves? This spec does not decide that.
6. Decided: device names are fully obfuscated (section 3.1). Still open: whether the hop's `component` field and the map
   icons (router, firewall) may stay. They reveal the device kind but not the name.
