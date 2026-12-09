# Norn Central: plan for Entra sign-in by SAML

Status: PLAN, not approved for building. It follows the name-and-password proof of concept
(`docs/central-spec.md` section 16) and reuses its session layer. Open questions are in section 9.

## 1. First, a choice: SAML or OIDC

Entra offers both for an enterprise application. Norn Central already has an OIDC mode (`proxy-oidc`: oauth2-proxy in
front, the ID token checked on every request), so OIDC needs only configuration and testing. SAML is worth building
when the organisation requires it, for example because every enterprise app must be a SAML app. Both put roles in
Entra app roles and both are tied to the same session cookie once signed in. This plan is for the SAML case.

| | OIDC (built) | SAML (this plan) |
|---|---|---|
| New code | none | a `saml` mode, three routes, one dependency |
| Moving parts | oauth2-proxy sidecar | none: Norn Central speaks SAML itself |
| Risk to watch | token checks (done, tested) | XML signature checks: never by hand (section 4) |

## 2. The flow (service provider initiated only)

1. A signed-out browser asks for a page. Norn Central answers `303 /saml/login?next=<path>`.
2. `/saml/login` makes an `AuthnRequest` with a random `ID`, keeps `{ID, next, expires: now+5 min}` server-side under a
   random `RelayState`, and redirects (HTTP-Redirect binding) to Entra's sign-in URL.
3. The user signs in at Entra (MFA, conditional access: all Entra's).
4. Entra posts the signed `SAMLResponse` and `RelayState` to `POST /saml/acs` (HTTP-POST binding).
5. Norn Central checks the response (section 4), looks up the pending request by `RelayState`, deletes it (single
   use), makes a session (`sessions.py`, `source: "saml"`), sets `norn_session` and redirects `303` to `next`.

Responses that Entra starts itself (IdP-initiated, no `InResponseTo`) are refused: they cannot be tied to a
request, which is the usual way in for login CSRF and replay.

## 3. Configuration

```yaml
auth:
  mode: saml
  idp_metadata_url: https://login.microsoftonline.com/<tenant-id>/federationmetadata/2007-06/federationmetadata.xml?appid=<app-id>
  tenant_id: <tenant-id>
  sp_entity_id: https://norn.example.internal/saml/metadata   # Identifier in Entra
  role_map: {norn.viewer: viewer, norn.operator: operator, norn.admin: admin}
  session_hours: 12
  idle_minutes: 60
```

- The ACS URL is `public_url + "/saml/acs"`. `GET /saml/metadata` serves the SP metadata for the Entra setup.
- Metadata is fetched at start (no redirects, 5 s timeout, HTTPS only, from `login.microsoftonline.com` only) and
  again daily. Start fails without it. A failed refresh keeps the last good copy and is logged. All signing
  certificates in the metadata are accepted, which covers Entra's certificate rollover.
- `listen` and `trusted_proxies` as in local mode (section 16.2 of the spec).

## 4. Checking a response

Use a maintained library, `python3-saml` (OneLogin; it signs and verifies through `xmlsec1`), pinned, as the extra
`norn[saml]`. Its `strict` mode does the list below; Norn Central's own tests prove each item with a test identity
provider, because a library setting left off is the classic way these checks fail open.

1. Parse with external entities and DTDs refused; at most 64 KiB, form-encoded, once.
2. A valid signature, RSA-SHA256, by a certificate from the metadata, over the assertion. Signature wrapping is
   refused: the signed element must be the one that is read.
3. `Issuer` = `https://sts.windows.net/<tenant-id>/`.
4. `Destination` and `SubjectConfirmationData/@Recipient` = the ACS URL; `Audience` = `sp_entity_id`.
5. `InResponseTo` = the pending request's `ID`; the `RelayState` was issued here, is unused and is not expired.
6. `NotBefore` and `NotOnOrAfter` (conditions and subject confirmation), 120 s of clock skew.
7. Replay: assertion IDs are remembered until their `NotOnOrAfter`; a second use is refused.
8. The session never outlives `SessionNotOnOrAfter` when Entra sends it.

Any failure gives one page, "Sign-in failed, try again", and an audit `login_failed` with the reason. Nothing from the
response is echoed.

## 5. Who the user is

- Identity key: `saml:<object id>` from `http://schemas.microsoft.com/identity/claims/objectidentifier`: stable and
  never reused. Never the email or UPN, which can change hands.
- Name shown: `http://schemas.microsoft.com/identity/claims/displayname`, else the UPN.
- Role: the highest of `http://schemas.microsoft.com/ws/2008/06/identity/claims/role` values through `role_map`.
  None gives 403 "ask an admin". No default role, no default admin (C5).
- Roles are fixed for the session. A role taken away in Entra takes effect at the next sign-in, so sessions are kept
  short (`session_hours`), and an admin can end a user's sessions (`/api/admin/sessions/revoke`).

## 6. Routes and request checks

| Route | Checks |
|---|---|
| `GET /saml/login?next=` | `next` as in section 16.5 of the spec; at most 1000 pending requests (oldest dropped) |
| `POST /saml/acs` | The one POST that is not JSON and has no `X-Norn-Client`. It is form-encoded, ≤ 64 KiB, and its `Origin` must be `https://login.microsoftonline.com` or `null`. All section 4 checks apply. |
| `GET /saml/metadata` | open |

The session cookie is `SameSite=Lax` (section 16.4 of the spec explains why). Sign-out ends the local session only.
Single logout at Entra is left out: signing out of Norn Central should not sign the user out of everything else.

## 7. Entra setup (for the README)

1. Enterprise applications, New application, "Create your own", non-gallery.
2. Single sign-on, SAML: Identifier = `sp_entity_id`; Reply URL = `<public_url>/saml/acs`; sign the SAML assertion;
   SHA-256.
3. App registrations, the same app, App roles: `norn.viewer`, `norn.operator`, `norn.admin` (allowed member types
   Users/Groups).
4. Enterprise application, Users and groups: assign groups to the roles. "Assignment required" on, so users without a
   role cannot get a response at all.
5. Copy the App Federation Metadata URL into `idp_metadata_url`.

## 8. Work packages (when approved)

| WP | What |
|---|---|
| S1 | `saml.py`: python3-saml settings from config, metadata fetch and refresh, pending requests, replay cache, `/saml/login`, `/saml/acs`, `/saml/metadata`; `config.py` `saml` mode; the image gains `xmlsec1` |
| S2 | Test identity provider: a key and certificate made in the test, signed responses; one negative test per check in section 4, including signature wrapping variants, a comment inside the NameID, an unsigned assertion in a signed response, another tenant's issuer, replay, expired, wrong audience and recipient, IdP-initiated |
| S3 | Pages: the login page offers "Sign in with Microsoft" in saml mode; README Entra steps; a kustomize component `saml-auth` |
| S4 | Run against a real Entra test tenant (needs the owner) |

## 9. Open questions

1. Is SAML required, or is Entra OIDC (already built) acceptable?
2. Keep one local break-glass admin when SAML is on (a single hash in a Secret, audited loudly), or none?
3. Session length: 12 h absolute and 60 min idle, or follow Entra's sign-in frequency policy?
4. Who in Entra owns the app roles and group assignment?
