# gossoclient

A Go browser-session client using OIDC and encrypted refresh-token storage
in PostgreSQL, SQLite or MySQL. It provides verified identity proofs; your application owns local
accounts, identity linking and permissions.

The supported protocol is an **AuthHub-compatible OIDC profile**, not a
general-purpose adapter for every OIDC provider.

Module: `github.com/assurrussa/gossoclient`  
Packages: `browser` at the module root, and `ingress`

```go
import browser "github.com/assurrussa/gossoclient"
```

## Requirements

- Go 1.27.2 or newer
- An application-owned PostgreSQL, SQLite or MySQL database
- A registered confidential OIDC client and project
- Explicit HTTPS issuer and application origins, with a registered callback URL
- A protected client secret and exactly 32 raw storage-key bytes

The caller supplies and owns `*sql.DB`. The client neither opens nor closes the
pool and does not apply migrations automatically. The protected-file
implementation is Linux-oriented; cross-platform support is not advertised.

## Configure the client

Apply `browser.Schema()` through your application's explicit setup or migration
process. Use an isolated PostgreSQL schema and configure every pooled connection
consistently. Do not use the identity provider's database schema.

When sharing the host application's existing pool, use
`NewPostgresStoreWithSchema(ctx, db, "app_sso")`. It borrows that exact
`*sql.DB` and schema-qualifies every session query, including row locks. Schema
names are case-sensitive ASCII identifiers (`[A-Za-z_][A-Za-z0-9_]*`, at most
63 bytes). The old constructor and table names remain unchanged.

Create and migrate the selected schema in the host's normal migration process.
`Schema()` still returns the existing unqualified DDL: apply it on an explicitly
owned transaction with a safely quoted `SET LOCAL search_path` for that schema.
Never issue a session-level `SET search_path` on a shared pool. The SDK does not
create schemas, migrate, open another pool, change pool settings or close the
host's pool. Existing rows can stay in the same schema without a data migration.

After applying the schema:

```go
store, err := browser.NewPostgresStore(ctx, db)
if err != nil {
    return err
}

options := []browser.Option{
    browser.WithIssuer(issuer),
    browser.WithClientID(clientID),
    browser.WithProjectID(projectID),
    browser.WithOrigin(origin),
    browser.WithCallback(origin + "/callback"),
    browser.WithStore(store),
    browser.WithClientSecret(clientSecret),
    browser.WithStorageKey(storageKey),
    browser.WithRevocationEndpoint(revocationURL),
}

if centralLogoutURL != "" {
    options = append(options,
        browser.WithCentralLogoutURL(centralLogoutURL))
}

client, err := browser.NewWithOptions(ctx, options...)
if err != nil {
    return err
}
```

### Require verified authentication methods (opt-in)

Roll out the SDK upgrade with the option omitted first. Enable
`WithRequiredAMR("mfa")` only after the deployed AuthHub issuer signs trustworthy
AMR for completed authentication and preserves it correctly across refresh.
Upgrading this SDK alone remains compatible with an older issuer in opt-out
mode; enabling the requirement against an issuer that omits AMR denies login
and recovered sessions. Do not infer rollout readiness from MFA enrollment.

Add `browser.WithRequiredAMR("mfa")` to the options to require the exact,
case-sensitive `mfa` method in every admitted proof. `Identity.AMR` is an
independent copy of the methods in the current cryptographically verified ID
token. `auth_time` retains its existing meaning and refresh pins. Enrollment
hints (`authhub_mfa`), profile metadata, access tokens and OAuth response fields
never establish authentication strength.

The requirement applies at callback, browser verification, stored/recovered
proof admission (`Check`/`Valid`), and refresh. Missing, empty, malformed or
ambiguous AMR cannot satisfy it. Methods must be nonempty printable ASCII
strings without spaces; values are not normalized. Duplicate method values are
valid. Duplicate or case-aliased outer `amr` claim names are ambiguous and
suppressed. A refresh replaces AMR entirely, never inheriting old methods.

Without the option, missing or malformed signed AMR is treated as absent and
existing login behavior is preserved. Stored legacy proofs without AMR remain
usable only when no method is required; malformed stored JSON fails closed.
No schema migration is needed: verified AMR is part of the existing durable
proof JSON. Proof getters copy the methods so callers cannot change authority.

On a requirement failure, `errors.Is(err, browser.ErrRequiredAMR)` is true.
This is intentionally distinct from `ErrDenied` and does not match it: ordinary
fresh-admission handling must not turn a strength-policy failure into a loop. The callback returns HTTP 401 with
an explicit error and no redirect. Browser admission/refresh terminates the
unsatisfied local session; `Check` and `Valid` remain read-only and deny it.
No proof or host session may be created on denial. This option does not request
or initiate step-up. Do not automatically redirect failures back into login:
show a terminal error and offer only an explicit user-controlled next action.

Load secrets from protected application inputs. Do not put them in source, URLs
or logs.

Issuer, client ID, project ID, origin, store, secret and storage key
are required explicitly. Missing, nil, malformed and duplicate options fail
construction. Repeating an identical option also fails.

Issuer and application origin must be canonical HTTPS origins without trailing
slashes and must have different hostnames. Different ports alone do not isolate
browser cookies. The default callback is the application origin plus `/callback`.
Set `WithCallback(origin + "/admin/auth/sso/callback")` to mount it at another
canonical path. Register the exact URL at the issuer and route the same path
to the SDK. Use an unescaped path without a query string, fragment, empty or
dot segments, or trailing slash. The SDK reserves `/`, `/login` and `/logout`
for its other handlers. Project ID must be a nonzero canonical UUID.

For an embedded application, `WithCookieName("__Host-flint-sso")` selects a
separate name. It changes only how the SDK finds, sets and clears its browser
cookie. Cookies remain Secure, HttpOnly, SameSite=Lax and Path=/ with no Domain.
Keep each application's session store isolated. Existing integrations retain
the default `__Host-sso-example` cookie unless they opt in.

For an AuthHub issuer that guarantees an immutable client-to-project
registration and never reassigns a retained client ID, replace
`WithProjectID(projectID)` with `WithAuthHubClientBoundProject()`. These options
are mutually exclusive. The exact issuer and client audience remain mandatory;
only a fully verified signed ID token can supply the canonical, nonzero
`project_id`. Every proof and binding retains that project, and refresh,
validity and logout checks preserve its pin. No first-login project cache or
unsigned discovery/profile field supplies authority. Do not select this mode for
a generic provider without the same immutable-registration guarantee.

### Provider endpoints

`WithRevocationEndpoint` selects an explicit URL and takes precedence over
discovery. If omitted, discovery must provide a valid `revocation_endpoint`.
The strict constructor never guesses a provider-specific revocation path.

`WithCentralLogoutURL` supplies an optional browser sign-out landing page. If
omitted, `View.CentralLogout` is empty and your renderer must hide that link.
A landing-page link is not confirmation of issuer-wide logout.

Both URLs must remain on the configured HTTPS issuer origin. Cross-origin URLs,
userinfo, queries, fragments and ambiguous escaped paths are rejected. Backend
HTTP redirects are forbidden, including revocation redirects. Explicitly empty
endpoint options are errors; omit the option instead.

`ValidateConfig` and `ValidateIssuerEndpoint(issuer, endpoint)` support
network-free configuration checks before opening the database or reading
protected inputs. Use `ValidateAuthHubClientConfig` instead of `ValidateConfig`
for the explicit client-bound AuthHub profile; it requires an empty ProjectID.

### Other supported options

- `WithFreshness`: maximum signed-proof freshness, capped at five minutes; zero uses that cap
- `WithIssuerCAFile`: public PEM trust roots for this client, replacing system roots
- `WithIngress`: an immutable, explicitly verified private HTTP ingress policy behind an HTTPS edge; omitted or nil means direct TLS
- `WithHTTPSReverseProxy()`: explicitly use the host application's HTTPS-only reverse proxy, instead of `WithIngress`

`WithHTTPSReverseProxy()` relies on deployment isolation: the backend HTTP
listener must not be published or reachable outside the trusted HTTPS edge, and
the edge must enforce HTTPS for all browser traffic. The SDK cannot verify
those deployment conditions. It does not inspect `Forwarded` or
`X-Forwarded-*`, fabricate `r.TLS`, or use request headers to choose its origin.
Exact configured Host, Origin/CSRF checks and Secure cookies remain enforced.
Outbound issuer TLS and certificate/hostname validation are unchanged; ordinary
publicly trusted HTTPS uses system roots and needs no custom CA file.
The reverse-proxy option and `WithIngress` are mutually exclusive. Omitting both
continues to require direct TLS.

There are no options to disable issuer TLS validation, CSRF protection or
freshness limits, and no arbitrary HTTP-client or transport hooks.

Storage-key bytes are copied when the option is created and again for each
construction. Configuration and the store wrapper are frozen during
construction. The database remains caller-owned and must stay open while the
client is in use.

## HTTP integration

`client.Handler(render)` serves:

- GET `/`: application-owned rendering
- POST `/login`: begin sign-in
- GET configured callback (default `/callback`): consume the OIDC callback
- POST `/logout`: terminate the browser session

The separate `Begin`, `Callback` and `Logout` methods enforce those same
paths and methods. POST forms must include `View.CSRF` and meet the same-origin
checks. For a user-triggered fresh sign-in, mount `BeginReauthentication` on
a separate application action and pass it the same SDK `POST /login` request
shape. It starts a new state, nonce and PKCE flow and sets `prompt=login`;
the issuer controls which factors are requested. Keep signed AMR checks
enabled in applications that require MFA.

`Callback` success installs durable state and redirects with HTTP 303
to the validated return path saved at login (default `/`); it does not create a
local user. For host-owned success delivery, use
[`CallbackResult`](#transactional-callback-integrations) instead.

Render `View.CentralLogout` only when nonempty.

Call `Verify(request)` on each protected browser request. Resolve the verified
issuer and subject to an explicitly linked local account, then check your
application's own permissions. Standard username claims and profile/project metadata are display
data, not account-linking or authorization evidence. The optional, separately
signed `authhub_identifiers` claim has the bounded versioned contract below.

### Canonical AuthHub identifiers

`Identity.AuthHubIdentifiers` is nil for old tokens and providers that omit the
dedicated signed `authhub_identifiers` claim. Version 1 carries a required
canonical, case-sensitive `login` and an optional lowercase `email_alias`,
derived by AuthHub from its operator-administered canonical records. The alias
is a login lookup identifier, not verified mailbox ownership. Invalid versions
or malformed/noncanonical values fail verification. No standard or profile
claim is promoted into this type, and returned snapshots are copied.

These are issuance-time claims with the proof's existing freshness deadline,
not live account lookups, immutable identity pins or permissions. Refresh may
return renamed canonical identifiers for the same subject. Only an explicitly
authorized host linking policy for the pinned issuer may use this claim.
Identifier-based first-link should require a new successful callback; never
use a restored old browser proof as evidence of a current identifier assignment.
Preserve issuer/subject as the durable link and administer all local roles
locally. This does not eliminate the normal issuance-to-admission race.

## Proofs and host sessions

A `Proof` is an immutable snapshot with a fixed deadline. Never convert that
deadline into a rolling local TTL. `Identity.SessionExpiresAt` is the verified
provider session deadline; `Identity.AbsoluteUntil` is additionally capped by
the existing local browser-session lifetime. Token `exp` caps proof freshness,
not the full login lifetime. Missing or malformed `session_expires_at` fails
closed; the client never substitutes `auth_time + 7 days`.

Stored proofs from older versions cannot authorize locally until upgraded.
`Verify` can upgrade them through one ordinary, single-owner refresh with a
new strictly verified signed deadline, preserving identity and login lineage.
`Check` does not refresh and denies those legacy snapshots. Unknown refresh
outcomes are not replayed. An unsuccessful upgrade never authorizes from the
old cached proof; fresh interactive login is needed when refresh cannot recover.

For a host-owned session, persist the complete `Proof.Binding()`, including
`LoginGeneration` and the original deadline. Bindings belong in protected
application state, never browser forms, query parameters or headers.

`Check(ctx, binding)` validates that saved binding against durable state without
network access or refresh. It checks the exact generation and identity pins and
cannot extend the original deadline. Refresh requires admission of a newly
verified proof.

Use `errors.Is`:

- `ErrRequiredAMR`: terminal authentication-strength policy failure; show an error with manual remediation, never automatically restart sign-in
- `ErrDenied`: expired, terminal, superseded or mismatched authority; require fresh admission
- `ErrUnavailable`: validity could not be confirmed; fail closed without creating or extending authorization

Central revocation is observed at refresh or the existing signed freshness
deadline. `Check` is not online provider introspection. Unknown exchange or
refresh outcomes are not automatically replayed.

## Logout

`RevokeBinding` represents intentional user logout. The host must authenticate
that intent and enforce CSRF protection.

It can end refresh descendants of the same original login, including after
freshness expires. An older binding cannot terminate a distinct newer login.
Native session replacement or cleanup must not call it merely to detach an old
host session.

Local terminal state commits before remote revocation:

- `nil`: local termination and the binding's remote revocation were confirmed
- `ErrRevocationUnconfirmed`: local termination committed, but remote revocation was not confirmed
- `ErrUnavailable`: local termination was not confirmed; no remote revocation follows that uncertain write
- `ErrDenied`: the binding no longer identifies the permitted logout target

None of these results promises issuer-wide logout.

`LogoutFromHost(w, r)` adapts a native local host logout when there is also an
unlinked RP browser cookie. Call it only AFTER the host authenticates intentional
logout and verifies its own session-bound CSRF token. It is not a standalone
public route or a CSRF bypass for `Logout`. It still requires POST, the exact
configured Origin, trusted ingress and an unambiguous browser cookie.

It captures the current RP row once without Verify/refresh, then uses the same
generation-fenced logout implementation. For an already admitted external host
session, always use `RevokeBinding` on the saved ORIGINAL binding instead;
capturing a new browser snapshot could otherwise target a newer login. Missing
cookies or missing rows are explicit 303 local-only no-ops without cookie
changes. Invalid input returns 400 unconfirmed, storage errors 503 unconfirmed;
both preserve cookies. Existing active/pending row outcomes follow the table
below.

The HTTP `Logout` helper preserves these distinctions through status codes and
the compatibility header `X-AuthHub-Logout-Scope`:

| Result | Response |
| --- | --- |
| Binding revocation confirmed | 303, `binding-revoked`, cookie cleared |
| Anonymous/pending/ended local logout | 303 to `/?logout=local-only`, cookie cleared |
| Local termination confirmed, remote outcome unconfirmed | 503, `local-only`, cookie cleared |
| Local write unconfirmed | 503, `unconfirmed`, cookie preserved |
| Logout superseded by a newer login | 409, `unconfirmed`, newer cookie preserved |

Hosts using `RevokeBinding` directly own their cookie-clearing and response
behavior; the HTTP helper's response contract does not replace that integration.

## Supported provider profile

The client uses `coreos/go-oidc/v3` and `golang.org/x/oauth2`. Its additional
profile requirements remain enforced:

- RS256 ID tokens with the exact issuer and single registered audience
- Authorization code flow with state, nonce and S256 PKCE
- Client-secret Basic authentication
- Same-origin authorization, token, JWKS and selected revocation endpoints
- Required `project_id`, `token_use: "id"`, canonical UUID `sid` and positive `auth_time`
- Optional bounded `authhub_profile` and `authhub_project` metadata
- Optional signed `authhub_identifiers: {version: 1, login, email_alias?}` with canonical bounds
- A new refresh token and verified ID token on successful refresh
- Required signed RFC3339 `session_expires_at` in the verified ID token
- Preserved identity/session pins and provider deadline across refresh, bounded freshness and a non-extending local absolute lifetime
- TLS 1.3 for provider connections

Configurable URLs do not remove these requirements or establish interoperability
with another provider.

## Compatibility

The existing `New(ctx, Config, Options)` API remains an AuthHub-profile
compatibility entry point. It retains the relative routes `/oauth2/revoke` and
`/sso/logout`. Prefer `NewWithOptions` for new integrations; its strict
configuration has no such defaults.

Both constructors share the same session implementation. The following formats
are retained for compatibility:

- The `__Host-sso-example` cookie
- Existing `sso_example_*` SQL objects
- Encrypted-state associated-data formats
- Stored identity fields, binding pins and `LoginGeneration`

Renaming these is a data/session migration, not cosmetic cleanup. Legacy rows or
bindings without the login-lineage marker fail closed and require fresh sign-in.

## Testing

Set `SSO_TEST_DATABASE` to a disposable PostgreSQL DSN and
`SSO_TEST_MYSQL_DATABASE` to a disposable MySQL DSN. The tests create and
remove isolated PostgreSQL schemas or MySQL databases. With either variable
omitted, the corresponding tests skip. SQLite uses temporary files.

```sh
go test -race ./...
go vet ./...
golangci-lint fmt --diff
golangci-lint run --timeout=3m
```

Test the selected provider profile and your application integration before
deployment. Authentication failures and uncertain storage/network outcomes must
remain fail-closed.

## Optional MFA setup reminder

Identity.AuthHubMFA is populated only from the verified, profile-scoped
authhub_mfa ID-token claim. Version 1 includes explicit enrolled and
setup_available booleans. It is an advisory issuance snapshot, not amr, MFA
authentication strength, a session pin, or an admission rule.

Missing, malformed, duplicate-field, incomplete, and unknown-version hints are
hidden without breaking authentication. Normal refresh replaces or clears the
snapshot; no extra polling or refresh is needed. Proof.Identity returns a copy.
Only use it while the owning Proof is valid, and show a nonblocking reminder
only when unenrolled and setup-available. Use an application-configured,
validated account URL on the trusted issuer, never a link from token metadata.
Do not interrupt successful login or infer factor enrollment from amr/profile.

## License

[MIT](LICENSE). Dependencies retain their respective licenses.

## SQLite storage

SQLite is an alternative durable backend with the same generation, login-lineage,
one-use callback, refresh-uncertainty and logout fences. The application imports
its SQLite driver, opens its own database, applies SQLiteSchema() explicitly, and
passes NewSQLiteStore(ctx, db) to WithStore (or Options.Store). PostgreSQL callers
and Schema() retain their existing behavior.

Use SQLite 3.35 or newer. The adapter never changes PRAGMA settings, user_version,
connection limits or database lifetime. Configure durability, foreign keys and
busy timeout on every connection according to your application's requirements.
Use a file-backed database for persistence; a plain :memory: DSN creates separate
databases per connection. The tables use exact INTEGER Unix nanoseconds, and
stored deadlines must fit that representation (approximately years 1678–2262).
There is no automatic PostgreSQL-to-SQLite migration.

Write transitions acquire BEGIN IMMEDIATE before reading deadlines and use one
borrowed connection, including with MaxOpenConns(1). The transaction ends before
issuer HTTP begins. A claimed or uncertain refresh is never automatically
returned to ready. Applications must not modify the store tables themselves.

## MySQL storage

Use MySQL 8.0.16 or newer with InnoDB and an application-owned database. Apply
each statement from `MySQLSchema()` during host migrations and pass the open
pool to `NewMySQLStore(ctx, db)`. The SDK uses the pool's selected database
and neither changes its settings nor owns its lifecycle. Use separate
databases for applications that require separate MySQL session stores.

Store deadlines are signed BIGINT Unix nanoseconds. Transitions use row locks,
then check deadlines against the UTC database clock at microsecond resolution.
The transaction ends before issuer HTTP. The shared conformance suite exercises
one-connection and pooled MySQL configurations, alongside PostgreSQL and SQLite.

## Optional signed email snapshots

Email claims remain opt-in for existing consumers. Add `WithEmailScope()` to
`NewWithOptions`, or set `Config.RequestEmail = true` with `New`, to request
`openid profile email` instead of the unchanged `openid profile` default.
The issuer/client registration must support that scope.

With this option, `Proof.Identity().Email` and `EmailVerified` come only from
the cryptographically verified ID token. Malformed/null email claims, non-boolean
verification flags, and a true flag without a valid address deny that proof.
Missing claims or a false flag never imply verification. There is no fallback
to `authhub_identifiers.email_alias`, profile metadata, UserInfo, or browser input.
Without the option, unsolicited email claims retain the previous ignored behavior.

These are issuance snapshots, not immutable identity keys or local authority.
A new verified refresh snapshot can change or remove email/verification; it
never changes the older Proof value. Durable JSON stores retain the fields
across restart, without a schema migration. Legacy rows without them remain
unverified. Generation, exact issuer/subject/client/project/session pins and all
original freshness/absolute bounds retain their existing checks.

The SDK does not globally require verified email. A host that requires it must
check both a nonempty Email and EmailVerified for enrollment, together with its
current project proof, invitation/link, membership and role policy. Never
auto-link accounts by matching email. This feature neither verifies a mailbox
itself nor makes an email alias verified; the issuer must run the actual
mailbox challenge before signing a true claim.

The existing signed `AuthHubIdentifiers.Login` contract is unchanged. Login,
email and display/preferred username can change between issuance snapshots;
only exact issuer plus subject identifies the external account. None of those
mutable values, including a true email verification claim, grants a local role,
membership or automatic identity link.

### Transactional callback integrations

The SDK entry point is a Go method, not a JSON API. Its exact declaration is:

```go
func (c *Client) CallbackResult(w http.ResponseWriter, r *http.Request) (CallbackOutcome, error)
```

This is a signature reference, not a standalone runnable program. `w` and `r`
are Go handler arguments, **not HTTP request-body fields**. See the source
contract in [`callback.go`](callback.go) and the behavioral tests in
[`callback_test.go`](callback_test.go).

| Entry point | Successful HTTP response |
| --- | --- |
| `Callback`, or `Handler` serving the configured callback | SDK sends HTTP 303 to the saved, validated return path. |
| `CallbackResult` | SDK sets security headers only. It writes no success status (including 200), body, cookie or redirect. The host must deliver the response. |

`CallbackOutcome` is a Go return value, not a JSON response body. On error,
`CallbackResult` has already written the failure response; return immediately
without writing another response. Do not assume every failure is HTTP 400.

Use `Client.CallbackResult(w, r)` when a host must provision local state only
after a newly completed callback. It shares the existing ingress, browser/state,
PKCE/nonce, one-use code exchange, request limits and durable session protocol.
On success it returns an opaque `CallbackOutcome` after a confirmed installation
and exact-generation re-read. `Proof()` is immutable and retains the original
deadline; `ReturnPath()` is the validated path stored by `Begin`, bound to that
login state. Callback query parameters and an existing cookie cannot mint it.

HTTP ownership is explicit: on error the SDK has already written the failure
response, so return immediately. On success only security headers are set:
the host owns the success response and may first commit its local transaction.
Do not call `Callback` again, exchange the code twice, or infer success from a
redirect status/Location. Existing `Callback` and `Handler` still return a 303 redirect.
When the local transaction rejects the completed callback, deny local access
and call `client.DiscardCallback(ctx, outcome)`. It ends that exact local
generation and erases its proof and encrypted refresh token. It preserves
newer local generations and makes no issuer request. Require a new state-bound
login for another enrollment attempt.
The outcome grants no local identity link, role or membership. Validate exact
issuer/client/project/subject, current native state and any required signed
email claims; mutable login/email/profile changes never change identity or
grant authority. Revalidate the original proof via read-only `Check` at commit.
