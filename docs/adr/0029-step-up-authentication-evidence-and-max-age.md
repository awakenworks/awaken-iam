# ADR 0029 — Step-up authentication evidence and `max_age` decisions

- **Status:** Proposed
- **Implementation:** done
- **Date:** 2026-11-15
- **Related:** ADR-0017, ADR-0019, ADR-0024

## Context

A composing product shows sensitive fields masked and offers a separate
"view the full value" action. That action is admitted only for the person's own
Account with fresh authentication. IAM owns identity, so IAM must state when
the person last authenticated and must decide whether that is recent enough.

Before this decision, IAM had no `auth_time`, `amr`, `acr` or `max_age` support.
An access token proved who the subject is, never when the subject last logged in.
A refresh rotation or RFC 8693 exchange minted a token with a new `iat` and no
link to the original login. A product could only treat "fresh" as unknowable,
so the reveal action stayed closed.

IAM's browser login completes an upstream identity-provider callback and then
establishes a `Session`; `Session.created_at` is the moment that login finished.
Sessions are never re-authenticated in place: a new login creates a new session.
The downstream OpenID Provider issues authorization codes from that session and
redeems them for access, ID and refresh tokens.

OIDC Core defines `auth_time`, `amr`, `max_age` and `prompt=login`
([OpenID Connect Core 1.0 §2, §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)).
RFC 9470 names the resource-server step-up challenge
`insufficient_user_authentication` with a `max_age` parameter
([RFC 9470](https://www.rfc-editor.org/rfc/rfc9470.html)).

An RFC 8693 `actor_token` is not required by any composing flow and remains
refused (ADR-0017).

## Decision

### D1. Evidence is the completed login of the session a token descends from

`UserAuthentication { auth_time, amr }` records one completed login:
`auth_time` is Unix seconds of `Session.created_at`; `amr` lists method
references. IAM emits `amr: ["fed"]` when the session was established by an
upstream identity-provider login (it has a linked external identity) and omits
`amr` otherwise. IAM issues no `acr`. `amr` is descriptive: no IAM decision reads
it, and its absence means "not attested", never a weaker method.

A session timestamp that is not canonical RFC 3339 UTC
(`YYYY-MM-DDTHH:MM:SS[.fraction]Z`) yields no evidence.

### D2. Tokens carry the evidence; lineage preserves it and nothing resets it

| Issued credential | `auth_time` / `amr` |
|---|---|
| Authorization-code redemption (access and ID token) | The authorizing session's evidence, persisted on the code row |
| Refresh rotation | Copied from the chain; rotation never resets it |
| RFC 8693 access-token exchange (`act` service) | Copied from the verified subject token unchanged |
| Direct `POST /v1/tokens` mint, workload federation, service tokens | None |
| WeChat Mini Program code exchange | None; silent `wx.login` is not interactive authentication |
| Personal-delegation, capability and API tokens | None; their families carry no such claims |
| Codes issued before identity migration 9 | None (column is nullable) |

The access-token payload gains optional `auth_time` and `amr` beside `act` on
`DelegatedAccessTokenClaims`; `AccessTokenClaims` keeps its shape, and a token
without evidence is byte-identical to before. The OIDC ID token gains the same
optional claims. `iam.identity` migration 9 adds the nullable JSON column
`authentication` to `oauth_authorization_codes`; refresh chains are held in
memory and carry `RefreshToken.authentication`.

The host's `VerifiedBearer.authentication` exposes `AuthenticationEvidence` only
for a direct Account access token (no `act`) that carries `auth_time`.
`IamGate::authenticate_session_verified` exposes the same evidence for a live
browser session cookie, and the auth middleware inserts it as the
`TokenAuthentication` request extension. `VerifiedBearer::require_max_age`
copies it, with the requested `max_age`, into an `AuthorizationContext`.

### D3. Context-bearing decisions accept `max_age`; stale evidence is a distinct outcome

`AuthorizationContext` gains two trusted facts supplied by the operation owner
from a credential it verified:

- `max_age` — maximum acceptable authentication age in seconds;
- `authentication` — `AuthenticationEvidence { account_id, auth_time }`.

Every context-bearing PDP route applies it through `PolicySet::evaluate_resource`:
`POST /v1/authorize/resource`, scoped single `…/authorize`, scoped batch
`…/authorize-resources` (per item), personal-delegation authorization, the
embedded gate and the local snapshot evaluator. Open mode verifies no
credential, so it denies any request carrying `max_age`. The context-free legacy
`POST /v1/authorize` and `POST /v1/authorize/batch` carry no trusted facts and
cannot express `max_age`.

Evaluation runs after the existing lattice and only when `max_age` is present:

1. A Deny of any reason is returned unchanged.
2. For Allow or RequireApproval, the chain must be exactly one Account
   principal; otherwise Deny with `direct_account_required` (reauthentication by
   a service or delegation chain cannot produce a person's evidence).
3. Without a server evaluation time, Deny with `required_facts_unavailable`.
4. Evidence that is absent, names another Account, lies in the future, or is
   older than `max_age` yields the new decision `reauthentication_required`
   with reason `reauthentication_required` and no approval obligation.
5. Otherwise the original outcome stands.

Precedence becomes
`deny > reauthentication_required > require_approval > allow > default-deny`.
Any consumer that admits only `allow` therefore fails closed.

### D4. The browser login can be re-entered

`GET /v1/oauth/authorize` accepts `prompt=login` and `max_age=<seconds>`. Other
`prompt` values are refused with `invalid_request`. The OP computes a threshold:
`now` for `prompt=login`, `now - max_age` for `max_age`, and the larger of both.
A session established before the threshold is not used; the browser is sent to
the provider login with a resume URL that replaces `prompt` and `max_age` by the
computed `auth_after=<unix seconds>`, so a completed login satisfies the resumed
request instead of looping. An unparseable session time never satisfies a
threshold. The new session's evidence then flows through D2.

The OP threshold is a user-agent convenience. The relying party still checks
`auth_time`, and the PDP's `max_age` decision is the authority.

## Consequences

- A product admits a reveal only when its own PDP request carries `max_age` and
  the verified evidence, and the decision is `allow`. On
  `reauthentication_required` it answers an RFC 9470 style challenge and sends
  the browser through `/v1/oauth/authorize` with `max_age` or `prompt=login`.
- Breaking Rust API: `AuthorizationDecision::ReauthenticationRequired` (the
  guard maps it to `Enforcement::ReauthenticationRequired`, a 401 problem), and
  new fields on `AuthorizationContext`, `DelegatedAccessTokenClaims`,
  `OidcIdTokenClaims`, `MintIdToken`, `RefreshToken`, `MintRefreshToken`,
  `StoredAuthorizationCode`, `AuthorizedGrant`, `IssueTokenGrant`,
  `DownstreamAuthorizeRequest` and `VerifiedBearer`. Wire additions are
  optional; an older client cannot send `max_age` because `AuthorizationContext`
  denies unknown fields, so it never receives the new decision.
- IAM attests its own completed upstream login. Whether the upstream provider
  re-prompted the person is provider-dependent and outside this decision.

## Validation

The behavior matrix and owning tests are in the
[step-up authentication test design](../design/step-up-authentication-testing.md).
Repository integration uses `pnpm check` and the normal Git hooks.
