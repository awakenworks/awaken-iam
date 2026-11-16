# Changelog

## 0.2.0-dev

_(unreleased; no release or publication is implied)_

- Owner consent view and exact Group membership reads (ADR-0030).
  `GET /v1/personal-delegations/{id}/owner-view` returns one consent's terms
  and lifecycle status to its owner, authorized by the owner's direct Account
  token for the consent's audience; other accounts, services, delegated
  chains and personal-delegation credentials are refused alike.
  `POST /v1/admin/principal-access/group-membership` answers whether one
  principal is in one Group of the Workspace's Org, for the administrator or
  an owned service holding `iam.group_membership.read` at the Workspace; an
  absent or foreign Group is `404 group_not_found`. Both are `no-store` reads
  of existing stores with no migration. New contract types
  `PersonalDelegationOwnerView`, `PersonalDelegationStatus`,
  `GroupMembershipQuery` and `GroupMembership`; new client capabilities
  `PersonalConsentViewTransport` and `GroupMembershipTransport`, and
  `IamGate::personal_delegation_owner_view` / `IamGate::group_membership`.

- Step-up authentication evidence (ADR-0029). Access and ID tokens minted from
  an authorization code carry OIDC `auth_time` and `amr` of the authorizing
  session's login; refresh rotation and RFC 8693 exchange copy them unchanged,
  and credentials without a login lineage carry none. Identity migration 9 adds
  the nullable `authentication` column to authorization codes.
- Context-bearing authorization requests accept `max_age` with the verified
  `authentication` evidence. A permitted outcome with absent, stale, foreign or
  future evidence becomes the decision `reauthentication_required`; a service or
  delegated chain is denied with `direct_account_required`.
- `/v1/oauth/authorize` accepts `prompt=login` and `max_age`, re-entering the
  provider login and resuming with an `auth_after` threshold.
- Breaking Rust API: `AuthorizationDecision::ReauthenticationRequired` and
  `Enforcement::ReauthenticationRequired`; new fields on `AuthorizationContext`,
  `DelegatedAccessTokenClaims`, `OidcIdTokenClaims`, `MintIdToken`,
  `RefreshToken`, `MintRefreshToken`, `StoredAuthorizationCode`,
  `AuthorizedGrant`, `IssueTokenGrant`, `DownstreamAuthorizeRequest` and
  `VerifiedBearer`; `AuthApiError::ReauthenticationRequired`.

- Browser publication can reserve the existing attachment slot before durable
  binding commit and publish its fixed gateway after ACK without IO or re-lock.
  Dropping the short-lived reservation preserves the prior attachment.

- Breaking Rust API: `AuthReject` and `AuthError` include `Unavailable`.
  Credential rejection stays distinct from an unavailable authentication or
  authorization authority; the shared HTTP middleware maps the latter to 503.
- Breaking Rust API: `RemoteError` has private diagnostic/status fields with
  `new`, `response`, `message`, and `status` accessors instead of a public tuple
  constructor/field. HTTP status comes from the existing transport response;
  diagnostic strings are not authorization evidence.
- Breaking Rust API: browser attachment/builders and bulk service-account token
  revocation return `Result` through their existing methods. Poisoned locks are
  refused without recovery, partial browser exchange, or empty-success revoke.
- Existing JWT verification remains independent of mutable Local IAM state;
  protected routes still evaluate the same PDP through its fallible interface.

## 0.1.2-dev

_(unreleased)_

- The original Gate decision `Result` methods preserve local poison and remote
  unavailability; legacy infallible decisions remain fail-closed.

## 0.1.1 - 2026-07-01

- Facade crate (`awaken-iam`) re-exports the full consumed surface: access-token
  value types, license-claim types, GitHub/Google login provider adapters, and the
  persistent-store contract shapes, so consumers can depend on the single
  `awaken-iam` entry point at an immutable tag rather than pinning an internal
  SHA rev.
- The token signing seam (`Signer`) is now async, so a KMS/HSM-backed signer can
  do a remote round-trip without blocking the runtime; `LocalSeedSigner` stays the
  in-process self-host default. The whole minting path is async (ADR-0006).
- Release/versioning contract: the repo is consumed at immutable `vX.Y.Z` tags;
  see RELEASING.md and ADR-0007.
- Initial repository scaffold.
