# ADR-0032 - Tenant login policy, local password authentication, native enterprise IM providers, and self scoped-role projection

- **Status:** Proposed
- **Implementation:** done
- **Date:** 2026-12-13
- **Related:** ADR-0001, ADR-0002, ADR-0003, ADR-0008, ADR-0024, ADR-0029, ADR-0030

## Context

Consuming products (RD Desk, Enterprise Desk, Data Desk, and private/air-gapped
deployments) need four capabilities that do not exist yet in `awaken-iam`:

1. **Self scoped-role observation (`GET /v1/me/scoped-roles`).** Product UIs
   need a lightweight, non-authoritative projection of the signed-in human
   account's effective roles across scopes (direct `RoleBinding` plus inherited
   `GroupRoleBinding`) so they stop duplicating member-role bindings in product
   databases.
2. **Self-hosted local password authentication (Argon2id).** Air-gapped and
   private-deployment pilots without an external OIDC provider need built-in
   password login inside IAM that produces the exact same canonical IAM session
   and OP-minted JWTs, with fail-closed policy enforcement, brute-force lockout,
   and first-login password rotation.
3. **Tenant login policy (`OrganizationLoginPolicy`) & anti-enumeration
   discovery.** Multi-tenant organizations need independent login configuration
   (verified email domains, `enforce_sso`, `allow_local_password`, enabled
   connections, default connection) without exposing a global tenant list or
   duplicating login routing in every product BFF.
4. **Native enterprise IM identity providers (Feishu, DingTalk, WeCom) and
   dynamic tenant IdP connections (`TenantIdpConnection`).** Each of these
   three providers deviates from standard OIDC and must be isolated behind
   `awaken-iam-core`'s `IdentityProviderAdapter` anti-corruption layer so the
   rest of IAM remains provider-agnostic.

These capabilities must preserve every existing architectural boundary:

- IAM remains the sole OpenID Provider (OP) and Identity Broker; products stay
  standard OIDC Relying Parties and never hold upstream IdP secrets.
- `Account` remains global and password-free in public wire contracts.
- All configuration changes take effect immediately across replicas via the
  shared SQL store (the one-store rule in `docs/design/auth-server.md`).
- Read projections are observations, never authority.

## Decision

### D1. Three orthogonal login axes and one pure evaluator

Authentication eligibility is modeled along three orthogonal axes:

1. **Platform layer (deployment):** deployment-registered public providers and
   a deployment default for local password availability.
2. **Organization layer (`OrganizationLoginPolicy` + `TenantIdpConnection`):**
   per-Org verified domains (globally unique per domain), `enforce_sso`,
   `allow_local_password`, `allow_platform_providers`, `public_sso_discovery`,
   `enabled_connection_ids`, and `default_connection_id`.
3. **Client layer (`ClientLoginPolicy` on `RegisteredClient`):** coarse
   product-level admission (`allow_org_sso`, `allow_platform_providers`,
   `allow_local_password`, optional `pinned_org_id`). A client may narrow
   eligible login methods, never weaken an organization's `enforce_sso`.

One pure domain service (`evaluate_login_policy`) computes effective methods as
`Candidate(Platform, Org) ∩ ClientLoginPolicy`, failing closed when empty or
when `enforce_sso == true` encounters non-federated authentication.

### D2. `GET /v1/me/scoped-roles` is an observation over live bindings

- Mounted in a dedicated server router (`me_http.rs`) merged by `iam-daemon`,
  not on the stateless embedded PDP router (`http.rs`).
- Requires a direct, non-delegated `Account` Bearer access token (`act` absent,
  `iss` matched, unexpired, `AccountStatus::Active`). Channel proofs and
  delegated tokens are refused.
- Merges direct `RoleBinding` and `GroupRoleBinding` (for every `Group` the
  account belongs to) without reading `scoped_grant.rs` (temporary STS grants).
- Returns canonical `ScopeRef` entries and the current `policy_version` fence,
  filtered by optional `ScopeKind`, `OrgId`, and `WorkspaceId`.
- Documented and contracted as presentation/observation only; action decisions
  remain with `/v1/authorize` and `/v1/authorize/batch`.

### D3. `LocalPasswordCredential` is a separate `iam.identity` aggregate

- Stored in `iam_local_password_credentials` (new `iam.identity` migration),
  referencing `account_id` by id without modifying `iam_accounts` or exposing
  hashes in `awaken-iam-contract`.
- Uses Argon2id PHC hashes, constant-time dummy verification when an identifier
  is absent, per-credential brute-force lockout (`failed_attempts`,
  `locked_until`), and `must_change_password` enforcement.
- Authenticating establishes a canonical IAM `Session` stamped with
  `AMR_PASSWORD` (`"pwd"`), distinct from `AMR_FEDERATED` (`"fed"`). Product
  Bearer tokens are still issued exclusively through OP `/v1/oauth/authorize` +
  `/v1/oauth/token` (PKCE).
- Sessions belonging to accounts with `must_change_password == true` are
  blocked from minting downstream OP authorization codes until rotated via
  `POST /v1/auth/local-password/change`.
- Safe-unlink protection ensures an account keeps at least one sign-in method
  (either an external identity or an active local password credential).

### D4. Anti-enumeration discovery and `enforce_sso`

- `OrganizationLoginPolicy` is stored in `iam.identity`
  (`iam_org_login_policies` + `iam_org_verified_domains` with a unique index on
  normalized domain).
- `enforce_sso == true` requires `!enabled_connection_ids.is_empty()`,
  `allow_local_password == false`, and `allow_platform_providers == false`.
- `POST /v1/auth/discover` accepts `{ "identifier": "..." }` (or optional
  `client_id` / `org_id`), enforces per-IP rate limiting, and returns SSO
  options only when a verified domain has `public_sso_discovery == true`. Every
  other case (unknown domain, unverified domain, private policy, local password
  only) returns an identical neutral `{ "mode": "standard", "enforce_sso": false, "options": [] }` shape.
- `enforce_sso` is enforced twice: at local-password login entry and at OP
  `/v1/oauth/authorize` (when `organization` context applies), requiring
  `AMR_FEDERATED` via the existing `ReauthenticationRequired` path (ADR-0029).

### D5. Native enterprise IM adapters and dynamic `TenantIdpConnection`

- `IdentityProviderKind` gains `Feishu`, `DingTalk`, and `WeCom`.
- Pure synchronous adapters in `awaken-iam-core` (`feishu.rs`, `dingtalk.rs`,
  `wecom.rs`) implement `IdentityProviderAdapter` over the existing
  `HttpTransport` port (plus a narrow `WeComAppTokenSource` seam for WeCom's
  corp access token).
- Deterministic immutable subjects:
  - Feishu: `union_id` (never falling back to app-scoped `open_id`).
  - DingTalk: `unionId`.
  - WeCom: explicitly locked per connection to `userid` (internal app) or
    `open_userid` (third-party app), never mixed.
- Dynamic multi-tenant connections are persisted in `iam_tenant_idp_connections`
  with AEAD-encrypted secrets (`ring` AES-256-GCM behind a `SecretEnvelopeCipher`
  seam), resolved on demand via `IdentityProviderResolver` without daemon
  restarts, and administered under `/v1/admin/orgs/{org_id}/idp-connections`.
- The existing Dex-backed `OrganizationLoginService` (ADR-0002 amendment)
  remains intact and compatible for hosts that use an external broker.
- No broad org-wide external-identity dump endpoint is added; external
  identities remain globally owned and privacy-isolated.

## Consequences

- Products immediately eliminate duplicated local password stores and
  `member_bindings_json` tables while remaining pure OIDC Relying Parties.
- Multi-tenant SaaS and air-gapped single-tenant deployments execute identical
  code paths over SQLite or Postgres.
- Guardrails G1–G5 remain untouched: `awaken-iam-contract` stays pure wire
  types, `awaken-iam-core` stays I/O-free, and no cross-bundle SQL foreign keys
  are introduced.
