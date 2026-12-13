# Awaken IAM Four-Flow Architecture Audit

> **Baseline:** `0.2.0-dev` (post [ADR-0032](adr/0032-tenant-login-policy-local-password-and-im-providers.md) & [ADR-0033](adr/0033-neutral-iam-boundary-and-preset-retirement.md))
> **Scope:** Product-neutral identity, authorization, scope, and entitlement control plane (`awaken-iam`).

This document provides the canonical four-flow (Control, Data, Business, Interaction) audit map for Awaken IAM, anchored to the live crate topology, mechanical guardrails, and an evidence-tiered cause-effect verification matrix.

---

## 1. Neutral IAM Bounded Contexts (BC1–BC5) & ADR-0033 / G6 Boundary

Awaken IAM is strictly a shared, product-neutral control plane ([ADR-0001](adr/0001-iam-shared-boundary.md), [ADR-0002](adr/0002-iam-consolidation.md), [design/domain-model.md](design/domain-model.md)). It never owns product runtime state (issues, workflows, pack blobs, connector credentials, or execution state).

| ID | Bounded Context | Core Responsibilities | Primary Crates / Docs |
|---|---|---|---|
| **BC1** | **Identity & Authentication** | Global accounts, external identities, browser sessions, OAuth 2.1 / OIDC OP (PKCE), dynamic `TenantIdpConnection` (OIDC, Feishu, DingTalk, WeCom, WeChat Mini Program), Argon2id local password & anti-enumeration discovery, `OrganizationLoginPolicy` & `ClientLoginPolicy`, RFC 8693 workload token exchange, durable personal consent delegations | `awaken-iam-core`, `awaken-iam-server` ([auth-server.md](design/auth-server.md)) |
| **BC2** | **Directory, Organization & Scope Graph** | `Organization`, `Group`, `Workspace`, `Namespace`, `ScopeGraph` ancestor resolution, product-independent `DirectoryNode` placement ([ADR-0013](adr/0013-directory-placement-independent-product-spaces.md)), org privacy erasure admission & tombstones ([ADR-0016](adr/0016-organization-erasure-admission.md)) | `awaken-iam-core`, `awaken-iam-server` ([iam-model.md](design/iam-model.md)) |
| **BC3** | **Policy Administration & Authorization Engine (PAP / PDP)** | `RoleDef`, `RoleBinding`, `Grant`, scoped `AuthorizationProfile` publication ([ADR-0011](adr/0011-isolate-profile-action-namespaces.md), [ADR-0021](adr/0021-scoped-profile-publication-and-original-intent-recovery.md)), conjunctive `PolicySet` evaluation (`deny > require_approval > allow > default-deny`), contextual batches & resource candidates ([ADR-0027](adr/0027-scoped-contextual-batches-and-positive-resource-candidates.md)), step-up `max_age` / `amr` ([ADR-0029](adr/0029-step-up-authentication-evidence-and-max-age.md)), versioned API tokens ([ADR-0028](adr/0028-versioned-api-token-verifiers.md)), namespace signers | `awaken-iam-core`, `awaken-iam-server`, `awaken-iam-client` ([authorization-engine.md](design/authorization-engine.md)) |
| **BC4** | **Entitlement & Commercial Plane** | Open license claim schema and offline signature verification; fail-closed `EntitlementProvider` deploy-time seam ([ADR-0005](adr/0005-open-license-claim-verification.md)) | `awaken-iam-contract`, `awaken-iam-core` ([entitlements.md](design/entitlements.md)) |
| **BC5** | **Durable Persistence, HA Freshness & Audit** | Unified `SqlStore` (PostgreSQL & SQLite, [ADR-0003](adr/0003-storage-backends.md)), `awaken-scoped-migration` ledger fence, `FenceStore` monotonic policy version & epoch, durable refresh-token chains & access-token revocations, periodic expired-token GC, AES-256-GCM secret envelope encryption, durable `AuditSink`, `/healthz` & `/readyz` probes | `awaken-iam-server` ([deployment.md](design/deployment.md), [high-availability.md](design/high-availability.md)) |

### Mechanical Architecture Guardrails (G1–G6)

- **G1–G4 (Crate & Product Dependency Boundaries):** Enforced by `xtask guardrail-lints` ([AGENTS.md](../AGENTS.md)). `awaken-iam-contract` is wire-only; `awaken-iam-core` and `awaken-iam-client` never depend on `awaken-iam-server`; IAM crates never depend on product runtime crates.
- **G5 (No Secrets in Source):** Enforced by `scripts/ci/check_secrets.py`.
- **G6 (Neutrality & Org Privacy-Table Coverage — [ADR-0033](adr/0033-neutral-iam-boundary-and-preset-retirement.md)):**
  - **G6a:** Production source under `awaken-iam-contract`, `awaken-iam-core`, `awaken-iam-server`, and `awaken-iam-client` must not hardcode product namespace or business-object tokens; `awaken-iam-preset` is deprecated and frozen to its three legacy files (`lib.rs`, `consumers.rs`, `role_catalog.rs`).
  - **G6b:** Every `org_id`-scoped table created in `store/bundles.rs` must be explicitly erased in `store/sql/privacy.rs` or reviewed in the `xtask` allowlist.

---

## 2. Four-Flow Inventory

### 2.1 Control Flows (C01–C08)

| ID | Flow | Trigger / Entrypoint | Key Invariants & Failure Law |
|---|---|---|---|
| **C01** | **Daemon Boot, Migration Fence & Hydration** | `iam-daemon` startup | Validates all env knobs fail-closed (`IAM_WORKER_THREADS`, `IAM_PROFILE_BODY_LIMIT_BYTES`, `IAM_LOGIN_UI_URL`, `IAM_AUTH_RATE_LIMIT_*`, `IAM_TOKEN_GC_INTERVAL_SECS`), applies `awaken-scoped-migration` under ledger fence, loads durable Ed25519 JWKS key & AES-256-GCM KEK, hydrates active `AuthorizationProfile` heads before socket bind. |
| **C02** | **Admin & Product-Scoped Auth Gate** | `/v1/admin/*`, product directory/projection routes | `AdminAuthPolicy` checks `x-api-key` or `Authorization: Bearer`; unset `IAM_ADMIN_TOKEN` fails closed (`deny_all`). Product tokens (`IAM_DIRECTORY_PRODUCT_TOKENS`) are scoped strictly to their declared `ProductId`. |
| **C03** | **PDP Freshness Fence & Evaluation** | `/v1/authorize*`, `/v1/authz/snapshot`, `/v1/me/scoped-roles` | `DaemonState::with_fresh_authorization` checks `FenceStore` `(version, epoch)` against observed state before every decision; recomposes incrementally or performs full rehydration, failing closed (`503 policy_unavailable`) if the backing store is unreachable ([ADR-0024](adr/0024-authorization-freshness-is-observation-not-authority.md)). |
| **C04** | **Scoped Profile Publication & Rollback** | `POST /v1/admin/authz/profiles` | Enforces `IAM_PROFILE_BODY_LIMIT_BYTES`, namespace action isolation ([ADR-0011](adr/0011-isolate-profile-action-namespaces.md)), and atomic versioned publication/rollback ([ADR-0021](adr/0021-scoped-profile-publication-and-original-intent-recovery.md)). |
| **C05** | **Org Login Policy Cascade Revocation** | `PUT /v1/admin/orgs/{org_id}/login-policy` | Persists validated `OrganizationLoginPolicy` with optimistic locking; whenever `enforce_sso || !allow_local_password`, resolves all org-associated `AccountId`s across `Org`, `Workspace`/`Resource` descendants in `ScopeGraph`, `RoleBinding`, `Grant`, and org-owned `Group`s, and immediately revokes their `AMR_PASSWORD` (`"pwd"`) refresh tokens without disturbing federated (`"fed"`) or other-org sessions. |
| **C06** | **Unified Same-Origin CSRF, Verified Identity Linking & Per-IP Rate Limiting** | Cookie mutations (`DELETE /v1/session`, `POST/DELETE /v1/account/identities`, `POST /v1/auth/local-password/change`) & public auth endpoints | All cookie-authenticated mutations share the single authoritative `op_http/csrf.rs` guard (`Sec-Fetch-Site: same-origin` if present; strict single `Origin` or `Referer` match against issuer origin; strict mode requires explicit `Origin`/`Referer` on password rotation, returning `403 csrf_origin_mismatch`). `POST /v1/account/identities` never accepts raw browser-supplied claims; it initiates an upstream OAuth handshake persisted in `OAuthLoginState.link_account_id` (`IDENTITY_0012`) and verifies the live session still belongs to the target account on callback (Login-CSRF defense). Public `/v1/auth/discover` and `/v1/auth/local-password/login` enforce token-bucket `IpRateLimiter` (`429 rate_limited` + `Retry-After`) with fail-closed `X-Forwarded-For` (`IAM_TRUST_FORWARDED_FOR=false` by default). |
| **C07** | **Refresh Rotation, Reuse Detection & Periodic Token GC** | `/v1/oauth/token` (`refresh_token`) & background GC task | Atomic `rotate_if_live` retires presented hash and issues successor; presenting a retired token revokes the entire chain (`RefreshTokenReuseDetected`). Background Tokio loop (`IAM_TOKEN_GC_INTERVAL_SECS`, default `3600`, `0` disables) skips `t=0` and prunes expired refresh tokens & access-token revocations via `AuthApi::prune_expired_tokens`. |
| **C08** | **Org Privacy Erasure Admission** | `POST /v1/admin/orgs/privacy-erasure` | Verifies erasure admission preconditions, atomically deletes all `org_id`-scoped rows across every table covered by G6b, writes canonical tombstone/receipt, and advances the store fence ([ADR-0016](adr/0016-organization-erasure-admission.md)). |

### 2.2 Data Flows (D01–D07)

| ID | Flow | Storage / Wire Path | Integrity & Confidentiality Controls |
|---|---|---|---|
| **D01** | **Identity & Local Credential Store** | `accounts`, `external_identities`, `local_passwords` | Argon2id PHC password hashes; normalized login identifiers; unlink/delete invariant prevents removing an account's last sign-in method (`409 cannot_remove_last_login_method`). |
| **D02** | **Tenant IdP Secret Envelope** | `tenant_idp_connections` | `client_secret` encrypted at rest with AES-256-GCM using AAD bound to `(org_id, connection_id, provider_key)`; HTTP views emit `credential_configured: bool` and never leak plaintext or ciphertext. |
| **D03** | **Durable Token & Revocation Ledger** | `refresh_tokens`, `access_token_revocations`, signing-key table | Refresh secrets stored as SHA-256 digests with `chain_id` and `amr`/`auth_time` authentication lineage; access revocations indexed by `jti` + `exp`; Ed25519 JWKS key persisted once and shared across replicas. |
| **D04** | **Policy & ScopeGraph Snapshot Sync** | `GET /v1/authz/snapshot` -> `RemoteIamClient` | Deterministic sorted `PolicySnapshot` keyed by `(fence, policy_version)` with in-memory byte cache invalidated on every mutation. |
| **D05** | **Durable Security Audit Trail** | `audit_events` via `AuditSink` | Records login outcomes, lockouts, password rotations, org login-policy updates & cascade revocation counts, refresh chain reuse/revocation, token exchanges, and privacy erasure; zero cleartext secrets or tokens. |
| **D06** | **Scoped Projections** | `POST /v1/admin/orgs/{org_id}/connection-subjects/query`, `GET /v1/me/scoped-roles` | Connection-subjects returns only exact org members bound to that org's connection; `/v1/me/scoped-roles` requires direct caller bearer token (never accepts service token or `X-Iam-Audience`). |
| **D07** | **Directory Placement Store** | `directory_nodes` | Stores user-visible tree placement of product spaces per org without coupling to product-space lifecycle ([ADR-0013](adr/0013-directory-placement-independent-product-spaces.md)). |

### 2.3 Business Flows (B01–B06)

| ID | Flow | End-to-End Semantics |
|---|---|---|
| **B01** | **Multi-Tenant Anti-Enumeration Discovery** | `POST /v1/auth/discover` resolves `pinned_org_id` -> explicit `org_id` -> verified email domain; returns uniform `LoginDiscoveryResponse::neutral()` for unknown/private domains so attackers cannot enumerate tenants or users. |
| **B02** | **Local Password Auth, Lockout & First-Login Rotation** | Evaluates `platform -> client -> org` policy hierarchy; runs equal-work dummy Argon2id on unknown/locked accounts; enforces progressive lockout; `must_change_password=true` establishes session cookie for rotation only and blocks `/v1/oauth/authorize` (`403`) until password is rotated via `/v1/auth/local-password/change` (which also revokes existing refresh chains). |
| **B03** | **Native Enterprise IM & OIDC Federation** | `TenantIdpResolver` dynamically resolves tenant connections without daemon restart (OIDC, Feishu, DingTalk, WeCom with immutable `wecom_subject_mode`, plus WeChat Mini Program `/v1/auth/wechat-miniapp/token`). |
| **B04** | **OAuth 2.1 Authorization Code + PKCE & Refresh Lifecycle** | `/v1/oauth/authorize` issues PKCE-bound code -> `/v1/oauth/token` mints Ed25519 access JWT + durable refresh chain carrying `amr`/`auth_time` -> refresh re-evaluates platform/client/pinned-org login policy -> `/v1/oauth/revoke` revokes chain or access `jti`. |
| **B05** | **Workload Federation, Token Exchange & Personal Delegations** | Federated workload assertion & RFC 8693 token exchange preserve actor chains for conjunctive PDP evaluation ([ADR-0017](adr/0017-token-exchange-delegation-and-service-accountability.md)); personal consent grants action-bound credentials ([ADR-0019](adr/0019-durable-personal-consent-and-action-bound-credentials.md), [ADR-0030](adr/0030-owner-consent-view-and-exact-group-membership.md)). |
| **B06** | **Org, Workspace, Group & Fenced Member RBAC** | Atomic org creation + owner binding; tenant-isolated group admin ([ADR-0031](adr/0031-tenant-isolated-group-administration.md)); fenced replacement of a principal's managed role family at an exact scope ([ADR-0018](adr/0018-fenced-principal-team-access-replacement.md)). |

### 2.4 Interaction Flows (I01–I07)

| ID | Flow | Surface & Boundary Contract |
|---|---|---|
| **I01** | **Hosted Discovery & Login UI** | `GET /v1/oauth/authorize` renders built-in zero-dependency discovery/password/rotation HTML (`Cache-Control: no-store`) or redirects `302` to validated external `IAM_LOGIN_UI_URL` (`https://` or loopback only), driving `/v1/auth/discover`, `/v1/auth/local-password/login`, and `/v1/auth/local-password/change`. |
| **I02** | **Browser Session, Logout & Verified Identity Linking** | Hardened `__Host-` / `Secure` / `HttpOnly` / `SameSite=Lax` cookies on HTTPS issuers (distinct non-secure names on loopback dev issuers only); `GET/DELETE /v1/session`, `GET/POST /v1/account/identities`, and `DELETE /v1/account/identities/{provider}/{subject}` guarded by unified `op_http/csrf.rs` and verified OAuth linking callback. |
| **I03** | **Self-Service Identity Introspection** | `GET /v1/session`, `GET /v1/oauth/userinfo`, and `GET /v1/me/scoped-roles` return caller principal, `group_ids`, `policy_version`, and scoped roles using direct account session/bearer credentials. |
| **I04** | **Admin Control Plane** | Remote console / operator tools manage orgs, groups, roles, grants, login policies, IdP connections, OAuth clients, and local passwords over `/v1/admin/*` with optimistic concurrency (`expected_version`). |
| **I05** | **Downstream Service SDK Integration** | Services consume `RemoteIamClient` (`awaken-iam-client`) for remote `/v1/authorize*` calls, periodic `/v1/authz/snapshot` local PDP sync, and offline JWKS verification (`/.well-known/jwks.json`). |
| **I06** | **Health & Readiness Probes** | `GET /healthz` (process liveness) and `GET /readyz` (live DB readiness check, returns `503` when store is unavailable). |
| **I07** | **Step-Up Authentication Loop** | PDP returns `RequireStepUp` obligation when `max_age` or required `amr` is unmet -> consumer redirects user to OP for fresh authentication -> retried evaluation succeeds ([ADR-0029](adr/0029-step-up-authentication-evidence-and-max-age.md)). |

### 2.5 Four-Flow Trigger Map

```mermaid
flowchart LR
    subgraph Interaction["Interaction Surface (I01-I07)"]
        UI["Hosted / External Login UI (I01, I02)"]
        ADMIN["Admin Console (I04)"]
        SVC["Downstream Service / SDK (I03, I05, I07)"]
        PROBE["Orchestrator Probes (I06)"]
    end

    subgraph Control["Control Plane Guards (C01-C08)"]
        RL["Rate Limiter & Same-Origin CSRF (C06)"]
        AUTHN_G["Admin / Product Auth Gate (C02)"]
        FENCE["Freshness Fence & PDP (C03, C04)"]
        CASCADE["Org Policy Cascade Revoke (C05)"]
        GC["Periodic Token GC & Rotation (C07)"]
        ERASE["Org Privacy Erasure (C08)"]
    end

    subgraph Business["Business Flows (B01-B06)"]
        DISC["Discovery & Local Password (B01, B02)"]
        FED["Dynamic IM / OIDC & OAuth 2.1 OP (B03, B04)"]
        DELEG["Workload Exchange & Delegations (B05)"]
        RBAC["Org / Group / Member RBAC (B06)"]
    end

    subgraph Data["Durable Store & Projections (D01-D07)"]
        SQL["SqlStore: PostgreSQL / SQLite (D01-D03, D07)"]
        AUDIT["Durable AuditSink (D05)"]
        SNAP["Policy Snapshot & Scoped Views (D04, D06)"]
    end

    UI --> RL --> DISC --> SQL
    UI --> FED --> SQL
    ADMIN --> AUTHN_G --> CASCADE --> SQL
    ADMIN --> AUTHN_G --> RBAC --> SQL
    ADMIN --> AUTHN_G --> ERASE --> SQL
    SVC --> FENCE --> SNAP
    SVC --> DELEG --> SQL
    PROBE --> SQL
    GC --> SQL
    DISC --> AUDIT
    CASCADE --> AUDIT
    FED --> AUDIT
    ERASE --> AUDIT
```

---

## 3. Cause-Effect (MC/DC) Verification Matrix

Verification evidence is explicitly partitioned between **automated local / E2E proofs** executed in CI and **external / production acceptance gates** that require live third-party sandboxes or multi-node infrastructure.

### 3.1 Verified Locally / E2E

| Area | Condition / Cause (MC/DC) | Expected Effect | Evidence Anchor |
|---|---|---|---|
| **C05 / B04 Shared-Client SSO Cascade** | Shared multi-tenant OAuth client (no `pinned_org_id`): Org A sets `enforce_sso=true` (or `allow_local_password=false`) | Org A accounts' `AMR_PASSWORD` refresh tokens are revoked immediately & fail refresh; Org A `AMR_FEDERATED` refresh tokens and Org B `AMR_PASSWORD` refresh tokens stay valid; `AuditEvent` records `revoked_password_refresh_tokens` | `crates/awaken-iam-server/tests/sso_revoke_and_gc_e2e.rs` |
| **C06 Unified CSRF & Verified OAuth Linking** | `POST /v1/account/identities` rejects raw browser claims (`422`), starts verified OAuth flow, blocks missing/foreign session on callback (`401` Login-CSRF), blocks cross-account claim conflict (`409`); cookie mutations (`DELETE /v1/session`, `POST/DELETE /v1/account/identities`, `POST /v1/auth/local-password/change`) reject cross-origin / `null` / multi-origin / `Sec-Fetch-Site: cross-site` (`403 csrf_origin_mismatch`); `RemoteIamClient::change_local_password` succeeds `200` against live `tenant_auth_router` | Unified `op_http/csrf.rs` guard + verified OAuth linking (`IDENTITY_0012`) + SDK↔server password rotation parity | `crates/awaken-iam-server/tests/readiness_and_canonical_routes_e2e.rs`, `tests/sso_revoke_and_gc_e2e.rs`, `op_http/csrf.rs`, `crates/awaken-iam-client/src/http/tenant_auth.rs` |
| **C07 Periodic Token GC & Durability** | `IAM_TOKEN_GC_INTERVAL_SECS` unset/blank (`3600`), `0` (disabled), positive int, invalid/negative; `prune_expired_tokens` on SQLite store with expired + live refresh tokens and access revocations | Invalid env fails boot naming `IAM_TOKEN_GC_INTERVAL_SECS`; GC removes expired rows from SQLite while keeping live tokens and unexpired revocations intact; refresh reuse revokes entire chain | `crates/awaken-iam-server/src/bin/iam-daemon.rs`, `tests/sso_revoke_and_gc_e2e.rs`, `tests/refresh_audit_durability_e2e.rs` |
| **B01–B03 Tenant Discovery, Password & IM** | Unknown domain vs verified domain; `must_change_password=true`; lockout threshold; unlink last login method; dynamic Feishu/DingTalk/WeCom connections | Anti-enumeration neutral response; equal-work dummy Argon2id; `/v1/oauth/authorize` blocked until rotation; `409 cannot_remove_last_login_method`; instant dynamic IdP resolution | `crates/awaken-iam-server/tests/adr0032_tenant_auth_e2e.rs`, `tests/privacy_login_ratelimit_e2e.rs` |
| **C08 / G6b Org Privacy Erasure** | `POST /v1/admin/orgs/privacy-erasure` + `xtask guardrail-lints` | Atomic deletion of all `org_id`-scoped tables (including login policies, IdP connections, groups, directory, bindings, grants) + mechanical G6b failure if any new `org_id` table lacks erasure coverage | `crates/awaken-iam-server/tests/privacy_login_ratelimit_e2e.rs`, `xtask/src/main.rs` |
| **C01 / I06 Daemon Boot & Readiness** | Real `iam-daemon` socket boot over migrated SQLite, `/healthz`, `/readyz`, `IAM_AUTH_RATE_LIMIT_*`, `IAM_LOGIN_UI_URL` validation | Fail-closed startup on bad config; `/healthz` and `/readyz` return `200` when DB healthy; `429` + `Retry-After` on rate-limit exhaustion | `crates/awaken-iam-server/tests/daemon_boot_e2e.rs`, `tests/privacy_login_ratelimit_e2e.rs` |
| **BC3 / I03 / I05 Authz, SDK & Neutrality** | Conjunctive principal chains, scoped profiles, step-up `max_age`, `RemoteIamClient` HTTP contract, G1–G6 lints | Deterministic PDP decisions; `/v1/me/scoped-roles` direct bearer isolation; zero product tokens in neutral crates | `crates/awaken-iam-core`, `crates/awaken-iam-client`, `xtask guardrail-lints` |
| **X4–X8 Cross-Flow Intersections** | Account disablement × `PersonalDelegation`; Org erasure × `/v1/me/scoped-roles` + `SnapshotCache` + `PersonalDelegation`; Dynamic IdP disable/delete/secret-rotation × in-flight callbacks & `connection-subjects/query`; Group removal & workspace reassignment × projections & `enforce_sso` cascade; `must_change_password=true` × verified OAuth linking/unlinking & dynamic IM linking | Immediate fail-closed enforcement across bounded-context seams (`403` on disabled owner or pending password rotation; `Deny` + empty projections + advancing `policy_version` on erasure; cache/AAD invalidation on WeCom secret rotation; zero cross-org cascade leakage after workspace move) | `crates/awaken-iam-server/tests/cross_flow_intersections_e2e.rs` |

### 3.2 Pending External / Production Acceptance

| Gate | Scope | Why External Acceptance Is Required |
|---|---|---|
| **PG-HA-01** | **Real PostgreSQL HA Multi-Replica Cold-Start & Failover** | Local CI runs SQLite and optional single-instance Postgres; production sign-off requires two+ concurrent `iam-daemon` replicas racing initial migration ledger fence, durable JWKS/KEK bootstrap, cross-replica `FenceStore` invalidation, and primary failover with `/readyz` draining. |
| **IM-LIVE-01** | **Real Feishu / DingTalk / WeCom / WeChat Live Sandboxes** | Protocol adapters are verified against deterministic HTTP transport stubs; live enterprise tenant sandboxes must validate real OAuth callback signatures, tenant-key filtering, WeCom `UserId` vs `OpenId` subject stability, and TLS/proxy routing. |
| **E2E-WEB-01** | **Real Browser Playwright + Downstream Product Integration** | Cookie `SameSite=Lax` / `__Host-` / `Sec-Fetch-Site` behavior across top-level OAuth redirects, hosted/external login UI (`IAM_LOGIN_UI_URL`), forced password rotation UX, and live downstream service BFF consumption must be signed off in a real browser environment. |

---

## 4. Residual P2 Evolution Items

Tracked follow-ups intentionally deferred beyond the current hardening baseline:

1. **`DaemonState` `RwLock` Read Concurrency:** Replace the coarse `std::sync::Mutex<DaemonState<S>>` with a read-mostly `RwLock` (or snapshot-arc swap) so concurrent `/v1/authorize*` and `/v1/authz/snapshot` reads scale without serializing behind fence checks when the fence is unchanged.
2. **External Gateway / Distributed Rate-Limit Coordination:** `IpRateLimiter` is process-local per replica; multi-replica deployments with strict global brute-force ceilings should pair it with edge/API-gateway or Redis-backed distributed throttling.
3. **`awaken-iam-preset` Downstream Consumer Migration:** Migrate remaining product role catalogs out of the frozen, deprecated `awaken-iam-preset` crate into their owning consumer repositories and remove the crate per [ADR-0033](adr/0033-neutral-iam-boundary-and-preset-retirement.md).
4. **`curve25519-dalek` / `ed25519-dalek` Upstream v3 Tracking:** Monitor upstream `ed25519-dalek` v3 / `curve25519-dalek` releases for timing/backend hardening and plan an orderly workspace upgrade once stable.
