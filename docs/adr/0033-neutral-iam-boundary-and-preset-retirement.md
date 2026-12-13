# ADR-0033 - Neutral IAM boundary, dead-island retirement, and preset deprecation

- **Status:** Proposed
- **Implementation:** done
- **Date:** 2026-12-13
- **Related:** ADR-0001, ADR-0002, ADR-0004, ADR-0008, ADR-0016, ADR-0032

## Context

Awaken IAM is the shared, product-neutral identity, authorization, scope, and
entitlement control plane (ADR-0001, ADR-0002). Over several iterations, three
forms of architectural drift accumulated inside the workspace:

1. **Unmounted and unused legacy compatibility islands.** Three modules had
   zero external consumers and were never mounted in `iam-daemon`:
   - `anthropic_admin.rs` (`AnthropicAdminApi` and `/v1/organizations/*`
     envelopes in `assembly.rs`'s `ORG_ADMIN_ROUTES`), while only its wire
     credential parser (`AdminCredential` / `ADMIN_API_KEY_PREFIX`) was used
     by `admin_http.rs`.
   - `organization_login/` (the Dex-backed external broker router and its
     contract DTOs in `awaken-iam-contract/src/organization_login.rs`),
     superseded by native dynamic `TenantIdpConnection` and
     `OrganizationLoginPolicy` (ADR-0032).
   - `shadow.rs` (`ShadowAuthorizer`), a migration-phase harness whose
     cutover parity checks are now expressed directly against `IamCore`.
2. **Product-specific presets residing in the neutral IAM repository.**
   `awaken-iam-preset` carries product role catalogs and namespace constants
   (`oversight`, `managed_agents`, `awaken_runtime`, Anthropic platform roles).
   External consumers (`awaken-flow`, `awaken-cloud`) still depend on it today,
   so it cannot be deleted in one step, but it must be frozen and explicitly
   deprecated so product vocabularies migrate to their owning consumer repos.
3. **Lack of mechanical enforcement for neutrality and org privacy erasure
   coverage.** Guardrails G1–G4 only checked Cargo crate dependencies and G5
   checked secrets; nothing prevented product-specific action namespaces from
   leaking into neutral IAM production crates or prevented new `org_id`-scoped
   SQL tables in `bundles.rs` from bypassing `privacy.rs` erasure (ADR-0016).

## Decision

### D1. Retire verified zero-consumer dead islands

- Remove `crates/awaken-iam-server/src/anthropic_admin.rs`, its unmounted
  `ORG_ADMIN_ROUTES` manifest entries in `assembly.rs`, and its standalone
  wire-compat tests. Retain `AdminCredential` and `ADMIN_API_KEY_PREFIX` in
  `admin_http/credential.rs` so existing admin authentication headers remain
  compatible.
- Remove `crates/awaken-iam-server/src/organization_login/` and
  `crates/awaken-iam-contract/src/organization_login.rs`.
- Remove `crates/awaken-iam-core/src/shadow.rs` and its facade re-exports.
- Retain `scoped_grant.rs`, `scope_path.rs`, and `local_setup.rs`, which are
  actively consumed primitives.

### D2. Freeze and deprecate `awaken-iam-preset`

- Mark `crates/awaken-iam-preset/src/lib.rs` with `#![deprecated(...)]` while
  keeping its existing public symbols 100% source-compatible for current
  consumers (`awaken-flow`, `awaken-cloud`) during their migration window.
- Freeze the module set of `crates/awaken-iam-preset/src` to its existing
  three files (`lib.rs`, `consumers.rs`, `role_catalog.rs`). No new product
  presets may be added to `awaken-iam`.

### D3. Enforce neutrality and org privacy-table coverage via Guardrail G6

Add **G6** to `AGENTS.md` and implement mechanical verification in
`xtask guardrail-lints`:

- **G6a — Neutrality Guard:** Production (non-test, non-comment) Rust source
  under `crates/awaken-iam-contract/src`, `crates/awaken-iam-core/src`,
  `crates/awaken-iam-server/src`, and `crates/awaken-iam-client/src` must not
  hardcode product namespace or business-object tokens (`oversight.`,
  `claude_code.`, `awaken-data::`, `gov_ods`), and
  `crates/awaken-iam-preset/src` must contain only its frozen legacy files.
- **G6b — Org Privacy Table Coverage Guard:** Every
  `CREATE TABLE {prefix}_<name>` statement in
  `crates/awaken-iam-server/src/store/bundles.rs` whose schema defines an
  `org_id` column must be explicitly handled in
  `crates/awaken-iam-server/src/store/sql/privacy.rs` or listed in a small,
  reviewed allowlist in `xtask/src/main.rs` (for transient migration rebuild
  tables and ADR-0016 canonical ownership/tombstone coordinates).

## Consequences

- `awaken-iam` drops unmounted dead code while keeping 100% compatibility for
  active consumers of `awaken-iam-preset`, `AdminCredential`, `local_setup`,
  `scope_path`, and `scoped_grant`.
- `assembly.rs` reflects only canonical neutral routes that are mechanically
  verified to be bound on the composed HTTP router.
- CI and local `xtask guardrail-lints` fail immediately if product tokens leak
  into neutral IAM crates, if new preset files are introduced, or if a new
  `org_id`-scoped table is added without org privacy erasure coverage.
