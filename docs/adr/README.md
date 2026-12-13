# ADRs

| # | Title | Status |
|---|---|---|
| [0001](0001-iam-shared-boundary.md) | IAM as shared control plane | Proposed |
| [0002](0002-iam-consolidation.md) | Unified, product-agnostic IAM control plane | Proposed |
| [0003](0003-storage-backends.md) | Pluggable storage backends (Postgres and SQLite) | Proposed |
| [0004](0004-consumers-reuse-iam-authz.md) | Consumers reuse the IAM authorization plane | Proposed |
| [0004](0004-namespace-signer-ownership.md) | Namespace-to-signer ownership is IAM's, not the registry's | Proposed |
| [0005](0005-open-license-claim-verification.md) | License claim shape and offline verification are open; issuance stays closed | Proposed |
| [0006](0006-async-signing-seam.md) | The token signing seam is async | Proposed |
| [0007](0007-release-versioning-contract.md) | The repo is consumed at immutable version tags | Proposed |
| [0008](0008-org-workspace-member-rbac.md) | One permission model for org/workspace members and API keys | Proposed |
| [0009](0009-abac-gap-assessment.md) | ABAC gap assessment for consumer authorization | Accepted |
| [0010](0010-portable-authorization-architecture.md) | Portable authorization control plane and resource-service integration | Proposed |
| [0011](0011-isolate-profile-action-namespaces.md) | Isolate authorization profile action namespaces | Proposed |
| [0013](0013-directory-placement-independent-product-spaces.md) | Directory placement is independent from product-space identity | Accepted |
| [0014](0014-permission-bundles-and-trusted-resource-constraints.md) | Permission bundles and trusted resource constraints | Proposed |
| [0015](0015-reconcile-published-and-consumed-provisioning.md) | Reconcile published and consumed provisioning boundaries | Accepted |
| [0016](0016-organization-erasure-admission.md) | Organization erasure admission and atomic publication | Accepted |
| [0017](0017-token-exchange-delegation-and-service-accountability.md) | Token exchange, delegation and service-account accountability | Proposed |
| [0018](0018-fenced-principal-team-access-replacement.md) | Fenced principal team access replacement | Proposed |
| [0019](0019-durable-personal-consent-and-action-bound-credentials.md) | Durable personal consent and action-bound credentials | Proposed |
| [0020](0020-trusted-migration-predecessors-preserve-resource-limits.md) | Trusted migration predecessors preserve exact resource limits | Proposed |
| [0021](0021-scoped-profile-publication-and-original-intent-recovery.md) | Scoped profile publication and original-intent recovery | Proposed |
| [0022](0022-live-scope-read-consent-authorization.md) | Live authorization of scope-level personal reads | Proposed |
| [0023](0023-direct-owner-personal-consent-listing.md) | Bounded direct-owner personal consent listing | Proposed |
| [0024](0024-authorization-freshness-is-observation-not-authority.md) | Authorization freshness is observation, not authority | Proposed |
| [0027](0027-scoped-contextual-batches-and-positive-resource-candidates.md) | Scoped contextual batches and positive Resource candidates | Proposed |
| [0028](0028-versioned-api-token-verifiers.md) | Versioned API token verifiers | Accepted |
| [0029](0029-step-up-authentication-evidence-and-max-age.md) | Step-up authentication evidence and `max_age` decisions | Proposed |
| [0030](0030-owner-consent-view-and-exact-group-membership.md) | Owner consent view and exact Group membership reads | Proposed |
| [0031](0031-tenant-isolated-group-administration.md) | Tenant-isolated Group administration | Proposed |
| [0032](0032-tenant-login-policy-local-password-and-im-providers.md) | Tenant login policy, local password authentication, native enterprise IM providers, and self scoped-role projection | Proposed |
| [0033](0033-neutral-iam-boundary-and-preset-retirement.md) | Neutral IAM boundary, dead-island retirement, and preset deprecation | Proposed |
