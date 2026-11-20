//! Policy-administration wire contracts.
//!
//! These are the request/response shapes the standalone daemon serves under
//! `/v1/admin/*`, the console <-> remote-daemon management seam a remote control
//! plane administers the authorization model through (organizations, groups,
//! roles, grants, and memberships). Like the rest of this crate they are data
//! only: the policy-administration logic lives in `awaken-iam-server`'s Policy
//! Administration Point, which maps these onto the `awaken-iam-core` aggregates.
//!
//! Ids that live in `awaken-iam-core` (group, role) are carried as plain strings
//! here so the contract stays free of any dependency on the core crate, matching
//! the convention the snapshot contracts already use (a grant's `role_id` /
//! `group_id`). Grant issue and membership reuse the snapshot grant/role-binding
//! shapes ([`GrantSnapshot`](crate::GrantSnapshot) and
//! [`RoleBindingSnapshot`](crate::RoleBindingSnapshot)) rather than duplicating
//! them.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::{AccountId, OrgId, PrincipalRef, ScopeRef, Timestamp};

/// Stable identity of one user-visible node in an organization's directory.
///
/// A node is placement metadata only. Product business identity and IAM scope
/// identity never derive from this value, so moving a node cannot rewrite a
/// product aggregate or silently change authorization.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DirectoryNodeId(pub String);

/// Open, canonical identity of a product that publishes Directory placements.
///
/// This is deliberately not an enum: adding a product must not require an IAM
/// release. Lowercase canonical syntax prevents visually equivalent products
/// from creating different persistence identities.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ProductId(String);

impl ProductId {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidProductId> {
        let value = value.into();
        let mut bytes = value.bytes();
        let valid = (1..=64).contains(&value.len())
            && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
            && bytes.all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'_' | b'.')
            });
        if !valid {
            return Err(InvalidProductId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The one product-action namespace rule, shared by resource-model
    /// admission and authenticated product decision transports.
    /// Dotted actions and product-owned profile actions share one concrete suffix rule.
    pub fn owns_action(&self, action: &str) -> bool {
        let Some(product_suffix) = action.strip_prefix(self.as_str()) else {
            return false;
        };
        let local_action = match product_suffix.split_once("::") {
            Some((namespace_suffix, local_action)) => {
                let owned_namespace =
                    namespace_suffix.is_empty() || namespace_suffix.starts_with('.');
                let valid_namespace = namespace_suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
                (owned_namespace && valid_namespace).then_some(local_action)
            }
            None => product_suffix.strip_prefix('.'),
        };
        local_action.is_some_and(|suffix| {
            !suffix.is_empty()
                && !suffix.contains(['*', ':'])
                && !suffix.chars().any(char::is_whitespace)
        })
    }
}

impl<'de> Deserialize<'de> for ProductId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ProductId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Product identifiers must already be in canonical lowercase form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidProductId;

impl fmt::Display for InvalidProductId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "product id must be 1-64 lowercase ASCII letters, digits, '.', '_' or '-', starting with a letter",
        )
    }
}

impl std::error::Error for InvalidProductId {}

/// Stable, product-qualified identity of a product-owned space.
///
/// `space_id` is opaque to IAM and remains stable when its directory node moves
/// or is renamed. Its persistence identity is completed by the owning `OrgId`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProductSpaceRef {
    pub product_id: ProductId,
    pub space_id: String,
}

/// Public projection of one arbitrary-depth directory node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryNodeView {
    pub id: DirectoryNodeId,
    /// Immutable security, billing, and data-partition root.
    pub org_id: OrgId,
    /// Direct parent inside the same organization; `None` denotes a root node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<DirectoryNodeId>,
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub archived: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Placement of a stable product space in the user-visible directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductSpacePlacement {
    pub product_space: ProductSpaceRef,
    /// Immutable tenant partition of the product space and target node.
    pub org_id: OrgId,
    pub node_id: DirectoryNodeId,
    /// Product-owned availability, independent from the user-managed node's
    /// archived presentation state.
    #[serde(default)]
    pub status: ProductSpacePlacementStatus,
}

/// Product-owned lifecycle of one stable Directory placement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductSpacePlacementStatus {
    #[default]
    Active,
    Retired,
}

/// Create one user-managed folder in an organization's Directory.
///
/// Product-owned spaces use [`EnsureProductSpacePlacement`] instead. Keeping
/// those commands separate leaves IAM as the only authority that derives a
/// product node id, canonical slug, timestamps, active state, and audit data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateDirectoryNode {
    pub org_id: OrgId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<DirectoryNodeId>,
    pub name: String,
    pub preferred_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Idempotently place one product-owned space in the user-visible Directory.
///
/// The optional parent is another stable product-space identity rather than a
/// Directory node id. This preserves the product relationship without giving
/// a product authority over IAM-generated node identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsureProductSpacePlacement {
    pub product_space: ProductSpaceRef,
    pub org_id: OrgId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_product_space: Option<ProductSpaceRef>,
    pub name: String,
    pub preferred_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Retire one product-owned space without deleting or moving its Directory
/// node. Exact retries are successful no-ops and later ensure reactivates the
/// same placement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetireProductSpacePlacement {
    pub product_space: ProductSpaceRef,
    pub org_id: OrgId,
}

/// Move one directory node without changing product-space or authorization ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveDirectoryNode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<DirectoryNodeId>,
}

/// Replace user-visible metadata without changing placement or product identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateDirectoryNode {
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Query the direct children of one directory parent in an organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryChildrenQuery {
    pub org_id: OrgId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<DirectoryNodeId>,
}

/// Read the current revision of one organization Directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRevisionQuery {
    pub org_id: OrgId,
}

/// Org-scoped Directory read projection fenced in the same storage read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryChildrenView {
    pub org_id: OrgId,
    pub revision: u64,
    pub nodes: Vec<DirectoryNodeView>,
}

/// Resolve one product-space placement inside its immutable organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductSpacePlacementQuery {
    pub org_id: OrgId,
    pub product_space: ProductSpaceRef,
}

/// Directory mutation acknowledgement, fenced independently from IAM policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryMutationAck {
    pub revision: u64,
}

/// Result of creating one user-managed Directory folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryNodeMutationResult {
    pub revision: u64,
    pub node: DirectoryNodeView,
}

/// Result of the canonical product-space placement command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductSpacePlacementResult {
    pub revision: u64,
    pub node: DirectoryNodeView,
    pub placement: ProductSpacePlacement,
    /// `true` only when this command created the node and placement. Exact
    /// retries return the existing user-managed presentation unchanged.
    pub created: bool,
}

/// Result of an idempotent product-space lifecycle transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductSpaceLifecycleResult {
    pub revision: u64,
    pub node: DirectoryNodeView,
    pub placement: ProductSpacePlacement,
    /// Whether this invocation changed placement or node lifecycle state.
    pub changed: bool,
}

/// Stable identifier of an organization invitation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InvitationId(pub String);

/// Authoritative invitation lifecycle. Delivery is deliberately not a state:
/// mail can be retried while the invitation remains pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatus {
    Pending,
    Accepted,
    Revoked,
    Expired,
}

/// One role IAM will materialize when an invitation is accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationBinding {
    pub role_id: String,
    pub scope: ScopeRef,
}

/// Public projection of IAM's invitation aggregate. The token hash is never
/// exposed; a clear token appears only in create/resend responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationView {
    pub id: InvitationId,
    pub org_id: OrgId,
    pub email: String,
    pub bindings: Vec<InvitationBinding>,
    pub invited_by: PrincipalRef,
    pub status: InvitationStatus,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_by_account_id: Option<AccountId>,
}

/// Idempotent invitation creation command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateInvitation {
    pub idempotency_key: String,
    pub org_id: OrgId,
    pub email: String,
    pub bindings: Vec<InvitationBinding>,
    pub invited_by: PrincipalRef,
    pub expires_at: Timestamp,
}

/// Invitation plus the one-time token a delivery adapter must send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedInvitation {
    pub invitation: InvitationView,
    pub token: String,
    pub version: u64,
}

/// Organization-scoped invitation list query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationQuery {
    pub org_id: OrgId,
}

/// Rotate a pending invitation token and set its new expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResendInvitation {
    pub expires_at: Timestamp,
}

/// Authenticated acceptance command from a trusted relying party. The party
/// must obtain `verified_email` from IAM's signed-token UserInfo endpoint; it
/// must never accept a caller-entered email as this assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptInvitation {
    pub account_id: AccountId,
    pub verified_email: String,
    pub token: String,
}

/// Successful acceptance response and the PDP visibility fence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedInvitation {
    pub invitation: InvitationView,
    pub version: u64,
}

/// Internal PAP query for one principal's live role bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipQuery {
    pub principal: PrincipalRef,
}

/// Internal PAP query for exact role bindings at one scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeMembershipQuery {
    pub scope: ScopeRef,
}

/// Read optional human labels for Account principals bound at one exact Org.
/// No caller-supplied account selector or identity claim is accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationMemberLabelsQuery {
    pub org_id: OrgId,
}

/// Presentation only: neither a membership receipt nor permission evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationMemberLabel {
    pub account_id: AccountId,
    pub display_name: Option<String>,
}

/// Atomically replace one caller-owned family of exact-scope role bindings.
///
/// `managed_role_ids` declares the finite role family the caller is authorized
/// to manage. IAM removes only matching roles for `principal` at the exact
/// `scope`, then materializes `replacement_role_ids` in the same repository
/// transaction. Replacement roles must be a subset of the managed family.
/// Unrelated roles and bindings at parent, child, or sibling scopes are never
/// touched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaceScopedMemberships {
    pub principal: PrincipalRef,
    pub scope: ScopeRef,
    pub managed_role_ids: Vec<String>,
    #[serde(default)]
    pub replacement_role_ids: Vec<String>,
}

/// Wire shape of an organization administered through `/v1/admin/orgs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgView {
    /// Stable organization id, also usable as an org scope anchor.
    pub id: OrgId,
    /// Optional human-readable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The single owner principal.
    pub owner: PrincipalRef,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last metadata update timestamp.
    pub updated_at: Timestamp,
}

/// Atomically creates an organization and binds its owner to an existing role.
///
/// Trusted control planes use this command instead of a create-then-grant
/// sequence, which could expose a tenant without an administrator or advance
/// only one half after a retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionOrganization {
    pub organization: OrgView,
    pub owner_role_id: String,
}

/// Wire shape of a group administered through `/v1/admin/groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupView {
    /// Stable group id (a core id, carried as a string).
    pub id: String,
    /// Organization the group belongs to.
    pub org: OrgId,
    /// Optional human-readable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Member principals, in stable order.
    #[serde(default)]
    pub members: Vec<PrincipalRef>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last metadata update timestamp.
    pub updated_at: Timestamp,
}

/// A Group as `GET /v1/admin/groups/{id}` returns it (ADR-0031): the Group
/// plus the revision the next conditional update or delete names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    /// The stored Group.
    #[serde(flatten)]
    pub group: GroupView,
    /// Monotonic per-Group revision: 1 at creation, +1 on every roster or
    /// metadata change.
    pub revision: u64,
}

/// Body of `PUT /v1/admin/groups/{id}` (ADR-0031). `group.org` must equal the
/// stored Group's organization; a Group never moves to another organization.
/// With `expected_revision` the update applies only at that revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateGroup {
    /// Replacement display name and members; `id` is taken from the path and
    /// `created_at` is kept from the stored Group.
    #[serde(flatten)]
    pub group: GroupView,
    /// Revision last read through `GET /v1/admin/groups/{id}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Query of `DELETE /v1/admin/groups/{id}` (ADR-0031). Each present field
/// conditions the delete.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDeleteCondition {
    /// The organization the caller believes owns the Group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<OrgId>,
    /// Revision last read through `GET /v1/admin/groups/{id}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Acknowledgement of a Group create or update (ADR-0031): the policy
/// `version` as in [`AdminMutationAck`], plus the Group's new revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMutationAck {
    /// Monotonic snapshot version after the mutation was applied.
    pub version: u64,
    /// The Group's revision after the write.
    pub revision: u64,
}

/// Wire shape of a role definition administered through `/v1/admin/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleView {
    /// Stable role id (a core id, carried as a string).
    pub id: String,
    /// Optional human-readable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Action patterns the role carries.
    #[serde(default)]
    pub action_patterns: Vec<String>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last metadata update timestamp.
    pub updated_at: Timestamp,
}

/// Exact erasure receipt format; independent of the global policy counter.
pub const ORG_PRIVACY_RECEIPT_VERSION: u32 = 1;

/// Result of the one atomic organization privacy commit. Stored erasure
/// identity and CURRENT observed global policy coordinate are distinct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgPrivacyCommitReceipt {
    pub receipt_version: u32,
    pub org_id: OrgId,
    /// Legacy payload-effect result; false does not imply no new terminal fact.
    pub changed: bool,
    pub admission_changed: bool,
    pub confirmed_organization: bool,
    pub erasure_version: u64,
    pub observed_policy_version: u64,
}

impl OrgPrivacyCommitReceipt {
    /// Shape/provenance coordinate validation only, never a storage guarantee.
    pub fn validate(&self) -> Result<(), InvalidOrgPrivacyReceipt> {
        if self.receipt_version != ORG_PRIVACY_RECEIPT_VERSION
            || self.org_id.0.trim().is_empty()
            || self.erasure_version == 0
            || self.observed_policy_version < self.erasure_version
            || (self.changed && !self.admission_changed)
            || (self.confirmed_organization && self.admission_changed && !self.changed)
        {
            return Err(InvalidOrgPrivacyReceipt);
        }
        Ok(())
    }

    pub fn validate_for(&self, org: &OrgId) -> Result<(), InvalidOrgPrivacyReceipt> {
        self.validate()?;
        if &self.org_id != org {
            return Err(InvalidOrgPrivacyReceipt);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidOrgPrivacyReceipt;
impl fmt::Display for InvalidOrgPrivacyReceipt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid organization privacy receipt")
    }
}
impl std::error::Error for InvalidOrgPrivacyReceipt {}

/// Acknowledgement returned by every `/v1/admin/*` mutation.
///
/// Carries the authorization snapshot `version` the mutation advanced to, so the
/// administering caller (and any synced consumer polling
/// `GET /v1/authz/snapshot`) knows the fence the change is visible behind. It
/// mirrors [`ResourceModelRegistered`](crate::ResourceModelRegistered): an
/// additive field rather than a bespoke envelope per route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminMutationAck {
    /// Monotonic snapshot version after the mutation was applied.
    pub version: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: &str) -> PrincipalRef {
        PrincipalRef::Account {
            account_id: crate::AccountId(id.into()),
        }
    }

    #[test]
    fn privacy_receipt_is_versioned_data_distinct_from_legacy_policy_ack() {
        // CF2 wire decision table: V1 exact original Org + stored erasure<=
        // current policy -> accepted; missing/unknown format, empty identity or
        // reversed coordinates -> refuse. Never/unknown confirmation remains
        // explicit false, not reinterpreted by an HTTP success/old policy ack.
        let receipt = OrgPrivacyCommitReceipt {
            receipt_version: ORG_PRIVACY_RECEIPT_VERSION,
            org_id: OrgId("org".into()),
            changed: false,
            admission_changed: false,
            confirmed_organization: true,
            erasure_version: 2,
            observed_policy_version: 7,
        };
        receipt.validate().unwrap();
        assert!(receipt.validate_for(&OrgId("foreign".into())).is_err());
        let value = serde_json::to_value(&receipt).unwrap();
        assert_eq!(
            serde_json::from_value::<OrgPrivacyCommitReceipt>(value.clone()).unwrap(),
            receipt
        );
        let mut missing = value;
        missing.as_object_mut().unwrap().remove("receipt_version");
        assert!(serde_json::from_value::<OrgPrivacyCommitReceipt>(missing).is_err());
        for invalid in [
            OrgPrivacyCommitReceipt {
                receipt_version: 2,
                ..receipt.clone()
            },
            OrgPrivacyCommitReceipt {
                org_id: OrgId(" ".into()),
                ..receipt.clone()
            },
            OrgPrivacyCommitReceipt {
                erasure_version: 0,
                ..receipt.clone()
            },
            OrgPrivacyCommitReceipt {
                observed_policy_version: 1,
                ..receipt.clone()
            },
            OrgPrivacyCommitReceipt {
                changed: true,
                admission_changed: false,
                ..receipt.clone()
            },
            OrgPrivacyCommitReceipt {
                admission_changed: true,
                changed: false,
                confirmed_organization: true,
                ..receipt.clone()
            },
        ] {
            assert!(invalid.validate().is_err());
        }
        assert_eq!(
            serde_json::to_string(&AdminMutationAck { version: 7 }).unwrap(),
            r#"{"version":7}"#,
            "old JSON unchanged"
        );
    }

    #[test]
    fn org_view_round_trips_and_omits_absent_name() {
        let view = OrgView {
            id: OrgId("acme".into()),
            display_name: None,
            owner: account("ada"),
            created_at: Timestamp("2026-06-21T00:00:00Z".into()),
            updated_at: Timestamp("2026-06-21T00:00:00Z".into()),
        };
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("display_name"));
        assert_eq!(serde_json::from_str::<OrgView>(&json).unwrap(), view);
    }

    #[test]
    fn group_and_role_views_round_trip() {
        let group = GroupView {
            id: "eng".into(),
            org: OrgId("acme".into()),
            display_name: Some("Engineering".into()),
            members: vec![account("ada")],
            created_at: Timestamp("2026-06-21T00:00:00Z".into()),
            updated_at: Timestamp("2026-06-21T00:00:00Z".into()),
        };
        let json = serde_json::to_string(&group).unwrap();
        assert_eq!(serde_json::from_str::<GroupView>(&json).unwrap(), group);

        let record = GroupRecord {
            group: group.clone(),
            revision: 3,
        };
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["org"], "acme");
        assert_eq!(value["revision"], 3);
        assert_eq!(
            serde_json::from_value::<GroupRecord>(value).unwrap(),
            record
        );
        let update: UpdateGroup = serde_json::from_value(serde_json::json!({
            "id": "eng", "org": "acme", "members": [],
            "created_at": "2026-06-21T00:00:00Z", "updated_at": "2026-06-21T00:00:00Z",
            "expected_revision": 3
        }))
        .unwrap();
        assert_eq!(update.expected_revision, Some(3));
        let legacy: UpdateGroup = serde_json::from_str(&json).unwrap();
        assert_eq!(
            (legacy.group, legacy.expected_revision),
            (group.clone(), None)
        );
        assert!(
            serde_json::from_value::<GroupDeleteCondition>(serde_json::json!({"org": "acme"}))
                .is_err()
        );

        let role = RoleView {
            id: "publisher".into(),
            display_name: None,
            action_patterns: vec!["pack.*".into()],
            created_at: Timestamp("2026-06-21T00:00:00Z".into()),
            updated_at: Timestamp("2026-06-21T00:00:00Z".into()),
        };
        let json = serde_json::to_string(&role).unwrap();
        assert_eq!(serde_json::from_str::<RoleView>(&json).unwrap(), role);
    }

    #[test]
    fn group_view_defaults_empty_members() {
        let parsed: GroupView =
            serde_json::from_str(r#"{"id":"eng","org":"acme","created_at":"t","updated_at":"t"}"#)
                .unwrap();
        assert!(parsed.members.is_empty());
    }

    #[test]
    fn mutation_ack_round_trips() {
        let ack = AdminMutationAck { version: 7 };
        let json = serde_json::to_string(&ack).unwrap();
        assert_eq!(
            serde_json::from_str::<AdminMutationAck>(&json).unwrap(),
            ack
        );
    }

    #[test]
    fn directory_wire_shape_keeps_placement_separate_from_product_identity() {
        // Cause/effect decision table: C1 optional parent/description omitted
        // -> E1 root placement with no description; C2 open canonical product id
        // -> E2 lossless round-trip without an enum; C3 move omits parent -> E3
        // move to root. W1-W3 pin the shared embedded/HTTP published language.
        let json = r#"{
          "product_space":{"product_id":"future-product","space_id":"space-a"},
          "org_id":"acme", "name":"Team", "preferred_slug":"Team"
        }"#;
        let command: EnsureProductSpacePlacement = serde_json::from_str(json).unwrap();
        assert!(command.parent_product_space.is_none());
        assert!(command.description.is_none());
        assert_eq!(command.product_space.product_id.as_str(), "future-product");
        assert_eq!(
            serde_json::from_str::<EnsureProductSpacePlacement>(
                &serde_json::to_string(&command).unwrap()
            )
            .unwrap(),
            command
        );
        let move_to_root: MoveDirectoryNode = serde_json::from_str("{}").unwrap();
        assert!(move_to_root.parent_id.is_none());

        // W4 an older placement without lifecycle state remains wire-compatible
        // and means active; W5 an explicit retired state round-trips exactly.
        let legacy: ProductSpacePlacement = serde_json::from_str(
            r#"{"product_space":{"product_id":"agents","space_id":"workspace/a"},"org_id":"acme","node_id":"node-a"}"#,
        )
        .unwrap();
        assert_eq!(legacy.status, ProductSpacePlacementStatus::Active, "W4");
        let retired = ProductSpacePlacement {
            status: ProductSpacePlacementStatus::Retired,
            ..legacy
        };
        assert_eq!(
            serde_json::from_str::<ProductSpacePlacement>(
                &serde_json::to_string(&retired).unwrap()
            )
            .unwrap(),
            retired,
            "W5"
        );
    }

    #[test]
    fn product_id_rejects_noncanonical_or_ambiguous_identity() {
        // Cause/effect decision table: R1 lowercase canonical id -> construct and
        // deserialize; R2 uppercase, surrounding whitespace, leading digit or
        // unsupported separator -> reject before hashing or persistence. These
        // rules prevent two spellings from becoming parallel product identities.
        assert_eq!(ProductId::new("agents").unwrap().as_str(), "agents");
        for invalid in ["Agents", " agents", "agents ", "1agents", "agents/team"] {
            assert!(ProductId::new(invalid).is_err(), "{invalid}");
            assert!(serde_json::from_str::<ProductId>(&format!("\"{invalid}\"")).is_err());
        }
    }
}
