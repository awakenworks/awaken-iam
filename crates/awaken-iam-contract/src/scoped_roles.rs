//! Self-service scoped-role observation wire contracts (ADR-0032).
//!
//! These types carry a read-only presentation projection of the caller's live
//! role bindings (direct `RoleBinding` plus inherited `GroupRoleBinding`).
//! Like every observation surface in IAM, this view is for UI display only and
//! never replaces live `/v1/authorize` or `/v1/authorize/batch` enforcement.

use serde::{Deserialize, Serialize};

use crate::{OrgId, PrincipalRef, ScopeRef, WorkspaceId};

/// Structural scope kind filter accepted by `GET /v1/me/scoped-roles`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKindFilter {
    Global,
    Org,
    Namespace,
    Workspace,
    Project,
    Resource,
}

/// Optional query selectors for `GET /v1/me/scoped-roles`.
///
/// Unknown selectors are refused (`deny_unknown_fields`). `resource_type` is
/// valid only when `scope_kind` is `None` or `Some(ScopeKindFilter::Resource)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedRolesQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_kind: Option<ScopeKindFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<OrgId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
}

impl ScopedRolesQuery {
    /// Validate selector combinations before querying.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(resource_type) = self.resource_type.as_deref() {
            if resource_type.trim().is_empty() || resource_type.trim() != resource_type {
                return Err("resource_type must be non-empty without surrounding whitespace");
            }
            if let Some(kind) = self.scope_kind
                && kind != ScopeKindFilter::Resource
            {
                return Err("resource_type requires scope_kind=resource");
            }
        }
        if let Some(org_id) = &self.org_id
            && (org_id.0.trim().is_empty() || org_id.0.trim() != org_id.0)
        {
            return Err("org_id must be non-empty without surrounding whitespace");
        }
        if let Some(workspace_id) = &self.workspace_id
            && (workspace_id.0.trim().is_empty() || workspace_id.0.trim() != workspace_id.0)
        {
            return Err("workspace_id must be non-empty without surrounding whitespace");
        }
        Ok(())
    }
}

/// Effective roles bound at one exact canonical [`ScopeRef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRoleEntry {
    pub scope: ScopeRef,
    /// Deduplicated, lexicographically sorted role identifiers.
    pub roles: Vec<String>,
}

/// Observation of the authenticated account's effective roles across scopes.
///
/// Presentation only — never an authorization receipt or enforcement token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeScopedRolesView {
    pub principal: PrincipalRef,
    /// Authoritative policy snapshot version at observation time.
    #[serde(default)]
    pub policy_version: u64,
    /// Sorted, deduplicated IAM group identifiers the caller belongs to.
    #[serde(default)]
    pub group_ids: Vec<String>,
    pub bindings: Vec<ScopedRoleEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccountId, ProjectId};

    #[test]
    fn query_rejects_mismatched_resource_type_and_unknown_fields() {
        let valid = ScopedRolesQuery {
            scope_kind: Some(ScopeKindFilter::Project),
            workspace_id: Some(WorkspaceId("ws_1".into())),
            ..Default::default()
        };
        assert!(valid.validate().is_ok());

        let invalid_combo = ScopedRolesQuery {
            scope_kind: Some(ScopeKindFilter::Project),
            resource_type: Some("issue".into()),
            ..Default::default()
        };
        assert!(invalid_combo.validate().is_err());

        let unknown: Result<ScopedRolesQuery, _> =
            serde_json::from_str(r#"{"scope_prefix":"project:"}"#);
        assert!(unknown.is_err());
    }

    #[test]
    fn view_round_trips_with_canonical_scope_ref() {
        let view = MeScopedRolesView {
            principal: PrincipalRef::Account {
                account_id: AccountId("zhangwei".into()),
            },
            policy_version: 42,
            group_ids: vec!["alpha_team".into(), "arch_team".into()],
            bindings: vec![ScopedRoleEntry {
                scope: ScopeRef::Project {
                    workspace_id: WorkspaceId("ws_rd".into()),
                    project_id: ProjectId("proj_1".into()),
                },
                roles: vec!["arch".into(), "dev".into()],
            }],
        };
        let encoded = serde_json::to_string(&view).unwrap();
        let decoded: MeScopedRolesView = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, view);
    }

    #[test]
    fn view_deserializes_backwards_compatibly_without_group_ids_or_policy_version() {
        let legacy = r#"{"principal":{"kind":"account","account_id":"zhangwei"},"bindings":[]}"#;
        let decoded: MeScopedRolesView = serde_json::from_str(legacy).unwrap();
        assert_eq!(
            decoded,
            MeScopedRolesView {
                principal: PrincipalRef::Account {
                    account_id: AccountId("zhangwei".into()),
                },
                policy_version: 0,
                group_ids: Vec::new(),
                bindings: Vec::new(),
            }
        );

        let with_version_only = r#"{"principal":{"kind":"account","account_id":"zhangwei"},"policy_version":7,"bindings":[]}"#;
        let decoded_v: MeScopedRolesView = serde_json::from_str(with_version_only).unwrap();
        assert_eq!(decoded_v.policy_version, 7);
        assert!(decoded_v.group_ids.is_empty());
    }
}
