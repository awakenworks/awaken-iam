//! Effective scoped-role read projection over live `PolicySet` bindings (ADR-0032).

use std::collections::{BTreeMap, BTreeSet};

use awaken_iam_contract::{
    GrantSubjectRef, MeScopedRolesView, PrincipalRef, ScopeKindFilter, ScopeRef, ScopedRoleEntry,
    ScopedRolesQuery,
};

use super::constraints::binding_time_allows;
use super::{PolicySet, RoleId};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ScopeSortKey {
    Global,
    Org(String),
    Namespace(String),
    Workspace(String),
    Project(String, String),
    Resource(String, String),
}

impl ScopeSortKey {
    fn of(scope: &ScopeRef) -> Self {
        match scope {
            ScopeRef::Global => Self::Global,
            ScopeRef::Org { org_id } => Self::Org(org_id.0.clone()),
            ScopeRef::Namespace { namespace_id } => Self::Namespace(namespace_id.0.clone()),
            ScopeRef::Workspace { workspace_id } => Self::Workspace(workspace_id.0.clone()),
            ScopeRef::Project {
                workspace_id,
                project_id,
            } => Self::Project(workspace_id.0.clone(), project_id.0.clone()),
            ScopeRef::Resource {
                resource_type,
                resource_id,
            } => Self::Resource(resource_type.0.clone(), resource_id.0.clone()),
        }
    }
}

fn scope_kind_matches(
    scope: &ScopeRef,
    kind: Option<ScopeKindFilter>,
    resource_type: Option<&str>,
) -> bool {
    let kind_ok = match kind {
        None => true,
        Some(ScopeKindFilter::Global) => matches!(scope, ScopeRef::Global),
        Some(ScopeKindFilter::Org) => matches!(scope, ScopeRef::Org { .. }),
        Some(ScopeKindFilter::Namespace) => matches!(scope, ScopeRef::Namespace { .. }),
        Some(ScopeKindFilter::Workspace) => matches!(scope, ScopeRef::Workspace { .. }),
        Some(ScopeKindFilter::Project) => matches!(scope, ScopeRef::Project { .. }),
        Some(ScopeKindFilter::Resource) => matches!(scope, ScopeRef::Resource { .. }),
    };
    if !kind_ok {
        return false;
    }
    match resource_type {
        None => true,
        Some(expected) => matches!(
            scope,
            ScopeRef::Resource { resource_type, .. } if resource_type.0 == expected
        ),
    }
}

impl PolicySet {
    /// Project `principal`'s effective roles grouped by canonical [`ScopeRef`].
    ///
    /// Merges direct [`RoleBinding`](crate::RoleBinding)s and inherited
    /// [`GroupRoleBinding`](crate::GroupRoleBinding)s for every live group the
    /// principal belongs to. Expired binding limits and retired resources are
    /// excluded so the observation mirrors live PDP state.
    pub fn effective_scoped_roles(
        &self,
        principal: &PrincipalRef,
        query: &ScopedRolesQuery,
        now_unix_secs: i64,
    ) -> Vec<ScopedRoleEntry> {
        let mut grouped: BTreeMap<ScopeSortKey, (ScopeRef, BTreeSet<String>)> = BTreeMap::new();

        let mut record = |subject: GrantSubjectRef, role: &RoleId, scope: &ScopeRef| {
            if !scope_kind_matches(scope, query.scope_kind, query.resource_type.as_deref()) {
                return;
            }
            let Some(ancestors) = self.scope_graph.active_ancestors(scope) else {
                return;
            };
            if let Some(org_id) = &query.org_id
                && !ancestors.contains(&ScopeRef::Org {
                    org_id: org_id.clone(),
                })
            {
                return;
            }
            if let Some(workspace_id) = &query.workspace_id
                && !ancestors.contains(&ScopeRef::Workspace {
                    workspace_id: workspace_id.clone(),
                })
            {
                return;
            }
            if !self.bundle_owner_allows(role, &ancestors) {
                return;
            }
            let time_allowed = self
                .matching_binding_limits(&subject, role, scope)
                .all(|limit| binding_time_allows(limit.expires_at, Some(now_unix_secs)));
            if !time_allowed {
                return;
            }
            let entry = grouped
                .entry(ScopeSortKey::of(scope))
                .or_insert_with(|| (scope.clone(), BTreeSet::new()));
            entry.1.insert(role.0.clone());
        };

        for binding in &self.role_bindings {
            if &binding.principal == principal {
                record(
                    GrantSubjectRef::Principal {
                        principal: principal.clone(),
                    },
                    &binding.role,
                    &binding.scope,
                );
            }
        }
        for binding in &self.group_role_bindings {
            if self.group_contains(&binding.group, principal) {
                record(
                    GrantSubjectRef::Group {
                        group_id: binding.group.0.clone(),
                    },
                    &binding.role,
                    &binding.scope,
                );
            }
        }

        grouped
            .into_values()
            .map(|(scope, roles)| ScopedRoleEntry {
                scope,
                roles: roles.into_iter().collect(),
            })
            .collect()
    }

    /// Sorted, deduplicated opaque IAM group identifiers that currently contain `principal`.
    pub fn effective_group_ids(&self, principal: &PrincipalRef) -> Vec<String> {
        let mut group_ids = BTreeSet::new();
        for (group_id, roster) in &self.group_rosters {
            if roster.contains(principal) {
                group_ids.insert(group_id.0.clone());
            }
        }
        group_ids.into_iter().collect()
    }

    /// Build the full read-only [`MeScopedRolesView`] projection at `policy_version`.
    pub fn me_scoped_roles(
        &self,
        principal: &PrincipalRef,
        query: &ScopedRolesQuery,
        now_unix_secs: i64,
        policy_version: u64,
    ) -> MeScopedRolesView {
        MeScopedRolesView {
            principal: principal.clone(),
            policy_version,
            group_ids: self.effective_group_ids(principal),
            bindings: self.effective_scoped_roles(principal, query, now_unix_secs),
        }
    }
}

#[cfg(test)]
mod tests {
    use awaken_iam_contract::{
        AccountId, OrgId, PrincipalRef, ProjectId, ResourceId, ResourceType, ScopeKindFilter,
        ScopeRef, ScopedRolesQuery, WorkspaceId,
    };

    use crate::{GroupId, GroupRoleBinding, PolicySet, RoleBinding, RoleId};

    fn account(id: &str) -> PrincipalRef {
        PrincipalRef::Account {
            account_id: AccountId(id.into()),
        }
    }

    #[test]
    fn merges_direct_and_group_bindings_and_filters_by_scope_and_ancestry() {
        let mut policy = PolicySet::new();
        policy
            .scope_graph_mut()
            .assign_workspace(WorkspaceId("ws_rd".into()), OrgId("acme".into()));
        policy
            .scope_graph_mut()
            .assign_workspace(WorkspaceId("ws_other".into()), OrgId("other".into()));

        let zhang = account("zhangwei");
        let project_a = ScopeRef::Project {
            workspace_id: WorkspaceId("ws_rd".into()),
            project_id: ProjectId("proj_a".into()),
        };
        let project_other = ScopeRef::Project {
            workspace_id: WorkspaceId("ws_other".into()),
            project_id: ProjectId("proj_x".into()),
        };
        let org_acme = ScopeRef::Org {
            org_id: OrgId("acme".into()),
        };

        policy.bind_role(RoleBinding {
            principal: zhang.clone(),
            role: RoleId("member".into()),
            scope: org_acme.clone(),
        });
        policy.bind_role(RoleBinding {
            principal: zhang.clone(),
            role: RoleId("dev".into()),
            scope: project_a.clone(),
        });
        policy.bind_role(RoleBinding {
            principal: zhang.clone(),
            role: RoleId("qa".into()),
            scope: project_other.clone(),
        });
        policy.set_group_roster(GroupId("arch_team".into()), vec![zhang.clone()]);
        policy.bind_group_role(GroupRoleBinding {
            group: GroupId("arch_team".into()),
            role: RoleId("arch".into()),
            scope: project_a.clone(),
        });
        // Duplicate direct+group role is deduplicated.
        policy.bind_group_role(GroupRoleBinding {
            group: GroupId("arch_team".into()),
            role: RoleId("dev".into()),
            scope: project_a.clone(),
        });

        let all =
            policy.effective_scoped_roles(&zhang, &ScopedRolesQuery::default(), 1_700_000_000);
        assert_eq!(all.len(), 3);

        let acme_projects = policy.effective_scoped_roles(
            &zhang,
            &ScopedRolesQuery {
                scope_kind: Some(ScopeKindFilter::Project),
                org_id: Some(OrgId("acme".into())),
                ..Default::default()
            },
            1_700_000_000,
        );
        assert_eq!(acme_projects.len(), 1);
        assert_eq!(acme_projects[0].scope, project_a);
        assert_eq!(acme_projects[0].roles, vec!["arch", "dev"]);

        // Retired resources are excluded from observation.
        let retired = ScopeRef::Resource {
            resource_type: ResourceType("issue".into()),
            resource_id: ResourceId("42".into()),
        };
        policy.bind_role(RoleBinding {
            principal: zhang.clone(),
            role: RoleId("owner".into()),
            scope: retired.clone(),
        });
        policy
            .scope_graph_mut()
            .retire_resource(ResourceType("issue".into()), ResourceId("42".into()));
        let resources = policy.effective_scoped_roles(
            &zhang,
            &ScopedRolesQuery {
                scope_kind: Some(ScopeKindFilter::Resource),
                ..Default::default()
            },
            1_700_000_000,
        );
        assert!(resources.is_empty());
    }

    #[test]
    fn respects_binding_limit_expiry_boundary_and_resource_type_filter() {
        use awaken_iam_contract::{
            AuthorizationProfile, AuthorizationProfileDocument, GrantSubjectRef, NamespaceId,
            ProfileLifecycle, RoleBindingLimit, RoleBindingSnapshot, Timestamp,
        };

        let zhang = account("zhangwei");
        let doc_scope = ScopeRef::Resource {
            resource_type: ResourceType("doc".into()),
            resource_id: ResourceId("d1".into()),
        };
        let issue_scope = ScopeRef::Resource {
            resource_type: ResourceType("issue".into()),
            resource_id: ResourceId("i1".into()),
        };

        let mut policy = PolicySet::from_profile(&AuthorizationProfile {
            namespace: NamespaceId("desk".into()),
            revision: 1,
            lifecycle: ProfileLifecycle::Active,
            document: AuthorizationProfileDocument {
                role_bindings: vec![
                    RoleBindingSnapshot {
                        principal: zhang.clone(),
                        role_id: "desk:editor".into(),
                        scope: doc_scope.clone(),
                    },
                    RoleBindingSnapshot {
                        principal: zhang.clone(),
                        role_id: "desk:reviewer".into(),
                        scope: issue_scope.clone(),
                    },
                ],
                binding_limits: vec![RoleBindingLimit {
                    subject: GrantSubjectRef::Principal {
                        principal: zhang.clone(),
                    },
                    role_id: "desk:editor".into(),
                    scope: doc_scope.clone(),
                    expires_at: Some(2_000),
                    resource_ids: None,
                }],
                ..Default::default()
            },
            checksum: "chk".into(),
            created_at: Timestamp("2026-12-13T00:00:00Z".into()),
        });
        policy.scope_graph_mut().assign_resource_parent(
            ResourceType("doc".into()),
            ResourceId("d1".into()),
            ScopeRef::Workspace {
                workspace_id: WorkspaceId("ws_rd".into()),
            },
        );

        // Exact expiry boundary: now = expires_at - 1 is included; now = expires_at is excluded.
        let before = policy.effective_scoped_roles(
            &zhang,
            &ScopedRolesQuery {
                scope_kind: Some(ScopeKindFilter::Resource),
                resource_type: Some("doc".into()),
                workspace_id: Some(WorkspaceId("ws_rd".into())),
                ..Default::default()
            },
            1_999,
        );
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].roles, vec!["desk:editor"]);

        let at_expiry = policy.effective_scoped_roles(
            &zhang,
            &ScopedRolesQuery {
                scope_kind: Some(ScopeKindFilter::Resource),
                resource_type: Some("doc".into()),
                workspace_id: Some(WorkspaceId("ws_rd".into())),
                ..Default::default()
            },
            2_000,
        );
        assert!(at_expiry.is_empty());

        // resource_type filter isolates `issue` from `doc`.
        let only_issue = policy.effective_scoped_roles(
            &zhang,
            &ScopedRolesQuery {
                scope_kind: Some(ScopeKindFilter::Resource),
                resource_type: Some("issue".into()),
                ..Default::default()
            },
            1_999,
        );
        assert_eq!(only_issue.len(), 1);
        assert_eq!(only_issue[0].scope, issue_scope);
    }

    #[test]
    fn me_scoped_roles_populates_sorted_deduplicated_group_ids_and_policy_version() {
        let mut policy = PolicySet::new();
        let zhang = account("zhangwei");
        let other = account("lisi");

        policy.set_group_roster(
            GroupId("zeta_team".into()),
            vec![zhang.clone(), zhang.clone(), other.clone()],
        );
        policy.set_group_roster(GroupId("alpha_team".into()), vec![zhang.clone()]);
        policy.set_group_roster(GroupId("other_only".into()), vec![other.clone()]);
        policy.set_group_roster(GroupId("mid_team".into()), vec![zhang.clone()]);

        let view = policy.me_scoped_roles(&zhang, &ScopedRolesQuery::default(), 1_700_000_000, 19);
        assert_eq!(view.principal, zhang);
        assert_eq!(view.policy_version, 19);
        assert_eq!(view.group_ids, vec!["alpha_team", "mid_team", "zeta_team"]);
        assert!(view.bindings.is_empty());

        // Removing a member updates group_ids live.
        assert!(policy.remove_group_member(&GroupId("mid_team".into()), &zhang));
        assert_eq!(
            policy.effective_group_ids(&zhang),
            vec!["alpha_team", "zeta_team"]
        );
        assert_eq!(
            policy.effective_group_ids(&other),
            vec!["other_only", "zeta_team"]
        );
    }
}
