//! Groups with per-Group revisions and conditional administration (ADR-0031),
//! applied under the same locks as the SQL adapter's policy transaction.
use super::*;
use crate::admin_api::{
    DomainEvent, GroupAdministrationStore, GroupAudit, GroupCommit, GroupCondition, StoredGroup,
    org_change_refused, refuse_group_write,
};

impl Authz {
    fn group_revision(&self, id: &str) -> u64 {
        self.group_revisions.get(id).copied().unwrap_or(1)
    }

    fn stored_group(&self, id: &GroupId) -> Option<StoredGroup> {
        self.groups.get(&id.0).map(|group| StoredGroup {
            group: group.clone(),
            revision: self.group_revision(&id.0),
        })
    }

    /// Insert a new Group at revision 1, or replace a same-org Group's roster
    /// and metadata at the next revision. Returns the new revision.
    pub(super) fn write_group(&mut self, mut group: Group) -> RepositoryResult<u64> {
        let revision = match self.groups.get(&group.id.0) {
            Some(previous) if previous.org != group.org => {
                return Err(org_change_refused(&group.id));
            }
            Some(previous) => {
                group.created_at = previous.created_at.clone();
                self.group_revision(&group.id.0)
                    .checked_add(1)
                    .filter(|revision| *revision <= i64::MAX as u64)
                    .ok_or_else(|| RepositoryError::Backend("group revision exhausted".into()))?
            }
            None => 1,
        };
        self.group_revisions.insert(group.id.0.clone(), revision);
        self.groups.insert(group.id.0.clone(), group);
        Ok(revision)
    }

    fn remove_group(&mut self, id: &GroupId) -> Option<Group> {
        self.group_revisions.remove(&id.0);
        self.groups.remove(&id.0)
    }
}

impl GroupRepository for InMemoryStore {
    fn get(&self, id: &GroupId) -> RepositoryResult<Option<Group>> {
        Ok(self.authz.lock().unwrap().groups.get(&id.0).cloned())
    }

    fn upsert(&self, group: Group) -> RepositoryResult<()> {
        let mut authz = checked_lock(&self.authz, "authz")?;
        let mut scopes = vec![ScopeRef::Org {
            org_id: group.org.clone(),
        }];
        if let Some(previous) = authz.groups.get(&group.id.0) {
            scopes.push(ScopeRef::Org {
                org_id: previous.org.clone(),
            });
        }
        ensure_admitted(&authz, &scopes, &[group.id.0.clone()])?;
        let mut fence = checked_lock(&self.fence, "fence")?;
        let epoch = next_authorization_epoch(*fence)?;
        authz.write_group(group)?;
        fence.epoch = epoch;
        Ok(())
    }

    fn list(&self) -> RepositoryResult<Vec<Group>> {
        Ok(self
            .authz
            .lock()
            .unwrap()
            .groups
            .values()
            .cloned()
            .collect())
    }

    fn remove(&self, id: &GroupId) -> RepositoryResult<()> {
        let mut authz = checked_lock(&self.authz, "authz")?;
        ensure_admitted(&authz, &[], &[id.0.clone()])?;
        let mut fence = checked_lock(&self.fence, "fence")?;
        let epoch = next_authorization_epoch(*fence)?;
        authz
            .remove_group(id)
            .map(|_| ())
            .ok_or_else(|| RepositoryError::NotFound(format!("group {} not found", id.0)))?;
        fence.epoch = epoch;
        Ok(())
    }
}

impl InMemoryStore {
    /// Apply one admitted Group change with its audit event and policy
    /// version under every participant lock.
    fn commit_group(
        &self,
        id: &GroupId,
        scopes: &[ScopeRef],
        audit: &GroupAudit,
        change: impl FnOnce(&mut Authz) -> RepositoryResult<DomainEvent>,
    ) -> RepositoryResult<GroupCommit> {
        let mut authz = checked_lock(&self.authz, "authz")?;
        ensure_admitted(&authz, scopes, &[id.0.clone()])?;
        let mut audits = checked_lock(&self.audit, "audit")?;
        let mut fence = checked_lock(&self.fence, "fence")?;
        let version = fence
            .version
            .checked_add(1)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or_else(|| RepositoryError::Backend("IAM policy version exhausted".into()))?;
        let event = change(&mut authz)?;
        let (org, revision) = match &event {
            DomainEvent::GroupCreated { org, revision, .. }
            | DomainEvent::GroupUpdated { org, revision, .. }
            | DomainEvent::GroupDeleted { org, revision, .. } => (org.clone(), *revision),
            _ => return Err(RepositoryError::Backend("not a group event".into())),
        };
        audits.push(audit.event(&event));
        fence.version = version;
        Ok(GroupCommit {
            version,
            org,
            revision,
        })
    }
}

impl GroupAdministrationStore for InMemoryStore {
    fn group_record(&self, id: &GroupId) -> RepositoryResult<Option<StoredGroup>> {
        Ok(checked_lock(&self.authz, "authz")?.stored_group(id))
    }

    fn create_group_record(
        &self,
        group: Group,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit> {
        let id = group.id.clone();
        let scopes = [ScopeRef::Org {
            org_id: group.org.clone(),
        }];
        self.commit_group(&id, &scopes, audit, |authz| {
            if authz.groups.contains_key(&id.0) {
                return Err(RepositoryError::Conflict(format!("group {}", id.0)));
            }
            let org = group.org.clone();
            let revision = authz.write_group(group)?;
            Ok(DomainEvent::GroupCreated {
                id: id.clone(),
                org,
                revision,
            })
        })
    }

    fn update_group_record(
        &self,
        group: Group,
        expected_revision: Option<u64>,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit> {
        let id = group.id.clone();
        let scopes = [ScopeRef::Org {
            org_id: group.org.clone(),
        }];
        let condition = GroupCondition {
            org: Some(group.org.clone()),
            revision: expected_revision,
        };
        self.commit_group(&id, &scopes, audit, |authz| {
            let stored = authz.stored_group(&id);
            refuse_group_write(
                &id,
                stored
                    .as_ref()
                    .map(|stored| (&stored.group.org, stored.revision)),
                &condition,
            )?;
            let org = group.org.clone();
            let revision = authz.write_group(group)?;
            Ok(DomainEvent::GroupUpdated {
                id: id.clone(),
                org,
                revision,
            })
        })
    }

    fn delete_group_record(
        &self,
        id: &GroupId,
        condition: &GroupCondition,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit> {
        self.commit_group(id, &[], audit, |authz| {
            let stored = authz.stored_group(id);
            let (org, revision) = refuse_group_write(
                id,
                stored
                    .as_ref()
                    .map(|stored| (&stored.group.org, stored.revision)),
                condition,
            )?;
            authz.remove_group(id);
            Ok(DomainEvent::GroupDeleted {
                id: id.clone(),
                org,
                revision,
            })
        })
    }
}
