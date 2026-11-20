//! Tenant-isolated Group administration (ADR-0031).
//!
//! | rule | stored Group              | command                                | outcome |
//! |------|---------------------------|----------------------------------------|---------|
//! | G1   | absent                    | create                                 | insert at revision 1 |
//! | G2   | present                   | create                                 | `Conflict`, nothing changes |
//! | G3   | absent                    | update / delete                        | `NotFound`, nothing changes |
//! | G4   | `(org, r)`                | update / delete naming another org     | `Conflict` `org_mismatch`, nothing changes |
//! | G5   | `(org, r)`                | expected revision `!= r`               | `Conflict` `stale_group_revision`, nothing changes |
//! | G6   | `(org, r)`                | same org, no or matching revision      | write, revision `r + 1` (delete removes the row) |
//!
//! A Group's organization is fixed when it is created. Stores apply G3-G6 with
//! one conditional statement keyed by id, organization and (when named)
//! revision inside the shared policy transaction, and write the audit event
//! and the policy version in that same transaction.

use awaken_iam_contract::{OrgId, PrincipalRef, Timestamp};
use awaken_iam_core::{AuditEvent, Group, GroupId, RepositoryError, RepositoryResult};

use super::{AdminResult, DomainEvent, PolicyAdminApi, PolicyStore};

/// Error-code prefix of a write that names a different organization than the
/// stored Group's.
pub const GROUP_ORG_MISMATCH: &str = "org_mismatch";
/// Error-code prefix of a write whose expected revision is not the stored one.
pub const STALE_GROUP_REVISION: &str = "stale_group_revision";

/// A Group with the revision its next conditional write names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredGroup {
    /// The stored Group.
    pub group: Group,
    /// Monotonic per-Group revision; 1 at creation, +1 on every roster or
    /// metadata change.
    pub revision: u64,
}

/// Conditions a Group update or delete is applied under. `None` leaves that
/// part unconditioned; an update is always conditioned on its own organization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupCondition {
    /// The organization the caller believes owns the Group.
    pub org: Option<OrgId>,
    /// The revision the caller last read.
    pub revision: Option<u64>,
}

/// What one committed Group write left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupCommit {
    /// Policy snapshot version the write advanced to.
    pub version: u64,
    /// The Group's organization (unchanged by every write).
    pub org: OrgId,
    /// Revision after the write; for a delete, the revision that was removed.
    pub revision: u64,
}

/// Who and when, recorded on the audit event the store writes with the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAudit {
    /// Application time of the command.
    pub at: Timestamp,
    /// Accountable caller, when known (the administrator credential's
    /// fingerprint over HTTP).
    pub actor: Option<PrincipalRef>,
}

impl GroupAudit {
    /// The audit row for `event`, written in the same transaction as the change.
    pub(crate) fn event(&self, event: &DomainEvent) -> AuditEvent {
        AuditEvent {
            at: self.at.clone(),
            actor: self.actor.clone(),
            action: event.action().to_owned(),
            detail: event.detail(),
        }
    }
}

/// Atomic persistence boundary for conditional Group writes.
pub trait GroupAdministrationStore: Send + Sync {
    /// Read one Group with its revision.
    fn group_record(&self, id: &GroupId) -> RepositoryResult<Option<StoredGroup>>;
    /// G1/G2: insert a new Group at revision 1, with its audit event and
    /// policy version.
    fn create_group_record(
        &self,
        group: Group,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit>;
    /// G3-G6 for an update: replace display name, members and `updated_at`
    /// of the Group whose id and organization match `group`.
    fn update_group_record(
        &self,
        group: Group,
        expected_revision: Option<u64>,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit>;
    /// G3-G6 for a delete.
    fn delete_group_record(
        &self,
        id: &GroupId,
        condition: &GroupCondition,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit>;
}

/// Classify a conditional write that matched no row, from the row the same
/// transaction reads afterwards. `Ok` means the condition holds for the stored
/// row, which a store treats as a lost write.
pub(crate) fn refuse_group_write(
    id: &GroupId,
    stored: Option<(&OrgId, u64)>,
    condition: &GroupCondition,
) -> RepositoryResult<(OrgId, u64)> {
    let Some((org, revision)) = stored else {
        return Err(RepositoryError::NotFound(format!("group {}", id.0)));
    };
    if condition
        .org
        .as_ref()
        .is_some_and(|expected| expected != org)
    {
        return Err(RepositoryError::Conflict(format!(
            "{GROUP_ORG_MISMATCH}: group {} belongs to a different organization",
            id.0
        )));
    }
    if condition
        .revision
        .is_some_and(|expected| expected != revision)
    {
        return Err(RepositoryError::Conflict(format!(
            "{STALE_GROUP_REVISION}: group {} is at revision {revision}",
            id.0
        )));
    }
    Ok((org.clone(), revision))
}

/// The refusal for a raw replace that would move a Group to another org.
pub(crate) fn org_change_refused(id: &GroupId) -> RepositoryError {
    RepositoryError::Conflict(format!(
        "{GROUP_ORG_MISMATCH}: group {} belongs to a different organization",
        id.0
    ))
}

impl<S: PolicyStore> PolicyAdminApi<S> {
    /// Create a group, failing closed when its id already exists.
    pub fn create_group(&mut self, group: Group, at: Timestamp) -> AdminResult<u64> {
        self.create_group_as(group, None, at)
            .map(|commit| commit.version)
    }

    /// [`create_group`](Self::create_group) recording `actor` on the audit event
    /// and returning the new revision.
    pub fn create_group_as(
        &mut self,
        group: Group,
        actor: Option<PrincipalRef>,
        at: Timestamp,
    ) -> AdminResult<GroupCommit> {
        let id = group.id.clone();
        let commit = self
            .store
            .create_group_record(group, &GroupAudit { at, actor })?;
        Ok(self.observe_group(
            DomainEvent::GroupCreated {
                id,
                org: commit.org.clone(),
                revision: commit.revision,
            },
            commit,
        ))
    }

    /// Replace an existing group's members and metadata, failing closed when it
    /// is absent or belongs to an organization other than `group.org`.
    pub fn update_group(&mut self, group: Group, at: Timestamp) -> AdminResult<u64> {
        self.update_group_as(group, None, None, at)
            .map(|commit| commit.version)
    }

    /// [`update_group`](Self::update_group) that also refuses a stored revision
    /// other than `expected_revision`, and records `actor`.
    pub fn update_group_as(
        &mut self,
        group: Group,
        expected_revision: Option<u64>,
        actor: Option<PrincipalRef>,
        at: Timestamp,
    ) -> AdminResult<GroupCommit> {
        let id = group.id.clone();
        let commit =
            self.store
                .update_group_record(group, expected_revision, &GroupAudit { at, actor })?;
        Ok(self.observe_group(
            DomainEvent::GroupUpdated {
                id,
                org: commit.org.clone(),
                revision: commit.revision,
            },
            commit,
        ))
    }

    /// Delete a group, failing closed when it is absent.
    pub fn delete_group(&mut self, id: &GroupId, at: Timestamp) -> AdminResult<u64> {
        self.delete_group_as(id, &GroupCondition::default(), None, at)
            .map(|commit| commit.version)
    }

    /// [`delete_group`](Self::delete_group) under `condition`, recording `actor`.
    pub fn delete_group_as(
        &mut self,
        id: &GroupId,
        condition: &GroupCondition,
        actor: Option<PrincipalRef>,
        at: Timestamp,
    ) -> AdminResult<GroupCommit> {
        let commit = self
            .store
            .delete_group_record(id, condition, &GroupAudit { at, actor })?;
        Ok(self.observe_group(
            DomainEvent::GroupDeleted {
                id: id.clone(),
                org: commit.org.clone(),
                revision: commit.revision,
            },
            commit,
        ))
    }

    /// Resolve a group by id.
    pub fn get_group(&self, id: &GroupId) -> AdminResult<Option<Group>> {
        Ok(self.group_record(id)?.map(|stored| stored.group))
    }

    /// Resolve a group by id with its revision.
    pub fn group_record(&self, id: &GroupId) -> AdminResult<Option<StoredGroup>> {
        Ok(self.store.group_record(id)?)
    }

    /// List every group.
    pub fn list_groups(&self) -> AdminResult<Vec<Group>> {
        Ok(awaken_iam_core::GroupRepository::list(&self.store)?)
    }

    fn observe_group(&mut self, event: DomainEvent, commit: GroupCommit) -> GroupCommit {
        self.version = commit.version;
        self.events.push(event);
        commit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdminError, InMemoryStore};
    use awaken_iam_contract::AccountId;
    use awaken_iam_core::{AuditSink, GroupRepository, OrgRepository, Organization};

    fn at() -> Timestamp {
        Timestamp("2026-11-20T00:00:00Z".into())
    }

    fn ada() -> PrincipalRef {
        PrincipalRef::Account {
            account_id: AccountId("ada".into()),
        }
    }

    fn group(id: &str, org: &str) -> Group {
        Group {
            id: GroupId(id.into()),
            org: OrgId(org.into()),
            display_name: None,
            members: Vec::new(),
            created_at: at(),
            updated_at: at(),
        }
    }

    fn pap() -> PolicyAdminApi<InMemoryStore> {
        let store = InMemoryStore::new();
        for org in ["acme", "globex"] {
            OrgRepository::upsert(
                &store,
                Organization {
                    id: OrgId(org.into()),
                    display_name: None,
                    owner: ada(),
                    created_at: at(),
                    updated_at: at(),
                },
            )
            .unwrap();
        }
        PolicyAdminApi::new(store)
    }

    fn conflict(code: &str) -> impl Fn(&AdminError) -> bool + '_ {
        move |error| matches!(error, AdminError::AlreadyExists(message) if message.starts_with(code))
    }

    #[test]
    fn decision_table_g1_to_g6_on_the_in_memory_store() {
        let mut pap = pap();
        let actor = PrincipalRef::Service {
            service_id: "iam-admin:test".into(),
        };
        // G1: create at revision 1, audited with org and actor.
        let created = pap
            .create_group_as(group("eng", "acme"), Some(actor.clone()), at())
            .unwrap();
        assert_eq!((created.org.0.as_str(), created.revision), ("acme", 1));
        // G2: a second create is a conflict and changes nothing.
        assert_eq!(
            pap.create_group(group("eng", "globex"), at()),
            Err(AdminError::AlreadyExists("group eng".into()))
        );
        // G3: update / delete of an absent Group.
        assert!(matches!(
            pap.update_group(group("ghost", "acme"), at()),
            Err(AdminError::NotFound(_))
        ));
        assert!(matches!(
            pap.delete_group(&GroupId("ghost".into()), at()),
            Err(AdminError::NotFound(_))
        ));
        // G4: moving the Group to another org is refused, members untouched.
        let mut moved = group("eng", "globex");
        moved.members.push(ada());
        let refused = pap.update_group_as(moved, Some(1), None, at()).unwrap_err();
        assert!(conflict(GROUP_ORG_MISMATCH)(&refused), "{refused:?}");
        let stored = pap.group_record(&GroupId("eng".into())).unwrap().unwrap();
        assert_eq!((stored.group.org.0.as_str(), stored.revision), ("acme", 1));
        assert!(stored.group.members.is_empty());
        let foreign_delete = GroupCondition {
            org: Some(OrgId("globex".into())),
            revision: None,
        };
        let refused = pap
            .delete_group_as(&GroupId("eng".into()), &foreign_delete, None, at())
            .unwrap_err();
        assert!(conflict(GROUP_ORG_MISMATCH)(&refused), "{refused:?}");
        // G5: stale revision.
        let mut roster = group("eng", "acme");
        roster.members.push(ada());
        let refused = pap
            .update_group_as(roster.clone(), Some(7), None, at())
            .unwrap_err();
        assert!(conflict(STALE_GROUP_REVISION)(&refused), "{refused:?}");
        // G6: matching revision writes and advances it; an unconditioned
        // update still advances it.
        let updated = pap
            .update_group_as(roster.clone(), Some(1), Some(actor.clone()), at())
            .unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(pap.update_group(roster, at()).unwrap(), pap.version());
        assert_eq!(
            pap.group_record(&GroupId("eng".into()))
                .unwrap()
                .unwrap()
                .revision,
            3
        );
        let stale_delete = GroupCondition {
            org: Some(OrgId("acme".into())),
            revision: Some(2),
        };
        let refused = pap
            .delete_group_as(&GroupId("eng".into()), &stale_delete, None, at())
            .unwrap_err();
        assert!(conflict(STALE_GROUP_REVISION)(&refused), "{refused:?}");
        let deleted = pap
            .delete_group_as(
                &GroupId("eng".into()),
                &GroupCondition {
                    org: Some(OrgId("acme".into())),
                    revision: Some(3),
                },
                Some(actor.clone()),
                at(),
            )
            .unwrap();
        assert_eq!(deleted.revision, 3);
        assert!(pap.get_group(&GroupId("eng".into())).unwrap().is_none());
        // Every committed write carries org and revision on its audit row;
        // refusals wrote none.
        let audit = pap.store().events().unwrap();
        let details: Vec<_> = audit
            .iter()
            .map(|event| (event.action.as_str(), event.detail.as_str()))
            .collect();
        assert_eq!(
            details,
            [
                ("group.create", "group eng org acme revision 1"),
                ("group.update", "group eng org acme revision 2"),
                ("group.update", "group eng org acme revision 3"),
                ("group.delete", "group eng org acme revision 3"),
            ]
        );
        assert_eq!(audit[0].actor, Some(actor.clone()));
        assert_eq!(audit[2].actor, None);
        assert_eq!(audit[3].actor, Some(actor));
    }

    #[test]
    fn raw_repository_replace_cannot_move_a_group_and_advances_its_revision() {
        let store = pap().store().clone();
        GroupRepository::upsert(&store, group("eng", "acme")).unwrap();
        let error = GroupRepository::upsert(&store, group("eng", "globex")).unwrap_err();
        assert!(
            matches!(&error, RepositoryError::Conflict(message) if message.starts_with(GROUP_ORG_MISMATCH))
        );
        let mut roster = group("eng", "acme");
        roster.members.push(ada());
        GroupRepository::upsert(&store, roster).unwrap();
        let stored = store.group_record(&GroupId("eng".into())).unwrap().unwrap();
        assert_eq!((stored.group.org.0.as_str(), stored.revision), ("acme", 2));
        assert_eq!(stored.group.members, vec![ada()]);
    }
}
