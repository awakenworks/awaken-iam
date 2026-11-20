//! Groups: raw repository and conditional administration (ADR-0031).
//!
//! Every write runs in the shared policy transaction. The administration
//! commands change the row with one statement conditioned on id, organization
//! and (when named) revision; only when it matches nothing is the row read
//! again, in the same transaction, to say why. The audit event and policy
//! version are written in that transaction too.

use awaken_iam_contract::{OrgId, ScopeRef};
use awaken_iam_core::{Group, GroupId, GroupRepository, RepositoryError, RepositoryResult};

use super::{
    SqlConn, SqlParam, SqlRow, SqlStore, SqlTransaction, decode_group, json_encode, p, req,
};
use crate::admin_api::{
    DomainEvent, GroupAdministrationStore, GroupAudit, GroupCommit, GroupCondition, StoredGroup,
    org_change_refused, refuse_group_write,
};

const GROUP_COLUMNS: &str =
    "id,org_id,display_name,CAST(members AS TEXT),created_at,updated_at,CAST(revision AS TEXT)";

fn decode_record(row: &SqlRow) -> RepositoryResult<StoredGroup> {
    Ok(StoredGroup {
        group: decode_group(row)?,
        revision: parse_revision(&req(row, 6, "group.revision")?)?,
    })
}

fn parse_revision(raw: &str) -> RepositoryResult<u64> {
    raw.parse()
        .ok()
        .filter(|revision| *revision >= 1)
        .ok_or_else(|| RepositoryError::Backend("malformed group revision".into()))
}

fn bigint(value: u64) -> RepositoryResult<SqlParam> {
    if value > i64::MAX as u64 {
        return Err(RepositoryError::Conflict(
            "group revision is out of range".into(),
        ));
    }
    Ok(p(value.to_string()))
}

impl<B: SqlConn> SqlStore<B> {
    fn read_group_record_with(
        &self,
        id: &GroupId,
        query: impl FnOnce(&str, &[SqlParam]) -> RepositoryResult<Vec<SqlRow>>,
    ) -> RepositoryResult<Option<StoredGroup>> {
        let sql = format!(
            "SELECT {GROUP_COLUMNS} FROM {} WHERE id=?",
            self.table("groups")
        );
        query(&sql, &[p(id.0.clone())])?
            .first()
            .map(decode_record)
            .transpose()
    }

    /// Why a conditional write matched no row, read in the same transaction.
    fn refuse_in(
        &self,
        transaction: &mut dyn SqlTransaction,
        id: &GroupId,
        condition: &GroupCondition,
    ) -> RepositoryError {
        let stored =
            match self.read_group_record_with(id, |sql, params| transaction.query(sql, params)) {
                Ok(stored) => stored,
                Err(error) => return error,
            };
        match refuse_group_write(
            id,
            stored
                .as_ref()
                .map(|stored| (&stored.group.org, stored.revision)),
            condition,
        ) {
            Err(error) => error,
            Ok(_) => RepositoryError::Backend(format!(
                "conditional write of group {} matched no row",
                id.0
            )),
        }
    }

    /// Append the audit event and advance the policy version in `transaction`.
    fn commit_group_event(
        &self,
        transaction: &mut dyn SqlTransaction,
        version: u64,
        event: &DomainEvent,
        audit: &GroupAudit,
    ) -> RepositoryResult<u64> {
        let next_version = version
            .checked_add(1)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or_else(|| RepositoryError::Backend("IAM policy version exhausted".into()))?;
        let row = audit.event(event);
        let actor = row
            .actor
            .as_ref()
            .map(|actor| json_encode(actor, "audit actor"))
            .transpose()?;
        transaction.execute(
            &format!(
                "INSERT INTO {} (at, actor, action, detail) VALUES (?, ?j, ?, ?)",
                self.table("audit_events")
            ),
            &[p(row.at.0), actor, p(row.action), p(row.detail)],
        )?;
        if transaction.execute(
            &format!(
                "UPDATE {} SET version = version + 1, updated_at = ? WHERE id = 1",
                self.table("fence")
            ),
            &[p(audit.at.0.clone())],
        )? != 1
        {
            return Err(RepositoryError::Backend(
                "IAM freshness fence is missing".into(),
            ));
        }
        Ok(next_version)
    }
}

impl<B: SqlConn> GroupRepository for SqlStore<B> {
    fn get(&self, id: &GroupId) -> RepositoryResult<Option<Group>> {
        self.read_group_with(id, |sql, params| self.backend.query(sql, params))
    }

    /// Insert, or replace the roster and metadata of a Group of the same
    /// organization. A replace never moves a Group to another organization and
    /// always advances its revision.
    fn upsert(&self, group: Group) -> RepositoryResult<()> {
        self.with_authorization_change(|transaction| {
            let mut scopes = vec![ScopeRef::Org {
                org_id: group.org.clone(),
            }];
            if let Some(previous) =
                self.read_group_with(&group.id, |sql, params| transaction.query(sql, params))?
            {
                scopes.push(ScopeRef::Org {
                    org_id: previous.org,
                });
            }
            self.ensure_scope_admission(transaction, &scopes, &[group.id.0.clone()])?;

            let members = json_encode(&group.members, "group members")?;
            let sql = format!(
                "INSERT INTO {t} (id, org_id, display_name, members, created_at, updated_at, revision) \
                 VALUES (?, ?, ?, ?j, ?, ?, 1) \
                 ON CONFLICT (id) DO UPDATE SET display_name = excluded.display_name, \
                 members = excluded.members, updated_at = excluded.updated_at, \
                 revision = {t}.revision + 1 \
                 WHERE {t}.org_id = excluded.org_id",
                t = self.table("groups")
            );
            let affected = transaction.execute(
                &sql,
                &[
                    p(group.id.0.clone()),
                    p(group.org.0),
                    group.display_name,
                    p(members),
                    p(group.created_at.0),
                    p(group.updated_at.0),
                ],
            )?;
            if affected != 1 {
                return Err(org_change_refused(&group.id));
            }
            Ok(())
        })
    }

    fn list(&self) -> RepositoryResult<Vec<Group>> {
        let sql = format!(
            "SELECT id, org_id, display_name, CAST(members AS TEXT), created_at, updated_at \
             FROM {} ORDER BY id",
            self.table("groups")
        );
        self.backend
            .query(&sql, &[])?
            .iter()
            .map(decode_group)
            .collect()
    }

    fn remove(&self, id: &GroupId) -> RepositoryResult<()> {
        self.with_authorization_change(|transaction| {
            self.ensure_scope_admission(transaction, &[], &[id.0.clone()])?;

            let sql = format!("DELETE FROM {} WHERE id = ?", self.table("groups"));
            if transaction.execute(&sql, &[p(id.0.clone())])? == 0 {
                return Err(RepositoryError::NotFound(format!(
                    "group {} not found",
                    id.0
                )));
            }
            Ok(())
        })
    }
}

impl<B: SqlConn> GroupAdministrationStore for SqlStore<B> {
    fn group_record(&self, id: &GroupId) -> RepositoryResult<Option<StoredGroup>> {
        self.read_group_record_with(id, |sql, params| self.backend.query(sql, params))
    }

    fn create_group_record(
        &self,
        group: Group,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit> {
        self.with_policy_transaction(|transaction, version| {
            let scopes = [ScopeRef::Org {
                org_id: group.org.clone(),
            }];
            self.ensure_scope_admission(transaction, &scopes, &[group.id.0.clone()])?;
            let inserted = transaction.execute(
                &format!(
                    "INSERT INTO {t} (id, org_id, display_name, members, created_at, updated_at, revision) \
                     VALUES (?, ?, ?, ?j, ?, ?, 1) ON CONFLICT (id) DO NOTHING",
                    t = self.table("groups")
                ),
                &[
                    p(group.id.0.clone()),
                    p(group.org.0.clone()),
                    group.display_name.clone(),
                    p(json_encode(&group.members, "group members")?),
                    p(group.created_at.0.clone()),
                    p(group.updated_at.0.clone()),
                ],
            )?;
            if inserted != 1 {
                return Err(RepositoryError::Conflict(format!("group {}", group.id.0)));
            }
            let event = DomainEvent::GroupCreated {
                id: group.id.clone(),
                org: group.org.clone(),
                revision: 1,
            };
            let version = self.commit_group_event(transaction, version, &event, audit)?;
            Ok(GroupCommit {
                version,
                org: group.org.clone(),
                revision: 1,
            })
        })
    }

    fn update_group_record(
        &self,
        group: Group,
        expected_revision: Option<u64>,
        audit: &GroupAudit,
    ) -> RepositoryResult<GroupCommit> {
        let condition = GroupCondition {
            org: Some(group.org.clone()),
            revision: expected_revision,
        };
        self.with_policy_transaction(|transaction, version| {
            let scopes = [ScopeRef::Org {
                org_id: group.org.clone(),
            }];
            self.ensure_scope_admission(transaction, &scopes, &[group.id.0.clone()])?;
            let t = self.table("groups");
            let mut sql = format!(
                "UPDATE {t} SET display_name = ?, members = ?j, updated_at = ?, \
                 revision = revision + 1 WHERE id = ? AND org_id = ?"
            );
            let mut params = vec![
                group.display_name.clone(),
                p(json_encode(&group.members, "group members")?),
                p(group.updated_at.0.clone()),
                p(group.id.0.clone()),
                p(group.org.0.clone()),
            ];
            if let Some(expected) = expected_revision {
                sql.push_str(" AND revision = CAST(CAST(? AS TEXT) AS BIGINT)");
                params.push(bigint(expected)?);
            }
            sql.push_str(" RETURNING CAST(revision AS TEXT)");
            let rows = transaction.query(&sql, &params)?;
            let Some(row) = rows.first() else {
                return Err(self.refuse_in(transaction, &group.id, &condition));
            };
            let revision = parse_revision(&req(row, 0, "group.revision")?)?;
            let event = DomainEvent::GroupUpdated {
                id: group.id.clone(),
                org: group.org.clone(),
                revision,
            };
            let version = self.commit_group_event(transaction, version, &event, audit)?;
            Ok(GroupCommit {
                version,
                org: group.org.clone(),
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
        self.with_policy_transaction(|transaction, version| {
            self.ensure_scope_admission(transaction, &[], &[id.0.clone()])?;
            let mut sql = format!("DELETE FROM {} WHERE id = ?", self.table("groups"));
            let mut params = vec![p(id.0.clone())];
            if let Some(org) = &condition.org {
                sql.push_str(" AND org_id = ?");
                params.push(p(org.0.clone()));
            }
            if let Some(expected) = condition.revision {
                sql.push_str(" AND revision = CAST(CAST(? AS TEXT) AS BIGINT)");
                params.push(bigint(expected)?);
            }
            sql.push_str(" RETURNING org_id, CAST(revision AS TEXT)");
            let rows = transaction.query(&sql, &params)?;
            let Some(row) = rows.first() else {
                return Err(self.refuse_in(transaction, id, condition));
            };
            let org = OrgId(req(row, 0, "group.org_id")?);
            let revision = parse_revision(&req(row, 1, "group.revision")?)?;
            let event = DomainEvent::GroupDeleted {
                id: id.clone(),
                org: org.clone(),
                revision,
            };
            let version = self.commit_group_event(transaction, version, &event, audit)?;
            Ok(GroupCommit {
                version,
                org,
                revision,
            })
        })
    }
}
