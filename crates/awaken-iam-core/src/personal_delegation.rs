//! Consent is immutable except for a monotonic revocation. Product conditions
//! remain with the product; every use also requires current IAM policy.
use crate::{RepositoryError, RepositoryResult};
use awaken_iam_contract::{
    AccountId, CreatePersonalDelegation, ListPersonalDelegations, PersonalDelegation,
    PersonalDelegationOwnerView, PersonalDelegationPage, PersonalDelegationStatus, ScopeRef,
};

pub trait PersonalDelegationRepository: Send + Sync {
    fn create_personal_delegation(
        &self,
        value: PersonalDelegation,
    ) -> RepositoryResult<PersonalDelegation>;
    fn personal_delegation(&self, id: &str) -> RepositoryResult<Option<PersonalDelegation>>;
    /// Stable id-ascending pages containing every lifecycle, only for this owner.
    fn list_personal_delegations(
        &self,
        owner: &AccountId,
        query: &ListPersonalDelegations,
    ) -> RepositoryResult<PersonalDelegationPage>;
    fn revoke_personal_delegation(
        &self,
        id: &str,
        owner: &AccountId,
        at: i64,
    ) -> RepositoryResult<PersonalDelegation>;
}

pub fn validate_personal_consent(
    value: &CreatePersonalDelegation,
    now: i64,
) -> RepositoryResult<()> {
    let valid = |s: &str, max| !s.trim().is_empty() && s.len() <= max;
    let exact = |s: &str| valid(s, 300) && s.trim() == s && !s.contains('*');
    let valid_scope = |scope: &ScopeRef| match scope {
        ScopeRef::Global => false,
        ScopeRef::Org { org_id } => exact(&org_id.0),
        ScopeRef::Workspace { workspace_id } => exact(&workspace_id.0),
        ScopeRef::Project {
            workspace_id,
            project_id,
        } => exact(&workspace_id.0) && exact(&project_id.0),
        ScopeRef::Namespace { namespace_id } => exact(&namespace_id.0),
        ScopeRef::Resource {
            resource_type,
            resource_id,
        } => exact(&resource_type.0) && exact(&resource_id.0),
    };
    if !valid(&value.request_key, 200)
        || !exact(&value.recipient_client_id)
        || !exact(&value.audience)
        || value.actions.is_empty()
        || value.actions.len() > 64
        || value.scopes.is_empty()
        || value.scopes.len() > 32
        || value.actions.iter().any(|a| !exact(&a.0))
        || value.scopes.iter().any(|s| !valid_scope(s))
        || value
            .actions
            .iter()
            .enumerate()
            .any(|(i, a)| value.actions[..i].contains(a))
        || value
            .scopes
            .iter()
            .enumerate()
            .any(|(i, s)| value.scopes[..i].contains(s))
        || value.valid_from < 0
        || value.valid_until <= value.valid_from
        || value.valid_until <= now
        || value.valid_until > 253_402_300_799
    {
        return Err(RepositoryError::Conflict(
            "finite exact consent is required".into(),
        ));
    }
    Ok(())
}

/// Lifecycle at `now` (ADR-0030): a revocation outranks the window, and the
/// window is `[valid_from, valid_until)`.
pub fn personal_delegation_status(
    grant: &PersonalDelegation,
    now: i64,
) -> PersonalDelegationStatus {
    if grant.revoked_at.is_some() {
        PersonalDelegationStatus::Revoked
    } else if now < grant.consent.valid_from {
        PersonalDelegationStatus::NotYetEffective
    } else if now >= grant.consent.valid_until {
        PersonalDelegationStatus::Expired
    } else {
        PersonalDelegationStatus::Active
    }
}

/// The owner's view: exact terms and status, without the intent key, the
/// recipient's service or storage bookkeeping.
pub fn personal_delegation_owner_view(
    grant: &PersonalDelegation,
    now: i64,
) -> PersonalDelegationOwnerView {
    PersonalDelegationOwnerView {
        id: grant.id.clone(),
        owner: grant.owner.clone(),
        recipient_client_id: grant.consent.recipient_client_id.clone(),
        audience: grant.consent.audience.clone(),
        actions: grant.consent.actions.clone(),
        scopes: grant.consent.scopes.clone(),
        valid_from: grant.consent.valid_from,
        valid_until: grant.consent.valid_until,
        revoked_at: grant.revoked_at,
        status: personal_delegation_status(grant, now),
        observed_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{ActionKey, ProjectId, WorkspaceId};

    fn grant(revoked_at: Option<i64>) -> PersonalDelegation {
        PersonalDelegation {
            id: "pd_1".into(),
            owner: AccountId("ada".into()),
            service_id: "recipient-service".into(),
            consent: CreatePersonalDelegation {
                request_key: "owner-intent".into(),
                recipient_client_id: "recipient".into(),
                audience: "flow".into(),
                actions: vec![ActionKey("a.approve".into())],
                scopes: vec![ScopeRef::Project {
                    workspace_id: WorkspaceId("w".into()),
                    project_id: ProjectId("p".into()),
                }],
                valid_from: 100,
                valid_until: 200,
            },
            created_at: 50,
            revoked_at,
            version: if revoked_at.is_some() { 2 } else { 1 },
        }
    }

    #[test]
    fn status_orders_revocation_before_the_half_open_window() {
        use PersonalDelegationStatus::*;
        for (revoked, now, expected) in [
            (None, 99, NotYetEffective),
            (None, 100, Active),
            (None, 199, Active),
            (None, 200, Expired),
            (Some(150), 99, Revoked),
            (Some(150), 150, Revoked),
            (Some(150), 250, Revoked),
        ] {
            assert_eq!(
                personal_delegation_status(&grant(revoked), now),
                expected,
                "revoked={revoked:?} now={now}"
            );
        }
    }

    #[test]
    fn owner_view_keeps_exact_terms_and_omits_bookkeeping() {
        let view = personal_delegation_owner_view(&grant(Some(150)), 160);
        let wire = serde_json::to_value(&view).unwrap();
        assert_eq!(wire["status"], "revoked");
        assert_eq!(wire["revoked_at"], 150);
        assert_eq!(wire["observed_at"], 160);
        assert_eq!(wire["actions"], serde_json::json!(["a.approve"]));
        for hidden in [
            "request_key",
            "service_id",
            "created_at",
            "version",
            "consent",
        ] {
            assert!(wire.get(hidden).is_none(), "{hidden} must not be exposed");
        }
        assert_eq!(
            serde_json::from_value::<PersonalDelegationOwnerView>(wire).unwrap(),
            view
        );
    }
}
