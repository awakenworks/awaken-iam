//! Typed personal-delegation lifecycle and recipient-token client capability
//! (ADR-0019, ADR-0023, ADR-0030).

use awaken_iam_contract::{
    CreatePersonalDelegation, ListPersonalDelegations, MintPersonalDelegationToken,
    PersonalDelegation, PersonalDelegationPage,
};
use serde::{Deserialize, Serialize};

use crate::{RemoteError, RemoteIamClient};

/// Confidential recipient request to mint a short-lived action-bound
/// personal-delegation JWT (`POST /v1/personal-delegations/token`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintPersonalDelegationTokenRequest {
    pub client_id: String,
    pub client_secret: String,
    pub binding: MintPersonalDelegationToken,
}

impl std::fmt::Debug for MintPersonalDelegationTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintPersonalDelegationTokenRequest")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("binding", &self.binding)
            .finish()
    }
}

/// Short-lived bearer token minted for one exact personal-delegation binding.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalDelegationTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
}

impl std::fmt::Debug for PersonalDelegationTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonalDelegationTokenResponse")
            .field("access_token", &"[redacted]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Confidential recipient request to inspect a personal-delegation grant
/// (`POST /v1/personal-delegations/inspect`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectPersonalDelegationRequest {
    pub client_id: String,
    pub client_secret: String,
    pub grant_id: String,
}

impl std::fmt::Debug for InspectPersonalDelegationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectPersonalDelegationRequest")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("grant_id", &self.grant_id)
            .finish()
    }
}

/// Transport capability for personal-delegation CRUD, listing, revocation,
/// recipient token minting, and recipient inspection.
///
/// Owner-view reads live on [`PersonalConsentViewTransport`](crate::PersonalConsentViewTransport)
/// and conjunctive execution checks live on [`AuthzTransport`](crate::AuthzTransport).
pub trait PersonalDelegationTransport {
    /// `POST /v1/personal-delegations`: create (or idempotently replay) a
    /// durable personal consent using the owner's consent-management bearer.
    fn create_personal_delegation(
        &self,
        owner_access_token: &str,
        request: &CreatePersonalDelegation,
    ) -> Result<PersonalDelegation, RemoteError>;

    /// `GET /v1/personal-delegations?limit=...&after=...`: list the owner's
    /// personal delegations in bounded pages.
    fn list_personal_delegations(
        &self,
        owner_access_token: &str,
        query: &ListPersonalDelegations,
    ) -> Result<PersonalDelegationPage, RemoteError>;

    /// `GET /v1/personal-delegations/{id}`: read one personal delegation with
    /// the owner's consent-management bearer.
    fn get_personal_delegation(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<PersonalDelegation, RemoteError>;

    /// `POST /v1/personal-delegations/{id}/revoke`: revoke a personal delegation
    /// with the owner's consent-management bearer.
    fn revoke_personal_delegation(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<PersonalDelegation, RemoteError>;

    /// `POST /v1/personal-delegations/token`: mint an action-bound delegation
    /// JWT as the admitted confidential recipient client.
    fn mint_personal_delegation_token(
        &self,
        request: &MintPersonalDelegationTokenRequest,
    ) -> Result<PersonalDelegationTokenResponse, RemoteError>;

    /// `POST /v1/personal-delegations/inspect`: inspect a personal delegation
    /// descriptor and current revocation status as the admitted recipient client.
    fn inspect_personal_delegation(
        &self,
        request: &InspectPersonalDelegationRequest,
    ) -> Result<PersonalDelegation, RemoteError>;
}

fn require_non_empty(value: &str, label: &str) -> Result<(), RemoteError> {
    if value.trim().is_empty() {
        return Err(RemoteError::new(format!("{label} must not be empty")));
    }
    Ok(())
}

impl<T: PersonalDelegationTransport> RemoteIamClient<T> {
    /// Create (or idempotently replay) a durable personal delegation consent.
    pub fn create_personal_delegation(
        &self,
        owner_access_token: &str,
        request: &CreatePersonalDelegation,
    ) -> Result<PersonalDelegation, RemoteError> {
        require_non_empty(owner_access_token, "owner_access_token")?;
        self.transport()
            .create_personal_delegation(owner_access_token, request)
    }

    /// List the authenticated owner's personal delegations in bounded pages.
    pub fn list_personal_delegations(
        &self,
        owner_access_token: &str,
        query: &ListPersonalDelegations,
    ) -> Result<PersonalDelegationPage, RemoteError> {
        require_non_empty(owner_access_token, "owner_access_token")?;
        self.transport()
            .list_personal_delegations(owner_access_token, query)
    }

    /// Read one personal delegation owned by the caller.
    pub fn get_personal_delegation(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<PersonalDelegation, RemoteError> {
        require_non_empty(grant_id, "grant_id")?;
        require_non_empty(owner_access_token, "owner_access_token")?;
        let grant = self
            .transport()
            .get_personal_delegation(grant_id, owner_access_token)?;
        if grant.id != grant_id {
            return Err(RemoteError::new(
                "personal delegation response names another grant".into(),
            ));
        }
        Ok(grant)
    }

    /// Revoke a personal delegation owned by the caller.
    pub fn revoke_personal_delegation(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<PersonalDelegation, RemoteError> {
        require_non_empty(grant_id, "grant_id")?;
        require_non_empty(owner_access_token, "owner_access_token")?;
        let grant = self
            .transport()
            .revoke_personal_delegation(grant_id, owner_access_token)?;
        if grant.id != grant_id {
            return Err(RemoteError::new(
                "personal delegation revocation names another grant".into(),
            ));
        }
        Ok(grant)
    }

    /// Mint a short-lived action-bound delegation JWT as the confidential recipient.
    pub fn mint_personal_delegation_token(
        &self,
        request: &MintPersonalDelegationTokenRequest,
    ) -> Result<PersonalDelegationTokenResponse, RemoteError> {
        require_non_empty(&request.client_id, "client_id")?;
        require_non_empty(&request.client_secret, "client_secret")?;
        require_non_empty(&request.binding.grant_id, "grant_id")?;
        self.transport().mint_personal_delegation_token(request)
    }

    /// Inspect a personal delegation descriptor as the confidential recipient.
    pub fn inspect_personal_delegation(
        &self,
        request: &InspectPersonalDelegationRequest,
    ) -> Result<PersonalDelegation, RemoteError> {
        require_non_empty(&request.client_id, "client_id")?;
        require_non_empty(&request.client_secret, "client_secret")?;
        require_non_empty(&request.grant_id, "grant_id")?;
        let grant = self.transport().inspect_personal_delegation(request)?;
        if grant.id != request.grant_id {
            return Err(RemoteError::new(
                "personal delegation inspection names another grant".into(),
            ));
        }
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{ActionKey, PersonalDelegationPurpose, ScopeRef};

    #[test]
    fn secret_bearing_requests_and_token_responses_redact_debug() {
        let probe_cred = ["client", "credential", "probe"].join("_");
        let probe_jwt = ["delegation", "jwt", "probe"].join(".");

        let mint_req = MintPersonalDelegationTokenRequest {
            client_id: "flow".into(),
            client_secret: probe_cred.clone(),
            binding: MintPersonalDelegationToken {
                grant_id: "pd_1".into(),
                action: ActionKey("doc.read".into()),
                scope: ScopeRef::Global,
                target: None,
                purpose: PersonalDelegationPurpose::Read,
                original_key: None,
            },
        };
        let mint_debug = format!("{mint_req:?}");
        assert!(!mint_debug.contains(&probe_cred));
        assert!(mint_debug.contains("[redacted]"));

        let inspect_req = InspectPersonalDelegationRequest {
            client_id: "flow".into(),
            client_secret: probe_cred.clone(),
            grant_id: "pd_1".into(),
        };
        let inspect_debug = format!("{inspect_req:?}");
        assert!(!inspect_debug.contains(&probe_cred));
        assert!(inspect_debug.contains("[redacted]"));

        let resp = PersonalDelegationTokenResponse {
            access_token: probe_jwt.clone(),
            token_type: "Bearer".into(),
            expires_in: 300,
        };
        let resp_debug = format!("{resp:?}");
        assert!(!resp_debug.contains(&probe_jwt));
        assert!(resp_debug.contains("[redacted]"));
    }
}
