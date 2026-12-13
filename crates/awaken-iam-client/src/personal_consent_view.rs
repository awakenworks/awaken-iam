//! The consent owner's own view of one consent (ADR-0030). A separate
//! capability, so a transport that lacks it cannot claim an answer.
use crate::{RemoteError, RemoteIamClient};
use awaken_iam_contract::PersonalDelegationOwnerView;

pub trait PersonalConsentViewTransport {
    /// Read with the owner's own direct access token for the consent's
    /// audience. `Ok(None)` only for IAM's explicit owner refusal; every other
    /// failure is an error, never a missing or covering consent.
    fn personal_delegation_owner_view(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<Option<PersonalDelegationOwnerView>, RemoteError>;
}

impl<T: PersonalConsentViewTransport> RemoteIamClient<T> {
    /// No cache: every call is a new observation (ADR-0024).
    pub fn personal_delegation_owner_view(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<Option<PersonalDelegationOwnerView>, RemoteError> {
        if grant_id.is_empty() || owner_access_token.is_empty() {
            return Err(RemoteError::new(
                "a consent id and the owner's token are required".into(),
            ));
        }
        let view = self
            .transport()
            .personal_delegation_owner_view(grant_id, owner_access_token)?;
        if view.as_ref().is_some_and(|view| view.id != grant_id) {
            return Err(RemoteError::new(
                "personal consent view names another consent".into(),
            ));
        }
        Ok(view)
    }

    /// Alias for [`Self::personal_delegation_owner_view`].
    pub fn get_personal_delegation_owner_view(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<Option<PersonalDelegationOwnerView>, RemoteError> {
        self.personal_delegation_owner_view(grant_id, owner_access_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{AccountId, PersonalDelegationStatus};
    use std::cell::Cell;

    struct Fixed(
        Result<Option<PersonalDelegationOwnerView>, RemoteError>,
        Cell<usize>,
    );
    impl PersonalConsentViewTransport for Fixed {
        fn personal_delegation_owner_view(
            &self,
            _grant_id: &str,
            _owner_access_token: &str,
        ) -> Result<Option<PersonalDelegationOwnerView>, RemoteError> {
            self.1.set(self.1.get() + 1);
            self.0.clone()
        }
    }

    fn view(id: &str) -> PersonalDelegationOwnerView {
        PersonalDelegationOwnerView {
            id: id.into(),
            owner: AccountId("ada".into()),
            recipient_client_id: "flow".into(),
            audience: "flow".into(),
            actions: vec![],
            scopes: vec![],
            valid_from: 1,
            valid_until: 2,
            revoked_at: None,
            status: PersonalDelegationStatus::Expired,
            observed_at: 3,
        }
    }

    #[test]
    fn echo_mismatch_and_missing_inputs_are_errors_not_answers() {
        let client = RemoteIamClient::new(Fixed(Ok(Some(view("pd_1"))), Cell::new(0)));
        assert_eq!(
            client.personal_delegation_owner_view("pd_1", "t").unwrap(),
            Some(view("pd_1"))
        );
        assert!(client.personal_delegation_owner_view("pd_2", "t").is_err());
        assert!(client.personal_delegation_owner_view("pd_1", "").is_err());
        assert!(client.personal_delegation_owner_view("", "t").is_err());
        assert_eq!(client.transport().1.get(), 2, "empty inputs send nothing");
        let refused = RemoteIamClient::new(Fixed(Ok(None), Cell::new(0)));
        assert_eq!(
            refused.personal_delegation_owner_view("pd_1", "t").unwrap(),
            None
        );
    }
}
