//! HTTP projection of personal-delegation CRUD, listing, revocation,
//! recipient token minting, and recipient inspection routes.

use super::*;
use crate::{
    InspectPersonalDelegationRequest, MintPersonalDelegationTokenRequest,
    PersonalDelegationTokenResponse, PersonalDelegationTransport,
};
use awaken_iam_contract::{
    CreatePersonalDelegation, ListPersonalDelegations, PersonalDelegation, PersonalDelegationPage,
};

impl HttpAuthzTransport {
    fn personal_delegation_url(&self, segments: &[&str]) -> Result<reqwest::Url, RemoteError> {
        let mut url = reqwest::Url::parse(&self.url("/v1/personal-delegations"))
            .map_err(|error| RemoteError::new(error.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| RemoteError::new("IAM base URL cannot carry path segments".into()))?
            .extend(segments);
        Ok(url)
    }
}

impl PersonalDelegationTransport for HttpAuthzTransport {
    fn create_personal_delegation(
        &self,
        owner_access_token: &str,
        request: &CreatePersonalDelegation,
    ) -> Result<PersonalDelegation, RemoteError> {
        // Owner's consent-management bearer only; never send service credentials.
        let response = self
            .client
            .post(self.url("/v1/personal-delegations"))
            .bearer_auth(owner_access_token)
            .json(request)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn list_personal_delegations(
        &self,
        owner_access_token: &str,
        query: &ListPersonalDelegations,
    ) -> Result<PersonalDelegationPage, RemoteError> {
        let mut url = reqwest::Url::parse(&self.url("/v1/personal-delegations"))
            .map_err(|error| RemoteError::new(error.to_string()))?;
        url.query_pairs_mut()
            .append_pair("limit", &query.limit.to_string());
        if let Some(after) = &query.after {
            url.query_pairs_mut().append_pair("after", after);
        }
        let response = self
            .client
            .get(url)
            .bearer_auth(owner_access_token)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn get_personal_delegation(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<PersonalDelegation, RemoteError> {
        let url = self.personal_delegation_url(&[grant_id])?;
        let response = self
            .client
            .get(url)
            .bearer_auth(owner_access_token)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn revoke_personal_delegation(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<PersonalDelegation, RemoteError> {
        let url = self.personal_delegation_url(&[grant_id, "revoke"])?;
        let response = self
            .client
            .post(url)
            .bearer_auth(owner_access_token)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn mint_personal_delegation_token(
        &self,
        request: &MintPersonalDelegationTokenRequest,
    ) -> Result<PersonalDelegationTokenResponse, RemoteError> {
        // Recipient authenticates via client_id + client_secret in JSON body.
        let response = self
            .client
            .post(self.url("/v1/personal-delegations/token"))
            .json(request)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn inspect_personal_delegation(
        &self,
        request: &InspectPersonalDelegationRequest,
    ) -> Result<PersonalDelegation, RemoteError> {
        let response = self
            .client
            .post(self.url("/v1/personal-delegations/inspect"))
            .json(request)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Reply, StubServer};
    use super::*;
    use crate::RemoteIamClient;
    use awaken_iam_contract::{
        AccountId, ActionKey, AuthorizationContext, AuthorizationDecision,
        AuthorizePersonalDelegation, MintPersonalDelegationToken, PersonalDelegationOwnerView,
        PersonalDelegationPurpose, PersonalDelegationStatus, PersonalDelegationTarget,
        PrincipalRef, ProjectId, ScopeRef, WorkspaceId,
    };

    fn synthetic(parts: &[&str]) -> String {
        parts.join("-")
    }

    fn configured(server: &StubServer) -> RemoteIamClient<HttpAuthzTransport> {
        let svc_bearer = synthetic(&["svc", "runtime", "cred"]);
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_service_token(svc_bearer)
                .with_audience("flow-service")
                .with_max_retries(0)
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap();
        RemoteIamClient::new(transport)
    }

    fn sample_scope() -> ScopeRef {
        ScopeRef::Project {
            workspace_id: WorkspaceId("ws_rd".into()),
            project_id: ProjectId("proj_1".into()),
        }
    }

    fn sample_create() -> CreatePersonalDelegation {
        CreatePersonalDelegation {
            request_key: "req_key_1".into(),
            recipient_client_id: "flow-client".into(),
            audience: "flow-service".into(),
            actions: vec![ActionKey("doc.approve".into())],
            scopes: vec![sample_scope()],
            valid_from: 1_700_000_000,
            valid_until: 1_700_003_600,
        }
    }

    fn sample_grant(id: &str, revoked_at: Option<i64>) -> PersonalDelegation {
        PersonalDelegation {
            id: id.into(),
            owner: AccountId("zhangwei".into()),
            service_id: "svc-flow".into(),
            consent: sample_create(),
            created_at: 1_700_000_000,
            revoked_at,
            version: if revoked_at.is_some() { 2 } else { 1 },
        }
    }

    #[test]
    fn owner_lifecycle_methods_send_only_owner_bearer_and_verify_paths_and_queries() {
        let grant = sample_grant("pd 1/x", None);
        let revoked = sample_grant("pd 1/x", Some(1_700_000_100));
        let page = PersonalDelegationPage {
            items: vec![grant.clone()],
            next_cursor: Some("cur/next+1".into()),
        };
        let owner_view = PersonalDelegationOwnerView {
            id: "pd 1/x".into(),
            owner: AccountId("zhangwei".into()),
            recipient_client_id: "flow-client".into(),
            audience: "flow-service".into(),
            actions: vec![ActionKey("doc.approve".into())],
            scopes: vec![sample_scope()],
            valid_from: 1_700_000_000,
            valid_until: 1_700_003_600,
            revoked_at: None,
            status: PersonalDelegationStatus::Active,
            observed_at: 1_700_000_050,
        };

        let server = StubServer::start(vec![
            Reply::Ok(serde_json::to_string(&grant).unwrap()),
            Reply::Ok(serde_json::to_string(&page).unwrap()),
            Reply::Ok(serde_json::to_string(&grant).unwrap()),
            Reply::Ok(serde_json::to_string(&owner_view).unwrap()),
            Reply::Ok(serde_json::to_string(&revoked).unwrap()),
            Reply::Status(403),
        ]);
        let client = configured(&server);
        let owner_bearer = synthetic(&["owner", "consent", "jwt"]);
        let create_req = sample_create();

        assert_eq!(
            client
                .create_personal_delegation(&owner_bearer, &create_req)
                .unwrap(),
            grant
        );

        let list_query = ListPersonalDelegations {
            limit: 25,
            after: Some("cur/prev".into()),
        };
        assert_eq!(
            client
                .list_personal_delegations(&owner_bearer, &list_query)
                .unwrap(),
            page
        );

        assert_eq!(
            client
                .get_personal_delegation("pd 1/x", &owner_bearer)
                .unwrap(),
            grant
        );

        assert_eq!(
            client
                .get_personal_delegation_owner_view("pd 1/x", &owner_bearer)
                .unwrap(),
            Some(owner_view)
        );

        assert_eq!(
            client
                .revoke_personal_delegation("pd 1/x", &owner_bearer)
                .unwrap(),
            revoked
        );

        let err = client
            .get_personal_delegation("pd 1/x", &owner_bearer)
            .unwrap_err();
        assert_eq!(err.status(), Some(403));

        // Empty inputs rejected locally without network calls.
        assert!(client.create_personal_delegation("", &create_req).is_err());
        assert!(client.get_personal_delegation("", &owner_bearer).is_err());

        let requests = server.requests();
        assert_eq!(requests.len(), 6);
        assert!(requests[0].starts_with("POST /v1/personal-delegations "));
        assert!(requests[1].starts_with("GET /v1/personal-delegations?limit=25&after=cur%2Fprev "));
        assert!(requests[2].starts_with("GET /v1/personal-delegations/pd%201%2Fx "));
        assert!(requests[3].starts_with("GET /v1/personal-delegations/pd%201%2Fx/owner-view "));
        assert!(requests[4].starts_with("POST /v1/personal-delegations/pd%201%2Fx/revoke "));

        for req in &requests {
            let lowered = req.to_ascii_lowercase();
            assert!(lowered.contains(&format!(
                "authorization: bearer {}",
                owner_bearer.to_ascii_lowercase()
            )));
            assert!(!lowered.contains("svc-runtime-cred"));
            assert!(!lowered.contains("x-iam-audience"));
        }
        let (_, create_body) = requests[0].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(create_body).unwrap(),
            serde_json::to_value(&create_req).unwrap()
        );
    }

    #[test]
    fn recipient_mint_inspect_and_authorize_round_trip() {
        let grant = sample_grant("pd_42", None);
        let minted_jwt = synthetic(&["delegated", "action", "jwt"]);
        let token_resp = PersonalDelegationTokenResponse {
            access_token: minted_jwt.clone(),
            token_type: "Bearer".into(),
            expires_in: 300,
        };
        let allow_outcome = AuthorizationOutcome {
            decision: AuthorizationDecision::Allow,
            reason: "allowed_by_grant".into(),
            matched_grants: vec!["g_approve".into()],
            matched_roles: vec!["approver".into()],
            obligation: None,
        };

        let server = StubServer::start(vec![
            Reply::Ok(serde_json::to_string(&token_resp).unwrap()),
            Reply::Ok(serde_json::to_string(&grant).unwrap()),
            Reply::Ok(serde_json::to_string(&allow_outcome).unwrap()),
            Reply::Status(403),
            Reply::Ok(serde_json::to_string(&sample_grant("pd_other", None)).unwrap()),
        ]);
        let client = configured(&server);
        let recipient_cred = synthetic(&["recipient", "client", "cred"]);

        let mint_req = MintPersonalDelegationTokenRequest {
            client_id: "flow-client".into(),
            client_secret: recipient_cred.clone(),
            binding: MintPersonalDelegationToken {
                grant_id: "pd_42".into(),
                action: ActionKey("doc.approve".into()),
                scope: sample_scope(),
                target: Some(PersonalDelegationTarget {
                    id: "doc_99".into(),
                    revision: 3,
                }),
                purpose: PersonalDelegationPurpose::Execute,
                original_key: None,
            },
        };
        assert_eq!(
            client.mint_personal_delegation_token(&mint_req).unwrap(),
            token_resp
        );

        let inspect_req = InspectPersonalDelegationRequest {
            client_id: "flow-client".into(),
            client_secret: recipient_cred,
            grant_id: "pd_42".into(),
        };
        assert_eq!(
            client.inspect_personal_delegation(&inspect_req).unwrap(),
            grant
        );

        let authz_req = AuthorizePersonalDelegation {
            token: minted_jwt,
            audience: "flow-service".into(),
            target: Some(PersonalDelegationTarget {
                id: "doc_99".into(),
                revision: 3,
            }),
            request: ResourceAuthorizationRequest {
                request: AuthorizationRequest {
                    principal: PrincipalRef::Service {
                        service_id: "svc-flow".into(),
                    },
                    on_behalf_of: vec![PrincipalRef::Account {
                        account_id: AccountId("zhangwei".into()),
                    }],
                    action: ActionKey("doc.approve".into()),
                    scope: sample_scope(),
                },
                context: AuthorizationContext::default(),
            },
        };
        assert_eq!(
            client.authorize_personal_delegation(&authz_req).unwrap(),
            allow_outcome
        );

        // 403 refusal on authorize_personal_delegation maps cleanly to Deny outcome.
        let denied = client.authorize_personal_delegation(&authz_req).unwrap();
        assert_eq!(denied.decision, AuthorizationDecision::Deny);
        assert_eq!(denied.reason, "personal_delegation_rejected");

        // Mismatched grant_id returned by inspect is rejected as an error.
        assert!(client.inspect_personal_delegation(&inspect_req).is_err());

        let requests = server.requests();
        assert_eq!(requests.len(), 5);
        assert!(requests[0].starts_with("POST /v1/personal-delegations/token "));
        assert!(requests[1].starts_with("POST /v1/personal-delegations/inspect "));
        assert!(requests[2].starts_with("POST /v1/authorize/personal-delegation "));
        assert!(requests[3].starts_with("POST /v1/authorize/personal-delegation "));
        assert!(requests[4].starts_with("POST /v1/personal-delegations/inspect "));

        // Mint and inspect do not leak service credentials; authorize carries them.
        for req in [&requests[0], &requests[1]] {
            let lowered = req.to_ascii_lowercase();
            assert!(!lowered.contains("svc-runtime-cred"));
            assert!(!lowered.contains("x-iam-audience"));
        }
        let authz_headers = requests[2].to_ascii_lowercase();
        assert!(authz_headers.contains("authorization: bearer svc-runtime-cred"));
        assert!(authz_headers.contains("x-iam-audience: flow-service"));

        let (_, mint_body) = requests[0].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(mint_body).unwrap(),
            serde_json::to_value(&mint_req).unwrap()
        );
        let (_, inspect_body) = requests[1].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(inspect_body).unwrap(),
            serde_json::to_value(&inspect_req).unwrap()
        );
    }
}
