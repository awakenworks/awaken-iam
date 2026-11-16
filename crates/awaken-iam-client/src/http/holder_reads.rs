//! HTTP projection of the ADR-0030 reads. Only IAM's explicit refusal codes
//! become `None`; a missing route, other statuses or bad bodies are errors.
use super::*;
use crate::{GroupMembershipTransport, PersonalConsentViewTransport};
use awaken_iam_contract::{GroupMembership, GroupMembershipQuery, PersonalDelegationOwnerView};

#[derive(serde::Deserialize)]
struct ErrorCode {
    error: String,
}

impl HttpAuthzTransport {
    /// `Ok(None)` when `response` is exactly `status` with error `code`.
    fn decode_or_refusal<T: serde::de::DeserializeOwned>(
        response: Response,
        status: StatusCode,
        code: &str,
    ) -> Result<Option<T>, RemoteError> {
        if response.status() != status {
            return Self::decode(response).map(Some);
        }
        match response.json::<ErrorCode>() {
            Ok(body) if body.error == code => Ok(None),
            _ => Err(RemoteError::response(
                status.as_u16(),
                format!("unexpected status {status}"),
            )),
        }
    }
}

impl PersonalConsentViewTransport for HttpAuthzTransport {
    fn personal_delegation_owner_view(
        &self,
        grant_id: &str,
        owner_access_token: &str,
    ) -> Result<Option<PersonalDelegationOwnerView>, RemoteError> {
        let mut url = reqwest::Url::parse(&self.url("/v1/personal-delegations"))
            .map_err(|error| RemoteError::new(error.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| RemoteError::new("IAM base URL cannot carry path segments".into()))?
            .push(grant_id)
            .push("owner-view");
        // The owner's bearer only: never the service credential or audience
        // header, and one attempt; the caller decides whether to ask again.
        let response = self
            .client
            .get(url)
            .bearer_auth(owner_access_token)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode_or_refusal(
            response,
            StatusCode::FORBIDDEN,
            "personal_delegation_denied",
        )
    }
}

impl GroupMembershipTransport for HttpAuthzTransport {
    fn group_membership(
        &self,
        query: &GroupMembershipQuery,
    ) -> Result<Option<GroupMembership>, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/principal-access/group-membership"))
                .json(query)
        })?;
        Self::decode_or_refusal(response, StatusCode::NOT_FOUND, "group_not_found")
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Reply, StubServer};
    use super::*;
    use crate::RemoteIamClient;
    use awaken_iam_contract::{AccountId, PrincipalRef, WorkspaceId};

    const VIEW: &str = r#"{"id":"pd 1/x","owner":"ada","recipient_client_id":"flow","audience":"flow","actions":["a.approve"],"scopes":[{"kind":"project","workspace_id":"w","project_id":"p"}],"valid_from":1,"valid_until":2,"revoked_at":null,"status":"expired","observed_at":3}"#;

    fn configured(server: &StubServer) -> HttpAuthzTransport {
        HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_service_token("service-secret")
                .with_audience("flow")
                .with_max_retries(0)
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap()
    }

    #[test]
    fn owner_view_sends_only_the_owner_bearer_and_maps_only_the_owner_refusal() {
        for (reply, expected) in [
            (Reply::Ok(VIEW.into()), Some(true)),
            (
                Reply::Body(403, r#"{"error":"personal_delegation_denied"}"#.into()),
                Some(false),
            ),
            (Reply::Body(403, r#"{"error":"forbidden"}"#.into()), None),
            (Reply::Status(403), None),
            (Reply::Status(404), None),
            (Reply::Status(405), None),
            (Reply::Status(503), None),
            (Reply::Ok("not-json".into()), None),
            (Reply::Ok(VIEW.replace("pd 1/x", "pd_other")), None),
        ] {
            let server = StubServer::start(vec![reply]);
            let result = RemoteIamClient::new(configured(&server))
                .personal_delegation_owner_view("pd 1/x", "owner-token");
            match expected {
                Some(true) => assert_eq!(result.unwrap().unwrap().id, "pd 1/x"),
                Some(false) => assert_eq!(result.unwrap(), None),
                None => assert!(result.is_err()),
            }
            let requests = server.requests();
            assert_eq!(requests.len(), 1, "one attempt");
            let lowered = requests[0].to_lowercase();
            assert!(
                requests[0].starts_with("GET /v1/personal-delegations/pd%201%2Fx/owner-view "),
                "{}",
                requests[0]
            );
            assert!(lowered.contains("authorization: bearer owner-token"));
            assert!(!lowered.contains("service-secret"));
            assert!(!lowered.contains("x-iam-audience"));
        }
    }

    #[test]
    fn group_membership_uses_the_service_credential_and_maps_only_unknown_group() {
        let query = GroupMembershipQuery {
            workspace_id: WorkspaceId("w".into()),
            group_id: "team".into(),
            principal: PrincipalRef::Account {
                account_id: AccountId("bob".into()),
            },
        };
        let answer = r#"{"workspace_id":"w","group_id":"team","principal":{"kind":"account","account_id":"bob"},"member":false}"#;
        for (reply, expected) in [
            (Reply::Ok(answer.into()), Some(true)),
            (
                Reply::Body(404, r#"{"error":"group_not_found"}"#.into()),
                Some(false),
            ),
            (Reply::Status(404), None),
            (Reply::Body(404, r#"{"error":"not_found"}"#.into()), None),
            (Reply::Status(401), None),
            (Reply::Status(403), None),
            (Reply::Status(503), None),
            (Reply::Ok("{}".into()), None),
            (Reply::Ok(answer.replace("\"team\"", "\"other\"")), None),
        ] {
            let server = StubServer::start(vec![reply]);
            let result = RemoteIamClient::new(configured(&server)).group_membership(&query);
            match expected {
                Some(true) => assert!(!result.unwrap().unwrap().member),
                Some(false) => assert_eq!(result.unwrap(), None),
                None => assert!(result.is_err()),
            }
            let requests = server.requests();
            assert!(requests[0].starts_with("POST /v1/admin/principal-access/group-membership "));
            assert!(
                requests[0]
                    .to_lowercase()
                    .contains("authorization: bearer service-secret")
            );
            let body = requests[0].split_once("\r\n\r\n").unwrap().1;
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(body).unwrap(),
                serde_json::to_value(&query).unwrap()
            );
        }
    }
}
