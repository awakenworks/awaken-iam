//! HTTP projection of ADR-0032 public discovery, local-password,
//! `/v1/me/scoped-roles` self observation, and administrative tenant login /
//! IdP connection routes.

use super::*;
use crate::TenantAuthTransport;
use awaken_iam_contract::{
    AccountId, AdminSetLocalPasswordRequest, ChangeLocalPasswordRequest, ClientLoginPolicy,
    ConnectionSubjectMapping, ConnectionSubjectsQuery, CreateTenantIdpConnection,
    LocalPasswordLoginRequest, LocalPasswordLoginResponse, LocalPasswordStatusView,
    LoginDiscoveryRequest, LoginDiscoveryResponse, MeScopedRolesView, OrgId,
    OrganizationLoginPolicy, ScopedRolesQuery, TenantIdpConnectionView,
    UpdateOrganizationLoginPolicy, UpdateTenantIdpConnection,
};

impl HttpAuthzTransport {
    fn segments_url(
        &self,
        base_path: &str,
        segments: &[&str],
    ) -> Result<reqwest::Url, RemoteError> {
        let mut url = reqwest::Url::parse(&self.url(base_path))
            .map_err(|error| RemoteError::new(error.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| RemoteError::new("IAM base URL cannot carry path segments".into()))?
            .extend(segments);
        Ok(url)
    }

    fn decode_created_or_ok<T: serde::de::DeserializeOwned>(
        response: Response,
    ) -> Result<T, RemoteError> {
        let status = response.status();
        if status != StatusCode::OK && status != StatusCode::CREATED {
            return Err(RemoteError::response(
                status.as_u16(),
                format!("unexpected status {status}"),
            ));
        }
        response
            .json::<T>()
            .map_err(|err| RemoteError::new(format!("decode response: {err}")))
    }

    fn decode_empty_success(response: Response) -> Result<(), RemoteError> {
        let status = response.status();
        if status == StatusCode::NO_CONTENT || status == StatusCode::OK {
            return Ok(());
        }
        Err(RemoteError::response(
            status.as_u16(),
            format!("unexpected status {status}"),
        ))
    }
}

impl TenantAuthTransport for HttpAuthzTransport {
    fn discover_login(
        &self,
        request: &LoginDiscoveryRequest,
    ) -> Result<LoginDiscoveryResponse, RemoteError> {
        // Public endpoint: do not attach service credentials or audience headers.
        let response = self
            .client
            .post(self.url("/v1/auth/discover"))
            .json(request)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn local_password_login(
        &self,
        request: &LocalPasswordLoginRequest,
    ) -> Result<LocalPasswordLoginResponse, RemoteError> {
        // Public credential submission: single attempt, no service credentials.
        let response = self
            .client
            .post(self.url("/v1/auth/local-password/login"))
            .json(request)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn change_local_password(
        &self,
        session_cookie: &str,
        request: &ChangeLocalPasswordRequest,
    ) -> Result<LocalPasswordStatusView, RemoteError> {
        // Self-service password rotation uses the caller's live session cookie
        // plus the explicit IAM origin required by the server's strict CSRF guard.
        let url = self.url("/v1/auth/local-password/change");
        let origin = reqwest::Url::parse(&url)
            .map_err(|error| RemoteError::new(format!("invalid IAM URL: {error}")))?
            .origin()
            .ascii_serialization();
        let response = self
            .client
            .post(url)
            .header(reqwest::header::COOKIE, session_cookie)
            .header(reqwest::header::ORIGIN, origin)
            .json(request)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn me_scoped_roles(
        &self,
        bearer_token: &str,
        query: &ScopedRolesQuery,
    ) -> Result<MeScopedRolesView, RemoteError> {
        // Direct account bearer only: never leak service token or X-Iam-Audience.
        let response = self
            .client
            .get(self.url("/v1/me/scoped-roles"))
            .query(query)
            .bearer_auth(bearer_token)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn get_org_login_policy(
        &self,
        org_id: &OrgId,
    ) -> Result<Option<OrganizationLoginPolicy>, RemoteError> {
        let url = self.segments_url("/v1/admin/orgs", &[org_id.0.as_str(), "login-policy"])?;
        let response = self.send_with_retry(|| self.client.get(url.clone()))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }

    fn put_org_login_policy(
        &self,
        org_id: &OrgId,
        request: &UpdateOrganizationLoginPolicy,
    ) -> Result<OrganizationLoginPolicy, RemoteError> {
        let url = self.segments_url("/v1/admin/orgs", &[org_id.0.as_str(), "login-policy"])?;
        let response = self.send_with_retry(|| self.client.put(url.clone()).json(request))?;
        Self::decode(response)
    }

    fn list_tenant_idp_connections(
        &self,
        org_id: &OrgId,
    ) -> Result<Vec<TenantIdpConnectionView>, RemoteError> {
        let url = self.segments_url("/v1/admin/orgs", &[org_id.0.as_str(), "idp-connections"])?;
        let response = self.send_with_retry(|| self.client.get(url.clone()))?;
        Self::decode(response)
    }

    fn create_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        request: &CreateTenantIdpConnection,
    ) -> Result<TenantIdpConnectionView, RemoteError> {
        let url = self.segments_url("/v1/admin/orgs", &[org_id.0.as_str(), "idp-connections"])?;
        let response = self.send_with_retry(|| self.client.post(url.clone()).json(request))?;
        Self::decode_created_or_ok(response)
    }

    fn update_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        connection_id: &str,
        request: &UpdateTenantIdpConnection,
    ) -> Result<TenantIdpConnectionView, RemoteError> {
        let url = self.segments_url(
            "/v1/admin/orgs",
            &[org_id.0.as_str(), "idp-connections", connection_id],
        )?;
        let response = self.send_with_retry(|| self.client.put(url.clone()).json(request))?;
        Self::decode(response)
    }

    fn delete_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        connection_id: &str,
    ) -> Result<(), RemoteError> {
        let url = self.segments_url(
            "/v1/admin/orgs",
            &[org_id.0.as_str(), "idp-connections", connection_id],
        )?;
        let response = self.send_with_retry(|| self.client.delete(url.clone()))?;
        Self::decode_empty_success(response)
    }

    fn query_connection_subjects(
        &self,
        org_id: &OrgId,
        query: &ConnectionSubjectsQuery,
    ) -> Result<Vec<ConnectionSubjectMapping>, RemoteError> {
        let url = self.segments_url(
            "/v1/admin/orgs",
            &[org_id.0.as_str(), "connection-subjects", "query"],
        )?;
        let response = self.send_with_retry(|| self.client.post(url.clone()).json(query))?;
        Self::decode(response)
    }

    fn admin_set_local_password(
        &self,
        account_id: &AccountId,
        request: &AdminSetLocalPasswordRequest,
    ) -> Result<LocalPasswordStatusView, RemoteError> {
        let url = self.segments_url(
            "/v1/admin/accounts",
            &[account_id.0.as_str(), "local-password"],
        )?;
        let response = self.send_with_retry(|| self.client.post(url.clone()).json(request))?;
        Self::decode(response)
    }

    fn admin_delete_local_password(&self, account_id: &AccountId) -> Result<(), RemoteError> {
        let url = self.segments_url(
            "/v1/admin/accounts",
            &[account_id.0.as_str(), "local-password"],
        )?;
        let response = self.send_with_retry(|| self.client.delete(url.clone()))?;
        Self::decode_empty_success(response)
    }

    fn admin_get_local_password_status(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<LocalPasswordStatusView>, RemoteError> {
        let url = self.segments_url(
            "/v1/admin/accounts",
            &[account_id.0.as_str(), "local-password"],
        )?;
        let response = self.send_with_retry(|| self.client.get(url.clone()))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }

    fn update_oauth_client_login_policy(
        &self,
        client_id: &str,
        policy: &ClientLoginPolicy,
    ) -> Result<ClientLoginPolicy, RemoteError> {
        let url = self.segments_url("/v1/admin/oauth-clients", &[client_id, "login-policy"])?;
        let response = self.send_with_retry(|| self.client.put(url.clone()).json(policy))?;
        Self::decode(response)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Reply, StubServer};
    use super::*;
    use crate::RemoteIamClient;
    use awaken_iam_contract::{
        ExternalSubject, IdentityProviderKey, IdentityProviderKind, LocalPasswordLoginStatus,
        LoginDiscoveryMode, LoginDiscoveryOption, PrincipalRef, ProjectId, ScopeKindFilter,
        ScopeRef, ScopedRoleEntry, Timestamp, VerifiedDomain, WeComSubjectMode, WorkspaceId,
    };

    fn synthetic(parts: &[&str]) -> String {
        parts.join("-")
    }

    fn configured(server: &StubServer) -> RemoteIamClient<HttpAuthzTransport> {
        let svc_bearer = synthetic(&["svc", "admin", "cred"]);
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_service_token(svc_bearer)
                .with_audience("admin-console")
                .with_max_retries(0)
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap();
        RemoteIamClient::new(transport)
    }

    fn sample_org_policy() -> OrganizationLoginPolicy {
        OrganizationLoginPolicy {
            org_id: OrgId("acme".into()),
            verified_domains: vec![VerifiedDomain {
                domain: "acme.example".into(),
                verified_at: Timestamp("2026-12-13T00:00:00Z".into()),
            }],
            enforce_sso: true,
            allow_local_password: false,
            allow_platform_providers: false,
            public_sso_discovery: true,
            enabled_connection_ids: vec!["feishu-main".into()],
            default_connection_id: Some("feishu-main".into()),
            version: 2,
            updated_at: Timestamp("2026-12-13T00:00:00Z".into()),
        }
    }

    fn sample_connection_view() -> TenantIdpConnectionView {
        TenantIdpConnectionView {
            id: "feishu-main".into(),
            org_id: OrgId("acme".into()),
            provider_key: IdentityProviderKey("tenant:acme:feishu-main".into()),
            kind: IdentityProviderKind::Feishu,
            display_name: "Feishu SSO".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            client_id: "cli_acme".into(),
            agent_id: None,
            tenant_key: Some("tenant_acme".into()),
            wecom_subject_mode: None,
            scopes: vec!["openid".into()],
            callback_uri: "https://iam.test/v1/auth/callback/tenant:acme:feishu-main".into(),
            credential_configured: true,
            enabled: true,
            version: 1,
            updated_at: Timestamp("2026-12-13T00:00:00Z".into()),
        }
    }

    fn sample_password_status() -> LocalPasswordStatusView {
        LocalPasswordStatusView {
            account_id: AccountId("zhangwei".into()),
            login_identifier: "zhangwei@acme.example".into(),
            must_change_password: false,
            locked_until: None,
            password_updated_at: Timestamp("2026-12-13T00:00:00Z".into()),
        }
    }

    #[test]
    fn public_discovery_and_local_password_flows_omit_service_credentials() {
        let discover_resp = LoginDiscoveryResponse {
            mode: LoginDiscoveryMode::Sso,
            enforce_sso: true,
            options: vec![LoginDiscoveryOption {
                id: "feishu-main".into(),
                provider_kind: IdentityProviderKind::Feishu,
                label: "Feishu SSO".into(),
                login_path: "/v1/auth/login/tenant:acme:feishu-main".into(),
            }],
        };
        let login_resp = LocalPasswordLoginResponse {
            status: LocalPasswordLoginStatus::Authenticated,
            redirect_to: Some("/app".into()),
            change_password_path: None,
        };
        let status_view = sample_password_status();

        let server = StubServer::start(vec![
            Reply::Ok(serde_json::to_string(&discover_resp).unwrap()),
            Reply::Ok(serde_json::to_string(&login_resp).unwrap()),
            Reply::Ok(serde_json::to_string(&status_view).unwrap()),
            Reply::Status(401),
        ]);
        let client = configured(&server);

        let discover_req = LoginDiscoveryRequest {
            identifier: Some("zhangwei@acme.example".into()),
            org_id: None,
            client_id: Some("web-console".into()),
        };
        assert_eq!(client.discover_login(&discover_req).unwrap(), discover_resp);

        let login_input = synthetic(&["input", "pass", "alpha"]);
        let login_req = LocalPasswordLoginRequest {
            identifier: "zhangwei@acme.example".into(),
            password: login_input.clone(),
            return_to: Some("/app".into()),
            org_id: Some(OrgId("acme".into())),
            client_id: Some("web-console".into()),
        };
        assert_eq!(client.local_password_login(&login_req).unwrap(), login_resp);

        let next_input = synthetic(&["input", "pass", "beta"]);
        let change_req = ChangeLocalPasswordRequest {
            current_password: login_input,
            new_password: next_input,
        };
        let session_cookie = synthetic(&["iam_session=sess", "cookie", "value"]);
        assert_eq!(
            client
                .change_local_password(&session_cookie, &change_req)
                .unwrap(),
            status_view
        );

        // Unauthorized error status is preserved.
        let err = client
            .change_local_password(&session_cookie, &change_req)
            .unwrap_err();
        assert_eq!(err.status(), Some(401));

        // Empty session cookie fails locally before network I/O.
        assert!(client.change_local_password("  ", &change_req).is_err());

        let requests = server.requests();
        assert_eq!(requests.len(), 4);
        assert!(requests[0].starts_with("POST /v1/auth/discover "));
        assert!(requests[1].starts_with("POST /v1/auth/local-password/login "));
        assert!(requests[2].starts_with("POST /v1/auth/local-password/change "));

        for req in &requests {
            let lowered = req.to_ascii_lowercase();
            assert!(!lowered.contains("svc-admin-cred"));
            assert!(!lowered.contains("x-iam-audience"));
        }
        assert!(
            requests[2]
                .to_ascii_lowercase()
                .contains(&format!("cookie: {}", session_cookie.to_ascii_lowercase()))
        );
        assert!(
            requests[2]
                .to_ascii_lowercase()
                .contains(&format!("origin: {}", server.addr.to_ascii_lowercase())),
            "change_local_password must send matching Origin header for strict CSRF guard: {}",
            requests[2]
        );
        let (_, body0) = requests[0].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body0).unwrap(),
            serde_json::to_value(&discover_req).unwrap()
        );
        let (_, body1) = requests[1].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body1).unwrap(),
            serde_json::to_value(&login_req).unwrap()
        );
        let (_, body2) = requests[2].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body2).unwrap(),
            serde_json::to_value(&change_req).unwrap()
        );
    }

    #[test]
    fn me_scoped_roles_sends_caller_bearer_and_query_selectors() {
        let view = MeScopedRolesView {
            principal: PrincipalRef::Account {
                account_id: AccountId("zhangwei".into()),
            },
            policy_version: 14,
            group_ids: vec!["alpha_group".into(), "arch_group".into()],
            bindings: vec![ScopedRoleEntry {
                scope: ScopeRef::Project {
                    workspace_id: WorkspaceId("ws_rd".into()),
                    project_id: ProjectId("proj_1".into()),
                },
                roles: vec!["arch".into(), "dev".into()],
            }],
        };

        let server = StubServer::start(vec![
            Reply::Ok(serde_json::to_string(&view).unwrap()),
            Reply::Status(403),
        ]);
        let client = configured(&server);

        let user_bearer = synthetic(&["user", "access", "jwt"]);
        let query = ScopedRolesQuery {
            scope_kind: Some(ScopeKindFilter::Project),
            resource_type: None,
            org_id: Some(OrgId("acme".into())),
            workspace_id: Some(WorkspaceId("ws_rd".into())),
        };
        assert_eq!(client.me_scoped_roles(&user_bearer, &query).unwrap(), view);

        let denied = client
            .me_scoped_roles(&user_bearer, &ScopedRolesQuery::default())
            .unwrap_err();
        assert_eq!(denied.status(), Some(403));

        // Client-side validation rejects invalid selector combo before any request.
        let invalid = ScopedRolesQuery {
            scope_kind: Some(ScopeKindFilter::Project),
            resource_type: Some("doc".into()),
            ..Default::default()
        };
        assert!(client.me_scoped_roles(&user_bearer, &invalid).is_err());
        assert!(client.me_scoped_roles("", &query).is_err());

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        let first_line = requests[0].lines().next().unwrap();
        assert!(first_line.starts_with("GET /v1/me/scoped-roles?"));
        assert!(first_line.contains("scope_kind=project"));
        assert!(first_line.contains("org_id=acme"));
        assert!(first_line.contains("workspace_id=ws_rd"));
        assert!(!first_line.contains("resource_type="));

        let lowered = requests[0].to_ascii_lowercase();
        assert!(lowered.contains(&format!(
            "authorization: bearer {}",
            user_bearer.to_ascii_lowercase()
        )));
        assert!(!lowered.contains("svc-admin-cred"));
        assert!(!lowered.contains("x-iam-audience"));
    }

    #[test]
    fn admin_org_login_policy_and_idp_connections_round_trip() {
        let policy = sample_org_policy();
        let conn = sample_connection_view();
        let updated_conn = TenantIdpConnectionView {
            display_name: "Feishu Primary".into(),
            version: 2,
            ..conn.clone()
        };
        let mappings = vec![ConnectionSubjectMapping {
            account_id: AccountId("zhangwei".into()),
            external_subject: ExternalSubject("on_feishu_77".into()),
        }];

        let server = StubServer::start(vec![
            Reply::Status(404),
            Reply::Ok(serde_json::to_string(&policy).unwrap()),
            Reply::Ok(serde_json::to_string(&policy).unwrap()),
            Reply::Ok(serde_json::to_string(&vec![conn.clone()]).unwrap()),
            Reply::Body(201, serde_json::to_string(&conn).unwrap()),
            Reply::Ok(serde_json::to_string(&updated_conn).unwrap()),
            Reply::Status(204),
            Reply::Status(409),
            Reply::Ok(serde_json::to_string(&mappings).unwrap()),
        ]);
        let client = configured(&server);
        let org = OrgId("acme".into());

        assert_eq!(client.get_org_login_policy(&org).unwrap(), None);
        assert_eq!(
            client.get_org_login_policy(&org).unwrap(),
            Some(policy.clone())
        );

        let update_policy = UpdateOrganizationLoginPolicy {
            verified_domains: vec!["acme.example".into()],
            enforce_sso: true,
            allow_local_password: false,
            allow_platform_providers: false,
            public_sso_discovery: true,
            enabled_connection_ids: vec!["feishu-main".into()],
            default_connection_id: Some("feishu-main".into()),
            expected_version: Some(1),
        };
        assert_eq!(
            client.put_org_login_policy(&org, &update_policy).unwrap(),
            policy
        );
        assert_eq!(
            client.list_tenant_idp_connections(&org).unwrap(),
            vec![conn.clone()]
        );

        let idp_cred = synthetic(&["idp", "client", "cred"]);
        let create_conn = CreateTenantIdpConnection {
            id: "feishu-main".into(),
            kind: IdentityProviderKind::Feishu,
            display_name: "Feishu SSO".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            client_id: "cli_acme".into(),
            client_secret: idp_cred,
            agent_id: None,
            tenant_key: Some("tenant_acme".into()),
            wecom_subject_mode: Some(WeComSubjectMode::UserId),
            scopes: vec!["openid".into()],
            enabled: true,
        };
        assert_eq!(
            client
                .create_tenant_idp_connection(&org, &create_conn)
                .unwrap(),
            conn
        );

        let update_conn = UpdateTenantIdpConnection {
            display_name: "Feishu Primary".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            client_id: "cli_acme".into(),
            client_secret: None,
            agent_id: None,
            tenant_key: Some("tenant_acme".into()),
            scopes: vec!["openid".into()],
            enabled: true,
            expected_version: 1,
        };
        assert_eq!(
            client
                .update_tenant_idp_connection(&org, "feishu-main", &update_conn)
                .unwrap(),
            updated_conn
        );

        client
            .delete_tenant_idp_connection(&org, "feishu-main")
            .unwrap();
        let conflict = client
            .delete_tenant_idp_connection(&org, "feishu-main")
            .unwrap_err();
        assert_eq!(conflict.status(), Some(409));

        let subj_query = ConnectionSubjectsQuery {
            connection_id: "feishu-main".into(),
        };
        assert_eq!(
            client.query_connection_subjects(&org, &subj_query).unwrap(),
            mappings
        );

        let requests = server.requests();
        assert_eq!(requests.len(), 9);
        assert!(requests[0].starts_with("GET /v1/admin/orgs/acme/login-policy "));
        assert!(requests[1].starts_with("GET /v1/admin/orgs/acme/login-policy "));
        assert!(requests[2].starts_with("PUT /v1/admin/orgs/acme/login-policy "));
        assert!(requests[3].starts_with("GET /v1/admin/orgs/acme/idp-connections "));
        assert!(requests[4].starts_with("POST /v1/admin/orgs/acme/idp-connections "));
        assert!(requests[5].starts_with("PUT /v1/admin/orgs/acme/idp-connections/feishu-main "));
        assert!(requests[6].starts_with("DELETE /v1/admin/orgs/acme/idp-connections/feishu-main "));
        assert!(requests[7].starts_with("DELETE /v1/admin/orgs/acme/idp-connections/feishu-main "));
        assert!(requests[8].starts_with("POST /v1/admin/orgs/acme/connection-subjects/query "));

        for req in &requests {
            let lowered = req.to_ascii_lowercase();
            assert!(lowered.contains("authorization: bearer svc-admin-cred"));
            assert!(lowered.contains("x-iam-audience: admin-console"));
        }
    }

    #[test]
    fn admin_local_password_and_oauth_client_login_policy_round_trip() {
        let status = sample_password_status();
        let client_policy = ClientLoginPolicy {
            allow_org_sso: true,
            allow_platform_providers: false,
            allow_local_password: false,
            pinned_org_id: Some(OrgId("acme".into())),
        };

        let server = StubServer::start(vec![
            Reply::Ok(serde_json::to_string(&status).unwrap()),
            Reply::Ok(serde_json::to_string(&status).unwrap()),
            Reply::Status(404),
            Reply::Status(204),
            Reply::Status(409),
            Reply::Ok(serde_json::to_string(&client_policy).unwrap()),
        ]);
        let client = configured(&server);
        let account = AccountId("zhangwei".into());

        let set_req = AdminSetLocalPasswordRequest {
            login_identifier: "zhangwei@acme.example".into(),
            password: synthetic(&["initial", "pass", "probe"]),
            must_change_password: true,
        };
        assert_eq!(
            client.admin_set_local_password(&account, &set_req).unwrap(),
            status
        );
        assert_eq!(
            client.admin_get_local_password_status(&account).unwrap(),
            Some(status)
        );
        assert_eq!(
            client.admin_get_local_password_status(&account).unwrap(),
            None
        );
        client.admin_delete_local_password(&account).unwrap();
        assert_eq!(
            client
                .admin_delete_local_password(&account)
                .unwrap_err()
                .status(),
            Some(409)
        );
        assert_eq!(
            client
                .update_oauth_client_login_policy("web-client/v1", &client_policy)
                .unwrap(),
            client_policy
        );

        let requests = server.requests();
        assert_eq!(requests.len(), 6);
        assert!(requests[0].starts_with("POST /v1/admin/accounts/zhangwei/local-password "));
        assert!(requests[1].starts_with("GET /v1/admin/accounts/zhangwei/local-password "));
        assert!(requests[2].starts_with("GET /v1/admin/accounts/zhangwei/local-password "));
        assert!(requests[3].starts_with("DELETE /v1/admin/accounts/zhangwei/local-password "));
        assert!(requests[4].starts_with("DELETE /v1/admin/accounts/zhangwei/local-password "));
        assert!(
            requests[5].starts_with("PUT /v1/admin/oauth-clients/web-client%2Fv1/login-policy ")
        );

        for req in &requests {
            let lowered = req.to_ascii_lowercase();
            assert!(lowered.contains("authorization: bearer svc-admin-cred"));
            assert!(lowered.contains("x-iam-audience: admin-console"));
        }
    }
}
