//! Concrete HTTP [`AuthzTransport`] over reqwest's blocking client.
//!
//! This is the production byte-transport for remote mode: it shapes each
//! authorization/entitlement request into the JSON bodies of the remote
//! protocol (`docs/design/remote-protocol.md`), calls the IAM daemon's
//! `/v1` endpoints, and decodes the reasoned response contracts. The surrounding
//! [`RemoteIamClient`](crate::RemoteIamClient) owns the fail-closed contract —
//! it maps any [`RemoteError`] this transport returns to a deny — so this layer
//! concentrates on the parts every consumer would otherwise re-implement:
//! base-url joining, the service-principal bearer, a single request timeout, and
//! a bounded retry of transient (connection / 5xx) failures.
//!
//! The transport is deliberately blocking: [`AuthzTransport`] is a synchronous
//! trait (a product service asks for a decision and waits on it), so a blocking
//! client keeps the seam free of an async runtime requirement at every call
//! site. The client is `Send + Sync` and cheaply cloneable, so one instance is
//! shared across a service's request handlers.

use awaken_iam_contract::ResourceAuthorizationRequest;
use std::path::PathBuf;
use std::time::Duration;

use awaken_iam_contract::{
    AcceptInvitation, AcceptedInvitation, ActivateAuthorizationProfile, AdminMutationAck,
    AuthorizationOutcome, AuthorizationProfile, AuthorizationProfileActivated,
    AuthorizationProfilePublicationState, AuthorizationProfileRetired,
    AuthorizationProfileValidation, AuthorizationRequest, BatchAuthorizationRequest,
    BatchAuthorizationResponse, CreateAuthorizationProfile, CreateDirectoryNode, CreateInvitation,
    DirectoryChildrenQuery, DirectoryChildrenView, DirectoryMutationAck, DirectoryNodeId,
    DirectoryNodeMutationResult, DirectoryNodeView, DirectoryRevisionQuery,
    EnsureProductSpacePlacement, EntitlementCheckResponse, EntitlementRequest, GrantBatch,
    GrantSnapshot, InvitationId, InvitationQuery, InvitationView, IssuedInvitation,
    MembershipQuery, MoveDirectoryNode, NamespaceId, OrgId, OrgPrivacyCommitReceipt, OrgView,
    PolicySnapshot, ProductResourceModelRequest, ProductSpaceLifecycleResult,
    ProductSpacePlacement, ProductSpacePlacementQuery, ProductSpacePlacementResult,
    ProvisionOrganization, ReplaceScopedMemberships, ResendInvitation, ResourceModelRegistered,
    ResourceProvision, ResourceProvisionReceipt, RetireAuthorizationProfile,
    RetireProductSpacePlacement, RoleBindingSnapshot, RoleView, ScopeMembershipQuery,
    SignerSetSnapshot, TokenIntrospectionRequest, TokenIntrospectionResponse, UpdateDirectoryNode,
    UserInfo, WorkspaceOrgEdge,
};
use reqwest::StatusCode;
use reqwest::blocking::{Client, RequestBuilder, Response};

use crate::{AuthzTransport, DirectoryClient, ProvisionTransport, RemoteError};

mod scoped_publication;

/// Default per-request timeout when the caller does not specify one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

/// Default number of *extra* attempts after the first on a transient failure.
pub const DEFAULT_MAX_RETRIES: u32 = 2;

/// Configuration for [`HttpAuthzTransport`].
///
/// `base_url` is the IAM daemon root (e.g. `https://iam.example.com`); the `/v1`
/// paths are appended by the transport. `audience` and `service_token` carry the
/// caller's service-principal identity per the protocol's "auth of the caller"
/// rule — the *transport* principal is the service, while the *subject* travels
/// inside each request body.
#[derive(Debug, Clone)]
pub struct HttpTransportConfig {
    /// Root URL of the IAM daemon, without a trailing `/v1`.
    pub base_url: String,
    /// Audience this caller is scoped to, sent as `X-Iam-Audience` when set.
    pub audience: Option<String>,
    /// Service-principal bearer token, sent as `Authorization: Bearer` when set.
    pub service_token: Option<String>,
    /// File containing the service-principal bearer token. The file is read for
    /// every request attempt so projected credential rotation needs no restart.
    pub service_token_file: Option<PathBuf>,
    /// Per-request timeout (connect + read). Failing closed depends on this
    /// firing, so a remote that hangs cannot wedge a caller indefinitely.
    pub timeout: Duration,
    /// Extra attempts after the first on a transient (connection / 5xx) error.
    pub max_retries: u32,
}

impl HttpTransportConfig {
    /// Configuration pointing at `base_url` with the default timeout and retry
    /// budget and no caller credentials.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            audience: None,
            service_token: None,
            service_token_file: None,
            timeout: DEFAULT_TIMEOUT,
            max_retries: DEFAULT_MAX_RETRIES,
        }
    }

    /// Set the caller's audience scope.
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Set the service-principal bearer token.
    pub fn with_service_token(mut self, token: impl Into<String>) -> Self {
        self.service_token = Some(token.into());
        self
    }

    /// Read the service-principal bearer from `path` for every request attempt.
    pub fn with_service_token_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.service_token_file = Some(path.into());
        self
    }

    /// Set the per-request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the number of extra attempts after the first.
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }
}

/// Concrete HTTP transport for the remote authorization protocol.
///
/// Holds one reqwest blocking [`Client`] (a connection pool) plus the resolved
/// configuration. Construct it once per process and hand it to
/// [`RemoteIamClient::new`](crate::RemoteIamClient::new).
#[derive(Debug, Clone)]
pub struct HttpAuthzTransport {
    client: Client,
    base_url: String,
    audience: Option<String>,
    service_token: Option<String>,
    service_token_file: Option<PathBuf>,
    max_retries: u32,
}

impl HttpAuthzTransport {
    /// The configured authority without caller credentials. Providers whose
    /// URL embeds userinfo, a query or a fragment cannot expose a safe hint.
    /// Equal endpoints do not prove equal or continuous underlying stores.
    pub fn configured_endpoint(&self) -> Option<&str> {
        let parsed = reqwest::Url::parse(&self.base_url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return None;
        }
        Some(&self.base_url)
    }

    /// Build a transport from `config`, constructing the underlying client with
    /// the configured timeout. Fails only if the platform cannot initialise the
    /// TLS/HTTP stack.
    pub fn new(config: HttpTransportConfig) -> Result<Self, RemoteError> {
        Self::validate_credential_source(&config)?;
        let client = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|err| RemoteError::new(format!("build http client: {err}")))?;
        Ok(Self::with_client(client, config))
    }

    /// Build a transport over a caller-provided client, e.g. to share a pool or
    /// inject custom TLS roots. The client's own timeout still applies; the
    /// config's `timeout` field is ignored on this path.
    pub fn with_client(client: Client, config: HttpTransportConfig) -> Self {
        Self {
            client,
            base_url: config.base_url.trim_end_matches('/').to_string(),
            audience: config.audience,
            service_token: config.service_token,
            service_token_file: config.service_token_file,
            max_retries: config.max_retries,
        }
    }

    fn validate_credential_source(config: &HttpTransportConfig) -> Result<(), RemoteError> {
        if config.service_token.is_some() && config.service_token_file.is_some() {
            return Err(RemoteError::new(
                "service_token and service_token_file are mutually exclusive".to_owned(),
            ));
        }
        Ok(())
    }

    /// Join the configured base URL with a `/v1`-rooted path.
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// Attach the caller's audience and bearer headers to a request.
    fn with_headers(&self, mut builder: RequestBuilder) -> Result<RequestBuilder, RemoteError> {
        if self.service_token.is_some() && self.service_token_file.is_some() {
            return Err(RemoteError::new(
                "service_token and service_token_file are mutually exclusive".to_owned(),
            ));
        }
        if let Some(audience) = &self.audience {
            builder = builder.header("X-Iam-Audience", audience);
        }
        let projected_token = self
            .service_token_file
            .as_ref()
            .map(|path| {
                std::fs::read_to_string(path)
                    .map_err(|error| {
                        RemoteError::new(format!(
                            "read service token file {}: {error}",
                            path.display()
                        ))
                    })
                    .and_then(|token| {
                        let token = token.trim().to_owned();
                        if token.is_empty() {
                            Err(RemoteError::new(format!(
                                "service token file {} is empty",
                                path.display()
                            )))
                        } else {
                            Ok(token)
                        }
                    })
            })
            .transpose()?;
        if let Some(token) = projected_token.as_ref().or(self.service_token.as_ref()) {
            builder = builder.bearer_auth(token);
        }
        Ok(builder)
    }

    /// Run `make_request` up to `1 + max_retries` times, retrying only when the
    /// failure is transient (a connection-level error, or a `5xx` response).
    /// Permanent failures (`4xx`, decode errors) are returned immediately so a
    /// misconfigured caller is not masked by retries.
    fn send_with_retry<F>(&self, make_request: F) -> Result<Response, RemoteError>
    where
        F: Fn() -> RequestBuilder,
    {
        let mut attempt = 0;
        loop {
            let result = self.with_headers(make_request())?.send();
            let transient = match &result {
                // A connection/timeout error has no status; treat as transient.
                Err(err) => !err.is_decode(),
                Ok(response) => response.status().is_server_error(),
            };
            if !transient || attempt >= self.max_retries {
                return result.map_err(|err| RemoteError::new(format!("request failed: {err}")));
            }
            attempt += 1;
        }
    }

    fn evaluation_freshness(response: &Response) -> Result<Option<String>, RemoteError> {
        let values = response
            .headers()
            .get_all(awaken_iam_contract::AUTHORIZATION_FRESHNESS_HEADER)
            .iter()
            .collect::<Vec<_>>();
        if values.len() > 1 {
            return Err(RemoteError::new("duplicate authorization freshness".into()));
        }
        let freshness = values
            .first()
            .map(|value| {
                let text = value
                    .to_str()
                    .map_err(|_| RemoteError::new("invalid authorization freshness".into()))?;
                if !text.strip_prefix("iam-fence-v1:").is_some_and(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                }) {
                    return Err(RemoteError::new("invalid authorization freshness".into()));
                }
                Ok(text.to_owned())
            })
            .transpose()?;
        Ok(freshness)
    }

    fn decode_evaluation(
        response: Response,
    ) -> Result<awaken_iam_contract::AuthorizationEvaluation, RemoteError> {
        let freshness = Self::evaluation_freshness(&response)?;
        let outcome: AuthorizationOutcome = Self::decode(response)?;
        if outcome.decision == awaken_iam_contract::AuthorizationDecision::Allow
            && freshness.is_none()
        {
            return Err(RemoteError::new(
                "authorization freshness is unavailable".into(),
            ));
        }
        Ok(awaken_iam_contract::AuthorizationEvaluation { outcome, freshness })
    }

    /// Decode a successful JSON response into `T`, mapping a non-success status
    /// or a decode failure to a [`RemoteError`].
    fn decode<T: serde::de::DeserializeOwned>(response: Response) -> Result<T, RemoteError> {
        let status = response.status();
        if status != StatusCode::OK {
            return Err(RemoteError::response(
                status.as_u16(),
                format!("unexpected status {status}"),
            ));
        }
        response
            .json::<T>()
            .map_err(|err| RemoteError::new(format!("decode response: {err}")))
    }
}

impl AuthzTransport for HttpAuthzTransport {
    fn authorize_resource_evaluation(
        &self,
        request: &ResourceAuthorizationRequest,
    ) -> Result<awaken_iam_contract::AuthorizationEvaluation, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/authorize/resource"))
                .json(request)
        })?;
        Self::decode_evaluation(response)
    }
    fn authorize_personal_delegation_evaluation(
        &self,
        request: &awaken_iam_contract::AuthorizePersonalDelegation,
    ) -> Result<awaken_iam_contract::AuthorizationEvaluation, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/authorize/personal-delegation"))
                .json(request)
        })?;
        Self::decode_evaluation(response)
    }
    fn authorize_personal_delegation(
        &self,
        request: &awaken_iam_contract::AuthorizePersonalDelegation,
    ) -> Result<AuthorizationOutcome, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/authorize/personal-delegation"))
                .json(request)
        })?;
        Self::decode(response)
    }
    fn profile_publication_state(
        &self,
        namespace: &NamespaceId,
    ) -> Result<AuthorizationProfilePublicationState, RemoteError> {
        let mut url = reqwest::Url::parse(&self.url("/v1/authz/profiles"))
            .map_err(|error| RemoteError::new(error.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| RemoteError::new("IAM base URL cannot carry path segments".into()))?
            .push(&namespace.0)
            .push("publication");
        let response = self.send_with_retry(|| self.client.get(url.clone()))?;
        Self::decode(response)
    }
    fn authorize_resource(
        &self,
        request: &ResourceAuthorizationRequest,
    ) -> Result<AuthorizationOutcome, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/authorize/resource"))
                .json(request)
        })?;
        Self::decode(response)
    }
    fn authorize(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationOutcome, RemoteError> {
        let response =
            self.send_with_retry(|| self.client.post(self.url("/v1/authorize")).json(request))?;
        Self::decode(response)
    }

    fn authorize_batch(
        &self,
        request: &BatchAuthorizationRequest,
    ) -> Result<BatchAuthorizationResponse, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/authorize/batch"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn check_entitlement(
        &self,
        request: &EntitlementRequest,
    ) -> Result<EntitlementCheckResponse, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/entitlements/check"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn fetch_snapshot(&self) -> Result<PolicySnapshot, RemoteError> {
        let response = self.send_with_retry(|| self.client.get(self.url("/v1/authz/snapshot")))?;
        Self::decode(response)
    }

    fn fetch_snapshot_since(&self, since: u64) -> Result<Option<PolicySnapshot>, RemoteError> {
        let mut url = reqwest::Url::parse(&self.url("/v1/authz/snapshot"))
            .map_err(|error| RemoteError::new(format!("invalid IAM snapshot URL: {error}")))?;
        url.query_pairs_mut()
            .append_pair("since", &since.to_string());
        let response = self.send_with_retry(|| self.client.get(url.clone()))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }

    fn register_resource_model(
        &self,
        registration: &ProductResourceModelRequest,
    ) -> Result<ResourceModelRegistered, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/authz/resource-model"))
                .json(registration)
        })?;
        Self::decode(response)
    }

    fn fetch_signers(&self, namespace_id: &NamespaceId) -> Result<SignerSetSnapshot, RemoteError> {
        let path = format!("/v1/namespaces/{}/signers", namespace_id.0);
        let response = self.send_with_retry(|| self.client.get(self.url(&path)))?;
        Self::decode(response)
    }

    fn introspect_token(
        &self,
        request: &TokenIntrospectionRequest,
    ) -> Result<TokenIntrospectionResponse, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/tokens/introspect"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn create_org(&self, org: &OrgView) -> Result<AdminMutationAck, RemoteError> {
        let response =
            self.send_with_retry(|| self.client.post(self.url("/v1/admin/orgs")).json(org))?;
        Self::decode(response)
    }

    fn provision_organization(
        &self,
        command: &ProvisionOrganization,
    ) -> Result<AdminMutationAck, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/orgs/provision"))
                .json(command)
        })?;
        Self::decode(response)
    }

    fn list_orgs(&self) -> Result<Vec<OrgView>, RemoteError> {
        let response = self.send_with_retry(|| self.client.get(self.url("/v1/admin/orgs")))?;
        Self::decode(response)
    }

    fn get_org(&self, org_id: &str) -> Result<Option<OrgView>, RemoteError> {
        let path = format!("/v1/admin/orgs/{org_id}");
        let response = self.send_with_retry(|| self.client.get(self.url(&path)))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }

    fn delete_org(&self, org_id: &str) -> Result<AdminMutationAck, RemoteError> {
        // The old route has no identity-bearing receipt. Reject inputs whose
        // URL normalization/decoding could address a DIFFERENT Org before any
        // request; the exact body-based operation supports the original value.
        if org_id.is_empty()
            || org_id.ends_with(' ')
            || matches!(org_id, "." | "..")
            || org_id
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | '?' | '#' | '%'))
        {
            return Err(RemoteError::new(
                "organization identity is not losslessly addressable by legacy DELETE".into(),
            ));
        }
        let path = format!("/v1/admin/orgs/{org_id}");
        let response = self.send_with_retry(|| self.client.delete(self.url(&path)))?;
        Self::decode(response)
    }
    fn erase_org_privacy(&self, org: &OrgId) -> Result<OrgPrivacyCommitReceipt, RemoteError> {
        // Static path + original typed identity body: no path interpolation or
        // alternate Org interpretation, and no downgrade to the legacy DELETE.
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/orgs/privacy-erasure"))
                .json(org)
        })?;
        let receipt: OrgPrivacyCommitReceipt = Self::decode(response)?;
        receipt
            .validate_for(org)
            .map_err(|error| RemoteError::new(error.to_string()))?;
        Ok(receipt)
    }

    fn create_role(&self, role: &RoleView) -> Result<AdminMutationAck, RemoteError> {
        let response =
            self.send_with_retry(|| self.client.post(self.url("/v1/admin/roles")).json(role))?;
        Self::decode(response)
    }

    fn get_role(&self, role_id: &str) -> Result<Option<RoleView>, RemoteError> {
        let path = format!("/v1/admin/roles/{role_id}");
        let response = self.send_with_retry(|| self.client.get(self.url(&path)))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }

    fn issue_grant(&self, grant: &GrantSnapshot) -> Result<AdminMutationAck, RemoteError> {
        let response =
            self.send_with_retry(|| self.client.post(self.url("/v1/admin/grants")).json(grant))?;
        Self::decode(response)
    }

    fn issue_grants(&self, batch: &GrantBatch) -> Result<AdminMutationAck, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/grants/batch"))
                .json(batch)
        })?;
        Self::decode(response)
    }

    fn get_grant(&self, grant_id: &str) -> Result<Option<GrantSnapshot>, RemoteError> {
        let path = format!("/v1/admin/grants/{grant_id}");
        let response = self.send_with_retry(|| self.client.get(self.url(&path)))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }

    fn grant_membership(
        &self,
        binding: &RoleBindingSnapshot,
    ) -> Result<AdminMutationAck, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/memberships"))
                .json(binding)
        })?;
        Self::decode(response)
    }

    fn revoke_membership(
        &self,
        binding: &RoleBindingSnapshot,
    ) -> Result<AdminMutationAck, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .delete(self.url("/v1/admin/memberships"))
                .json(binding)
        })?;
        Self::decode(response)
    }

    fn replace_scoped_memberships(
        &self,
        request: &ReplaceScopedMemberships,
    ) -> Result<AdminMutationAck, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .put(self.url("/v1/admin/memberships/scoped"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn memberships_for_principal(
        &self,
        query: &MembershipQuery,
    ) -> Result<Vec<RoleBindingSnapshot>, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/memberships/query"))
                .json(query)
        })?;
        Self::decode(response)
    }

    fn organization_member_labels(
        &self,
        query: &awaken_iam_contract::OrganizationMemberLabelsQuery,
    ) -> Result<Vec<awaken_iam_contract::OrganizationMemberLabel>, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/memberships/organization-labels"))
                .json(query)
        })?;
        Self::decode(response)
    }

    fn memberships_for_scope(
        &self,
        query: &ScopeMembershipQuery,
    ) -> Result<Vec<RoleBindingSnapshot>, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/memberships/query-scope"))
                .json(query)
        })?;
        Self::decode(response)
    }

    fn create_invitation(
        &self,
        request: &CreateInvitation,
    ) -> Result<IssuedInvitation, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/invitations"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn list_invitations(
        &self,
        query: &InvitationQuery,
    ) -> Result<Vec<InvitationView>, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/invitations/query"))
                .json(query)
        })?;
        Self::decode(response)
    }

    fn revoke_invitation(&self, id: &InvitationId) -> Result<AdminMutationAck, RemoteError> {
        let path = format!("/v1/admin/invitations/{}", id.0);
        let response = self.send_with_retry(|| self.client.delete(self.url(&path)))?;
        Self::decode(response)
    }

    fn resend_invitation(
        &self,
        id: &InvitationId,
        request: &ResendInvitation,
    ) -> Result<IssuedInvitation, RemoteError> {
        let path = format!("/v1/admin/invitations/{}/resend", id.0);
        let response = self.send_with_retry(|| self.client.post(self.url(&path)).json(request))?;
        Self::decode(response)
    }

    fn accept_invitation(
        &self,
        id: &InvitationId,
        request: &AcceptInvitation,
    ) -> Result<AcceptedInvitation, RemoteError> {
        let path = format!("/v1/admin/invitations/{}/accept", id.0);
        let response = self.send_with_retry(|| self.client.post(self.url(&path)).json(request))?;
        Self::decode(response)
    }

    fn userinfo(&self, access_token: &str) -> Result<UserInfo, RemoteError> {
        let response = self
            .client
            .get(self.url("/v1/oauth/userinfo"))
            .bearer_auth(access_token)
            .send()
            .map_err(|error| RemoteError::new(format!("request failed: {error}")))?;
        Self::decode(response)
    }

    fn assign_workspace_org(
        &self,
        edge: &WorkspaceOrgEdge,
    ) -> Result<AdminMutationAck, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/scope/workspace-orgs"))
                .json(edge)
        })?;
        Self::decode(response)
    }

    fn create_profile(
        &self,
        request: &CreateAuthorizationProfile,
    ) -> Result<AuthorizationProfile, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/authz/profiles"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn validate_profile(
        &self,
        namespace: &NamespaceId,
        revision: u64,
    ) -> Result<AuthorizationProfileValidation, RemoteError> {
        let path = format!(
            "/v1/admin/authz/profiles/{}/{revision}/validate",
            namespace.0
        );
        let response = self.send_with_retry(|| self.client.post(self.url(&path)))?;
        Self::decode(response)
    }

    fn activate_profile(
        &self,
        namespace: &NamespaceId,
        revision: u64,
        request: &ActivateAuthorizationProfile,
    ) -> Result<AuthorizationProfileActivated, RemoteError> {
        let path = format!(
            "/v1/admin/authz/profiles/{}/{revision}/activate",
            namespace.0
        );
        let response = self.send_with_retry(|| self.client.post(self.url(&path)).json(request))?;
        Self::decode(response)
    }

    fn rollback_profile(
        &self,
        namespace: &NamespaceId,
        revision: u64,
        request: &ActivateAuthorizationProfile,
    ) -> Result<AuthorizationProfileActivated, RemoteError> {
        let path = format!(
            "/v1/admin/authz/profiles/{}/{revision}/rollback",
            namespace.0
        );
        let response = self.send_with_retry(|| self.client.post(self.url(&path)).json(request))?;
        Self::decode(response)
    }

    fn retire_profile(
        &self,
        namespace: &NamespaceId,
        request: &RetireAuthorizationProfile,
    ) -> Result<AuthorizationProfileRetired, RemoteError> {
        let path = format!("/v1/admin/authz/profiles/{}/retire", namespace.0);
        let response = self.send_with_retry(|| self.client.post(self.url(&path)).json(request))?;
        Self::decode(response)
    }

    fn active_profile(&self, namespace: &NamespaceId) -> Result<AuthorizationProfile, RemoteError> {
        let path = format!("/v1/admin/authz/profiles/{}/active", namespace.0);
        let response = self.send_with_retry(|| self.client.get(self.url(&path)))?;
        Self::decode(response)
    }
}

impl ProvisionTransport for HttpAuthzTransport {
    fn provision(&self, provision: &ResourceProvision) -> Result<(), RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/authz/resource-provision-transactions"))
                .json(provision)
        })?;
        let _: ResourceProvisionReceipt = Self::decode(response)?;
        Ok(())
    }
}

impl DirectoryClient for HttpAuthzTransport {
    fn create_directory_node(
        &self,
        request: &CreateDirectoryNode,
    ) -> Result<DirectoryNodeMutationResult, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/directory/nodes"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn ensure_product_space_placement(
        &self,
        request: &EnsureProductSpacePlacement,
    ) -> Result<ProductSpacePlacementResult, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/directory/product-spaces/ensure"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn retire_product_space_placement(
        &self,
        request: &RetireProductSpacePlacement,
    ) -> Result<ProductSpaceLifecycleResult, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/directory/product-spaces/retire"))
                .json(request)
        })?;
        Self::decode(response)
    }

    fn get_directory_node(
        &self,
        id: &DirectoryNodeId,
    ) -> Result<Option<DirectoryNodeView>, RemoteError> {
        let path = format!("/v1/admin/directory/nodes/{}", id.0);
        let response = self.send_with_retry(|| self.client.get(self.url(&path)))?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }

    fn directory_children(
        &self,
        query: &DirectoryChildrenQuery,
    ) -> Result<DirectoryChildrenView, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .get(self.url("/v1/admin/directory/nodes"))
                .query(query)
        })?;
        Self::decode(response)
    }

    fn directory_revision(&self, query: &DirectoryRevisionQuery) -> Result<u64, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .get(self.url("/v1/admin/directory/revision"))
                .query(query)
        })?;
        Self::decode(response)
    }

    fn move_directory_node(
        &self,
        id: &DirectoryNodeId,
        request: &MoveDirectoryNode,
    ) -> Result<DirectoryMutationAck, RemoteError> {
        let path = format!("/v1/admin/directory/nodes/{}", id.0);
        let response = self.send_with_retry(|| self.client.put(self.url(&path)).json(request))?;
        Self::decode(response)
    }

    fn update_directory_node(
        &self,
        id: &DirectoryNodeId,
        request: &UpdateDirectoryNode,
    ) -> Result<DirectoryMutationAck, RemoteError> {
        let path = format!("/v1/admin/directory/nodes/{}", id.0);
        let response = self.send_with_retry(|| self.client.patch(self.url(&path)).json(request))?;
        Self::decode(response)
    }

    fn archive_directory_node(
        &self,
        id: &DirectoryNodeId,
    ) -> Result<DirectoryMutationAck, RemoteError> {
        let path = format!("/v1/admin/directory/nodes/{}", id.0);
        let response = self.send_with_retry(|| self.client.delete(self.url(&path)))?;
        Self::decode(response)
    }

    fn restore_directory_node(
        &self,
        id: &DirectoryNodeId,
    ) -> Result<DirectoryMutationAck, RemoteError> {
        let path = format!("/v1/admin/directory/nodes/{}/restore", id.0);
        let response = self.send_with_retry(|| self.client.post(self.url(&path)))?;
        Self::decode(response)
    }

    fn product_space_placement(
        &self,
        query: &ProductSpacePlacementQuery,
    ) -> Result<Option<ProductSpacePlacement>, RemoteError> {
        let response = self.send_with_retry(|| {
            self.client
                .post(self.url("/v1/admin/directory/product-spaces/query"))
                .json(query)
        })?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::decode(response).map(Some)
    }
}

#[cfg(test)]
#[path = "http/freshness_tests.rs"]
mod freshness_tests;
#[cfg(test)]
#[path = "http/resource_reads_tests.rs"]
mod resource_reads_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{
        AccountId, ActionKey, AuthorizationDecision, EntitlementDecision, PrincipalRef, ProductId,
        ScopeRef,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    /// What a stub endpoint should answer with for a single request.
    #[derive(Clone)]
    pub(super) enum Reply {
        /// Send `200 OK` with this JSON body.
        Ok(String),
        /// Response metadata alongside the unchanged native outcome JSON.
        Headers(String, Vec<(String, String)>),
        /// Send this status with an empty body (e.g. `500`, `403`).
        Status(u16),
        /// Send this status with this JSON body (a typed refusal).
        Body(u16, String),
    }

    /// A throwaway single-threaded HTTP/1.1 server that answers a scripted list
    /// of replies in order, recording the raw request lines it received. It lets
    /// the transport be exercised end to end (request shaping, retry, decode)
    /// with no network dependency and no extra crates.
    pub(super) struct StubServer {
        pub(super) addr: String,
        requests: Arc<std::sync::Mutex<Vec<String>>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl StubServer {
        pub(super) fn start(replies: Vec<Reply>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let recorded = Arc::clone(&requests);
            let handle = thread::spawn(move || {
                for reply in replies {
                    let (mut stream, _) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(_) => return,
                    };
                    let mut buf = [0u8; 4096];
                    let mut request = Vec::new();
                    // JSON request assertions need the WHOLE existing request,
                    // not whichever prefix one TCP read happens to return. Keep
                    // the same socket/reply/timeout fixture; reqwest supplies a
                    // Content-Length for its serialized JSON bodies.
                    loop {
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buf[..n]);
                        if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n")
                        {
                            let headers = String::from_utf8_lossy(&request[..end]);
                            let content_length = headers
                                .lines()
                                .filter_map(|line| line.split_once(':'))
                                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                                .map(|(_, value)| value.trim().parse::<usize>().unwrap())
                                .unwrap_or(0);
                            if request.len() >= end + 4 + content_length {
                                break;
                            }
                        }
                    }
                    recorded
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&request).to_string());
                    let payload = match reply {
                        Reply::Ok(body) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        ),
                        Reply::Headers(body, headers) => {
                            let metadata = headers
                                .into_iter()
                                .map(|(key, value)| format!("{key}: {value}\r\n"))
                                .collect::<String>();
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{metadata}\r\n{body}",
                                body.len()
                            )
                        }
                        Reply::Status(code) => format!(
                            "HTTP/1.1 {code} STATUS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        ),
                        Reply::Body(code, body) => format!(
                            "HTTP/1.1 {code} STATUS\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        ),
                    };
                    let _ = stream.write_all(payload.as_bytes());
                    let _ = stream.flush();
                }
            });
            Self {
                addr,
                requests,
                handle: Some(handle),
            }
        }

        pub(super) fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for StubServer {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    pub(super) fn transport(server: &StubServer) -> HttpAuthzTransport {
        HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_max_retries(0)
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap()
    }

    #[test]
    fn organization_member_labels_preserve_org_only_request_and_fail_closed() {
        // L6 native DTO + original credential transport -> exact Org POST/decode;
        // forbidden, unavailable, missing endpoint, or malformed body -> error,
        // never a successful empty/partial label set. Original retry policy owns
        // transport attempts; this existing stub uses its standard no-retry setup.
        use crate::RemoteIamClient;
        use awaken_iam_contract::{OrgId, OrganizationMemberLabel, OrganizationMemberLabelsQuery};
        let query = OrganizationMemberLabelsQuery {
            org_id: OrgId("acme".into()),
        };
        for (reply, success) in [
            (
                Reply::Ok(r#"[{"account_id":"ada","display_name":"Ada"},{"account_id":"bob","display_name":null}]"#.into()),
                true,
            ),
            (Reply::Status(403), false),
            (Reply::Status(404), false),
            (Reply::Status(503), false),
            (Reply::Ok("not-json".into()), false),
        ] {
            let server = StubServer::start(vec![reply]);
            let transport = HttpAuthzTransport::new(
                HttpTransportConfig::new(&server.addr)
                    .with_service_token("admin-test")
                    .with_max_retries(0),
            ).unwrap();
            let result = RemoteIamClient::new(transport).organization_member_labels(&query);
            if success {
                assert_eq!(result.unwrap(), vec![
                    OrganizationMemberLabel {
                        account_id: AccountId("ada".into()),
                        display_name: Some("Ada".into()),
                    },
                    OrganizationMemberLabel {
                        account_id: AccountId("bob".into()),
                        display_name: None,
                    },
                ]);
            } else {
                assert!(result.is_err());
            }
            let requests = server.requests();
            assert_eq!(requests.len(), 1);
            assert!(requests[0].starts_with("POST /v1/admin/memberships/organization-labels HTTP/1.1"));
            assert!(requests[0].to_lowercase().contains("authorization: bearer admin-test"));
            let body = requests[0].split_once("\r\n\r\n").unwrap().1;
            assert_eq!(serde_json::from_str::<serde_json::Value>(body).unwrap(), serde_json::json!({"org_id":"acme"}));
        }
    }

    fn auth_request(action: &str) -> AuthorizationRequest {
        AuthorizationRequest::direct(
            PrincipalRef::Account {
                account_id: AccountId("acct_1".into()),
            },
            ActionKey(action.into()),
            ScopeRef::Global,
        )
    }

    #[test]
    fn publication_evidence_is_exact_or_unavailable_never_a_default() {
        use crate::{IamClient, IamClientMode, RemoteIamClient};
        // P1 exact false/true -> evidence. P2 foreign namespace, P3 incomplete
        // or malformed body, P4 unsupported/failed endpoint -> unavailable.
        // Existing transport tests own timeout/retry/rotating-file behavior;
        // this query must use that same transport and credential resolution.
        for (reply, expected) in [
            (
                Reply::Ok(
                    r#"{"namespace":"example.business","has_published_revision":false}"#.into(),
                ),
                Some(false),
            ),
            (
                Reply::Ok(
                    r#"{"namespace":"example.business","has_published_revision":true}"#.into(),
                ),
                Some(true),
            ),
            (
                Reply::Ok(r#"{"namespace":"other","has_published_revision":false}"#.into()),
                None,
            ),
            (
                Reply::Ok(r#"{"namespace":"example.business"}"#.into()),
                None,
            ),
            (Reply::Ok("not-json".into()), None),
            (Reply::Status(404), None),
            (Reply::Status(500), None),
        ] {
            let server = StubServer::start(vec![reply]);
            let transport = HttpAuthzTransport::new(
                HttpTransportConfig::new(&server.addr)
                    .with_audience("example-service")
                    .with_service_token("test-service")
                    .with_max_retries(0),
            )
            .unwrap();
            let client = RemoteIamClient::new(transport);
            // A borrowed mode-switch client must preserve the same capability;
            // it cannot turn an unsupported/error response into false.
            let mode: IamClientMode<
                &RemoteIamClient<HttpAuthzTransport>,
                &RemoteIamClient<HttpAuthzTransport>,
            > = IamClientMode::Remote(&client);
            let result = IamClient::profile_publication_state(
                &mode,
                &NamespaceId("example.business".into()),
            );
            match expected {
                Some(expected) => assert_eq!(result.unwrap().has_published_revision, expected),
                None => assert_eq!(result, Err(crate::IamDecisionError::Unavailable)),
            }
            let requests = server.requests();
            assert_eq!(requests.len(), 1);
            assert!(
                requests[0].starts_with("GET /v1/authz/profiles/example.business/publication ")
            );
            let headers = requests[0].to_ascii_lowercase();
            assert!(headers.contains("x-iam-audience: example-service"));
            assert!(headers.contains("authorization: bearer test-service"));
        }
    }

    #[test]
    fn publication_namespace_is_one_encoded_path_segment() {
        // U1 a namespace containing separators must remain data, not a new
        // endpoint or query. Its echoed identity still has to match exactly.
        let namespace = NamespaceId("example/with space".into());
        let server = StubServer::start(vec![Reply::Ok(
            serde_json::json!({
                "namespace": namespace, "has_published_revision": false,
            })
            .to_string(),
        )]);
        let client = crate::RemoteIamClient::new(transport(&server));
        assert!(
            !client
                .profile_publication_state(&namespace)
                .unwrap()
                .has_published_revision
        );
        assert!(
            server.requests()[0]
                .starts_with("GET /v1/authz/profiles/example%2Fwith%20space/publication ")
        );
    }

    #[test]
    fn authorize_posts_request_and_decodes_outcome() {
        let body = r#"{"decision":"allow","reason":"allowed_by_grant","matched_grants":["g1"],"matched_roles":[]}"#;
        let server = StubServer::start(vec![Reply::Ok(body.into())]);
        let transport = transport(&server);

        let outcome = transport.authorize(&auth_request("pack.read")).unwrap();
        assert_eq!(outcome.decision, AuthorizationDecision::Allow);
        assert_eq!(outcome.matched_grants, vec!["g1".to_string()]);

        drop(transport);
        let recorded = server.requests();
        assert!(recorded[0].starts_with("POST /v1/authorize "));
        assert!(recorded[0].contains("pack.read"));
    }

    #[test]
    fn iam_admin_uses_the_canonical_admin_paths() {
        let binding_json = r#"[{"principal":{"kind":"account","account_id":"acct_1"},"role_id":"tenant-admin","scope":{"kind":"org","org_id":"acme"}}]"#;
        let server = StubServer::start(vec![
            Reply::Ok(r#"{"version":2}"#.into()),
            Reply::Ok(r#"[{"id":"acme","owner":{"kind":"account","account_id":"acct_1"},"created_at":"t","updated_at":"t"}]"#.into()),
            Reply::Ok(r#"{"version":3}"#.into()),
            Reply::Ok(r#"{"id":"tenant-admin","display_name":"Tenant administrator","action_patterns":["awaken.cloud::*"],"created_at":"t","updated_at":"t"}"#.into()),
            Reply::Ok(r#"{"version":4}"#.into()),
            Reply::Ok(binding_json.into()),
            Reply::Ok(r#"{"version":5}"#.into()),
        ]);
        let transport = transport(&server);
        let principal = PrincipalRef::Account {
            account_id: AccountId("acct_1".into()),
        };
        transport
            .create_org(&OrgView {
                id: awaken_iam_contract::OrgId("acme".into()),
                display_name: None,
                owner: principal.clone(),
                created_at: awaken_iam_contract::Timestamp("t".into()),
                updated_at: awaken_iam_contract::Timestamp("t".into()),
            })
            .unwrap();
        assert_eq!(
            transport.list_orgs().unwrap(),
            vec![OrgView {
                id: awaken_iam_contract::OrgId("acme".into()),
                display_name: None,
                owner: principal.clone(),
                created_at: awaken_iam_contract::Timestamp("t".into()),
                updated_at: awaken_iam_contract::Timestamp("t".into()),
            }]
        );
        transport
            .create_role(&RoleView {
                id: "tenant-admin".into(),
                display_name: Some("Tenant administrator".into()),
                action_patterns: vec!["awaken.cloud::*".into()],
                created_at: awaken_iam_contract::Timestamp("t".into()),
                updated_at: awaken_iam_contract::Timestamp("t".into()),
            })
            .unwrap();
        assert_eq!(
            transport.get_role("tenant-admin").unwrap().unwrap().id,
            "tenant-admin"
        );
        let binding = RoleBindingSnapshot {
            principal: principal.clone(),
            role_id: "tenant-admin".into(),
            scope: ScopeRef::Org {
                org_id: awaken_iam_contract::OrgId("acme".into()),
            },
        };
        transport.grant_membership(&binding).unwrap();
        assert_eq!(
            transport
                .memberships_for_principal(&MembershipQuery { principal })
                .unwrap(),
            vec![binding]
        );
        transport
            .assign_workspace_org(&WorkspaceOrgEdge {
                workspace_id: awaken_iam_contract::WorkspaceId("ws_flow".into()),
                org_id: awaken_iam_contract::OrgId("acme".into()),
            })
            .unwrap();

        let requests = server.requests();
        assert!(requests[0].starts_with("POST /v1/admin/orgs "));
        assert!(requests[1].starts_with("GET /v1/admin/orgs "));
        assert!(requests[2].starts_with("POST /v1/admin/roles "));
        assert!(requests[3].starts_with("GET /v1/admin/roles/tenant-admin "));
        assert!(requests[4].starts_with("POST /v1/admin/memberships "));
        assert!(requests[5].starts_with("POST /v1/admin/memberships/query "));
        assert!(requests[6].starts_with("POST /v1/admin/scope/workspace-orgs "));
    }

    #[test]
    fn directory_client_uses_every_canonical_remote_route() {
        // Cause-effect route table: one call for create/ensure/retire/get/children/
        // revision/move/update/archive/restore/placement -> exactly one request
        // with the canonical HTTP verb/path and one decoded typed result. A
        // missing implementation cannot compile because DirectoryClient has no
        // default unsupported methods.
        let node = r#"{"id":"node-a","org_id":"acme","name":"Team","slug":"team","created_at":"t","updated_at":"t"}"#;
        let server = StubServer::start(vec![
            Reply::Ok(format!(r#"{{"revision":2,"node":{node}}}"#)),
            Reply::Ok(format!(r#"{{"revision":2,"node":{node},"placement":{{"product_space":{{"product_id":"agents","space_id":"workspace/a"}},"org_id":"acme","node_id":"node-a"}},"created":false}}"#)),
            Reply::Ok(format!(r#"{{"revision":3,"node":{node},"placement":{{"product_space":{{"product_id":"agents","space_id":"workspace/a"}},"org_id":"acme","node_id":"node-a","status":"retired"}},"changed":true}}"#)),
            Reply::Ok(node.into()),
            Reply::Ok(format!(r#"{{"org_id":"acme","revision":2,"nodes":[{node}]}}"#)),
            Reply::Ok("2".into()),
            Reply::Ok(r#"{"revision":3}"#.into()),
            Reply::Ok(r#"{"revision":4}"#.into()),
            Reply::Ok(r#"{"revision":5}"#.into()),
            Reply::Ok(r#"{"revision":6}"#.into()),
            Reply::Ok(r#"{"product_space":{"product_id":"agents","space_id":"workspace/a"},"org_id":"acme","node_id":"node-a"}"#.into()),
        ]);
        let transport = transport(&server);
        let org_id = awaken_iam_contract::OrgId("acme".into());
        let product_space = awaken_iam_contract::ProductSpaceRef {
            product_id: ProductId::new("agents").unwrap(),
            space_id: "workspace/a".into(),
        };
        transport
            .create_directory_node(&CreateDirectoryNode {
                org_id: org_id.clone(),
                parent_id: None,
                name: "Team".into(),
                preferred_slug: "team".into(),
                description: None,
            })
            .unwrap();
        transport
            .ensure_product_space_placement(&EnsureProductSpacePlacement {
                product_space: product_space.clone(),
                org_id: org_id.clone(),
                parent_product_space: None,
                name: "Team".into(),
                preferred_slug: "team".into(),
                description: None,
            })
            .unwrap();
        transport
            .retire_product_space_placement(&RetireProductSpacePlacement {
                product_space: product_space.clone(),
                org_id: org_id.clone(),
            })
            .unwrap();
        transport
            .get_directory_node(&DirectoryNodeId("node-a".into()))
            .unwrap();
        transport
            .directory_children(&DirectoryChildrenQuery {
                org_id: org_id.clone(),
                parent_id: None,
            })
            .unwrap();
        assert_eq!(
            transport
                .directory_revision(&DirectoryRevisionQuery {
                    org_id: org_id.clone(),
                })
                .unwrap(),
            2
        );
        transport
            .move_directory_node(
                &DirectoryNodeId("node-a".into()),
                &MoveDirectoryNode { parent_id: None },
            )
            .unwrap();
        transport
            .update_directory_node(
                &DirectoryNodeId("node-a".into()),
                &UpdateDirectoryNode {
                    name: "Platform Team".into(),
                    slug: "platform".into(),
                    description: None,
                },
            )
            .unwrap();
        transport
            .archive_directory_node(&DirectoryNodeId("node-a".into()))
            .unwrap();
        transport
            .restore_directory_node(&DirectoryNodeId("node-a".into()))
            .unwrap();
        transport
            .product_space_placement(&ProductSpacePlacementQuery {
                org_id,
                product_space,
            })
            .unwrap();

        let requests = server.requests();
        let routes = [
            "POST /v1/admin/directory/nodes ",
            "POST /v1/admin/directory/product-spaces/ensure ",
            "POST /v1/admin/directory/product-spaces/retire ",
            "GET /v1/admin/directory/nodes/node-a ",
            "GET /v1/admin/directory/nodes?org_id=acme ",
            "GET /v1/admin/directory/revision?org_id=acme ",
            "PUT /v1/admin/directory/nodes/node-a ",
            "PATCH /v1/admin/directory/nodes/node-a ",
            "DELETE /v1/admin/directory/nodes/node-a ",
            "POST /v1/admin/directory/nodes/node-a/restore ",
            "POST /v1/admin/directory/product-spaces/query ",
        ];
        assert_eq!(requests.len(), routes.len());
        for (request, route) in requests.iter().zip(routes) {
            assert!(request.starts_with(route), "{request}");
        }
    }

    #[test]
    fn missing_role_is_an_empty_canonical_query() {
        let server = StubServer::start(vec![Reply::Status(404)]);
        assert_eq!(transport(&server).get_role("missing").unwrap(), None);
    }

    #[test]
    fn scoped_membership_replacement_uses_the_atomic_admin_path() {
        // Transport rule: one typed replacement command must produce one PUT
        // to the atomic PAP route. No client-side DELETE+POST compatibility
        // sequence is permitted because it would expose a denial window.
        let server = StubServer::start(vec![Reply::Ok(r#"{"version":8}"#.into())]);
        let request = ReplaceScopedMemberships {
            principal: PrincipalRef::Account {
                account_id: AccountId("acct_1".into()),
            },
            scope: ScopeRef::Workspace {
                workspace_id: awaken_iam_contract::WorkspaceId("workspace-a".into()),
            },
            managed_role_ids: vec!["product:member".into(), "product:admin".into()],
            replacement_role_ids: vec!["product:admin".into()],
        };
        assert_eq!(
            transport(&server)
                .replace_scoped_memberships(&request)
                .unwrap()
                .version,
            8
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("PUT /v1/admin/memberships/scoped "));
        assert!(requests[0].contains("product:admin"));
    }

    #[test]
    fn missing_org_is_an_empty_canonical_query() {
        let server = StubServer::start(vec![Reply::Status(404)]);
        assert_eq!(transport(&server).get_org("missing").unwrap(), None);
    }

    #[test]
    fn strict_privacy_receipt_is_exact_versioned_and_never_downgrades() {
        use crate::RemoteIamClient;
        // CF2 transport table: T1 matching format/Org/stored<=current -> data;
        // T2 missing/unknown format, foreign Org, reversed version or legacy
        // ack -> error; T3 old endpoint unsupported -> error with NO DELETE
        // fallback. Same original auth/TLS/retry/timeout transport is exercised.
        let org = OrgId("org/../foreign?x#z".into());
        let valid = OrgPrivacyCommitReceipt {
            receipt_version: awaken_iam_contract::ORG_PRIVACY_RECEIPT_VERSION,
            org_id: org.clone(),
            changed: false,
            admission_changed: false,
            confirmed_organization: true,
            erasure_version: 2,
            observed_policy_version: 7,
        };
        let mut missing = serde_json::to_value(&valid).unwrap();
        missing.as_object_mut().unwrap().remove("receipt_version");
        let mut unknown = valid.clone();
        unknown.receipt_version = 2;
        let mut foreign = valid.clone();
        foreign.org_id = OrgId("foreign".into());
        let mut reversed = valid.clone();
        reversed.observed_policy_version = 1;
        for (reply, accepted) in [
            (Reply::Ok(serde_json::to_string(&valid).unwrap()), true),
            (Reply::Ok(missing.to_string()), false),
            (Reply::Ok(serde_json::to_string(&unknown).unwrap()), false),
            (Reply::Ok(serde_json::to_string(&foreign).unwrap()), false),
            (Reply::Ok(serde_json::to_string(&reversed).unwrap()), false),
            (Reply::Ok(r#"{"version":7}"#.into()), false),
            (Reply::Status(404), false),
        ] {
            let server = StubServer::start(vec![reply]);
            let client = RemoteIamClient::new(transport(&server));
            assert_eq!(client.erase_org_privacy(&org).is_ok(), accepted);
            let requests = server.requests();
            assert_eq!(requests.len(), 1, "T2/T3 no downgrade/recovery effects");
            assert!(
                requests[0].starts_with("POST /v1/admin/orgs/privacy-erasure "),
                "T1 static path preserves raw identity only in typed body"
            );
            assert!(!requests[0].starts_with("DELETE "), "T3");
        }
    }

    #[test]
    fn legacy_destructive_path_refuses_ambiguous_identity_before_network_effects() {
        // T4 raw slash/dot/query/fragment/percent/control normalization could
        // target a foreign Org, and the old {version} ack cannot detect it.
        // Actual unaccepted socket proves refusal BEFORE HTTP; safe original
        // identity/path/JSON remain covered by the unchanged old golden test.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new(format!("http://{}", listener.local_addr().unwrap()))
                .with_max_retries(0),
        )
        .unwrap();
        for org in [
            "",
            "x ",
            ".",
            "..",
            "x/../foreign",
            "x?foreign",
            "x#foreign",
            "x%2fforeign",
            "x\\foreign",
            "x\tforeign",
        ] {
            assert!(
                transport
                    .delete_org(org)
                    .unwrap_err()
                    .message()
                    .contains("not losslessly addressable")
            );
            assert!(
                matches!(listener.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock),
                "T4 no transport effect"
            );
        }
    }

    #[test]
    fn organization_deletion_uses_the_canonical_admin_path() {
        // Cause/effect decision table:
        // R1 existing org + 2xx ack -> one DELETE to the canonical PAP route,
        //    return the decoded version (covered here);
        // R2 non-2xx response -> RemoteError, never synthesize success
        //    (covered by `non_success_status_is_an_error` for shared decoding);
        // R3 transient 5xx -> bounded shared retry
        //    (covered by `retries_transient_server_error_then_succeeds`).
        // Constraint: deletion must not become a GET-then-DELETE sequence in
        // this transport; idempotency belongs to the application caller.
        let server = StubServer::start(vec![Reply::Ok(r#"{"version":9}"#.into())]);

        assert_eq!(transport(&server).delete_org("acme").unwrap().version, 9);
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("DELETE /v1/admin/orgs/acme "));
    }

    #[test]
    fn grant_pap_uses_the_canonical_admin_paths() {
        let grant_json = r#"{"id":"tenant-admin-console","subject":{"kind":"role","role_id":"tenant-admin"},"action_pattern":"console.tenant.admin.access","scope":{"kind":"global"},"effect":"allow"}"#;
        let server = StubServer::start(vec![
            Reply::Ok(r#"{"version":6}"#.into()),
            Reply::Ok(grant_json.into()),
            Reply::Ok(r#"{"version":7}"#.into()),
        ]);
        let grant = GrantSnapshot {
            id: "tenant-admin-console".into(),
            subject: awaken_iam_contract::GrantSubjectRef::Role {
                role_id: "tenant-admin".into(),
            },
            action_pattern: "console.tenant.admin.access".into(),
            scope: ScopeRef::Global,
            effect: awaken_iam_contract::GrantEffect::Allow,
        };
        let transport = transport(&server);
        transport.issue_grant(&grant).unwrap();
        assert_eq!(transport.get_grant(&grant.id).unwrap(), Some(grant.clone()));
        let batch = GrantBatch {
            grants: vec![grant],
        };
        assert_eq!(transport.issue_grants(&batch).unwrap().version, 7);

        let requests = server.requests();
        assert!(requests[0].starts_with("POST /v1/admin/grants "));
        assert!(requests[1].starts_with("GET /v1/admin/grants/tenant-admin-console "));
        assert!(requests[2].starts_with("POST /v1/admin/grants/batch "));
    }

    #[test]
    fn entitlement_check_decodes_decision() {
        let body = r#"{"decision":"allow","reason":"plan_entitles"}"#;
        let server = StubServer::start(vec![Reply::Ok(body.into())]);
        let transport = transport(&server);

        let response = transport
            .check_entitlement(&EntitlementRequest {
                principal: PrincipalRef::Account {
                    account_id: AccountId("acct_1".into()),
                },
                entitlement: "pack.read".into(),
                resource: None,
            })
            .unwrap();
        assert_eq!(response.decision, EntitlementDecision::Allow);

        drop(transport);
        assert!(server.requests()[0].starts_with("POST /v1/entitlements/check "));
    }

    #[test]
    fn snapshot_is_fetched_with_get() {
        let body = r#"{"version":7,"grants":[],"role_bindings":[],"scope_graph":{"namespace_orgs":[],"workspace_orgs":[],"resource_parents":[]}}"#;
        let server = StubServer::start(vec![Reply::Ok(body.into())]);
        let transport = transport(&server);

        assert_eq!(transport.fetch_snapshot().unwrap().version, 7);

        drop(transport);
        assert!(server.requests()[0].starts_with("GET /v1/authz/snapshot "));
    }

    #[test]
    fn non_success_status_is_a_transport_error() {
        let server = StubServer::start(vec![Reply::Status(403)]);
        let transport = transport(&server);
        let err = transport.authorize(&auth_request("pack.read")).unwrap_err();
        assert!(
            err.message().contains("403"),
            "unexpected error: {}",
            err.message()
        );
    }

    #[test]
    fn server_error_is_retried_then_succeeds() {
        let body =
            r#"{"decision":"deny","reason":"default_deny","matched_grants":[],"matched_roles":[]}"#;
        let server = StubServer::start(vec![Reply::Status(503), Reply::Ok(body.into())]);
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_max_retries(1)
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap();

        let outcome = transport.authorize(&auth_request("pack.delete")).unwrap();
        assert_eq!(outcome.decision, AuthorizationDecision::Deny);

        drop(transport);
        assert_eq!(
            server.requests().len(),
            2,
            "the 503 should have been retried"
        );
    }

    #[test]
    fn retries_are_bounded_and_then_fail_closed() {
        // Two 500s but only one retry: the transport gives up and surfaces the
        // error, which the RemoteIamClient turns into a deny.
        let server = StubServer::start(vec![Reply::Status(500), Reply::Status(500)]);
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_max_retries(1)
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap();

        let err = transport.authorize(&auth_request("pack.read")).unwrap_err();
        assert!(
            err.message().contains("500"),
            "unexpected error: {}",
            err.message()
        );

        drop(transport);
        assert_eq!(
            server.requests().len(),
            2,
            "first attempt plus exactly one retry"
        );
    }

    #[test]
    fn headers_carry_the_service_principal() {
        let body = r#"{"decision":"allow","reason":"allowed_by_grant","matched_grants":[],"matched_roles":[]}"#;
        let server = StubServer::start(vec![Reply::Ok(body.into())]);
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_audience("packs-service")
                .with_service_token("svc-token-abc")
                .with_max_retries(0),
        )
        .unwrap();

        transport.authorize(&auth_request("pack.read")).unwrap();

        drop(transport);
        let recorded = server.requests();
        assert!(recorded[0].contains("x-iam-audience: packs-service"));
        assert!(recorded[0].contains("authorization: Bearer svc-token-abc"));
    }

    #[test]
    fn projected_service_token_is_reloaded_for_each_request() {
        let body = r#"{"decision":"allow","reason":"allowed_by_grant","matched_grants":[],"matched_roles":[]}"#;
        let server = StubServer::start(vec![Reply::Ok(body.into()), Reply::Ok(body.into())]);
        let test_name: String = std::thread::current()
            .name()
            .unwrap_or("test")
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || character == '-' {
                    character
                } else {
                    '_'
                }
            })
            .collect();
        let path = std::env::temp_dir().join(format!(
            "awaken-iam-service-token-{}-{}",
            std::process::id(),
            test_name
        ));
        std::fs::write(&path, "first-token\n").unwrap();
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new(&server.addr)
                .with_service_token_file(&path)
                .with_max_retries(0),
        )
        .unwrap();

        transport.authorize(&auth_request("pack.read")).unwrap();
        std::fs::write(&path, "second-token\n").unwrap();
        transport.authorize(&auth_request("pack.read")).unwrap();

        drop(transport);
        let recorded = server.requests();
        assert!(recorded[0].contains("authorization: Bearer first-token"));
        assert!(recorded[1].contains("authorization: Bearer second-token"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalid_projected_service_token_fails_before_network_io() {
        let missing = std::env::temp_dir().join(format!(
            "awaken-iam-missing-service-token-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing);
        let transport = HttpAuthzTransport::new(
            HttpTransportConfig::new("http://127.0.0.1:9")
                .with_service_token_file(&missing)
                .with_max_retries(0),
        )
        .unwrap();
        let error = transport.authorize(&auth_request("pack.read")).unwrap_err();
        assert!(error.message().contains("read service token file"));

        std::fs::write(&missing, " \n").unwrap();
        let error = transport.authorize(&auth_request("pack.read")).unwrap_err();
        assert!(error.message().contains("is empty"));
        std::fs::remove_file(missing).unwrap();
    }

    #[test]
    fn static_and_projected_service_tokens_are_rejected_as_duplicate_sources() {
        let error = HttpAuthzTransport::new(
            HttpTransportConfig::new("http://127.0.0.1:9")
                .with_service_token("static")
                .with_service_token_file("/projected/token"),
        )
        .unwrap_err();
        assert!(error.message().contains("mutually exclusive"));
    }

    #[test]
    fn introspect_token_posts_to_introspect_path_and_decodes_response() {
        use awaken_iam_contract::{ApiTokenStatus, TokenIntrospectionRequest, WorkspaceId};
        let body = r#"{"principal":{"kind":"service","service_id":"ci"},"workspace":"ws_1","status":"active"}"#;
        let server = StubServer::start(vec![Reply::Ok(body.into())]);
        let transport = transport(&server);

        let request = TokenIntrospectionRequest {
            token: String::from("sk-awaken-pfx.secret"),
        };
        let response = transport.introspect_token(&request).unwrap();
        assert_eq!(
            response.principal,
            PrincipalRef::Service {
                service_id: "ci".into()
            }
        );
        assert_eq!(response.workspace, WorkspaceId("ws_1".into()));
        assert_eq!(response.status, ApiTokenStatus::Active);

        drop(transport);
        assert!(server.requests()[0].starts_with("POST /v1/tokens/introspect "));
    }

    #[test]
    fn introspect_token_surfaces_401_as_remote_error() {
        use awaken_iam_contract::TokenIntrospectionRequest;
        let server = StubServer::start(vec![Reply::Status(401)]);
        let transport = transport(&server);

        let err = transport
            .introspect_token(&TokenIntrospectionRequest {
                token: String::from("sk-awaken-bad.token"),
            })
            .unwrap_err();
        assert!(
            err.message().contains("401"),
            "unexpected error: {}",
            err.message()
        );
        assert_eq!(err.status(), Some(401));
    }

    #[test]
    fn introspection_preserves_status_decode_and_retry_causes() {
        use awaken_iam_contract::TokenIntrospectionRequest;
        // Cause/effect table: I1 response401, I2 response403, I3 response503
        // retain their ACTUAL typed status with one request (retry budget0).
        // I4 malformed200 has no rejection evidence. I5 503 followed by200
        // retries the SAME existing request exactly once under the original
        // retry owner. Host decides credential401 versus unavailable, not this
        // transport and never a string parser or a second authentication path.
        // Fixed synthetic fixture, matching the original introspection test;
        // no real bearer credential is stored or sent to an external endpoint.
        let request = TokenIntrospectionRequest {
            token: String::from("sk-awaken-pfx.secret"),
        };
        for status in [401, 403, 503] {
            let server = StubServer::start(vec![Reply::Status(status)]);
            let client = transport(&server);
            let error = client.introspect_token(&request).unwrap_err();
            assert_eq!(error.status(), Some(status));
            assert_eq!(server.requests().len(), 1);
        }
        let malformed = StubServer::start(vec![Reply::Ok("not-json".into())]);
        let error = transport(&malformed)
            .introspect_token(&request)
            .unwrap_err();
        assert_eq!(error.status(), None);
        assert_eq!(malformed.requests().len(), 1);

        let body = r#"{"principal":{"kind":"service","service_id":"ci"},"workspace":"ws_1","status":"active"}"#;
        let retry = StubServer::start(vec![Reply::Status(503), Reply::Ok(body.into())]);
        let client = HttpAuthzTransport::new(
            HttpTransportConfig::new(&retry.addr)
                .with_max_retries(1)
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap();
        assert!(client.introspect_token(&request).is_ok());
        let requests = retry.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        assert!(requests[0].starts_with("POST /v1/tokens/introspect "));
    }

    #[test]
    fn resource_model_transport_uses_the_canonical_product_request_without_fallback() {
        // Cause/effect graph: explicit product + original vocabulary + same
        // service credentials -> ONE canonical wrapped JSON POST -> decode the
        // existing version or surface its failure. Never infer product identity
        // from a token/type name, retry a 4xx or downgrade to a bare model body.
        // RM1 valid response => exact version; RM2 401/403/409 => error with one
        // request; RM3 malformed 200 acknowledgement => error with one request.
        // Existing guarded-server tests own product/vocabulary authorization;
        // this real socket checks the actual client's complete bytes and auth.
        let request = ProductResourceModelRequest {
            product_id: ProductId::new("tutor").unwrap(),
            resource_model: awaken_iam_contract::ResourceModelRegistration::default(),
        };
        assert!(
            serde_json::from_value::<ProductResourceModelRequest>(
                serde_json::to_value(&request.resource_model).unwrap()
            )
            .is_err(),
            "RM0 the old bare body cannot satisfy the guarded contract"
        );
        for (reply, accepted) in [
            (Reply::Ok(r#"{"version":7}"#.into()), true),
            (Reply::Status(401), false),
            (Reply::Status(403), false),
            (Reply::Status(409), false),
            (Reply::Ok(r#"{"other":7}"#.into()), false),
        ] {
            let server = StubServer::start(vec![reply]);
            let transport = HttpAuthzTransport::new(
                HttpTransportConfig::new(&server.addr)
                    .with_audience("tutor-service")
                    .with_service_token("tutor-product-token")
                    .with_max_retries(0)
                    .with_timeout(Duration::from_secs(2)),
            )
            .unwrap();
            let result = transport.register_resource_model(&request);
            if accepted {
                assert_eq!(result.unwrap().version, 7, "RM1");
            } else {
                assert!(result.is_err(), "RM2/RM3");
            }
            drop(transport);
            let requests = server.requests();
            assert_eq!(requests.len(), 1, "RM1-RM3 no fallback or extra request");
            assert!(requests[0].starts_with("POST /v1/authz/resource-model "));
            let (headers, body) = requests[0].split_once("\r\n\r\n").unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(body).unwrap(),
                serde_json::to_value(&request).unwrap(),
                "RM1 full canonical request"
            );
            let headers = headers.to_ascii_lowercase();
            assert!(headers.contains("x-iam-audience: tutor-service"));
            assert!(headers.contains("authorization: bearer tutor-product-token"));
        }
    }

    #[test]
    fn outbox_transport_posts_resource_provision_and_requires_a_receipt() {
        // Cause/effect rules: a 200 receipt confirms the relay delivery and
        // uses the sole provisioning path; a non-success response remains a
        // transport failure so the local outbox record stays pending.
        use awaken_iam_contract::{OrgId, ResourceId, ResourceParentEdge, ResourceType, ScopeRef};
        let body = r#"{"idempotency_key":"tutor.campus:nanshan","epoch":1,"version":7,"disposition":"applied"}"#;
        let server = StubServer::start(vec![Reply::Ok(body.into()), Reply::Status(409)]);
        let transport = transport(&server);
        let provision = ResourceProvision {
            product_id: awaken_iam_contract::ProductId::new("tutor").unwrap(),
            org_id: OrgId("acme".into()),
            idempotency_key: "tutor.campus:nanshan".into(),
            epoch: 1,
            grants: vec![],
            scope_edges: vec![ResourceParentEdge {
                resource_type: ResourceType("tutor.campus".into()),
                resource_id: ResourceId("nanshan".into()),
                parent: ScopeRef::Org {
                    org_id: OrgId("acme".into()),
                },
            }],
            retirements: vec![],
        };
        ProvisionTransport::provision(&transport, &provision).unwrap();
        assert!(ProvisionTransport::provision(&transport, &provision).is_err());
        drop(transport);
        assert!(
            server.requests()[0].starts_with("POST /v1/authz/resource-provision-transactions ")
        );
    }
}

mod holder_reads;
mod personal_delegation;
mod registered_resource;
mod resource_projection;
mod tenant_auth;
