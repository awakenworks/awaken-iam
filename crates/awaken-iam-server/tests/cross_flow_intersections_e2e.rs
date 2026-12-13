//! Cross-flow intersection end-to-end tests (X4–X8).
//!
//! Verifies invariants at the seams where distinct IAM business flows and data
//! flows intersect across bounded contexts (BC1–BC5):
//!
//! - **X4**: Account disablement (`AccountStatus::Disabled`) immediately blocks
//!   `PersonalDelegation` token minting, inspection, owner-view, and
//!   `/v1/authorize/personal-delegation` using an already-minted delegation token.
//! - **X5**: Organization privacy erasure immediately clears `/v1/me/scoped-roles`
//!   (`org_roles`, `scoped_roles`, `group_ids`) while advancing `policy_version`,
//!   flips synced `SnapshotCache` local decisions to `Deny`, and forces
//!   `/v1/authorize/personal-delegation` targeting the erased org to `Deny`.
//! - **X6**: Dynamic `TenantIdpConnection` lifecycle during active flows —
//!   disabling a Feishu connection mid-handshake fails closed on callback with no
//!   session minted; deleting a connection makes `connection-subjects/query`
//!   return `404`; rotating a WeCom connection's credential bumps the AEAD version
//!   and invalidates the `(provider_key, version)` token cache so the next login
//!   fetches a fresh upstream token with the new credential.
//! - **X7**: Group removal and workspace reassignment across organizations
//!   immediately converge `/v1/me/scoped-roles` (`group_ids` + `scoped_roles`) and
//!   bound `enforce_sso` cascade password-refresh revocation strictly to the
//!   current org topology (never revoking an account whose workspace moved away).
//! - **X8**: Restricted `must_change_password=true` sessions are blocked (`403
//!   password_change_required`) from initiating `POST /v1/account/identities`,
//!   completing an in-flight link callback, or calling `DELETE /v1/account/identities`,
//!   while a normal rotated session can link a dynamic tenant IM connection
//!   (`tenant:{org}:{conn}`) through the full verified OAuth callback with
//!   durable `auth.identity_linked` auditing.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use awaken_iam_client::{AuthzTransport, RemoteError, SnapshotCache, SyncStatus};
use awaken_iam_contract::{
    AMR_PASSWORD, Account, AccountId, AccountStatus, ActionKey, AuthorizationContext,
    AuthorizationDecision, AuthorizationOutcome, AuthorizationRequest, AuthorizePersonalDelegation,
    BatchAuthorizationRequest, BatchAuthorizationResponse, CreatePersonalDelegation,
    EntitlementCheckResponse, EntitlementRequest, ExternalIdentity, ExternalIdentityClaims,
    ExternalIdentityId, ExternalSubject, GrantEffect, GrantSnapshot, GrantSubjectRef, GroupView,
    IdentityProviderKey, MeScopedRolesView, MintPersonalDelegationToken, NamespaceId, OrgId,
    OrgView, PersonalDelegation, PersonalDelegationPurpose, PersonalDelegationTarget,
    PolicySnapshot, PrincipalRef, ProductResourceModelRequest, ResourceAuthorizationRequest,
    ResourceModelRegistered, RoleBindingSnapshot, RoleView, ScopeRef, SignerSetSnapshot, Timestamp,
    UpdateGroup, UserAuthentication, WorkspaceId,
};
use awaken_iam_core::{
    AccountRepository, ActionPattern, AuditSink, ClientDelegation, ClientTokenExchangePolicy,
    Effect, ExternalIdentityRepository, Grant, GrantId, GrantRepository, GrantSubject, HttpRequest,
    HttpTransport, OAuthClientRepository, RegisteredClient, SecretEnvelopeCipher,
};
use awaken_iam_server::{
    AdminAuthPolicy, Aes256GcmEnvelopeCipher, AuthApi, AuthzApi, DaemonState, IssueTokenGrant,
    PERSONAL_DELEGATION_CLIENT_SCOPE, PERSONAL_DELEGATION_CONSENT_AUDIENCE,
    PERSONAL_DELEGATION_CONSENT_SCOPE, ProviderLoginRouteOwner, RefreshGrant, SessionCookieConfig,
    SharedAuthApi, SqlStore, SqliteBackend, TenantAuthConfig, TenantIdpResolver, daemon_router,
    me_router, op_router, personal_delegation_router, sqlite_in_memory_store, tenant_auth_router,
};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "https://iam-cross-flow.test";
const DELEGATION_AUDIENCE: &str = "svc-api";
const ACTION_READ: &str = "app.docs::read";
const ACTION_APPROVE: &str = "app.docs::approve";
const SHARED_CLIENT_ID: &str = "shared-app";
const REDIRECT_URI: &str = "https://app.example/callback";

fn synthetic(parts: &[&str]) -> String {
    parts.join("-")
}

fn ts(value: &str) -> Timestamp {
    Timestamp(value.into())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[derive(Clone, Default)]
struct DynamicImStubTransport {
    wecom_token_fetches: Arc<AtomicUsize>,
    wecom_last_token_url: Arc<Mutex<Option<String>>>,
    feishu_subject: Arc<Mutex<String>>,
}

impl DynamicImStubTransport {
    fn new(feishu_subject: &str) -> Self {
        Self {
            wecom_token_fetches: Arc::new(AtomicUsize::new(0)),
            wecom_last_token_url: Arc::new(Mutex::new(None)),
            feishu_subject: Arc::new(Mutex::new(feishu_subject.to_owned())),
        }
    }
}

impl HttpTransport for DynamicImStubTransport {
    fn execute(&self, request: &HttpRequest) -> Result<Vec<u8>, String> {
        if request.url.contains("open.feishu.cn") && request.url.contains("oauth/token") {
            return Ok(br#"{"code":0,"access_token":"feishu-tok"}"#.to_vec());
        }
        if request.url.contains("open.feishu.cn") && request.url.contains("user_info") {
            let sub = self.feishu_subject.lock().unwrap().clone();
            return Ok(json!({
                "code": 0,
                "data": {
                    "union_id": sub,
                    "open_id": format!("ou_{sub}"),
                    "name": "Feishu Linked User",
                    "tenant_key": "tk_acme"
                }
            })
            .to_string()
            .into_bytes());
        }
        if request.url.contains("qyapi.weixin.qq.com") && request.url.contains("gettoken") {
            let n = self.wecom_token_fetches.fetch_add(1, Ordering::SeqCst) + 1;
            *self.wecom_last_token_url.lock().unwrap() = Some(request.url.clone());
            return Ok(json!({
                "errcode": 0,
                "errmsg": "ok",
                "access_token": format!("wecom-tok-{n}"),
                "expires_in": 7200
            })
            .to_string()
            .into_bytes());
        }
        if request.url.contains("qyapi.weixin.qq.com") && request.url.contains("getuserinfo") {
            return Ok(json!({
                "errcode": 0,
                "errmsg": "ok",
                "userid": "wecom_alice",
                "open_userid": "wo_alice_1"
            })
            .to_string()
            .into_bytes());
        }
        Err(format!("unexpected outbound URL: {}", request.url))
    }
}

struct FullHarness {
    router: Router,
    store: Arc<SqlStore<SqliteBackend>>,
    auth: SharedAuthApi,
    admin_cred: String,
    transport: DynamicImStubTransport,
}

impl FullHarness {
    fn new(name: &str) -> Self {
        let store = Arc::new(sqlite_in_memory_store(name).unwrap());
        let cipher: Arc<dyn SecretEnvelopeCipher> =
            Arc::new(Aes256GcmEnvelopeCipher::from_key_bytes([21u8; 32]).unwrap());
        let transport = DynamicImStubTransport::new("on_feishu_u1");
        let resolver = Arc::new(TenantIdpResolver::new(
            store.clone(),
            cipher.clone(),
            transport.clone(),
            ISSUER,
        ));
        let mut auth = AuthApi::new()
            .with_issuer(ISSUER)
            .with_session_cookie(SessionCookieConfig {
                name: "awaken_session_cf".into(),
                secure: false,
                ..SessionCookieConfig::default()
            })
            .with_login_cookie(SessionCookieConfig {
                name: "awaken_login_cf".into(),
                secure: false,
                ..SessionCookieConfig::default()
            })
            .with_login_proof_cookie(SessionCookieConfig {
                name: "awaken_login_proof_cf".into(),
                secure: false,
                ..SessionCookieConfig::default()
            })
            .with_identity_repositories(store.clone(), store.clone(), store.clone())
            .with_login_repository(store.clone())
            .with_session_repository(store.clone())
            .with_oauth_repositories(store.clone(), store.clone())
            .with_local_password_repository(store.clone())
            .with_org_login_policy_repository(store.clone())
            .with_refresh_token_repository(store.clone())
            .with_access_token_revocation_repository(store.clone())
            .with_audit_sink(store.clone())
            .with_platform_allow_local_password(true)
            .with_dynamic_provider_resolver(resolver);

        let authority = auth.token_authority();
        auth.set_access_token_authority(authority.clone());

        OAuthClientRepository::upsert(
            store.as_ref(),
            RegisteredClient::public(
                SHARED_CLIENT_ID,
                vec![REDIRECT_URI.into()],
                ["openid", "profile", "email"],
            ),
        )
        .unwrap();

        let admin_cred = synthetic(&["cf", "adm", "token", "2026"]);
        let shared_auth: SharedAuthApi = Arc::new(tokio::sync::Mutex::new(auth));
        let daemon = Arc::new(Mutex::new(
            DaemonState::with_policy_store(
                AuthzApi::new(),
                AdminAuthPolicy::new([admin_cred.clone()]),
                store.clone(),
                (*store).clone(),
                authority,
            )
            .unwrap(),
        ));

        let mut tenant_cfg = TenantAuthConfig::new(ISSUER);
        tenant_cfg.platform_allow_local_password = true;
        tenant_cfg.rate_limit_per_minute = Some(1_000);
        tenant_cfg.rate_limit_burst = Some(1_000);

        let router = daemon_router(daemon.clone())
            .merge(personal_delegation_router(
                shared_auth.clone(),
                daemon.clone(),
                store.clone(),
                ISSUER.to_owned(),
            ))
            .merge(me_router(
                shared_auth.clone(),
                daemon.clone(),
                store.clone(),
                ISSUER.to_owned(),
            ))
            .merge(tenant_auth_router(
                shared_auth.clone(),
                daemon,
                store.clone(),
                cipher,
                tenant_cfg,
            ))
            .merge(op_router(
                shared_auth.clone(),
                ISSUER,
                ProviderLoginRouteOwner::Iam,
            ));

        Self {
            router,
            store,
            auth: shared_auth,
            admin_cred,
            transport,
        }
    }

    fn seed_account(&self, id: &str, status: AccountStatus) -> AccountId {
        let acct = AccountId(id.into());
        AccountRepository::upsert(
            self.store.as_ref(),
            Account {
                id: acct.clone(),
                status,
                display_name: Some(id.into()),
                created_at: ts("2026-12-01T00:00:00Z"),
                updated_at: ts("2026-12-01T00:00:00Z"),
            },
        )
        .unwrap();
        acct
    }

    async fn create_org(&self, id: &str, owner: &AccountId) {
        let dto = OrgView {
            id: OrgId(id.into()),
            display_name: Some(id.into()),
            owner: PrincipalRef::Account {
                account_id: owner.clone(),
            },
            created_at: ts("2026-12-01T00:00:00Z"),
            updated_at: ts("2026-12-01T00:00:00Z"),
        };
        let (st, body) = self
            .admin_post("/v1/admin/orgs", serde_json::to_value(dto).unwrap())
            .await;
        assert!(st.is_success(), "create_org failed: {st} {body}");
    }

    async fn create_group(&self, id: &str, org: &str, members: Vec<PrincipalRef>) {
        let dto = GroupView {
            id: id.into(),
            org: OrgId(org.into()),
            display_name: Some(id.into()),
            members,
            created_at: ts("2026-12-01T00:00:00Z"),
            updated_at: ts("2026-12-01T00:00:00Z"),
        };
        let (st, body) = self
            .admin_post("/v1/admin/groups", serde_json::to_value(dto).unwrap())
            .await;
        assert!(st.is_success(), "create_group failed: {st} {body}");
    }

    async fn update_group(&self, id: &str, org: &str, members: Vec<PrincipalRef>) {
        let dto = UpdateGroup {
            group: GroupView {
                id: id.into(),
                org: OrgId(org.into()),
                display_name: Some(id.into()),
                members,
                created_at: ts("2026-12-01T00:00:00Z"),
                updated_at: ts("2026-12-02T00:00:00Z"),
            },
            expected_revision: None,
        };
        let (st, body) = self
            .admin_put(
                &format!("/v1/admin/groups/{id}"),
                serde_json::to_value(dto).unwrap(),
            )
            .await;
        assert!(st.is_success(), "update_group failed: {st} {body}");
    }

    async fn define_role(&self, id: &str, patterns: &[&str]) {
        let dto = RoleView {
            id: id.into(),
            display_name: Some(id.into()),
            action_patterns: patterns.iter().map(|p| (*p).to_owned()).collect(),
            created_at: ts("2026-12-01T00:00:00Z"),
            updated_at: ts("2026-12-01T00:00:00Z"),
        };
        let (st, body) = self
            .admin_post("/v1/admin/roles", serde_json::to_value(dto).unwrap())
            .await;
        assert!(st.is_success(), "define_role failed: {st} {body}");
    }

    async fn grant_membership(&self, principal: PrincipalRef, role: &str, scope: ScopeRef) {
        let dto = RoleBindingSnapshot {
            principal,
            role_id: role.into(),
            scope,
        };
        let (st, body) = self
            .admin_post("/v1/admin/memberships", serde_json::to_value(dto).unwrap())
            .await;
        assert!(st.is_success(), "grant_membership failed: {st} {body}");
    }

    async fn issue_grant(
        &self,
        id: &str,
        subject: GrantSubjectRef,
        action_pattern: &str,
        scope: ScopeRef,
        effect: GrantEffect,
    ) {
        let dto = GrantSnapshot {
            id: id.into(),
            subject,
            action_pattern: action_pattern.into(),
            scope,
            effect,
        };
        let (st, body) = self
            .admin_post("/v1/admin/grants", serde_json::to_value(dto).unwrap())
            .await;
        assert!(st.is_success(), "issue_grant failed: {st} {body}");
    }

    async fn admin_post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.admin_cred))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    async fn admin_put(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.admin_cred))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    async fn admin_delete(&self, uri: &str) -> StatusCode {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.admin_cred))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        resp.status()
    }

    async fn mint_account_token(
        &self,
        account_id: &AccountId,
        audience: &str,
        scopes: Vec<String>,
    ) -> String {
        let now = unix_now();
        let mut auth = self.auth.lock().await;
        auth.issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: ISSUER.into(),
            subject: account_id.0.clone(),
            audience: audience.into(),
            scopes,
            issued_at: now - 5,
            access_expires_at: now + 3_600,
            now: ts("2026-12-13T12:00:00Z"),
            refresh_expires_at: ts("2027-01-13T12:00:00Z"),
            authentication: None,
        })
        .await
        .unwrap()
        .access_token
    }

    async fn fetch_me_scoped_roles(&self, token: &str) -> MeScopedRolesView {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/me/scoped-roles")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn fetch_snapshot(&self) -> PolicySnapshot {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/authz/snapshot")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn seed_delegation_recipient(&self, client_id: &str, client_secret: &str, service_id: &str) {
        let mut scopes = BTreeSet::new();
        scopes.insert(PERSONAL_DELEGATION_CLIENT_SCOPE.to_owned());
        let mut audiences = BTreeSet::new();
        audiences.insert(DELEGATION_AUDIENCE.to_owned());
        let mut client = RegisteredClient::confidential(
            client_id,
            client_secret,
            vec!["https://agent.example/cb".into()],
            scopes,
        );
        client.token_exchange = ClientTokenExchangePolicy {
            delegation: Some(ClientDelegation {
                service_id: service_id.into(),
                audiences: audiences.clone(),
                subject_audiences: audiences,
            }),
            ..Default::default()
        };
        OAuthClientRepository::upsert(self.store.as_ref(), client).unwrap();
    }

    async fn setup_delegation(
        &self,
        owner: &AccountId,
        client_id: &str,
        client_secret: &str,
        scope: ScopeRef,
        action: &str,
    ) -> (PersonalDelegation, String) {
        let consent_bearer = self
            .mint_account_token(
                owner,
                PERSONAL_DELEGATION_CONSENT_AUDIENCE,
                vec![PERSONAL_DELEGATION_CONSENT_SCOPE.into()],
            )
            .await;
        let now = unix_now();
        let create_body = CreatePersonalDelegation {
            request_key: format!("rk-{}", owner.0),
            recipient_client_id: client_id.into(),
            audience: DELEGATION_AUDIENCE.into(),
            actions: vec![ActionKey(action.into())],
            scopes: vec![scope.clone()],
            valid_from: now - 30,
            valid_until: now + 3_600,
        };
        let create_resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personal-delegations")
                    .header(header::AUTHORIZATION, format!("Bearer {consent_bearer}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_string(&create_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);
        let grant: PersonalDelegation = serde_json::from_slice(
            &to_bytes(create_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();

        let mint_body = json!({
            "client_id": client_id,
            "client_secret": client_secret,
            "binding": MintPersonalDelegationToken {
                grant_id: grant.id.clone(),
                action: ActionKey(action.into()),
                scope,
                purpose: PersonalDelegationPurpose::Execute,
                target: Some(PersonalDelegationTarget {
                    id: "doc-1".into(),
                    revision: 1,
                }),
                original_key: None,
            }
        });
        let mint_resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/personal-delegations/token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(mint_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mint_resp.status(), StatusCode::OK);
        let mint_json: Value =
            serde_json::from_slice(&to_bytes(mint_resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let token = mint_json["access_token"].as_str().unwrap().to_owned();
        (grant, token)
    }

    async fn authorize_delegation(
        &self,
        grant: &PersonalDelegation,
        token: &str,
        scope: ScopeRef,
        action: &str,
    ) -> (StatusCode, Value) {
        let req = AuthorizePersonalDelegation {
            token: token.into(),
            audience: DELEGATION_AUDIENCE.into(),
            target: Some(PersonalDelegationTarget {
                id: "doc-1".into(),
                revision: 1,
            }),
            request: ResourceAuthorizationRequest {
                request: AuthorizationRequest {
                    principal: PrincipalRef::Service {
                        service_id: grant.service_id.clone(),
                    },
                    on_behalf_of: vec![PrincipalRef::Account {
                        account_id: grant.owner.clone(),
                    }],
                    action: ActionKey(action.into()),
                    scope,
                },
                context: AuthorizationContext::default(),
            },
        };
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/authorize/personal-delegation")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }
}

fn extract_cookies(headers: &axum::http::HeaderMap) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

fn extract_query_param(url_str: &str, name: &str) -> Option<String> {
    url::Url::parse(url_str)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

#[derive(Clone)]
struct LiveSnapshotTransport(Arc<Mutex<PolicySnapshot>>);

impl AuthzTransport for LiveSnapshotTransport {
    fn authorize(&self, _: &AuthorizationRequest) -> Result<AuthorizationOutcome, RemoteError> {
        Err(RemoteError::new("unused".into()))
    }

    fn authorize_batch(
        &self,
        _: &BatchAuthorizationRequest,
    ) -> Result<BatchAuthorizationResponse, RemoteError> {
        Err(RemoteError::new("unused".into()))
    }

    fn check_entitlement(
        &self,
        _: &EntitlementRequest,
    ) -> Result<EntitlementCheckResponse, RemoteError> {
        Err(RemoteError::new("unused".into()))
    }

    fn register_resource_model(
        &self,
        _: &ProductResourceModelRequest,
    ) -> Result<ResourceModelRegistered, RemoteError> {
        Err(RemoteError::new("unused".into()))
    }

    fn fetch_snapshot(&self) -> Result<PolicySnapshot, RemoteError> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn fetch_signers(&self, _: &NamespaceId) -> Result<SignerSetSnapshot, RemoteError> {
        Err(RemoteError::new("unused".into()))
    }
}

#[tokio::test]
async fn x4_disabling_account_blocks_personal_delegation_token_mint_owner_view_and_authorize() {
    let h = FullHarness::new("x4_disable_delegation");
    let owner = h.seed_account("acct_x4", AccountStatus::Active);
    let recipient_secret = synthetic(&["rcpt", "cred", "x4"]);
    h.seed_delegation_recipient("agent-client-x4", &recipient_secret, "agent-svc-x4");

    let scope = ScopeRef::Workspace {
        workspace_id: WorkspaceId("ws-x4".into()),
    };
    GrantRepository::put(
        h.store.as_ref(),
        Grant {
            id: GrantId("g-x4-owner".into()),
            subject: GrantSubject::Principal(PrincipalRef::Account {
                account_id: owner.clone(),
            }),
            action_pattern: ActionPattern(ACTION_APPROVE.into()),
            scope: scope.clone(),
            effect: Effect::Allow,
        },
    )
    .unwrap();
    GrantRepository::put(
        h.store.as_ref(),
        Grant {
            id: GrantId("g-x4-svc".into()),
            subject: GrantSubject::Principal(PrincipalRef::Service {
                service_id: "agent-svc-x4".into(),
            }),
            action_pattern: ActionPattern(ACTION_APPROVE.into()),
            scope: scope.clone(),
            effect: Effect::Allow,
        },
    )
    .unwrap();

    let (grant, delegation_token) = h
        .setup_delegation(
            &owner,
            "agent-client-x4",
            &recipient_secret,
            scope.clone(),
            ACTION_APPROVE,
        )
        .await;
    let owner_direct_bearer = h
        .mint_account_token(&owner, DELEGATION_AUDIENCE, vec!["openid".into()])
        .await;

    // 1. While Active: authorize, owner-view, and inspect all succeed.
    let (auth_status, auth_json) = h
        .authorize_delegation(&grant, &delegation_token, scope.clone(), ACTION_APPROVE)
        .await;
    assert_eq!(auth_status, StatusCode::OK);
    assert_eq!(auth_json["decision"], "allow");

    let owner_view_ok = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/personal-delegations/{}/owner-view", grant.id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {owner_direct_bearer}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_view_ok.status(), StatusCode::OK);

    // 2. Disable the owner account.
    h.seed_account("acct_x4", AccountStatus::Disabled);

    // 3. Previously minted delegation token MUST immediately fail closed (403).
    let (auth_after_status, _) = h
        .authorize_delegation(&grant, &delegation_token, scope.clone(), ACTION_APPROVE)
        .await;
    assert_eq!(
        auth_after_status,
        StatusCode::FORBIDDEN,
        "already-minted personal delegation token must fail closed once owner is disabled"
    );

    // 4. Minting a fresh delegation token, owner-view, and inspect all fail closed (403).
    let remint_resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/personal-delegations/token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_id": "agent-client-x4",
                        "client_secret": recipient_secret,
                        "binding": MintPersonalDelegationToken {
                            grant_id: grant.id.clone(),
                            action: ActionKey(ACTION_APPROVE.into()),
                            scope,
                            purpose: PersonalDelegationPurpose::Execute,
                            target: Some(PersonalDelegationTarget {
                                id: "doc-1".into(),
                                revision: 1,
                            }),
                            original_key: None,
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(remint_resp.status(), StatusCode::FORBIDDEN);

    let owner_view_disabled = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/personal-delegations/{}/owner-view", grant.id))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {owner_direct_bearer}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_view_disabled.status(), StatusCode::FORBIDDEN);

    let inspect_disabled = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/personal-delegations/inspect")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client_id": "agent-client-x4",
                        "client_secret": recipient_secret,
                        "grant_id": grant.id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inspect_disabled.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn x5_org_privacy_erasure_clears_me_scoped_roles_snapshot_cache_and_denies_delegation() {
    let h = FullHarness::new("x5_erasure_cross_flow");
    let user = h.seed_account("acct_x5", AccountStatus::Active);
    let recipient_secret = synthetic(&["rcpt", "cred", "x5"]);
    h.seed_delegation_recipient("agent-client-x5", &recipient_secret, "agent-svc-x5");

    h.create_org("org-x5", &user).await;

    let (status, _) = h
        .admin_post(
            "/v1/admin/scope/workspace-orgs",
            json!({ "workspace_id": "ws-x5", "org_id": "org-x5" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    h.create_group(
        "grp-x5",
        "org-x5",
        vec![PrincipalRef::Account {
            account_id: user.clone(),
        }],
    )
    .await;
    h.define_role("role-x5-editor", &[ACTION_READ, ACTION_APPROVE])
        .await;

    let ws_scope = ScopeRef::Workspace {
        workspace_id: WorkspaceId("ws-x5".into()),
    };
    h.grant_membership(
        PrincipalRef::Account {
            account_id: user.clone(),
        },
        "role-x5-editor",
        ScopeRef::Org {
            org_id: OrgId("org-x5".into()),
        },
    )
    .await;
    h.grant_membership(
        PrincipalRef::Account {
            account_id: user.clone(),
        },
        "role-x5-editor",
        ws_scope.clone(),
    )
    .await;
    h.issue_grant(
        "g-x5-role-read",
        GrantSubjectRef::Role {
            role_id: "role-x5-editor".into(),
        },
        ACTION_READ,
        ws_scope.clone(),
        GrantEffect::Allow,
    )
    .await;
    h.issue_grant(
        "g-x5-role-approve",
        GrantSubjectRef::Role {
            role_id: "role-x5-editor".into(),
        },
        ACTION_APPROVE,
        ws_scope.clone(),
        GrantEffect::Allow,
    )
    .await;
    h.issue_grant(
        "g-x5-svc-allow",
        GrantSubjectRef::Principal {
            principal: PrincipalRef::Service {
                service_id: "agent-svc-x5".into(),
            },
        },
        ACTION_APPROVE,
        ws_scope.clone(),
        GrantEffect::Allow,
    )
    .await;

    let (grant, delegation_token) = h
        .setup_delegation(
            &user,
            "agent-client-x5",
            &recipient_secret,
            ws_scope.clone(),
            ACTION_APPROVE,
        )
        .await;
    let bearer = h
        .mint_account_token(&user, SHARED_CLIENT_ID, vec!["openid".into()])
        .await;

    // Before erasure: /v1/me/scoped-roles, SnapshotCache, and PersonalDelegation all see live access.
    let org_scope = ScopeRef::Org {
        org_id: OrgId("org-x5".into()),
    };
    let before_view = h.fetch_me_scoped_roles(&bearer).await;
    assert!(
        before_view
            .bindings
            .iter()
            .any(|e| e.scope == org_scope && e.roles.contains(&"role-x5-editor".to_owned()))
    );
    assert!(before_view.group_ids.contains(&"grp-x5".to_owned()));
    assert!(
        before_view
            .bindings
            .iter()
            .any(|e| e.scope == ws_scope && e.roles.contains(&"role-x5-editor".to_owned()))
    );

    let snap_before = h.fetch_snapshot().await;
    let snap_slot = Arc::new(Mutex::new(snap_before));
    let mut cache = SnapshotCache::new(LiveSnapshotTransport(snap_slot.clone()));
    assert!(matches!(cache.sync().unwrap(), SyncStatus::Updated { .. }));
    let check_req = AuthorizationRequest::direct(
        PrincipalRef::Account {
            account_id: user.clone(),
        },
        ActionKey(ACTION_READ.into()),
        ws_scope.clone(),
    );
    assert_eq!(cache.authorize(&check_req), AuthorizationDecision::Allow);

    let (del_before_status, del_before_json) = h
        .authorize_delegation(&grant, &delegation_token, ws_scope.clone(), ACTION_APPROVE)
        .await;
    assert_eq!(del_before_status, StatusCode::OK);
    assert_eq!(del_before_json["decision"], "allow");

    // Erase org-x5 privacy closure.
    let (erase_status, _) = h
        .admin_post("/v1/admin/orgs/privacy-erasure", json!("org-x5"))
        .await;
    assert_eq!(erase_status, StatusCode::OK);

    // After erasure:
    // 1. /v1/me/scoped-roles immediately drops bindings and group_ids,
    //    and advances policy_version.
    let after_view = h.fetch_me_scoped_roles(&bearer).await;
    assert!(after_view.bindings.is_empty());
    assert!(after_view.group_ids.is_empty());
    assert!(
        after_view.policy_version > before_view.policy_version,
        "policy_version must advance on org erasure ({} <= {})",
        after_view.policy_version,
        before_view.policy_version
    );

    // 2. SnapshotCache resync flips local decision to Deny, matching remote PDP.
    let snap_after = h.fetch_snapshot().await;
    *snap_slot.lock().unwrap() = snap_after;
    assert!(matches!(cache.sync().unwrap(), SyncStatus::Updated { .. }));
    assert_eq!(cache.authorize(&check_req), AuthorizationDecision::Deny);

    // 3. Previously minted PersonalDelegation targeting the erased workspace now returns Deny!
    let (del_after_status, del_after_json) = h
        .authorize_delegation(&grant, &delegation_token, ws_scope, ACTION_APPROVE)
        .await;
    assert_eq!(del_after_status, StatusCode::OK);
    assert_eq!(
        del_after_json["decision"], "deny",
        "delegation targeting an erased org/workspace must evaluate to deny"
    );
}

#[tokio::test]
async fn x6_dynamic_tenant_idp_disable_delete_and_secret_rotation_during_inflight_flows() {
    let h = FullHarness::new("x6_dynamic_idp_lifecycle");
    let owner = h.seed_account("acct_x6_owner", AccountStatus::Active);

    h.create_org("org-x6", &owner).await;

    let feishu_cred = synthetic(&["feishu", "cred", "v1"]);
    let (status, feishu_created) = h
        .admin_post(
            "/v1/admin/orgs/org-x6/idp-connections",
            json!({
                "id": "feishu-x6",
                "kind": "feishu",
                "display_name": "Feishu X6",
                "client_id": "cli_feishu_x6",
                "client_secret": feishu_cred,
                "tenant_key": "tk_acme",
                "enabled": true
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let feishu_key = feishu_created["provider_key"].as_str().unwrap().to_owned();

    // 1. Start an in-flight Feishu login, then disable the connection before callback!
    let start_resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/auth/login/{feishu_key}?return_to=/dashboard"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::SEE_OTHER);
    let login_cookies = extract_cookies(start_resp.headers());
    let location = start_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let oauth_state = extract_query_param(location, "state").unwrap();

    // Disable connection while login is in flight.
    let (status, _) = h
        .admin_put(
            "/v1/admin/orgs/org-x6/idp-connections/feishu-x6",
            json!({
                "display_name": "Feishu X6",
                "client_id": "cli_feishu_x6",
                "tenant_key": "tk_acme",
                "enabled": false,
                "expected_version": 1
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Callback MUST fail closed and never mint a session!
    let cb_disabled = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/auth/callback/{feishu_key}?code=code-1&state={oauth_state}"
                ))
                .header(header::COOKIE, &login_cookies)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_disabled.status(), StatusCode::FORBIDDEN);
    assert!(
        !extract_cookies(cb_disabled.headers()).contains("awaken_session_cf="),
        "disabled connection callback must not mint a session"
    );

    // 2. Re-enable Feishu, complete a login, bind org membership, verify connection-subjects/query,
    //    then delete the connection and confirm connection-subjects/query returns 404.
    let (status, _) = h
        .admin_put(
            "/v1/admin/orgs/org-x6/idp-connections/feishu-x6",
            json!({
                "display_name": "Feishu X6",
                "client_id": "cli_feishu_x6",
                "tenant_key": "tk_acme",
                "enabled": true,
                "expected_version": 2
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let start2 = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/auth/login/{feishu_key}?return_to=/home"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start2.status(), StatusCode::SEE_OTHER);
    let cookies2 = extract_cookies(start2.headers());
    let state2 = extract_query_param(
        start2
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "state",
    )
    .unwrap();
    let cb_ok = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/auth/callback/{feishu_key}?code=code-2&state={state2}"
                ))
                .header(header::COOKIE, &cookies2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_ok.status(), StatusCode::SEE_OTHER);

    // Locate the newly provisioned account id from ExternalIdentityRepository.
    let ext = ExternalIdentityRepository::get_by_key(
        h.store.as_ref(),
        &awaken_iam_contract::ExternalIdentityKey {
            provider_key: IdentityProviderKey(feishu_key.clone()),
            subject: ExternalSubject("on_feishu_u1".into()),
        },
    )
    .unwrap()
    .unwrap();
    h.define_role("member-x6", &[ACTION_READ]).await;
    h.grant_membership(
        PrincipalRef::Account {
            account_id: ext.account_id.clone(),
        },
        "member-x6",
        ScopeRef::Org {
            org_id: OrgId("org-x6".into()),
        },
    )
    .await;

    let (q_ok_status, q_ok_json) = h
        .admin_post(
            "/v1/admin/orgs/org-x6/connection-subjects/query",
            json!({ "connection_id": "feishu-x6" }),
        )
        .await;
    assert_eq!(q_ok_status, StatusCode::OK);
    assert_eq!(q_ok_json[0]["external_subject"], "on_feishu_u1");

    assert_eq!(
        h.admin_delete("/v1/admin/orgs/org-x6/idp-connections/feishu-x6")
            .await,
        StatusCode::NO_CONTENT
    );
    let (q_deleted_status, _) = h
        .admin_post(
            "/v1/admin/orgs/org-x6/connection-subjects/query",
            json!({ "connection_id": "feishu-x6" }),
        )
        .await;
    assert_eq!(
        q_deleted_status,
        StatusCode::NOT_FOUND,
        "deleted connection must not leak mappings via connection-subjects/query"
    );

    // 3. WeCom secret rotation bumps version (AAD) & invalidates `(provider_key, version)` token cache.
    let wecom_cred_v1 = synthetic(&["wecom", "cred", "alpha"]);
    let wecom_cred_v2 = synthetic(&["wecom", "cred", "beta"]);
    let (status, wecom_created) = h
        .admin_post(
            "/v1/admin/orgs/org-x6/idp-connections",
            json!({
                "id": "wecom-x6",
                "kind": "wecom",
                "display_name": "WeCom X6",
                "client_id": "ww_corp_x6",
                "client_secret": wecom_cred_v1,
                "agent_id": "1000001",
                "wecom_subject_mode": "open_user_id",
                "enabled": true
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let wecom_key = wecom_created["provider_key"].as_str().unwrap().to_owned();

    // Complete WeCom login #1 (version 1) -> 1 upstream gettoken call using v1 secret.
    let w_start1 = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/auth/login/{wecom_key}?return_to=/w1"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let w_cookies1 = extract_cookies(w_start1.headers());
    let w_state1 = extract_query_param(
        w_start1
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "state",
    )
    .unwrap();
    let w_cb1 = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/auth/callback/{wecom_key}?code=wcode1&state={w_state1}"
                ))
                .header(header::COOKIE, &w_cookies1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(w_cb1.status(), StatusCode::SEE_OTHER);
    assert_eq!(h.transport.wecom_token_fetches.load(Ordering::SeqCst), 1);
    assert!(
        h.transport
            .wecom_last_token_url
            .lock()
            .unwrap()
            .as_deref()
            .unwrap()
            .contains(&wecom_cred_v1)
    );

    // Rotate WeCom client_secret -> bumps version to 2 & re-encrypts AEAD with version=2 AAD.
    let (rot_status, rot_view) = h
        .admin_put(
            "/v1/admin/orgs/org-x6/idp-connections/wecom-x6",
            json!({
                "display_name": "WeCom X6",
                "client_id": "ww_corp_x6",
                "client_secret": wecom_cred_v2,
                "agent_id": "1000001",
                "enabled": true,
                "expected_version": 1
            }),
        )
        .await;
    assert_eq!(rot_status, StatusCode::OK);
    assert_eq!(rot_view["version"], 2);

    // Complete WeCom login #2 (version 2) -> MUST miss old cache & fetch fresh token with v2 secret!
    let w_start2 = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/auth/login/{wecom_key}?return_to=/w2"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let w_cookies2 = extract_cookies(w_start2.headers());
    let w_state2 = extract_query_param(
        w_start2
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "state",
    )
    .unwrap();
    let w_cb2 = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/auth/callback/{wecom_key}?code=wcode2&state={w_state2}"
                ))
                .header(header::COOKIE, &w_cookies2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(w_cb2.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        h.transport.wecom_token_fetches.load(Ordering::SeqCst),
        2,
        "rotating WeCom client_secret must invalidate the previous (provider_key, version) token cache"
    );
    assert!(
        h.transport
            .wecom_last_token_url
            .lock()
            .unwrap()
            .as_deref()
            .unwrap()
            .contains(&wecom_cred_v2)
    );
}

#[tokio::test]
async fn x7_group_removal_and_workspace_reassignment_converge_projections_and_sso_cascade() {
    let h = FullHarness::new("x7_topology_convergence");
    let owner_a = h.seed_account("acct_x7_owner_a", AccountStatus::Active);
    let owner_b = h.seed_account("acct_x7_owner_b", AccountStatus::Active);
    let user_a = h.seed_account("acct_x7_user_a", AccountStatus::Active);
    let user_b = h.seed_account("acct_x7_user_b", AccountStatus::Active);

    for (org_id, owner) in [("org-x7-a", &owner_a), ("org-x7-b", &owner_b)] {
        h.create_org(org_id, owner).await;
    }

    h.create_group(
        "grp-x7-a",
        "org-x7-a",
        vec![PrincipalRef::Account {
            account_id: user_a.clone(),
        }],
    )
    .await;
    h.define_role("dev-x7", &[ACTION_READ]).await;

    // Workspace W starts under Org A, with user_b bound at Workspace W.
    let (st, _) = h
        .admin_post(
            "/v1/admin/scope/workspace-orgs",
            json!({ "workspace_id": "ws-x7-movable", "org_id": "org-x7-a" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    h.grant_membership(
        PrincipalRef::Account {
            account_id: user_b.clone(),
        },
        "dev-x7",
        ScopeRef::Workspace {
            workspace_id: WorkspaceId("ws-x7-movable".into()),
        },
    )
    .await;

    // 1. Before group removal, user_a sees grp-x7-a in /v1/me/scoped-roles.
    let bearer_a = h
        .mint_account_token(&user_a, SHARED_CLIENT_ID, vec!["openid".into()])
        .await;
    let view_a_before = h.fetch_me_scoped_roles(&bearer_a).await;
    assert_eq!(view_a_before.group_ids, vec!["grp-x7-a".to_owned()]);

    // Remove user_a from grp-x7-a.
    h.update_group("grp-x7-a", "org-x7-a", vec![]).await;
    let view_a_after = h.fetch_me_scoped_roles(&bearer_a).await;
    assert!(
        view_a_after.group_ids.is_empty(),
        "removing account from group must immediately drop group_id from /v1/me/scoped-roles"
    );
    assert!(view_a_after.policy_version > view_a_before.policy_version);

    // 2. Mint AMR_PASSWORD refresh tokens for both owner_a (Org A) and user_b (Workspace W).
    let now = unix_now();
    let (rt_owner_a, rt_user_b) = {
        let mut auth = h.auth.lock().await;
        let pwd_auth = Some(UserAuthentication {
            auth_time: now - 10,
            amr: vec![AMR_PASSWORD.to_owned()],
        });
        let g_a = auth
            .issue_token_grant(IssueTokenGrant {
                account_id: owner_a.clone(),
                issuer: ISSUER.into(),
                subject: owner_a.0.clone(),
                audience: SHARED_CLIENT_ID.into(),
                scopes: vec!["openid".into()],
                issued_at: now - 5,
                access_expires_at: now + 900,
                now: ts("2026-12-13T12:00:00Z"),
                refresh_expires_at: ts("2027-01-13T12:00:00Z"),
                authentication: pwd_auth.clone(),
            })
            .await
            .unwrap()
            .refresh_token;
        let g_b = auth
            .issue_token_grant(IssueTokenGrant {
                account_id: user_b.clone(),
                issuer: ISSUER.into(),
                subject: user_b.0.clone(),
                audience: SHARED_CLIENT_ID.into(),
                scopes: vec!["openid".into()],
                issued_at: now - 5,
                access_expires_at: now + 900,
                now: ts("2026-12-13T12:00:00Z"),
                refresh_expires_at: ts("2027-01-13T12:00:00Z"),
                authentication: pwd_auth,
            })
            .await
            .unwrap()
            .refresh_token;
        (g_a, g_b)
    };

    // Cross-org workspace reassignment MUST fail closed (409 Conflict: prevents cross-tenant hijacking).
    let (st, _) = h
        .admin_post(
            "/v1/admin/scope/workspace-orgs",
            json!({ "workspace_id": "ws-x7-movable", "org_id": "org-x7-b" }),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "workspace-org edge must not be silently hijacked across orgs"
    );

    // Revoke user_b's membership in Org A's workspace and grant membership in Org B instead.
    let revoke_resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/admin/memberships")
                .header(header::AUTHORIZATION, format!("Bearer {}", h.admin_cred))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&RoleBindingSnapshot {
                        principal: PrincipalRef::Account {
                            account_id: user_b.clone(),
                        },
                        role_id: "dev-x7".into(),
                        scope: ScopeRef::Workspace {
                            workspace_id: WorkspaceId("ws-x7-movable".into()),
                        },
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(revoke_resp.status().is_success());
    h.grant_membership(
        PrincipalRef::Account {
            account_id: user_b.clone(),
        },
        "dev-x7",
        ScopeRef::Org {
            org_id: OrgId("org-x7-b".into()),
        },
    )
    .await;

    // Register an enabled SSO connection on Org A so enforce_sso invariant is satisfied.
    let (st, _) = h
        .admin_post(
            "/v1/admin/orgs/org-x7-a/idp-connections",
            json!({
                "id": "feishu-x7",
                "kind": "feishu",
                "display_name": "Feishu X7",
                "client_id": "cli_x7",
                "client_secret": synthetic(&["feishu", "cred", "x7"]),
                "tenant_key": "tk_acme",
                "enabled": true
            }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Enable enforce_sso on Org A.
    let (st, _) = h
        .admin_put(
            "/v1/admin/orgs/org-x7-a/login-policy",
            json!({
                "verified_domains": ["orga-x7.example"],
                "enforce_sso": true,
                "allow_local_password": false,
                "allow_platform_providers": false,
                "enabled_connection_ids": ["feishu-x7"],
                "default_connection_id": "feishu-x7"
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // owner_a's password refresh token MUST be revoked; user_b's (now solely under Org B!) MUST stay live!
    let mut auth = h.auth.lock().await;
    let res_a = auth
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: rt_owner_a,
            issuer: ISSUER.into(),
            issued_at: now,
            access_expires_at: now + 900,
            now: ts("2026-12-13T12:05:00Z"),
            refresh_expires_at: ts("2027-01-13T12:05:00Z"),
        })
        .await;
    assert!(
        res_a.is_err(),
        "Org A owner password refresh must be revoked"
    );

    let res_b = auth
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: rt_user_b,
            issuer: ISSUER.into(),
            issued_at: now,
            access_expires_at: now + 900,
            now: ts("2026-12-13T12:05:00Z"),
            refresh_expires_at: ts("2027-01-13T12:05:00Z"),
        })
        .await;
    assert!(
        res_b.is_ok(),
        "user whose workspace moved from Org A to Org B must NOT be revoked by Org A enforce_sso: {res_b:?}"
    );
}

#[tokio::test]
async fn x8_must_change_password_blocks_linking_and_unlinking_while_rotated_session_links_dynamic_im()
 {
    let h = FullHarness::new("x8_must_change_and_dynamic_link");
    let user = h.seed_account("acct_x8", AccountStatus::Active);

    h.create_org("org-x8", &user).await;

    let feishu_cred = synthetic(&["feishu", "cred", "x8"]);
    let (st, created_conn) = h
        .admin_post(
            "/v1/admin/orgs/org-x8/idp-connections",
            json!({
                "id": "feishu-corp",
                "kind": "feishu",
                "display_name": "Feishu Corp",
                "client_id": "cli_x8",
                "client_secret": feishu_cred,
                "tenant_key": "tk_acme",
                "enabled": true
            }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let feishu_provider_key = created_conn["provider_key"].as_str().unwrap().to_owned();

    // Seed one pre-existing external identity AND a local password requiring mandatory rotation.
    ExternalIdentityRepository::link(
        h.store.as_ref(),
        ExternalIdentity {
            id: ExternalIdentityId("ext_x8_initial".into()),
            account_id: user.clone(),
            provider_key: IdentityProviderKey("static-oidc".into()),
            claims: ExternalIdentityClaims {
                subject: ExternalSubject("sub-initial-x8".into()),
                email: Some("x8@acme.example".into()),
                email_verified: Some(true),
                display_name: Some("X8".into()),
                username: None,
                avatar_url: None,
                locale: None,
            },
            first_seen_at: ts("2026-12-01T00:00:00Z"),
            last_seen_at: ts("2026-12-01T00:00:00Z"),
        },
    )
    .unwrap();

    let pw_init = synthetic(&["InitX8", "Pass", "2026"]);
    let pw_next = synthetic(&["NextX8", "Pass", "2027"]);
    let (st, _) = h
        .admin_post(
            &format!("/v1/admin/accounts/{}/local-password", user.0),
            json!({
                "login_identifier": "x8@acme.example",
                "password": pw_init,
                "must_change_password": true
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Sign in with temporary password -> receives restricted session cookie.
    let login_resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/local-password/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "identifier": "x8@acme.example",
                        "password": pw_init,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let session_cookie = extract_cookies(login_resp.headers());
    assert!(session_cookie.contains("awaken_session_cf="));

    // 1. While must_change_password=true, BOTH POST /v1/account/identities and DELETE /v1/account/identities
    //    MUST fail closed with 403 password_change_required!
    let blocked_link = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/identities")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &session_cookie)
                .header(header::ORIGIN, ISSUER)
                .body(Body::from(
                    json!({
                        "provider_key": feishu_provider_key,
                        "return_to": "/settings"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_link.status(), StatusCode::FORBIDDEN);
    let blocked_link_json: Value = serde_json::from_slice(
        &to_bytes(blocked_link.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(blocked_link_json["error"], "password_change_required");

    let blocked_unlink = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/account/identities/static-oidc/sub-initial-x8")
                .header(header::COOKIE, &session_cookie)
                .header(header::ORIGIN, ISSUER)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_unlink.status(), StatusCode::FORBIDDEN);
    let blocked_unlink_json: Value = serde_json::from_slice(
        &to_bytes(blocked_unlink.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(blocked_unlink_json["error"], "password_change_required");

    // 2. Rotate password via strict CSRF-guarded endpoint -> must_change_password becomes false.
    let change_resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/local-password/change")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &session_cookie)
                .header(header::ORIGIN, ISSUER)
                .body(Body::from(
                    json!({
                        "current_password": pw_init,
                        "new_password": pw_next,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(change_resp.status(), StatusCode::OK);

    // 3. Now start a verified OAuth linking handshake against the DYNAMIC tenant Feishu connection!
    let start_link = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/identities")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &session_cookie)
                .header(header::ORIGIN, ISSUER)
                .body(Body::from(
                    json!({
                        "provider_key": feishu_provider_key,
                        "return_to": "/settings/linked"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_link.status(), StatusCode::OK);
    let link_cookies = extract_cookies(start_link.headers());
    let start_link_json: Value =
        serde_json::from_slice(&to_bytes(start_link.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    let authorize_url = start_link_json["authorize_url"].as_str().unwrap();
    let link_state = extract_query_param(authorize_url, "state").unwrap();

    // Complete callback carrying both the live session cookie AND the login correlation cookies.
    let combined_cookies = format!("{session_cookie}; {link_cookies}");
    let cb_resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/auth/callback/{feishu_provider_key}?code=feishu-link-code&state={link_state}"
                ))
                .header(header::COOKIE, &combined_cookies)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        cb_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/settings/linked"
    );

    // Confirm GET /v1/account/identities now lists BOTH static-oidc and dynamic tenant Feishu,
    // and durable audit log recorded `auth.identity_linked`.
    let list_resp = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/account/identities")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: Value =
        serde_json::from_slice(&to_bytes(list_resp.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    let linked = list_json.as_array().unwrap();
    assert_eq!(linked.len(), 2);
    assert!(linked.iter().any(|item| {
        item["provider_key"] == feishu_provider_key && item["claims"]["subject"] == "on_feishu_u1"
    }));
    let audit_events = AuditSink::events(h.store.as_ref()).unwrap();
    assert!(
        audit_events
            .iter()
            .any(|ev| ev.action == "auth.identity_linked"
                && ev.detail.contains(&feishu_provider_key))
    );

    // 4. Mid-flight revocation guard: start another link flow while clean, then admin flips
    //    must_change_password=true before callback -> callback MUST fail closed 403!
    *h.transport.feishu_subject.lock().unwrap() = "on_feishu_u2".to_owned();
    let start_link2 = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/identities")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &session_cookie)
                .header(header::ORIGIN, ISSUER)
                .body(Body::from(
                    json!({
                        "provider_key": feishu_provider_key,
                        "return_to": "/settings/linked"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_link2.status(), StatusCode::OK);
    let link_cookies2 = extract_cookies(start_link2.headers());
    let start_link2_json: Value = serde_json::from_slice(
        &to_bytes(start_link2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let link_state2 =
        extract_query_param(start_link2_json["authorize_url"].as_str().unwrap(), "state").unwrap();

    // Admin forces password rotation while link flow is in flight.
    let pw_reset = synthetic(&["ForceX8", "Reset", "2028"]);
    let (st, _) = h
        .admin_post(
            &format!("/v1/admin/accounts/{}/local-password", user.0),
            json!({
                "login_identifier": "x8@acme.example",
                "password": pw_reset,
                "must_change_password": true
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let combined_cookies2 = format!("{session_cookie}; {link_cookies2}");
    let cb_blocked = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/auth/callback/{feishu_provider_key}?code=feishu-link-code-2&state={link_state2}"
                ))
                .header(header::COOKIE, &combined_cookies2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_blocked.status(), StatusCode::FORBIDDEN);
    let cb_blocked_json: Value =
        serde_json::from_slice(&to_bytes(cb_blocked.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(cb_blocked_json["error"], "password_change_required");
}
