//! End-to-end tests for:
//! - B5: Complete organization privacy erasure for ADR-0032 login policy,
//!   verified domains, and tenant IdP connections + terminal admission guard.
//! - B4: Neutral hosted login discovery UI, external `IAM_LOGIN_UI_URL` 302
//!   redirects, and `PasswordChangeRequired` HTML vs JSON content negotiation.
//! - B9: Per-IP token-bucket rate limiting on `/v1/auth/discover` and
//!   `/v1/auth/local-password/login` with safe client-IP extraction.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use awaken_iam_contract::{
    Account, AccountId, AccountStatus, ExternalIdentityClaims, ExternalSubject,
    IdentityProviderConfig, IdentityProviderConfigId, IdentityProviderKey, IdentityProviderKind,
    LoginDiscoveryResponse, OrgId, OrganizationLoginPolicy, PrincipalRef, Timestamp,
    VerifiedDomain,
};
use awaken_iam_core::{
    AccountRepository, AuditEvent, AuthorizationRedirect, AuthorizationUrlRequest,
    CallbackExchange, HttpRequest, HttpTransport, IdentityProviderAdapter, LocalPasswordCredential,
    LocalPasswordRepository, OAuthClientRepository, OrgPrivacyRepository, OrgRepository,
    Organization, OrganizationLoginPolicyRepository, ProviderError, RegisteredClient,
    RepositoryError, SecretEnvelopeCipher, TenantIdpConnection, TenantIdpConnectionRepository,
    hash_local_password, tenant_provider_key,
};
use awaken_iam_server::{
    AdminAuthPolicy, Aes256GcmEnvelopeCipher, AuthApi, AuthzApi, DaemonState, InMemoryStore,
    OpRouterOptions, ProviderLoginRouteOwner, ProviderRegistration, SessionCookieConfig,
    SharedAuthApi, SqlStore, SqliteBackend, TenantAuthConfig, TenantIdpResolver,
    op_router_with_options, sqlite_in_memory_store, tenant_auth_router, validate_login_ui_url,
};
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use tower::ServiceExt;

const ISSUER: &str = "https://iam.privacy-test.example";

#[derive(Clone)]
struct StubTransport;
impl HttpTransport for StubTransport {
    fn execute(&self, _request: &HttpRequest) -> Result<Vec<u8>, String> {
        Ok(b"{}".to_vec())
    }
}

struct StubProviderAdapter;
impl IdentityProviderAdapter for StubProviderAdapter {
    fn provider_kind(&self) -> IdentityProviderKind {
        IdentityProviderKind::Fake
    }

    fn authorization_url(
        &self,
        _config: &IdentityProviderConfig,
        request: &AuthorizationUrlRequest,
    ) -> Result<AuthorizationRedirect, ProviderError> {
        Ok(AuthorizationRedirect {
            url: format!("https://idp.example/auth?state={}", request.state),
        })
    }

    fn exchange_callback(
        &self,
        _config: &IdentityProviderConfig,
        _callback: &CallbackExchange,
    ) -> Result<ExternalIdentityClaims, ProviderError> {
        Ok(ExternalIdentityClaims {
            subject: ExternalSubject("sub-1".into()),
            email: Some("user@example.com".into()),
            email_verified: Some(true),
            display_name: Some("Example".into()),
            username: None,
            avatar_url: None,
            locale: None,
        })
    }
}

fn sample_org(id: &str) -> Organization {
    let ts = Timestamp("2026-12-13T00:00:00Z".into());
    Organization {
        id: OrgId(id.into()),
        display_name: Some(format!("Org {id}")),
        owner: PrincipalRef::Service {
            service_id: "owner-svc".into(),
        },
        created_at: ts.clone(),
        updated_at: ts,
    }
}

fn sample_connection(org_id: &str, conn_id: &str) -> TenantIdpConnection {
    let org = OrgId(org_id.into());
    TenantIdpConnection {
        id: conn_id.into(),
        org_id: org.clone(),
        provider_key: tenant_provider_key(&org, conn_id),
        kind: IdentityProviderKind::Feishu,
        display_name: format!("IdP {conn_id}"),
        issuer_url: None,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        client_id: format!("cli_{org_id}_{conn_id}"),
        encrypted_secret: vec![1, 2, 3, 4],
        agent_id: None,
        tenant_key: None,
        wecom_subject_mode: None,
        scopes: Vec::new(),
        enabled: true,
        version: 1,
        updated_at: Timestamp("2026-12-13T00:00:00Z".into()),
    }
}

fn sample_policy(org_id: &str, domain: &str, conn_id: &str) -> OrganizationLoginPolicy {
    let ts = Timestamp("2026-12-13T00:00:00Z".into());
    OrganizationLoginPolicy {
        org_id: OrgId(org_id.into()),
        verified_domains: vec![VerifiedDomain {
            domain: domain.into(),
            verified_at: ts.clone(),
        }],
        enforce_sso: true,
        allow_local_password: false,
        allow_platform_providers: false,
        public_sso_discovery: true,
        enabled_connection_ids: vec![conn_id.into()],
        default_connection_id: Some(conn_id.into()),
        version: 0,
        updated_at: ts,
    }
}

fn erasure_audit(org_id: &str) -> AuditEvent {
    AuditEvent {
        at: Timestamp("2026-12-13T01:00:00Z".into()),
        actor: None,
        action: "org.privacy_erased".into(),
        detail: format!("erased {org_id}"),
    }
}

fn assert_org_privacy_erasure_and_terminal_guard<S>(store: &S)
where
    S: OrgRepository
        + OrgPrivacyRepository
        + OrganizationLoginPolicyRepository
        + TenantIdpConnectionRepository,
{
    let erase_id = OrgId("org-erase".into());
    let keep_id = OrgId("org-keep".into());

    // Seed both orgs with live rows, login policies, verified domains, and IdP connections.
    OrgRepository::upsert(store, sample_org(&erase_id.0)).unwrap();
    OrgRepository::upsert(store, sample_org(&keep_id.0)).unwrap();

    let erase_conn =
        TenantIdpConnectionRepository::create(store, sample_connection(&erase_id.0, "sso-1"))
            .unwrap();
    let keep_conn =
        TenantIdpConnectionRepository::create(store, sample_connection(&keep_id.0, "sso-keep"))
            .unwrap();

    OrganizationLoginPolicyRepository::put(
        store,
        sample_policy(&erase_id.0, "erase.example", "sso-1"),
        None,
    )
    .unwrap();
    OrganizationLoginPolicyRepository::put(
        store,
        sample_policy(&keep_id.0, "keep.example", "sso-keep"),
        None,
    )
    .unwrap();

    // Erase `org-erase` atomically.
    let first = store
        .erase_org_privacy_with_audit(&erase_id, erasure_audit(&erase_id.0))
        .unwrap();
    assert!(first.changed);
    assert!(first.admission_changed);

    // Every ADR-0032 row for `org-erase` is gone.
    assert!(
        OrganizationLoginPolicyRepository::get(store, &erase_id)
            .unwrap()
            .is_none()
    );
    assert!(
        OrganizationLoginPolicyRepository::find_by_verified_domain(store, "erase.example")
            .unwrap()
            .is_none()
    );
    assert!(
        TenantIdpConnectionRepository::list_for_org(store, &erase_id)
            .unwrap()
            .is_empty()
    );
    assert!(
        TenantIdpConnectionRepository::get_by_provider_key(store, &erase_conn.provider_key)
            .unwrap()
            .is_none()
    );

    // Unrelated `org-keep` is completely unaffected.
    assert!(
        OrganizationLoginPolicyRepository::get(store, &keep_id)
            .unwrap()
            .is_some()
    );
    assert!(
        OrganizationLoginPolicyRepository::find_by_verified_domain(store, "keep.example")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        TenantIdpConnectionRepository::list_for_org(store, &keep_id)
            .unwrap()
            .len(),
        1
    );
    assert!(
        TenantIdpConnectionRepository::get_by_provider_key(store, &keep_conn.provider_key)
            .unwrap()
            .is_some()
    );

    // Idempotent replay preserves version and reports changed=false / admission_changed=false.
    let replay = store
        .erase_org_privacy_with_audit(&erase_id, erasure_audit(&erase_id.0))
        .unwrap();
    assert!(!replay.changed);
    assert!(!replay.admission_changed);
    assert_eq!(replay.erasure_version, first.erasure_version);

    // Terminal admission blocks re-creating policy, verified domain, or IdP connections.
    assert!(matches!(
        OrganizationLoginPolicyRepository::put(
            store,
            sample_policy(&erase_id.0, "erase-new.example", "sso-1"),
            None,
        ),
        Err(RepositoryError::Conflict(_))
    ));
    assert!(matches!(
        TenantIdpConnectionRepository::create(store, sample_connection(&erase_id.0, "sso-2")),
        Err(RepositoryError::Conflict(_))
    ));
    assert!(matches!(
        TenantIdpConnectionRepository::update(store, sample_connection(&erase_id.0, "sso-1"), 1),
        Err(RepositoryError::Conflict(_))
    ));

    // Erasing an org that ONLY had ADR-0032 rows (no live `orgs` row) still reports changed=true.
    let orphan_id = OrgId("org-policy-only".into());
    TenantIdpConnectionRepository::create(store, sample_connection(&orphan_id.0, "sso-only"))
        .unwrap();
    OrganizationLoginPolicyRepository::put(
        store,
        sample_policy(&orphan_id.0, "orphan.example", "sso-only"),
        None,
    )
    .unwrap();
    let orphan_receipt = store
        .erase_org_privacy_with_audit(&orphan_id, erasure_audit(&orphan_id.0))
        .unwrap();
    assert!(
        orphan_receipt.changed,
        "removing login policy/domain/IdP rows must set receipt.changed=true"
    );
    assert!(
        OrganizationLoginPolicyRepository::find_by_verified_domain(store, "orphan.example")
            .unwrap()
            .is_none()
    );
    assert!(
        TenantIdpConnectionRepository::list_for_org(store, &orphan_id)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn sql_and_in_memory_stores_erase_adr0032_rows_and_enforce_terminal_admission() {
    let sql_store = sqlite_in_memory_store("b5_sql_erasure").unwrap();
    assert_org_privacy_erasure_and_terminal_guard(&sql_store);

    let mem_store = InMemoryStore::new();
    assert_org_privacy_erasure_and_terminal_guard(&mem_store);
}

fn build_http_stack(
    label: &str,
    op_options: OpRouterOptions,
    tenant_cfg: TenantAuthConfig,
    static_providers: &[(&str, &str)],
) -> (Router, Arc<SqlStore<SqliteBackend>>, SharedAuthApi) {
    let store = Arc::new(sqlite_in_memory_store(label).unwrap());
    let cipher: Arc<dyn SecretEnvelopeCipher> =
        Arc::new(Aes256GcmEnvelopeCipher::from_key_bytes([0x55; 32]).unwrap());
    let resolver = Arc::new(TenantIdpResolver::new(
        store.clone(),
        cipher.clone(),
        StubTransport,
        ISSUER,
    ));

    let mut auth = AuthApi::new()
        .with_issuer(ISSUER)
        .with_session_cookie(SessionCookieConfig {
            name: "awaken_session_test".into(),
            secure: false,
            ..SessionCookieConfig::default()
        })
        .with_identity_repositories(store.clone(), store.clone(), store.clone())
        .with_login_repository(store.clone())
        .with_session_repository(store.clone())
        .with_oauth_repositories(store.clone(), store.clone())
        .with_dynamic_provider_resolver(resolver)
        .with_local_password_repository(store.clone())
        .with_org_login_policy_repository(store.clone());

    for (key, name) in static_providers {
        auth.register_provider(ProviderRegistration {
            config: IdentityProviderConfig {
                id: IdentityProviderConfigId(format!("cfg-{key}")),
                provider_key: IdentityProviderKey((*key).into()),
                kind: IdentityProviderKind::Fake,
                display_name: (*name).into(),
                issuer_url: Some("https://idp.example".into()),
                authorization_endpoint: Some("https://idp.example/auth".into()),
                token_endpoint: Some("https://idp.example/token".into()),
                client_id: Some("iam".into()),
                enabled: true,
            },
            adapter: Box::new(StubProviderAdapter),
            redirect_uri: format!("{ISSUER}/v1/auth/callback/{key}"),
            scopes: vec!["openid".into(), "email".into()],
            include_nonce: true,
            include_pkce: true,
        });
    }

    let token_authority = auth.token_authority();
    let now_ts = Timestamp("2026-12-13T00:00:00Z".into());
    AccountRepository::upsert(
        store.as_ref(),
        Account {
            id: AccountId("acct_1".into()),
            status: AccountStatus::Active,
            display_name: Some("Test User".into()),
            created_at: now_ts.clone(),
            updated_at: now_ts,
        },
    )
    .unwrap();
    OAuthClientRepository::upsert(
        store.as_ref(),
        RegisteredClient::public(
            "cli-app",
            vec!["https://app.example/callback".into()],
            ["openid", "email", "profile"],
        ),
    )
    .unwrap();

    let shared_auth: SharedAuthApi = Arc::new(tokio::sync::Mutex::new(auth));
    let daemon = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            AuthzApi::new(),
            AdminAuthPolicy::new(["adm-key".into()]),
            store.clone(),
            (*store).clone(),
            token_authority,
        )
        .unwrap(),
    ));

    let router = tenant_auth_router(
        shared_auth.clone(),
        daemon,
        store.clone(),
        cipher,
        tenant_cfg,
    )
    .merge(op_router_with_options(
        shared_auth.clone(),
        ISSUER,
        ProviderLoginRouteOwner::Iam,
        op_options,
    ));

    (router, store, shared_auth)
}

async fn read_body_text(resp: Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn discover_returns_uniform_miss_after_org_privacy_erasure() {
    let mut cfg = TenantAuthConfig::new(ISSUER);
    cfg.rate_limit_per_minute = Some(0);
    let (router, store, _) = build_http_stack(
        "b5_discover_after_erase",
        OpRouterOptions::default(),
        cfg,
        &[],
    );

    TenantIdpConnectionRepository::create(
        store.as_ref(),
        sample_connection("org-acme", "feishu-1"),
    )
    .unwrap();
    OrganizationLoginPolicyRepository::put(
        store.as_ref(),
        sample_policy("org-acme", "acme.example", "feishu-1"),
        None,
    )
    .unwrap();

    // Before erasure: discover resolves org SSO.
    let before = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/discover")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"identifier":"user@acme.example"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(before.status(), StatusCode::OK);
    let before_parsed: LoginDiscoveryResponse =
        serde_json::from_str(&read_body_text(before).await).unwrap();
    assert_eq!(before_parsed.options.len(), 1);

    // Erase the org.
    store
        .erase_org_privacy_with_audit(&OrgId("org-acme".into()), erasure_audit("org-acme"))
        .unwrap();

    // After erasure: both email-domain and explicit org_id discovery return uniform neutral miss.
    for body in [
        r#"{"identifier":"user@acme.example"}"#,
        r#"{"org_id":"org-acme"}"#,
    ] {
        let after = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/discover")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after.status(), StatusCode::OK);
        let parsed: LoginDiscoveryResponse =
            serde_json::from_str(&read_body_text(after).await).unwrap();
        assert_eq!(parsed, LoginDiscoveryResponse::neutral());
    }
}

#[tokio::test]
async fn built_in_discovery_login_ui_carries_authorize_context_and_fallback_providers() {
    let (router, _, _) = build_http_stack(
        "b4_builtin_ui",
        OpRouterOptions {
            login_ui_url: None,
            enable_discovery_ui: true,
        },
        TenantAuthConfig::new(ISSUER),
        &[("oidc-main", "Global OIDC")],
    );

    let authorize_uri = "/v1/oauth/authorize?client_id=cli-app&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&response_type=code&scope=openid&state=st-1&code_challenge=ch-1&code_challenge_method=S256&organization=org-acme";
    let resp = router
        .oneshot(
            Request::builder()
                .uri(authorize_uri)
                .header(header::ACCEPT, "text/html,application/xhtml+xml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let html = read_body_text(resp).await;
    assert!(html.contains("/v1/auth/discover"));
    assert!(html.contains("/v1/auth/local-password/login"));
    assert!(html.contains("\"clientId\":\"cli-app\""));
    assert!(html.contains("\"organization\":\"org-acme\""));
    assert!(html.contains("/v1/oauth/authorize?client_id=cli-app"));
    assert!(html.contains("Continue with Global OIDC"));
    assert!(html.contains("/v1/auth/login/oidc-main?return_to="));
}

#[tokio::test]
async fn external_login_ui_url_redirects_302_and_validates_scheme() {
    assert!(validate_login_ui_url("https://login.example.com/signin").is_ok());
    assert!(validate_login_ui_url("http://127.0.0.1:4173/login").is_ok());
    assert!(validate_login_ui_url("http://localhost:4173/login").is_ok());
    assert!(validate_login_ui_url("http://evil.example.com/login").is_err());

    let (router, _, _) = build_http_stack(
        "b4_external_ui",
        OpRouterOptions {
            login_ui_url: Some("https://login.example.com/signin".into()),
            enable_discovery_ui: true,
        },
        TenantAuthConfig::new(ISSUER),
        &[],
    );

    let authorize_uri = "/v1/oauth/authorize?client_id=cli-app&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&response_type=code&scope=openid&state=st-2&code_challenge=ch-2&code_challenge_method=S256&organization=org-beta";
    let resp = router
        .oneshot(
            Request::builder()
                .uri(authorize_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let location = resp.headers()[header::LOCATION].to_str().unwrap();
    let parsed = url::Url::parse(location).unwrap();
    assert_eq!(parsed.scheme(), "https");
    assert_eq!(parsed.host_str(), Some("login.example.com"));
    let params: std::collections::BTreeMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(params.get("client_id").map(String::as_str), Some("cli-app"));
    assert_eq!(
        params.get("organization").map(String::as_str),
        Some("org-beta")
    );
    assert!(
        params
            .get("return_to")
            .unwrap()
            .starts_with("/v1/oauth/authorize?")
    );
    assert!(!params.contains_key("reason"));
}

#[tokio::test]
async fn password_change_required_negotiates_html_json_and_external_redirect() {
    let initial_phrase = ["Rotate", "Me", "Now", "!2026"].concat();
    let setup_session = |store: &SqlStore<SqliteBackend>, auth: &SharedAuthApi| {
        let now_ts = Timestamp("2026-12-13T00:00:00Z".into());
        let hash = hash_local_password(&initial_phrase, Default::default()).unwrap();
        LocalPasswordRepository::upsert(
            store,
            LocalPasswordCredential {
                account_id: AccountId("acct_1".into()),
                login_identifier: "user@local.example".into(),
                password_hash: hash,
                must_change_password: true,
                failed_attempts: 0,
                locked_until: None,
                password_updated_at: now_ts.clone(),
                updated_at: now_ts,
            },
        )
        .unwrap();
        let auth = auth.clone();
        async move {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let est = auth
                .lock()
                .await
                .establish_local_password_session(
                    AccountId("acct_1".into()),
                    Timestamp("2026-12-13T00:00:00Z".into()),
                    Timestamp(format!("{}-01-01T00:00:00Z", 2099)),
                    Some(3600),
                )
                .unwrap();
            let _ = now;
            est.set_cookie.split(';').next().unwrap().to_owned()
        }
    };

    let authorize_uri = "/v1/oauth/authorize?client_id=cli-app&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&response_type=code&scope=openid&code_challenge=ch-3&code_challenge_method=S256&organization=org-beta";

    // 1. Built-in UI mode: JSON caller gets 403 JSON; browser HTML caller gets interactive form.
    let (builtin_router, builtin_store, builtin_auth) = build_http_stack(
        "b4_pwd_change_builtin",
        OpRouterOptions {
            login_ui_url: None,
            enable_discovery_ui: true,
        },
        TenantAuthConfig::new(ISSUER),
        &[],
    );
    let cookie = setup_session(builtin_store.as_ref(), &builtin_auth).await;

    let json_resp = builtin_router
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_uri)
                .header(header::COOKIE, &cookie)
                .header(header::ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_resp.status(), StatusCode::FORBIDDEN);
    let json_val: serde_json::Value =
        serde_json::from_str(&read_body_text(json_resp).await).unwrap();
    assert_eq!(json_val["error"], "password_change_required");

    let html_resp = builtin_router
        .oneshot(
            Request::builder()
                .uri(authorize_uri)
                .header(header::COOKIE, &cookie)
                .header(
                    header::ACCEPT,
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html = read_body_text(html_resp).await;
    assert!(html.contains("/v1/auth/local-password/change"));
    assert!(html.contains("/v1/oauth/authorize?client_id=cli-app"));

    // 2. External login_ui_url mode: JSON caller still gets 403 JSON; browser HTML gets 302 redirect.
    let (ext_router, ext_store, ext_auth) = build_http_stack(
        "b4_pwd_change_external",
        OpRouterOptions {
            login_ui_url: Some("https://login.example.com/signin".into()),
            enable_discovery_ui: true,
        },
        TenantAuthConfig::new(ISSUER),
        &[],
    );
    let ext_cookie = setup_session(ext_store.as_ref(), &ext_auth).await;

    let ext_json = ext_router
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_uri)
                .header(header::COOKIE, &ext_cookie)
                .header(header::ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext_json.status(), StatusCode::FORBIDDEN);

    let ext_html = ext_router
        .oneshot(
            Request::builder()
                .uri(authorize_uri)
                .header(header::COOKIE, &ext_cookie)
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ext_html.status(), StatusCode::FOUND);
    let loc = url::Url::parse(ext_html.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let params: std::collections::BTreeMap<_, _> = loc.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("reason").map(String::as_str),
        Some("password_change_required")
    );
    assert_eq!(params.get("client_id").map(String::as_str), Some("cli-app"));
    assert_eq!(
        params.get("organization").map(String::as_str),
        Some("org-beta")
    );
    assert!(
        params
            .get("return_to")
            .unwrap()
            .starts_with("/v1/oauth/authorize?")
    );
}

#[tokio::test]
async fn rate_limiter_protects_discover_and_local_password_login_without_trusting_spoofed_xff() {
    let mut cfg = TenantAuthConfig::new(ISSUER);
    cfg.platform_allow_local_password = true;
    cfg.rate_limit_per_minute = Some(12);
    cfg.rate_limit_burst = Some(2);
    // Explicitly verify default fail-closed header trust!
    assert!(!cfg.trust_forwarded_for);

    let (router, _, _) = build_http_stack("b9_http_rl", OpRouterOptions::default(), cfg, &[]);

    let peer_a: SocketAddr = "198.51.100.11:50000".parse().unwrap();
    let peer_b: SocketAddr = "198.51.100.22:50001".parse().unwrap();

    // 1. `/v1/auth/discover`: burst=2 allowed for peer A; 3rd request returns 429 + Retry-After,
    // even if caller spoofs a different X-Forwarded-For on every request!
    for (idx, expected) in [
        (1, StatusCode::OK),
        (2, StatusCode::OK),
        (3, StatusCode::TOO_MANY_REQUESTS),
    ] {
        let mut req = Request::builder()
            .method("POST")
            .uri("/v1/auth/discover")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", format!("203.0.113.{idx}"))
            .body(Body::from(r#"{"identifier":"a@unknown.example"}"#))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer_a));
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), expected, "discover attempt {idx}");
        if expected == StatusCode::TOO_MANY_REQUESTS {
            let retry_after: u64 = resp.headers()[header::RETRY_AFTER]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!(retry_after >= 1);
            let body: serde_json::Value =
                serde_json::from_str(&read_body_text(resp).await).unwrap();
            assert_eq!(body["error"], "rate_limited");
            assert!(body["message"].as_str().is_some_and(|m| !m.is_empty()));
        }
    }

    // Distinct peer B is unaffected by peer A's exhaustion.
    let mut peer_b_req = Request::builder()
        .method("POST")
        .uri("/v1/auth/discover")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"identifier":"a@unknown.example"}"#))
        .unwrap();
    peer_b_req.extensions_mut().insert(ConnectInfo(peer_b));
    assert_eq!(
        router.clone().oneshot(peer_b_req).await.unwrap().status(),
        StatusCode::OK
    );

    // 2. `/v1/auth/local-password/login`: burst=2 allowed (returns 401), 3rd returns 429 + Retry-After!
    let wrong_phrase = ["Wrong", "Cred", "12345!"].concat();
    let login_payload = serde_json::json!({
        "identifier": "nobody@local.example",
        "password": wrong_phrase
    })
    .to_string();
    for (idx, expected) in [
        (1, StatusCode::UNAUTHORIZED),
        (2, StatusCode::UNAUTHORIZED),
        (3, StatusCode::TOO_MANY_REQUESTS),
    ] {
        let mut req = Request::builder()
            .method("POST")
            .uri("/v1/auth/local-password/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", format!("203.0.113.{}", 50 + idx))
            .body(Body::from(login_payload.clone()))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer_a));
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), expected, "local-password attempt {idx}");
        if expected == StatusCode::TOO_MANY_REQUESTS {
            let retry_after: u64 = resp.headers()[header::RETRY_AFTER]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!(retry_after >= 1);
            let body: serde_json::Value =
                serde_json::from_str(&read_body_text(resp).await).unwrap();
            assert_eq!(body["error"], "rate_limited");
            assert!(body["message"].as_str().is_some_and(|m| !m.is_empty()));
        }
    }
}
