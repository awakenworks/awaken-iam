//! Comprehensive end-to-end test suite for ADR-0032 (multi-tenant login policy,
//! anti-enumeration discovery, Argon2id local password authentication, dynamic
//! Feishu/DingTalk/WeCom connections, and cross-tenant privacy boundaries).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use awaken_iam_contract::{
    Account, AccountId, AccountStatus, ClientLoginPolicy, ConnectionSubjectMapping,
    ExternalIdentity, ExternalIdentityClaims, ExternalIdentityId, ExternalSubject,
    IdentityProviderKey, IdentityProviderKind, LoginDiscoveryMode, LoginDiscoveryResponse, OrgId,
    OrganizationLoginPolicy, PrincipalRef, ProductId, ScopeRef, TenantIdpConnectionView, Timestamp,
    VerifiedDomain,
};
use awaken_iam_core::{
    AccountRepository, AuditSink, ExternalIdentityRepository, HttpRequest, HttpTransport,
    LocalPasswordCredential, LocalPasswordPolicy, LocalPasswordRepository, OAuthClientRepository,
    OrganizationLoginPolicyRepository, RegisteredClient, RepositoryError, RoleBinding,
    RoleBindingRepository, RoleId, SecretEnvelopeCipher, TenantIdpConnection,
    TenantIdpConnectionRepository, tenant_provider_key,
};
use awaken_iam_server::{
    AdminAuthPolicy, Aes256GcmEnvelopeCipher, AuthApi, AuthzApi, DaemonState, InMemoryStore,
    IssueTokenGrant, ProviderLoginRouteOwner, RefreshGrant, SessionCookieConfig, SharedAuthApi,
    SqlStore, SqliteBackend, TenantAuthConfig, TenantIdpResolver, op_router,
    sqlite_in_memory_store, sqlite_migrated_store, tenant_auth_router,
};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use tower::ServiceExt;

const ISSUER: &str = "https://iam.e2e.test";
const ADMIN_TOKEN: &str = "e2e-admin-secret";
const PRODUCT_TOKEN: &str = "e2e-product-secret";

#[derive(Clone, Default)]
struct MultiImStubTransport {
    wecom_gettoken_calls: Arc<AtomicUsize>,
}

impl HttpTransport for MultiImStubTransport {
    fn execute(&self, request: &HttpRequest) -> Result<Vec<u8>, String> {
        if request
            .url
            .contains("feishu.cn/open-apis/authen/v2/oauth/token")
        {
            return Ok(br#"{"code":0,"access_token":"feishu-tok-1"}"#.to_vec());
        }
        if request
            .url
            .contains("feishu.cn/open-apis/authen/v1/user_info")
        {
            return Ok(
                br#"{"code":0,"data":{"union_id":"on_feishu_e2e","name":"Feishu User","enterprise_email":"fu@acme.com"}}"#
                    .to_vec(),
            );
        }
        if request
            .url
            .contains("dingtalk.com/v1.0/oauth2/userAccessToken")
        {
            return Ok(br#"{"accessToken":"dt-tok-1","expireIn":7200}"#.to_vec());
        }
        if request.url.contains("dingtalk.com/v1.0/contact/users/me") {
            return Ok(
                br#"{"unionId":"dt_union_e2e","nick":"DingTalk User","email":"dt@acme.com"}"#
                    .to_vec(),
            );
        }
        if request.url.contains("qyapi.weixin.qq.com/cgi-bin/gettoken") {
            let n = self.wecom_gettoken_calls.fetch_add(1, Ordering::SeqCst) + 1;
            return Ok(
                format!(r#"{{"errcode":0,"access_token":"wecom-corp-tok-{n}"}}"#).into_bytes(),
            );
        }
        if request
            .url
            .contains("qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo")
        {
            return Ok(
                br#"{"errcode":0,"userid":"wc_user_e2e","user_ticket":"wc_ticket_1"}"#.to_vec(),
            );
        }
        if request
            .url
            .contains("qyapi.weixin.qq.com/cgi-bin/auth/getuserdetail")
        {
            return Ok(br#"{"errcode":0,"name":"WeCom User","biz_mail":"wc@acme.com"}"#.to_vec());
        }
        Err(format!("unexpected outbound URL: {}", request.url))
    }
}

struct TestHarness {
    router: Router,
    store: Arc<SqlStore<SqliteBackend>>,
    auth: SharedAuthApi,
    transport: MultiImStubTransport,
}

fn harness(label: &str, rate_limit: usize, max_attempts: u32) -> TestHarness {
    let store = Arc::new(sqlite_in_memory_store(label).unwrap());
    let cipher: Arc<dyn SecretEnvelopeCipher> =
        Arc::new(Aes256GcmEnvelopeCipher::from_key_bytes([0x42; 32]).unwrap());
    let transport = MultiImStubTransport::default();
    let resolver = Arc::new(TenantIdpResolver::new(
        store.clone(),
        cipher.clone(),
        transport.clone(),
        ISSUER,
    ));

    let auth = AuthApi::new()
        .with_issuer(ISSUER)
        .with_session_cookie(SessionCookieConfig {
            name: "awaken_session_e2e".into(),
            secure: false,
            ..SessionCookieConfig::default()
        })
        .with_login_cookie(SessionCookieConfig {
            name: "awaken_login_e2e".into(),
            secure: false,
            ..SessionCookieConfig::default()
        })
        .with_login_proof_cookie(SessionCookieConfig {
            name: "awaken_login_proof_e2e".into(),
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

    let token_authority = auth.token_authority();
    let now_ts = Timestamp("2026-12-13T00:00:00Z".into());
    AccountRepository::upsert(
        store.as_ref(),
        Account {
            id: AccountId("zhangwei".into()),
            status: AccountStatus::Active,
            display_name: Some("Zhang Wei".into()),
            created_at: now_ts.clone(),
            updated_at: now_ts,
        },
    )
    .unwrap();
    OAuthClientRepository::upsert(
        store.as_ref(),
        RegisteredClient::public(
            "rd-desk",
            vec!["https://rd.example/callback".into()],
            ["openid", "email", "profile"],
        ),
    )
    .unwrap();

    let shared_auth: SharedAuthApi = Arc::new(tokio::sync::Mutex::new(auth));
    let daemon = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            AuthzApi::new(),
            AdminAuthPolicy::new([ADMIN_TOKEN.into()])
                .with_product_token(ProductId::new("rd-desk").unwrap(), PRODUCT_TOKEN),
            store.clone(),
            (*store).clone(),
            token_authority,
        )
        .unwrap(),
    ));

    let mut cfg = TenantAuthConfig::new(ISSUER);
    cfg.platform_allow_local_password = true;
    cfg.discovery_rate_limit_per_min = rate_limit;
    cfg.trust_forwarded_for = true;
    cfg.password_policy = LocalPasswordPolicy {
        max_failed_attempts: max_attempts,
        lockout_seconds: 600,
        ..Default::default()
    };

    let router = tenant_auth_router(shared_auth.clone(), daemon, store.clone(), cipher, cfg).merge(
        op_router(shared_auth.clone(), ISSUER, ProviderLoginRouteOwner::Iam),
    );

    TestHarness {
        router,
        store,
        auth: shared_auth,
        transport,
    }
}

fn json_req(
    method: &str,
    uri: &str,
    body: serde_json::Value,
    bearer: Option<&str>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tok) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

async fn read_json(resp: Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn extract_cookies(resp: &Response) -> String {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

fn extract_query_param(url: &str, key: &str) -> String {
    let parsed = url::Url::parse(url).unwrap();
    parsed
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap()
}

/// Complete a real browser login + callback round-trip against a dynamic tenant provider.
async fn run_dynamic_provider_login(router: &Router, provider_key: &str) -> String {
    let start = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/auth/login/{provider_key}?return_to=/app"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let location = start
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let state = extract_query_param(&location, "state");
    let login_cookies = extract_cookies(&start);

    let callback = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/auth/callback/{provider_key}?code=provider-code-1&state={state}"
                ))
                .header(header::COOKIE, login_cookies)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    extract_cookies(&callback)
}

#[tokio::test]
async fn local_password_brute_force_lockout_and_refresh_revocation_e2e() {
    let h = harness("lp_lockout_e2e", 60, 2);

    // Provision password with must_change_password=false so we can test normal login + lockout.
    let resp = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/admin/accounts/zhangwei/local-password",
            serde_json::json!({
                "login_identifier": "zhangwei@local.dev",
                "password": "StrongPassword!2026",
                "must_change_password": false
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Unknown account vs wrong password collapse to identical 401 shape.
    let unknown = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/auth/local-password/login",
            serde_json::json!({ "identifier": "ghost@local.dev", "password": "StrongPassword!2026" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    let unknown_json = read_json(unknown).await;

    let wrong1 = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/auth/local-password/login",
            serde_json::json!({ "identifier": "zhangwei@local.dev", "password": "WrongPassword!1" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(wrong1.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(wrong1).await, unknown_json);

    // 2nd failure triggers lockout (max_failed_attempts=2).
    let wrong2 = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/auth/local-password/login",
            serde_json::json!({ "identifier": "zhangwei@local.dev", "password": "WrongPassword!2" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(wrong2.status(), StatusCode::UNAUTHORIZED);

    // Even the CORRECT password is rejected during lockout!
    let during_lock = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/auth/local-password/login",
            serde_json::json!({ "identifier": "zhangwei@local.dev", "password": "StrongPassword!2026" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(during_lock.status(), StatusCode::UNAUTHORIZED);
    let audits = AuditSink::events(h.store.as_ref()).unwrap();
    assert!(audits.iter().any(|e| e.action == "local_password.locked"));

    // Admin reset unlocks the account; user logs in, obtains a refresh chain, then rotates password.
    let reset = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/admin/accounts/zhangwei/local-password",
            serde_json::json!({
                "login_identifier": "zhangwei@local.dev",
                "password": "UnlockedPassword!2026",
                "must_change_password": false
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(reset.status(), StatusCode::OK);

    let login = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/auth/local-password/login",
            serde_json::json!({ "identifier": "zhangwei@local.dev", "password": "UnlockedPassword!2026" }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let session_cookie = extract_cookies(&login);

    // Issue a refresh token chain for this account before password rotation.
    let grant = h
        .auth
        .lock()
        .await
        .issue_token_grant(IssueTokenGrant {
            account_id: AccountId("zhangwei".into()),
            issuer: ISSUER.into(),
            subject: "zhangwei".into(),
            audience: "rd-desk".into(),
            scopes: vec!["openid".into()],
            issued_at: 1_700_000_000,
            access_expires_at: 1_700_003_600,
            now: Timestamp("2026-12-13T00:00:00Z".into()),
            refresh_expires_at: Timestamp("2027-01-13T00:00:00Z".into()),
            authentication: None,
        })
        .await
        .unwrap();

    // User changes password -> existing refresh chain MUST be revoked immediately!
    let change = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/local-password/change")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ISSUER)
                .header(header::COOKIE, &session_cookie)
                .body(Body::from(
                    serde_json::json!({
                        "current_password": "UnlockedPassword!2026",
                        "new_password": "BrandNewPassword!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(change.status(), StatusCode::OK);

    let refresh_after_rotate = h
        .auth
        .lock()
        .await
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: grant.refresh_token,
            issuer: ISSUER.into(),
            issued_at: 1_700_000_010,
            access_expires_at: 1_700_003_610,
            now: Timestamp("2026-12-13T00:00:10Z".into()),
            refresh_expires_at: Timestamp("2027-01-13T00:00:10Z".into()),
        })
        .await;
    assert!(
        refresh_after_rotate.is_err(),
        "password rotation must revoke existing refresh chains"
    );
}

#[tokio::test]
async fn enforce_sso_blocks_password_session_at_op_authorize_and_allows_federated_e2e() {
    let h = harness("enforce_sso_op_e2e", 60, 5);

    // Create Feishu connection + Org `acme` (enforce_sso=true) and Org `beta` (enforce_sso=false).
    let created = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/admin/orgs/acme/idp-connections",
            serde_json::json!({
                "id": "feishu-main",
                "kind": "feishu",
                "display_name": "Acme Feishu",
                "client_id": "cli_feishu_e2e",
                "client_secret": "feishu-sec-e2e"
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let conn: TenantIdpConnectionView = serde_json::from_value(read_json(created).await).unwrap();

    assert_eq!(
        h.router
            .clone()
            .oneshot(json_req(
                "PUT",
                "/v1/admin/orgs/acme/login-policy",
                serde_json::json!({
                    "verified_domains": ["acme.com"],
                    "enforce_sso": true,
                    "allow_local_password": false,
                    "allow_platform_providers": false,
                    "public_sso_discovery": true,
                    "enabled_connection_ids": ["feishu-main"]
                }),
                Some(ADMIN_TOKEN),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.router
            .clone()
            .oneshot(json_req(
                "PUT",
                "/v1/admin/orgs/beta/login-policy",
                serde_json::json!({
                    "verified_domains": ["beta.com"],
                    "enforce_sso": false,
                    "allow_local_password": true,
                    "allow_platform_providers": true,
                    "public_sso_discovery": false,
                    "enabled_connection_ids": []
                }),
                Some(ADMIN_TOKEN),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Establish a password session (`amr = ["pwd"]`) for `zhangwei@beta.com`.
    assert_eq!(
        h.router
            .clone()
            .oneshot(json_req(
                "POST",
                "/v1/admin/accounts/zhangwei/local-password",
                serde_json::json!({
                    "login_identifier": "zhangwei@beta.com",
                    "password": "BetaPassword!2026",
                    "must_change_password": false
                }),
                Some(ADMIN_TOKEN),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let pwd_login = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/auth/local-password/login",
            serde_json::json!({
                "identifier": "zhangwei@beta.com",
                "password": "BetaPassword!2026"
            }),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(pwd_login.status(), StatusCode::OK);
    let pwd_cookie = extract_cookies(&pwd_login);

    // Password session CAN authorize for `organization=beta` (enforce_sso=false).
    let beta_auth = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/oauth/authorize?client_id=rd-desk&redirect_uri=https%3A%2F%2Frd.example%2Fcallback&response_type=code&scope=openid&code_challenge=ch1&code_challenge_method=S256&organization=beta")
                .header(header::COOKIE, &pwd_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(beta_auth.status(), StatusCode::SEE_OTHER);
    assert!(
        beta_auth
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("https://rd.example/callback?code=")
    );

    // Same password session is REFUSED for `organization=acme` (enforce_sso=true -> ReauthenticationRequired!).
    let acme_blocked = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/oauth/authorize?client_id=rd-desk&redirect_uri=https%3A%2F%2Frd.example%2Fcallback&response_type=code&scope=openid&code_challenge=ch1&code_challenge_method=S256&organization=acme")
                .header(header::COOKIE, &pwd_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(
        acme_blocked.status(),
        StatusCode::SEE_OTHER,
        "password session must never receive an authorization code for an enforce_sso org"
    );

    // Completing dynamic Feishu login produces a federated session (`amr=["fed"]`), which succeeds for `organization=acme`!
    let fed_cookie = run_dynamic_provider_login(&h.router, &conn.provider_key.0).await;
    let acme_ok = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/oauth/authorize?client_id=rd-desk&redirect_uri=https%3A%2F%2Frd.example%2Fcallback&response_type=code&scope=openid&code_challenge=ch1&code_challenge_method=S256&organization=acme")
                .header(header::COOKIE, &fed_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acme_ok.status(), StatusCode::SEE_OTHER);
    assert!(
        acme_ok
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("https://rd.example/callback?code=")
    );
}

#[tokio::test]
async fn dynamic_dingtalk_and_wecom_callback_cache_invalidation_and_disable_e2e() {
    let h = harness("im_callbacks_e2e", 60, 5);

    // 1. DingTalk end-to-end start + callback creates account & federated session.
    let dt_created = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/admin/orgs/acme/idp-connections",
            serde_json::json!({
                "id": "dt-main",
                "kind": "dingtalk",
                "display_name": "Acme DingTalk",
                "client_id": "ding_cli_1",
                "client_secret": "ding_sec_1"
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(dt_created.status(), StatusCode::CREATED);
    let dt_conn: TenantIdpConnectionView =
        serde_json::from_value(read_json(dt_created).await).unwrap();
    let dt_session = run_dynamic_provider_login(&h.router, &dt_conn.provider_key.0).await;
    assert!(dt_session.contains("awaken_session_e2e="));

    // 2. WeCom end-to-end start + callback caches corp access_token per (provider_key, version).
    let wc_created = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/admin/orgs/acme/idp-connections",
            serde_json::json!({
                "id": "wc-main",
                "kind": "wecom",
                "display_name": "Acme WeCom",
                "client_id": "ww_corp_e2e",
                "client_secret": "wc_sec_v1",
                "agent_id": "1000002",
                "wecom_subject_mode": "user_id"
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(wc_created.status(), StatusCode::CREATED);
    let wc_conn: TenantIdpConnectionView =
        serde_json::from_value(read_json(wc_created).await).unwrap();

    let _ = run_dynamic_provider_login(&h.router, &wc_conn.provider_key.0).await;
    let _ = run_dynamic_provider_login(&h.router, &wc_conn.provider_key.0).await;
    assert_eq!(
        h.transport.wecom_gettoken_calls.load(Ordering::SeqCst),
        1,
        "WeCom corp token must be cached across logins at the same connection version"
    );

    // Updating secret bumps version -> cache invalidates automatically -> fresh gettoken call!
    let wc_updated = h
        .router
        .clone()
        .oneshot(json_req(
            "PUT",
            "/v1/admin/orgs/acme/idp-connections/wc-main",
            serde_json::json!({
                "display_name": "Acme WeCom Rotated",
                "client_id": "ww_corp_e2e",
                "client_secret": "wc_sec_v2",
                "agent_id": "1000002",
                "scopes": [],
                "enabled": true,
                "expected_version": 1
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(wc_updated.status(), StatusCode::OK);
    let _ = run_dynamic_provider_login(&h.router, &wc_conn.provider_key.0).await;
    assert_eq!(
        h.transport.wecom_gettoken_calls.load(Ordering::SeqCst),
        2,
        "updating connection version must invalidate cached WeCom corp token"
    );

    // Disabling connection immediately blocks start_login with 403!
    let wc_disabled = h
        .router
        .clone()
        .oneshot(json_req(
            "PUT",
            "/v1/admin/orgs/acme/idp-connections/wc-main",
            serde_json::json!({
                "display_name": "Acme WeCom Disabled",
                "client_id": "ww_corp_e2e",
                "agent_id": "1000002",
                "scopes": [],
                "enabled": false,
                "expected_version": 2
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(wc_disabled.status(), StatusCode::OK);
    let blocked_start = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/auth/login/{}", wc_conn.provider_key.0))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_start.status(), StatusCode::FORBIDDEN);

    // Deleting an in-use connection fails 409; removing from policy allows 204 deletion.
    assert_eq!(
        h.router
            .clone()
            .oneshot(json_req(
                "PUT",
                "/v1/admin/orgs/acme/login-policy",
                serde_json::json!({
                    "verified_domains": ["acme.com"],
                    "enforce_sso": false,
                    "allow_local_password": true,
                    "allow_platform_providers": true,
                    "public_sso_discovery": true,
                    "enabled_connection_ids": ["dt-main"]
                }),
                Some(ADMIN_TOKEN),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let del_in_use = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/admin/orgs/acme/idp-connections/dt-main")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_in_use.status(), StatusCode::CONFLICT);

    let del_unused = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/admin/orgs/acme/idp-connections/wc-main")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_unused.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn discovery_rate_limit_domain_conflict_concurrency_and_pinned_org_e2e() {
    let h = harness("discover_rl_e2e", 2, 5);

    // Per-IP rate limit triggers 429 on 3rd request from IP A, while IP B still succeeds.
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let resp = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/discover")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-forwarded-for", "198.51.100.10")
                    .body(Body::from(r#"{"identifier":"a@unknown.example"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected);
    }
    let other_ip = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/discover")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "198.51.100.20")
                .body(Body::from(r#"{"identifier":"a@unknown.example"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(other_ip.status(), StatusCode::OK);

    // Org A creates Feishu connection and claims `acme.com`.
    assert_eq!(
        h.router
            .clone()
            .oneshot(json_req(
                "POST",
                "/v1/admin/orgs/org-a/idp-connections",
                serde_json::json!({
                    "id": "feishu-a",
                    "kind": "feishu",
                    "display_name": "Org A Feishu",
                    "client_id": "cli_a",
                    "client_secret": "sec_a"
                }),
                Some(ADMIN_TOKEN),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        h.router
            .clone()
            .oneshot(json_req(
                "PUT",
                "/v1/admin/orgs/org-a/login-policy",
                serde_json::json!({
                    "verified_domains": ["acme.com"],
                    "enforce_sso": true,
                    "allow_local_password": false,
                    "allow_platform_providers": false,
                    "public_sso_discovery": true,
                    "enabled_connection_ids": ["feishu-a"]
                }),
                Some(ADMIN_TOKEN),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Org B attempting to hijack `acme.com` fails 409 Conflict!
    let hijack = h
        .router
        .clone()
        .oneshot(json_req(
            "PUT",
            "/v1/admin/orgs/org-b/login-policy",
            serde_json::json!({
                "verified_domains": ["acme.com"],
                "enforce_sso": false,
                "allow_local_password": false,
                "allow_platform_providers": true,
                "public_sso_discovery": false,
                "enabled_connection_ids": []
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(hijack.status(), StatusCode::CONFLICT);

    // Stale expected_version fails 409 Conflict!
    let stale = h
        .router
        .clone()
        .oneshot(json_req(
            "PUT",
            "/v1/admin/orgs/org-a/login-policy",
            serde_json::json!({
                "verified_domains": ["acme.com"],
                "enforce_sso": true,
                "allow_local_password": false,
                "allow_platform_providers": false,
                "public_sso_discovery": true,
                "enabled_connection_ids": ["feishu-a"],
                "expected_version": 99
            }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::CONFLICT);

    // Pinned org on OAuth client routes discovery to `org-a` even without an identifier!
    assert_eq!(
        h.router
            .clone()
            .oneshot(json_req(
                "PUT",
                "/v1/admin/oauth-clients/rd-desk/login-policy",
                serde_json::json!({
                    "allow_org_sso": true,
                    "allow_platform_providers": false,
                    "allow_local_password": false,
                    "pinned_org_id": "org-a"
                }),
                Some(ADMIN_TOKEN),
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let pinned_discover = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/discover")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "198.51.100.30")
                .body(Body::from(r#"{"client_id":"rd-desk"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pinned_discover.status(), StatusCode::OK);
    let body: LoginDiscoveryResponse =
        serde_json::from_value(read_json(pinned_discover).await).unwrap();
    assert_eq!(body.mode, LoginDiscoveryMode::Sso);
    assert_eq!(body.options[0].id, "feishu-a");
}

#[tokio::test]
async fn admin_guard_and_cross_tenant_connection_subjects_privacy_e2e() {
    let h = harness("privacy_guard_e2e", 60, 5);

    // Admin auth decision table: missing -> 401, wrong -> 403, product token -> 403.
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some("wrong-token"), StatusCode::FORBIDDEN),
        (Some(PRODUCT_TOKEN), StatusCode::FORBIDDEN),
    ] {
        let resp = h
            .router
            .clone()
            .oneshot(json_req(
                "POST",
                "/v1/admin/orgs/org-a/idp-connections",
                serde_json::json!({
                    "id": "f1",
                    "kind": "feishu",
                    "display_name": "F",
                    "client_id": "c",
                    "client_secret": "s"
                }),
                token,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), expected);
    }

    // Create connections for org-a and org-b.
    let conn_a: TenantIdpConnectionView = serde_json::from_value(
        read_json(
            h.router
                .clone()
                .oneshot(json_req(
                    "POST",
                    "/v1/admin/orgs/org-a/idp-connections",
                    serde_json::json!({
                        "id": "feishu-a",
                        "kind": "feishu",
                        "display_name": "A",
                        "client_id": "c_a",
                        "client_secret": "s_a"
                    }),
                    Some(ADMIN_TOKEN),
                ))
                .await
                .unwrap(),
        )
        .await,
    )
    .unwrap();
    let conn_b: TenantIdpConnectionView = serde_json::from_value(
        read_json(
            h.router
                .clone()
                .oneshot(json_req(
                    "POST",
                    "/v1/admin/orgs/org-b/idp-connections",
                    serde_json::json!({
                        "id": "feishu-b",
                        "kind": "feishu",
                        "display_name": "B",
                        "client_id": "c_b",
                        "client_secret": "s_b"
                    }),
                    Some(ADMIN_TOKEN),
                ))
                .await
                .unwrap(),
        )
        .await,
    )
    .unwrap();

    // Link zhangwei to org-a, org-b, AND personal github; bind zhangwei only in org-a.
    RoleBindingRepository::add(
        h.store.as_ref(),
        RoleBinding {
            principal: PrincipalRef::Account {
                account_id: AccountId("zhangwei".into()),
            },
            role: RoleId("member".into()),
            scope: ScopeRef::Org {
                org_id: OrgId("org-a".into()),
            },
        },
    )
    .unwrap();
    let ts = Timestamp("2026-12-13T00:00:00Z".into());
    for (id, pk, sub) in [
        ("ext_a", conn_a.provider_key.clone(), "union_a"),
        ("ext_b", conn_b.provider_key.clone(), "union_b"),
        ("ext_gh", IdentityProviderKey("github".into()), "gh_999"),
    ] {
        ExternalIdentityRepository::link(
            h.store.as_ref(),
            ExternalIdentity {
                id: ExternalIdentityId(id.into()),
                account_id: AccountId("zhangwei".into()),
                provider_key: pk,
                claims: ExternalIdentityClaims {
                    subject: ExternalSubject(sub.into()),
                    email: Some("private@example.com".into()),
                    email_verified: Some(true),
                    display_name: None,
                    username: None,
                    avatar_url: None,
                    locale: None,
                },
                first_seen_at: ts.clone(),
                last_seen_at: ts.clone(),
            },
        )
        .unwrap();
    }

    // Cross-org query (org-a asking for org-b's connection) -> 404.
    let cross_org = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/admin/orgs/org-a/connection-subjects/query",
            serde_json::json!({ "connection_id": "feishu-b" }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(cross_org.status(), StatusCode::NOT_FOUND);

    // Same-org query returns ONLY org-a's Feishu subject; never org-b or personal GitHub or email.
    let ok = h
        .router
        .clone()
        .oneshot(json_req(
            "POST",
            "/v1/admin/orgs/org-a/connection-subjects/query",
            serde_json::json!({ "connection_id": "feishu-a" }),
            Some(ADMIN_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let raw = read_json(ok).await;
    assert!(!raw.to_string().contains("private@example.com"));
    assert!(!raw.to_string().contains("gh_999"));
    assert!(!raw.to_string().contains("union_b"));
    let mappings: Vec<ConnectionSubjectMapping> = serde_json::from_value(raw).unwrap();
    assert_eq!(mappings.len(), 1);
    assert_eq!(
        mappings[0].external_subject,
        ExternalSubject("union_a".into())
    );
}

#[test]
fn durable_envelope_cipher_and_stores_survive_sqlite_restart_with_memory_parity() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("restart.sqlite");

    // 1. First boot persists envelope key, encrypted tenant connection, and client login policy.
    let first_store =
        sqlite_migrated_store(SqliteBackend::open_path(&db_path).unwrap(), "iam").unwrap();
    let cipher_1 = first_store.durable_envelope_cipher([0x11; 32]).unwrap();
    let org_id = OrgId("acme".into());
    let mut conn = TenantIdpConnection {
        id: "feishu-1".into(),
        org_id: org_id.clone(),
        provider_key: tenant_provider_key(&org_id, "feishu-1"),
        kind: IdentityProviderKind::Feishu,
        display_name: "Feishu".into(),
        issuer_url: None,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        client_id: "cli_1".into(),
        encrypted_secret: Vec::new(),
        agent_id: None,
        tenant_key: None,
        wecom_subject_mode: None,
        scopes: Vec::new(),
        enabled: true,
        version: 1,
        updated_at: Timestamp("2026-12-13T00:00:00Z".into()),
    };
    conn.encrypted_secret = cipher_1
        .seal(b"super-secret-value", &conn.secret_aad())
        .unwrap();
    TenantIdpConnectionRepository::create(&first_store, conn.clone()).unwrap();

    let client =
        RegisteredClient::public("desk-a", vec!["https://desk.example/cb".into()], ["openid"])
            .with_login_policy(ClientLoginPolicy {
                allow_org_sso: true,
                allow_platform_providers: false,
                allow_local_password: false,
                pinned_org_id: Some(org_id.clone()),
            });
    OAuthClientRepository::upsert(&first_store, client.clone()).unwrap();
    drop(first_store);

    // 2. Restart with a DIFFERENT candidate KEK still loads the persisted key and decrypts!
    let restarted =
        sqlite_migrated_store(SqliteBackend::open_path(&db_path).unwrap(), "iam").unwrap();
    let cipher_2 = restarted.durable_envelope_cipher([0x22; 32]).unwrap();
    let loaded_conn = TenantIdpConnectionRepository::get(&restarted, &org_id, "feishu-1")
        .unwrap()
        .unwrap();
    assert_eq!(
        cipher_2
            .open(&loaded_conn.encrypted_secret, &loaded_conn.secret_aad())
            .unwrap(),
        b"super-secret-value"
    );
    let loaded_client = OAuthClientRepository::get(&restarted, "desk-a")
        .unwrap()
        .unwrap();
    assert_eq!(loaded_client.login_policy, client.login_policy);

    // 3. InMemoryStore parity for conflicts (duplicate identifier, domain hijack, stale version).
    let mem = InMemoryStore::new();
    let ts = Timestamp("2026-12-13T00:00:00Z".into());
    LocalPasswordRepository::upsert(
        &mem,
        LocalPasswordCredential {
            account_id: AccountId("a1".into()),
            login_identifier: "shared@acme.local".into(),
            password_hash: "h1".into(),
            must_change_password: false,
            failed_attempts: 0,
            locked_until: None,
            password_updated_at: ts.clone(),
            updated_at: ts.clone(),
        },
    )
    .unwrap();
    let dup = LocalPasswordRepository::upsert(
        &mem,
        LocalPasswordCredential {
            account_id: AccountId("a2".into()),
            login_identifier: "shared@acme.local".into(),
            password_hash: "h2".into(),
            must_change_password: false,
            failed_attempts: 0,
            locked_until: None,
            password_updated_at: ts.clone(),
            updated_at: ts.clone(),
        },
    );
    assert!(matches!(dup, Err(RepositoryError::Conflict(_))));

    let p1 = OrganizationLoginPolicyRepository::put(
        &mem,
        OrganizationLoginPolicy {
            org_id: OrgId("o1".into()),
            verified_domains: vec![VerifiedDomain {
                domain: "shared.com".into(),
                verified_at: ts.clone(),
            }],
            enforce_sso: false,
            allow_local_password: false,
            allow_platform_providers: true,
            public_sso_discovery: false,
            enabled_connection_ids: Vec::new(),
            default_connection_id: None,
            version: 0,
            updated_at: ts.clone(),
        },
        None,
    )
    .unwrap();
    assert_eq!(p1.version, 1);
    assert!(matches!(
        OrganizationLoginPolicyRepository::put(
            &mem,
            OrganizationLoginPolicy {
                org_id: OrgId("o2".into()),
                ..p1.clone()
            },
            None,
        ),
        Err(RepositoryError::Conflict(_))
    ));
}
