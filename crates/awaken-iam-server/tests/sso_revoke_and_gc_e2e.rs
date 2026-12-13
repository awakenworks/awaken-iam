//! End-to-end tests for:
//! 1. Cascade `AMR_PASSWORD` refresh-token revocation when an organization
//!    enables `enforce_sso` or disables `allow_local_password` on a shared
//!    multi-tenant OAuth client (without `pinned_org_id`).
//! 2. Same-origin CSRF protection on cookie-authenticated
//!    `POST /v1/auth/local-password/change`.
//! 3. Durable SQLite expired-token GC via `AuthApi::prune_expired_tokens`.

use std::sync::{Arc, Mutex};

use awaken_iam_contract::{
    AMR_FEDERATED, AMR_PASSWORD, Account, AccountId, AccountStatus, OrgId, PrincipalRef, ScopeRef,
    Timestamp, UserAuthentication, WorkspaceId, WorkspaceOrgEdge,
};
use awaken_iam_core::{
    AccessTokenRevocationRepository, AccountRepository, ActionPattern, AuditSink, Effect, Grant,
    GrantId, GrantRepository, GrantSubject, Group, GroupId, GroupRepository, HttpRequest,
    HttpTransport, OAuthClientRepository, RefreshTokenRepository, RegisteredClient,
    ResourceModelRepository, RoleBinding, RoleBindingRepository, RoleId, SecretEnvelopeCipher,
};
use awaken_iam_server::{
    AdminAuthPolicy, Aes256GcmEnvelopeCipher, AuthApi, AuthzApi, DaemonState, IssueTokenGrant,
    ProviderLoginRouteOwner, RefreshGrant, SessionCookieConfig, SharedAuthApi, SqlStore,
    SqliteBackend, TenantAuthConfig, TenantIdpResolver, op_router, sqlite_in_memory_store,
    tenant_auth_router,
};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const ISSUER: &str = "https://iam.test";
const SHARED_CLIENT_ID: &str = "shared-multi-tenant-app";
const REDIRECT_URI: &str = "https://app.example/callback";
const REDIRECT_URI_ENCODED: &str = "https%3A%2F%2Fapp.example%2Fcallback";

fn synthetic(parts: &[&str]) -> String {
    parts.join("-")
}

fn ts(value: &str) -> Timestamp {
    Timestamp(value.into())
}

#[derive(Clone)]
struct StubImTransport;

impl HttpTransport for StubImTransport {
    fn execute(&self, request: &HttpRequest) -> Result<Vec<u8>, String> {
        if request.url.contains("oauth/token") {
            Ok(br#"{"code":0,"access_token":"stub-im-access"}"#.to_vec())
        } else {
            Ok(br#"{"code":0,"data":{"union_id":"on_im_stub","name":"Stub User"}}"#.to_vec())
        }
    }
}

struct TestHarness {
    router: Router,
    store: Arc<SqlStore<SqliteBackend>>,
    auth: SharedAuthApi,
    admin_cred: String,
}

impl TestHarness {
    fn new(name: &str) -> Self {
        let store = Arc::new(sqlite_in_memory_store(name).unwrap());
        let cipher: Arc<dyn SecretEnvelopeCipher> =
            Arc::new(Aes256GcmEnvelopeCipher::from_key_bytes([11u8; 32]).unwrap());
        let resolver = Arc::new(TenantIdpResolver::new(
            store.clone(),
            cipher.clone(),
            StubImTransport,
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
            .with_local_password_repository(store.clone())
            .with_org_login_policy_repository(store.clone())
            .with_refresh_token_repository(store.clone())
            .with_access_token_revocation_repository(store.clone())
            .with_audit_sink(store.clone())
            .with_platform_allow_local_password(true)
            .with_dynamic_provider_resolver(resolver);

        let authority = auth.token_authority();
        auth.set_access_token_authority(authority.clone());

        // Shared multi-tenant public OAuth client: deliberately NO `pinned_org_id`.
        OAuthClientRepository::upsert(
            store.as_ref(),
            RegisteredClient::public(
                SHARED_CLIENT_ID,
                vec![REDIRECT_URI.into()],
                ["openid", "profile", "email"],
            ),
        )
        .unwrap();

        let admin_cred = synthetic(&["adm", "header", "cred", "2026"]);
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

        let mut cfg = TenantAuthConfig::new(ISSUER);
        cfg.platform_allow_local_password = true;
        cfg.rate_limit_per_minute = Some(0);

        let router =
            tenant_auth_router(shared_auth.clone(), daemon, store.clone(), cipher, cfg).merge(
                op_router(shared_auth.clone(), ISSUER, ProviderLoginRouteOwner::Iam),
            );
        Self {
            router,
            store,
            auth: shared_auth,
            admin_cred,
        }
    }

    fn seed_account(&self, id: &str) -> AccountId {
        let account_id = AccountId(id.into());
        let now = ts("2026-12-13T00:00:00Z");
        AccountRepository::upsert(
            self.store.as_ref(),
            Account {
                id: account_id.clone(),
                status: AccountStatus::Active,
                display_name: Some(id.into()),
                created_at: now.clone(),
                updated_at: now,
            },
        )
        .unwrap();
        account_id
    }

    async fn admin_set_password(&self, account_id: &str, identifier: &str, pass_phrase: &str) {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/admin/accounts/{account_id}/local-password"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.admin_cred))
                    .body(Body::from(
                        serde_json::json!({
                            "login_identifier": identifier,
                            "password": pass_phrase,
                            "must_change_password": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    async fn login_password_cookie(&self, identifier: &str, pass_phrase: &str) -> String {
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/local-password/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "identifier": identifier,
                            "password": pass_phrase,
                            "client_id": SHARED_CLIENT_ID
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    async fn mint_shared_client_refresh_via_http(&self, session_cookie: &str) -> String {
        let verifier = "pkce-verifier-shared-client-0123456789abcdef0123456789";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let authz_uri = format!(
            "/v1/oauth/authorize?client_id={SHARED_CLIENT_ID}&redirect_uri={REDIRECT_URI_ENCODED}&response_type=code&scope=openid&code_challenge={challenge}&code_challenge_method=S256"
        );
        let authz_resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&authz_uri)
                    .header(header::COOKIE, session_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authz_resp.status(), StatusCode::SEE_OTHER);
        let location = authz_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let parsed = url::Url::parse(location).unwrap();
        let code = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
            .expect("authorization code in redirect");

        let form = format!(
            "grant_type=authorization_code&client_id={SHARED_CLIENT_ID}&code={code}&redirect_uri={REDIRECT_URI_ENCODED}&code_verifier={verifier}"
        );
        let tok_resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        body["refresh_token"].as_str().unwrap().to_owned()
    }

    async fn exchange_refresh_http(
        &self,
        presented_refresh: &str,
    ) -> (StatusCode, serde_json::Value) {
        let form = format!(
            "grant_type=refresh_token&client_id={SHARED_CLIENT_ID}&refresh_token={presented_refresh}"
        );
        let resp = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        (status, body)
    }
}

#[tokio::test]
async fn org_enforce_sso_cascades_password_refresh_revocation_on_shared_client() {
    let h = TestHarness::new("sso_cascade_shared_client");

    let org_alpha = OrgId("org_alpha".into());
    let org_beta = OrgId("org_beta".into());
    let ws_alpha = WorkspaceId("ws_alpha_1".into());

    // Seed accounts across every org-association path.
    let alice_direct = h.seed_account("alice_direct");
    let alice_ws = h.seed_account("alice_ws");
    let alice_group = h.seed_account("alice_group");
    let alice_grant = h.seed_account("alice_grant");
    let alice_fed = h.seed_account("alice_fed");
    let bob_beta = h.seed_account("bob_beta");

    // Wire workspace -> org_alpha edge in ScopeGraph store.
    ResourceModelRepository::put_workspace_org(
        h.store.as_ref(),
        WorkspaceOrgEdge {
            workspace_id: ws_alpha.clone(),
            org_id: org_alpha.clone(),
        },
    )
    .unwrap();

    // Direct org role bindings (org_alpha & org_beta) + workspace role binding (ws_alpha).
    for (account_id, scope) in [
        (
            &alice_direct,
            ScopeRef::Org {
                org_id: org_alpha.clone(),
            },
        ),
        (
            &alice_ws,
            ScopeRef::Workspace {
                workspace_id: ws_alpha.clone(),
            },
        ),
        (
            &alice_fed,
            ScopeRef::Org {
                org_id: org_alpha.clone(),
            },
        ),
        (
            &bob_beta,
            ScopeRef::Org {
                org_id: org_beta.clone(),
            },
        ),
    ] {
        RoleBindingRepository::add(
            h.store.as_ref(),
            RoleBinding {
                principal: PrincipalRef::Account {
                    account_id: account_id.clone(),
                },
                role: RoleId("member".into()),
                scope,
            },
        )
        .unwrap();
    }

    // Group owned by org_alpha (alice_group has NO direct RoleBinding).
    GroupRepository::upsert(
        h.store.as_ref(),
        Group {
            id: GroupId("grp_alpha_eng".into()),
            org: org_alpha.clone(),
            display_name: Some("Alpha Eng".into()),
            members: vec![PrincipalRef::Account {
                account_id: alice_group.clone(),
            }],
            created_at: ts("2026-12-13T00:00:00Z"),
            updated_at: ts("2026-12-13T00:00:00Z"),
        },
    )
    .unwrap();

    // Direct Grant on org_alpha (alice_grant has NO RoleBinding and NO Group).
    GrantRepository::put(
        h.store.as_ref(),
        Grant {
            id: GrantId("grant_alpha_direct".into()),
            subject: GrantSubject::Principal(PrincipalRef::Account {
                account_id: alice_grant.clone(),
            }),
            action_pattern: ActionPattern("directory.read".into()),
            scope: ScopeRef::Org {
                org_id: org_alpha.clone(),
            },
            effect: Effect::Allow,
        },
    )
    .unwrap();

    // Full HTTP local-password login -> OAuth PKCE code -> refresh token for alice_direct & bob_beta.
    let pass_alpha = synthetic(&["Alpha", "Strong", "Pass!2026"]);
    let pass_beta = synthetic(&["Beta", "Strong", "Pass!2026"]);
    h.admin_set_password("alice_direct", "alice.direct@alpha.example", &pass_alpha)
        .await;
    h.admin_set_password("bob_beta", "bob@beta.example", &pass_beta)
        .await;

    let alice_cookie = h
        .login_password_cookie("alice.direct@alpha.example", &pass_alpha)
        .await;
    let bob_cookie = h
        .login_password_cookie("bob@beta.example", &pass_beta)
        .await;

    let alice_direct_refresh = h.mint_shared_client_refresh_via_http(&alice_cookie).await;
    let bob_beta_refresh = h.mint_shared_client_refresh_via_http(&bob_cookie).await;

    // Issue durable AMR_PASSWORD tokens for ws / group / direct-grant members and AMR_FEDERATED for alice_fed.
    let now_u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now_i64 = i64::try_from(now_u64).unwrap();
    let mint_direct = |account_id: AccountId, amr: &'static str| {
        let auth = h.auth.clone();
        async move {
            auth.lock()
                .await
                .issue_token_grant(IssueTokenGrant {
                    account_id: account_id.clone(),
                    issuer: ISSUER.into(),
                    subject: account_id.0,
                    audience: SHARED_CLIENT_ID.into(),
                    scopes: vec!["openid".into()],
                    issued_at: now_i64,
                    access_expires_at: now_i64 + 900,
                    now: ts("2026-12-13T00:00:00Z"),
                    refresh_expires_at: ts("2099-01-01T00:00:00Z"),
                    authentication: Some(UserAuthentication {
                        auth_time: now_i64,
                        amr: vec![amr.into()],
                    }),
                })
                .await
                .unwrap()
                .refresh_token
        }
    };
    let alice_ws_refresh = mint_direct(alice_ws, AMR_PASSWORD).await;
    let alice_group_refresh = mint_direct(alice_group, AMR_PASSWORD).await;
    let alice_grant_refresh = mint_direct(alice_grant, AMR_PASSWORD).await;
    let alice_fed_refresh = mint_direct(alice_fed, AMR_FEDERATED).await;

    // Provision Feishu IdP connection for org_alpha so enforce_sso=true validates.
    let idp_cred = synthetic(&["feishu", "conn", "cred", "alpha"]);
    let create_conn = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/admin/orgs/org_alpha/idp-connections")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", h.admin_cred))
                .body(Body::from(
                    serde_json::json!({
                        "id": "feishu-a",
                        "kind": "feishu",
                        "display_name": "Alpha Feishu",
                        "client_id": "cli_alpha",
                        "client_secret": idp_cred,
                        "tenant_key": "tenant_alpha"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_conn.status(), StatusCode::CREATED);

    // Admin enables enforce_sso=true on org_alpha -> MUST immediately cascade-revoke org_alpha password tokens!
    let put_alpha = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/orgs/org_alpha/login-policy")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", h.admin_cred))
                .body(Body::from(
                    serde_json::json!({
                        "verified_domains": ["alpha.example"],
                        "enforce_sso": true,
                        "allow_local_password": false,
                        "allow_platform_providers": false,
                        "public_sso_discovery": true,
                        "enabled_connection_ids": ["feishu-a"],
                        "default_connection_id": "feishu-a"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_alpha.status(), StatusCode::OK);

    // Every org_alpha AMR_PASSWORD refresh token MUST now fail immediately!
    for (label, tok) in [
        ("alice_direct", &alice_direct_refresh),
        ("alice_ws", &alice_ws_refresh),
        ("alice_group", &alice_group_refresh),
        ("alice_grant", &alice_grant_refresh),
    ] {
        let (status, body) = h.exchange_refresh_http(tok).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{label} password refresh token must be revoked immediately: {body}"
        );
        assert_eq!(body["error"], "invalid_grant");
    }

    // org_alpha's federated refresh token MUST remain valid and rotate!
    let (fed_status, fed_body) = h.exchange_refresh_http(&alice_fed_refresh).await;
    assert_eq!(
        fed_status,
        StatusCode::OK,
        "federated refresh token in org_alpha must stay live: {fed_body}"
    );
    assert!(fed_body["refresh_token"].as_str().is_some());

    // org_beta's password refresh token MUST remain valid and rotate!
    let (bob_status, bob_body) = h.exchange_refresh_http(&bob_beta_refresh).await;
    assert_eq!(
        bob_status,
        StatusCode::OK,
        "password refresh token in org_beta must stay live: {bob_body}"
    );
    let bob_rotated = bob_body["refresh_token"].as_str().unwrap().to_owned();

    // AuditSink recorded the policy update AND the exact cascade revocation count (4).
    let audits = AuditSink::events(h.store.as_ref()).unwrap();
    assert!(
        audits.iter().any(|ev| {
            ev.action == "org_login_policy.updated"
                && ev.detail.contains("org=org_alpha")
                && ev.detail.contains("revoked_password_refresh_tokens=4")
        }),
        "expected org_login_policy.updated audit event with revoked_password_refresh_tokens=4, got: {audits:?}"
    );

    // Disabling allow_local_password (even with enforce_sso=false) on org_beta ALSO cascades revocation!
    let put_beta = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/admin/orgs/org_beta/login-policy")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", h.admin_cred))
                .body(Body::from(
                    serde_json::json!({
                        "verified_domains": ["beta.example"],
                        "enforce_sso": false,
                        "allow_local_password": false,
                        "allow_platform_providers": true,
                        "public_sso_discovery": false,
                        "enabled_connection_ids": []
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_beta.status(), StatusCode::OK);

    let (bob_after_status, bob_after_body) = h.exchange_refresh_http(&bob_rotated).await;
    assert_eq!(
        bob_after_status,
        StatusCode::BAD_REQUEST,
        "disabling allow_local_password on org_beta must revoke bob's password refresh token: {bob_after_body}"
    );
}

#[tokio::test]
async fn local_password_change_enforces_same_origin_csrf_guard() {
    let h = TestHarness::new("local_password_change_csrf");
    h.seed_account("csrf_user");

    let initial_pass = synthetic(&["Initial", "Strong", "Pass!2026"]);
    let rotated_one = synthetic(&["Rotated", "One", "Pass!2026"]);
    let rotated_two = synthetic(&["Rotated", "Two", "Pass!2026"]);

    h.admin_set_password("csrf_user", "csrf@acme.example", &initial_pass)
        .await;
    let cookie = h
        .login_password_cookie("csrf@acme.example", &initial_pass)
        .await;

    let payload = serde_json::json!({
        "current_password": initial_pass,
        "new_password": rotated_one,
    })
    .to_string();

    // Every cross-origin / opaque / missing-origin / cross-site request MUST fail closed with 403 csrf_origin_mismatch.
    let rejected_cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        (
            "cross-origin Origin",
            vec![("origin", "https://evil.example")],
        ),
        ("null Origin", vec![("origin", "null")]),
        (
            "prefix-spoofed Origin",
            vec![("origin", "https://iam.test.evil.example")],
        ),
        (
            "path-bearing Origin",
            vec![("origin", "https://iam.test/extra")],
        ),
        (
            "cross-site Sec-Fetch-Site with matching Origin",
            vec![("origin", ISSUER), ("sec-fetch-site", "cross-site")],
        ),
        (
            "same-site Sec-Fetch-Site with matching Origin",
            vec![("origin", ISSUER), ("sec-fetch-site", "same-site")],
        ),
        (
            "cross-origin Referer without Origin",
            vec![("referer", "https://evil.example/form")],
        ),
        ("missing both Origin and Referer", vec![]),
    ];

    for (label, extra_headers) in rejected_cases {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v1/auth/local-password/change")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &cookie);
        for (k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let resp = h
            .router
            .clone()
            .oneshot(builder.body(Body::from(payload.clone())).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "case: {label}");
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["error"], "csrf_origin_mismatch", "case: {label}");
        assert!(body["message"].as_str().is_some(), "case: {label}");
    }

    // Exact same-origin Origin + Sec-Fetch-Site: same-origin succeeds!
    let ok_origin = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/local-password/change")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ISSUER)
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_origin.status(), StatusCode::OK);

    // Exact same-origin Referer (when Origin is absent) also succeeds!
    let ok_referer = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/local-password/change")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .header(header::REFERER, format!("{ISSUER}/v1/login?next=/app"))
                .body(Body::from(
                    serde_json::json!({
                        "current_password": rotated_one,
                        "new_password": rotated_two,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_referer.status(), StatusCode::OK);
}

#[tokio::test]
async fn prune_expired_tokens_removes_only_expired_records_from_durable_sqlite() {
    let store = Arc::new(sqlite_in_memory_store("expired_token_gc_e2e").unwrap());
    let mut auth = AuthApi::new()
        .with_issuer(ISSUER)
        .with_identity_repositories(store.clone(), store.clone(), store.clone())
        .with_refresh_token_repository(store.clone())
        .with_access_token_revocation_repository(store.clone())
        .with_platform_allow_local_password(true);
    let authority = auth.token_authority();
    auth.set_access_token_authority(authority);

    let account_id = AccountId("gc_user".into());
    AccountRepository::upsert(
        store.as_ref(),
        Account {
            id: account_id.clone(),
            status: AccountStatus::Active,
            display_name: Some("GC User".into()),
            created_at: ts("2026-11-01T00:00:00Z"),
            updated_at: ts("2026-11-01T00:00:00Z"),
        },
    )
    .unwrap();

    // 1. Mint one already-expired refresh token and one live refresh token.
    let expired_grant = auth
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: ISSUER.into(),
            subject: account_id.0.clone(),
            audience: SHARED_CLIENT_ID.into(),
            scopes: vec!["openid".into()],
            issued_at: 1_795_000_000,
            access_expires_at: 1_795_000_900,
            now: ts("2026-11-01T00:00:00Z"),
            refresh_expires_at: ts("2026-12-01T00:00:00Z"),
            authentication: None,
        })
        .await
        .unwrap();

    let live_grant = auth
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: ISSUER.into(),
            subject: account_id.0.clone(),
            audience: SHARED_CLIENT_ID.into(),
            scopes: vec!["openid".into()],
            issued_at: 1_797_000_000,
            access_expires_at: 1_810_000_000,
            now: ts("2026-12-10T00:00:00Z"),
            refresh_expires_at: ts("2027-06-01T00:00:00Z"),
            authentication: None,
        })
        .await
        .unwrap();

    // 2. Persist one expired access-token revocation and one unexpired revocation directly.
    let expired_jti = "jti_expired_gc_1";
    let live_jti = "jti_live_gc_2";
    AccessTokenRevocationRepository::revoke(
        store.as_ref(),
        expired_jti,
        Some(1_796_000_000),
        &ts("2026-11-15T00:00:00Z"),
    )
    .unwrap();
    assert!(
        AccessTokenRevocationRepository::revoke(
            store.as_ref(),
            live_jti,
            Some(1_810_000_000),
            &ts("2026-12-10T00:00:00Z"),
        )
        .unwrap()
    );
    // Re-revoking the same jti is idempotent and returns Ok(false).
    assert!(
        !AccessTokenRevocationRepository::revoke(
            store.as_ref(),
            live_jti,
            Some(1_810_000_000),
            &ts("2026-12-10T00:05:00Z"),
        )
        .unwrap()
    );

    // 3. Run expired-token GC at 2026-12-13T00:00:00Z (unix 1_797_120_000).
    let gc_now_ts = ts("2026-12-13T00:00:00Z");
    let gc_now_secs = 1_797_120_000;
    let (refresh_removed, access_removed) = auth.prune_expired_tokens(&gc_now_ts, gc_now_secs);
    assert_eq!(
        refresh_removed, 1,
        "expected 1 expired refresh token pruned"
    );
    assert_eq!(
        access_removed, 1,
        "expected 1 expired access revocation pruned"
    );

    // 4. Verify durable SQLite state: expired rows deleted, live rows intact!
    assert!(
        RefreshTokenRepository::list_chain(
            store.as_ref(),
            &expired_grant.refresh_token_view.chain_id
        )
        .unwrap()
        .is_empty(),
        "expired refresh chain should be deleted from SQLite"
    );
    assert_eq!(
        RefreshTokenRepository::list_chain(store.as_ref(), &live_grant.refresh_token_view.chain_id)
            .unwrap()
            .len(),
        1,
        "live refresh chain must remain in SQLite"
    );
    assert!(
        !AccessTokenRevocationRepository::is_revoked(store.as_ref(), expired_jti).unwrap(),
        "expired revocation should be pruned"
    );
    assert!(
        AccessTokenRevocationRepository::is_revoked(store.as_ref(), live_jti).unwrap(),
        "unexpired revocation must remain enforced"
    );

    // 5. Live refresh token still rotates cleanly after GC!
    let rotated = auth
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: live_grant.refresh_token,
            issuer: ISSUER.into(),
            issued_at: gc_now_secs,
            access_expires_at: gc_now_secs + 900,
            now: gc_now_ts,
            refresh_expires_at: ts("2027-07-01T00:00:00Z"),
        })
        .await;
    assert!(
        rotated.is_ok(),
        "live token must still rotate after GC: {rotated:?}"
    );
}

#[tokio::test]
async fn remote_client_change_local_password_satisfies_live_strict_csrf_guard() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let store = Arc::new(sqlite_in_memory_store("sdk_change_pw_csrf_e2e").unwrap());
    let cipher: Arc<dyn SecretEnvelopeCipher> =
        Arc::new(Aes256GcmEnvelopeCipher::from_key_bytes([12u8; 32]).unwrap());
    let resolver = Arc::new(TenantIdpResolver::new(
        store.clone(),
        cipher.clone(),
        StubImTransport,
        base_url.clone(),
    ));
    let mut auth = AuthApi::new()
        .with_issuer(base_url.clone())
        .with_session_cookie(SessionCookieConfig {
            name: "awaken_session_sdk_e2e".into(),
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

    let account_id = AccountId("acct_sdk_csrf".into());
    AccountRepository::upsert(
        store.as_ref(),
        Account {
            id: account_id.clone(),
            status: AccountStatus::Active,
            display_name: Some("SDK CSRF User".into()),
            created_at: ts("2026-12-01T00:00:00Z"),
            updated_at: ts("2026-12-01T00:00:00Z"),
        },
    )
    .unwrap();

    let admin_cred = synthetic(&["sdk", "adm", "cred", "2026"]);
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
    let mut cfg = TenantAuthConfig::new(base_url.clone());
    cfg.platform_allow_local_password = true;
    let router = tenant_auth_router(shared_auth, daemon, store, cipher, cfg);

    let server_task = tokio::spawn(async move {
        let _ = awaken_iam_server::http::serve(listener, router).await;
    });

    let initial_pw = synthetic(&["SdkInit", "Pass", "2026"]);
    let rotated_pw = synthetic(&["SdkNext", "Pass", "2027"]);
    let base_for_sdk = base_url.clone();
    let admin_for_sdk = admin_cred.clone();
    let acct_for_sdk = account_id.clone();
    let initial_for_sdk = initial_pw.clone();
    let rotated_for_sdk = rotated_pw.clone();

    let (status_view, login_after) = tokio::task::spawn_blocking(move || {
        let transport = awaken_iam_client::HttpAuthzTransport::new(
            awaken_iam_client::HttpTransportConfig::new(&base_for_sdk)
                .with_service_token(admin_for_sdk),
        )
        .unwrap();
        let client = awaken_iam_client::RemoteIamClient::new(transport);
        client
            .admin_set_local_password(
                &acct_for_sdk,
                &awaken_iam_contract::AdminSetLocalPasswordRequest {
                    login_identifier: "sdk.csrf@acme.example".into(),
                    password: initial_for_sdk.clone(),
                    must_change_password: true,
                },
            )
            .unwrap();

        // Capture session cookie from real HTTP login response.
        let http = reqwest::blocking::Client::new();
        let login_res = http
            .post(format!("{base_for_sdk}/v1/auth/local-password/login"))
            .json(&awaken_iam_contract::LocalPasswordLoginRequest {
                identifier: "sdk.csrf@acme.example".into(),
                password: initial_for_sdk.clone(),
                return_to: None,
                org_id: None,
                client_id: None,
            })
            .send()
            .unwrap();
        assert_eq!(login_res.status(), reqwest::StatusCode::OK);
        let cookie = login_res
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        // Call RemoteIamClient::change_local_password against the real server!
        // It must pass the strict CSRF guard via its Origin header and succeed.
        let status = client
            .change_local_password(
                &cookie,
                &awaken_iam_contract::ChangeLocalPasswordRequest {
                    current_password: initial_for_sdk,
                    new_password: rotated_for_sdk.clone(),
                },
            )
            .unwrap();

        // Confirm the rotated password works via SDK login.
        let after = client
            .local_password_login(&awaken_iam_contract::LocalPasswordLoginRequest {
                identifier: "sdk.csrf@acme.example".into(),
                password: rotated_for_sdk,
                return_to: None,
                org_id: None,
                client_id: None,
            })
            .unwrap();

        (status, after)
    })
    .await
    .unwrap();

    server_task.abort();
    assert!(!status_view.must_change_password);
    assert_eq!(
        login_after.status,
        awaken_iam_contract::LocalPasswordLoginStatus::Authenticated
    );
}
