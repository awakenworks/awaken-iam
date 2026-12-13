//! End-to-end tests for the `/readyz` readiness probe and the canonical neutral
//! IAM HTTP routes (`/v1/auth/providers`, `/v1/session`, `/v1/account/identities`,
//! and `/v1/namespaces/{namespace_id}/signers`).

use std::sync::{Arc, Mutex};

use awaken_iam_contract::{
    ExternalIdentity, ExternalIdentityClaims, ExternalSubject, IdentityProviderConfig,
    IdentityProviderConfigId, IdentityProviderKey, IdentityProviderKind, NamespaceId,
    NamespaceOwner, OrgId, SessionView, SignerKey, SignerKeyAlgorithm, SignerKeyFingerprint,
    SignerKeyId, SignerKeyStatus, SignerSetSnapshot, Timestamp,
};
use awaken_iam_core::{
    AuthorizationRedirect, AuthorizationUrlRequest, CallbackExchange, IdentityProviderAdapter,
    ProviderError,
};
use awaken_iam_server::{
    AdminAuthPolicy, AuthApi, AuthzApi, DaemonState, ProviderLoginRouteOwner, ProviderRegistration,
    ProviderSummary, SessionCookieConfig, SharedAuthApi, SqlConn, SqlStore, SqliteBackend,
    http::authz_router, op_router, readiness_router, signers_router, sqlite_in_memory_store,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

struct StubOidcAdapter;

impl IdentityProviderAdapter for StubOidcAdapter {
    fn provider_kind(&self) -> IdentityProviderKind {
        IdentityProviderKind::Fake
    }

    fn authorization_url(
        &self,
        _config: &IdentityProviderConfig,
        request: &AuthorizationUrlRequest,
    ) -> Result<AuthorizationRedirect, ProviderError> {
        Ok(AuthorizationRedirect {
            url: format!(
                "https://idp.example/authorize?state={}&redirect_uri={}",
                request.state, request.redirect_uri
            ),
        })
    }

    fn exchange_callback(
        &self,
        _config: &IdentityProviderConfig,
        callback: &CallbackExchange,
    ) -> Result<ExternalIdentityClaims, ProviderError> {
        Ok(ExternalIdentityClaims {
            subject: ExternalSubject(format!("sub_{}", callback.code)),
            email: Some("ada@example.test".into()),
            email_verified: Some(true),
            display_name: Some("Ada Lovelace".into()),
            username: None,
            avatar_url: None,
            locale: None,
        })
    }
}

async fn read_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("decode json")
}

fn cookie_pair(header_value: &header::HeaderValue) -> String {
    header_value
        .to_str()
        .expect("cookie header utf8")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned()
}

fn build_auth_with_provider() -> (SharedAuthApi, Arc<SqlStore<SqliteBackend>>) {
    let store = Arc::new(sqlite_in_memory_store("iam_routes_test").expect("sqlite store"));
    let mut auth = AuthApi::new()
        .with_issuer("http://127.0.0.1:8080")
        .with_session_cookie(SessionCookieConfig {
            name: "awaken_session_test".into(),
            secure: false,
            ..SessionCookieConfig::default()
        })
        .with_login_cookie(SessionCookieConfig {
            name: "awaken_login_test".into(),
            secure: false,
            ..SessionCookieConfig::default()
        })
        .with_login_proof_cookie(SessionCookieConfig {
            name: "awaken_login_proof_test".into(),
            secure: false,
            ..SessionCookieConfig::default()
        })
        .with_identity_repositories(store.clone(), store.clone(), store.clone())
        .with_login_repository(store.clone())
        .with_session_repository(store.clone())
        .with_audit_sink(store.clone());

    auth.register_provider(ProviderRegistration {
        config: IdentityProviderConfig {
            id: IdentityProviderConfigId("idp_enabled".into()),
            provider_key: IdentityProviderKey("stub".into()),
            kind: IdentityProviderKind::Fake,
            display_name: "Stub SSO".into(),
            enabled: true,
            issuer_url: Some("https://idp.example".into()),
            client_id: Some("client_stub".into()),
            authorization_endpoint: None,
            token_endpoint: None,
        },
        redirect_uri: "http://127.0.0.1:8080/v1/auth/callback/stub".into(),
        scopes: vec!["openid".into(), "email".into()],
        include_nonce: false,
        include_pkce: false,
        adapter: Box::new(StubOidcAdapter),
    });
    auth.register_provider(ProviderRegistration {
        config: IdentityProviderConfig {
            id: IdentityProviderConfigId("idp_second".into()),
            provider_key: IdentityProviderKey("second_stub".into()),
            kind: IdentityProviderKind::Fake,
            display_name: "Second Stub SSO".into(),
            enabled: true,
            issuer_url: Some("https://idp-two.example".into()),
            client_id: Some("client_second".into()),
            authorization_endpoint: None,
            token_endpoint: None,
        },
        redirect_uri: "http://127.0.0.1:8080/v1/auth/callback/second_stub".into(),
        scopes: vec!["openid".into(), "email".into()],
        include_nonce: false,
        include_pkce: false,
        adapter: Box::new(StubOidcAdapter),
    });
    auth.register_provider(ProviderRegistration {
        config: IdentityProviderConfig {
            id: IdentityProviderConfigId("idp_disabled".into()),
            provider_key: IdentityProviderKey("disabled_stub".into()),
            kind: IdentityProviderKind::Fake,
            display_name: "Disabled SSO".into(),
            enabled: false,
            issuer_url: Some("https://disabled.example".into()),
            client_id: Some("client_disabled".into()),
            authorization_endpoint: None,
            token_endpoint: None,
        },
        redirect_uri: "http://127.0.0.1:8080/v1/auth/callback/disabled_stub".into(),
        scopes: vec!["openid".into()],
        include_nonce: false,
        include_pkce: false,
        adapter: Box::new(StubOidcAdapter),
    });

    (Arc::new(tokio::sync::Mutex::new(auth)), store)
}

async fn login_with_provider(app: &axum::Router, provider: &str, code: &str) -> String {
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/auth/login/{provider}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(start.status().is_redirection());
    let location = start
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let parsed_redirect = url::Url::parse(&location).unwrap();
    let state_param = parsed_redirect
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state query param");
    let login_cookies = start
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(cookie_pair)
        .collect::<Vec<_>>()
        .join("; ");

    let callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/auth/callback/{provider}?code={code}&state={state_param}"
                ))
                .header(header::COOKIE, login_cookies)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(callback.status().is_redirection());
    callback
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(cookie_pair)
        .find(|pair| pair.starts_with("awaken_session_test="))
        .expect("session cookie set")
}

async fn start_verified_link(
    app: &axum::Router,
    session_cookie: &str,
    provider: &str,
    return_to: Option<&str>,
) -> (String, String) {
    let mut payload = serde_json::json!({ "provider_key": provider });
    if let Some(return_to) = return_to {
        payload["return_to"] = serde_json::json!(return_to);
    }
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/identities")
                .header(header::COOKIE, session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "http://127.0.0.1:8080")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let link_cookies = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(cookie_pair)
        .collect::<Vec<_>>()
        .join("; ");
    let body = read_json(resp).await;
    let authorize_url = body["authorize_url"]
        .as_str()
        .expect("authorize_url")
        .to_owned();
    let parsed = url::Url::parse(&authorize_url).expect("parse authorize_url");
    let state_param = parsed
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state query param");
    (state_param, link_cookies)
}

#[tokio::test]
async fn readyz_reports_200_when_migrated_and_503_when_unmigrated_or_drifted() {
    // 1. Migrated store -> 200 OK {"status": "ready"}.
    let migrated = Arc::new(sqlite_in_memory_store("iam").expect("migrated sqlite store"));
    let router = readiness_router(migrated);
    let response = router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        read_json(response).await,
        serde_json::json!({ "status": "ready" })
    );

    // 2. Unmigrated store (no ledger table yet) -> 503 Service Unavailable.
    let unmigrated_backend = SqliteBackend::open_in_memory().expect("open memory sqlite");
    let unmigrated = Arc::new(SqlStore::with_prefix(unmigrated_backend, "iam").expect("prefix"));
    let response = readiness_router(unmigrated)
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = read_json(response).await;
    assert_eq!(body["status"], "not_ready");
    assert!(body["reason"].as_str().is_some_and(|r| !r.is_empty()));

    // 3. Migrated store with a drifted ledger checksum -> 503 Service Unavailable.
    let drifted_backend = SqliteBackend::open_in_memory().expect("open memory sqlite");
    let drifted_store =
        awaken_iam_server::sqlite_migrated_store(drifted_backend.clone(), "iam").expect("migrate");
    drifted_backend
        .execute(
            "UPDATE iam_schema_migrations SET checksum = 'drifted' WHERE version = 1",
            &[],
        )
        .expect("corrupt ledger row");
    let response = readiness_router(Arc::new(drifted_store))
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = read_json(response).await;
    assert_eq!(body["status"], "not_ready");
    assert_eq!(body["reason"], "migrations not fully applied");
}

#[tokio::test]
async fn canonical_auth_providers_session_and_account_identities_lifecycle() {
    let (auth, store) = build_auth_with_provider();
    let app = op_router(auth, "http://127.0.0.1:8080", ProviderLoginRouteOwner::Iam);

    // 1. GET /v1/auth/providers lists only enabled providers.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/auth/providers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let providers: Vec<ProviderSummary> =
        serde_json::from_value(read_json(response).await).unwrap();
    assert_eq!(providers.len(), 2);
    assert_eq!(
        providers[0].provider_key,
        IdentityProviderKey("stub".into())
    );
    assert_eq!(providers[0].display_name, "Stub SSO");
    assert_eq!(
        providers[1].provider_key,
        IdentityProviderKey("second_stub".into())
    );

    // 2. Unauthenticated session & identity endpoints fail closed with 401.
    for (method, uri, body) in [
        ("GET", "/v1/session", ""),
        ("DELETE", "/v1/session", ""),
        ("GET", "/v1/account/identities", ""),
        (
            "POST",
            "/v1/account/identities",
            r#"{"provider_key":"stub"}"#,
        ),
        ("DELETE", "/v1/account/identities/stub/sub_abc", ""),
    ] {
        let mut req = Request::builder().method(method).uri(uri);
        if !body.is_empty() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri} must require a live session"
        );
    }

    // 3. Complete login via /v1/auth/login/stub -> /v1/auth/callback/stub to obtain session cookie.
    let session_cookie = login_with_provider(&app, "stub", "code42").await;

    // 4. GET /v1/session resolves the live SessionView.
    let session_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/session")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_resp.status(), StatusCode::OK);
    let session: SessionView = serde_json::from_value(read_json(session_resp).await).unwrap();

    // 5. GET /v1/account/identities returns the provisioned external identity.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/account/identities")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let identities: Vec<ExternalIdentity> =
        serde_json::from_value(read_json(list_resp).await).unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].account_id, session.account_id);
    assert_eq!(identities[0].claims.subject.0, "sub_code42");

    // 6. Unlinking the sole identity is refused (409 Conflict).
    let unlink_last = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/account/identities/stub/sub_code42")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlink_last.status(), StatusCode::CONFLICT);

    // 7a. Browser-supplied raw `claims` payload on POST /v1/account/identities is rejected (422).
    let raw_claims_payload = serde_json::json!({
        "provider_key": "second_stub",
        "claims": {
            "subject": "forged_99",
            "email": "ada@example.test",
            "email_verified": true,
            "display_name": "Forged",
            "username": null,
            "avatar_url": null,
            "locale": null
        }
    });
    let rejected_raw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/identities")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(raw_claims_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        rejected_raw.status() == StatusCode::BAD_REQUEST
            || rejected_raw.status() == StatusCode::UNPROCESSABLE_ENTITY,
        "raw claims payload must be rejected with 400/422, got {}",
        rejected_raw.status()
    );

    // 7b. Verified OAuth linking handshake links a second identity and preserves existing session.
    let (link_state, link_cookies) = start_verified_link(
        &app,
        &session_cookie,
        "second_stub",
        Some("/settings/links"),
    )
    .await;
    let link_callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/auth/callback/second_stub?code=gh99&state={link_state}"
                ))
                .header(header::COOKIE, format!("{session_cookie}; {link_cookies}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(link_callback.status().is_redirection());
    assert_eq!(
        link_callback
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/settings/links"
    );
    let callback_set_cookies: Vec<&str> = link_callback
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert!(
        !callback_set_cookies
            .iter()
            .any(|c| c.starts_with("awaken_session_test=")),
        "linking callback must preserve existing session without minting a new session cookie"
    );
    assert!(
        callback_set_cookies
            .iter()
            .any(|c| c.starts_with("awaken_login_test=") && c.contains("Max-Age=0"))
    );
    assert!(
        callback_set_cookies
            .iter()
            .any(|c| c.starts_with("awaken_login_proof_test=") && c.contains("Max-Age=0"))
    );

    // Both identities now belong to the original account, and the original session still resolves.
    let list_after_link = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/account/identities")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_after_link.status(), StatusCode::OK);
    let linked_identities: Vec<ExternalIdentity> =
        serde_json::from_value(read_json(list_after_link).await).unwrap();
    assert_eq!(linked_identities.len(), 2);
    assert!(linked_identities.iter().any(|id| {
        id.provider_key == IdentityProviderKey("second_stub".into())
            && id.claims.subject == ExternalSubject("sub_gh99".into())
            && id.account_id == session.account_id
    }));

    let audit_rows = store
        .backend()
        .query(
            "SELECT action, detail FROM iam_routes_test_audit_events WHERE action = ?",
            &[Some("auth.identity_linked".into())],
        )
        .expect("query audit events");
    assert_eq!(audit_rows.len(), 1);
    assert!(
        audit_rows[0][1]
            .as_deref()
            .is_some_and(|detail| detail.contains("provider=second_stub"))
    );

    let session_still_same = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/session")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_still_same.status(), StatusCode::OK);
    let preserved_session: SessionView =
        serde_json::from_value(read_json(session_still_same).await).unwrap();
    assert_eq!(preserved_session.session_id, session.session_id);

    // 7c. Duplicate verified link returns 409 Conflict.
    let (dup_state, dup_cookies) =
        start_verified_link(&app, &session_cookie, "second_stub", None).await;
    let dup_callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/auth/callback/second_stub?code=gh99&state={dup_state}"
                ))
                .header(header::COOKIE, format!("{session_cookie}; {dup_cookies}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_callback.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(dup_callback).await,
        serde_json::json!({ "error": "already_linked" })
    );

    // 8. DELETE /v1/account/identities/second_stub/sub_gh99 detaches the second identity.
    let unlink_second = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/account/identities/second_stub/sub_gh99")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlink_second.status(), StatusCode::NO_CONTENT);

    let unlink_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/account/identities/second_stub/sub_gh99")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unlink_missing.status(), StatusCode::NOT_FOUND);

    // 9. DELETE /v1/session revokes the session and emits a clearing Set-Cookie header.
    let logout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/session")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);
    let cleared_cookie = logout_resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("clearing Set-Cookie")
        .to_str()
        .unwrap();
    assert!(cleared_cookie.contains("awaken_session_test="));
    assert!(cleared_cookie.contains("Max-Age=0"));

    // 10. Revoked cookie is now rejected by GET /v1/session.
    let after_logout = app
        .oneshot(
            Request::builder()
                .uri("/v1/session")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn verified_identity_linking_blocks_login_csrf_and_cross_account_hijack() {
    let (auth, _store) = build_auth_with_provider();
    let app = op_router(auth, "http://127.0.0.1:8080", ProviderLoginRouteOwner::Iam);

    // Account A logs in via `stub`, Account B logs in via `second_stub`.
    let session_a = login_with_provider(&app, "stub", "acct_a_code").await;
    let session_b = login_with_provider(&app, "second_stub", "acct_b_code").await;

    // 1. Login-CSRF defense: callback missing the live session cookie fails closed (401).
    let (state_missing, cookies_missing) =
        start_verified_link(&app, &session_a, "second_stub", None).await;
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/auth/callback/second_stub?code=csrf_no_session&state={state_missing}"
                ))
                .header(header::COOKIE, cookies_missing)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json(missing_resp).await,
        serde_json::json!({ "error": "unauthenticated" })
    );

    // 2. Login-CSRF defense: callback carrying another account's session cookie fails closed (401).
    let (state_other, cookies_other) =
        start_verified_link(&app, &session_a, "second_stub", None).await;
    let wrong_session_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/auth/callback/second_stub?code=csrf_other_acct&state={state_other}"
                ))
                .header(header::COOKIE, format!("{session_b}; {cookies_other}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_session_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json(wrong_session_resp).await,
        serde_json::json!({ "error": "unauthenticated" })
    );

    // 3. Cross-account conflict defense: linking an identity already owned by Account B fails closed (409).
    let (state_conflict, cookies_conflict) =
        start_verified_link(&app, &session_a, "second_stub", None).await;
    let conflict_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/auth/callback/second_stub?code=acct_b_code&state={state_conflict}"
                ))
                .header(header::COOKIE, format!("{session_a}; {cookies_conflict}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json(conflict_resp).await,
        serde_json::json!({ "error": "already_linked" })
    );

    // Account A still has only its original identity; Account B retains sole ownership of its identity.
    let a_list: Vec<ExternalIdentity> = serde_json::from_value(
        read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/account/identities")
                        .header(header::COOKIE, &session_a)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await,
    )
    .unwrap();
    assert_eq!(a_list.len(), 1);
    assert_eq!(a_list[0].claims.subject.0, "sub_acct_a_code");

    let b_list: Vec<ExternalIdentity> = serde_json::from_value(
        read_json(
            app.oneshot(
                Request::builder()
                    .uri("/v1/account/identities")
                    .header(header::COOKIE, &session_b)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await,
    )
    .unwrap();
    assert_eq!(b_list.len(), 1);
    assert_eq!(b_list[0].claims.subject.0, "sub_acct_b_code");
}

#[tokio::test]
async fn cookie_authenticated_mutations_enforce_same_origin_csrf_guard() {
    let (auth, _store) = build_auth_with_provider();
    let app = op_router(auth, "http://127.0.0.1:8080", ProviderLoginRouteOwner::Iam);
    let session_cookie = login_with_provider(&app, "stub", "csrf_user").await;

    let hostile_headers: &[(&str, &[(&str, &str)])] = &[
        ("evil origin", &[("origin", "https://evil.example")]),
        ("null origin", &[("origin", "null")]),
        ("cross-site fetch", &[("sec-fetch-site", "cross-site")]),
        ("same-site fetch", &[("sec-fetch-site", "same-site")]),
        (
            "cross-origin referer",
            &[("referer", "https://evil.example/page")],
        ),
    ];

    for (method, uri, body) in [
        (
            "POST",
            "/v1/account/identities",
            r#"{"provider_key":"stub"}"#,
        ),
        ("DELETE", "/v1/account/identities/stub/sub_csrf_user", ""),
        ("DELETE", "/v1/session", ""),
    ] {
        for (label, extra_headers) in hostile_headers {
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, &session_cookie);
            if !body.is_empty() {
                req = req.header(header::CONTENT_TYPE, "application/json");
            }
            for (name, value) in *extra_headers {
                req = req.header(*name, *value);
            }
            let resp = app
                .clone()
                .oneshot(req.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "{method} {uri} must reject {label} with 403"
            );
            assert_eq!(
                read_json(resp).await,
                serde_json::json!({ "error": "csrf_origin_mismatch" }),
                "{method} {uri} must return csrf_origin_mismatch for {label}"
            );
        }
    }

    // Exact same-origin Origin + Sec-Fetch-Site: same-origin succeeds on mutations.
    let allowed_link = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/account/identities")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "http://127.0.0.1:8080")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(r#"{"provider_key":"second_stub"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_link.status(), StatusCode::OK);

    let allowed_logout = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/session")
                .header(header::COOKIE, &session_cookie)
                .header(header::ORIGIN, "http://127.0.0.1:8080")
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_logout.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn namespace_signers_route_serves_active_signers_on_authz_and_daemon_routers() {
    let namespace = NamespaceId("acme".into());
    let ts = Timestamp("2026-12-13T00:00:00Z".into());

    let mut authz = AuthzApi::new();
    authz.trust_mut().set_namespace_owner(NamespaceOwner {
        namespace_id: namespace.clone(),
        owner_org_id: OrgId("org_acme".into()),
        created_at: ts.clone(),
    });
    authz
        .trust_mut()
        .register_signer_key(SignerKey {
            id: SignerKeyId("key_primary".into()),
            namespace_id: namespace.clone(),
            fingerprint: SignerKeyFingerprint("fp_primary".into()),
            algorithm: SignerKeyAlgorithm::Ed25519,
            public_key: "public-key-material".into(),
            status: SignerKeyStatus::Active,
            label: Some("release".into()),
            registered_at: ts,
            revoked_at: None,
        })
        .expect("register signer key");

    // 1. Standalone/embedded authz_router serves GET /v1/namespaces/{namespace_id}/signers.
    let embedded = authz_router(Arc::new(authz));
    let response = embedded
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/namespaces/acme/signers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let snapshot: SignerSetSnapshot = serde_json::from_value(read_json(response).await).unwrap();
    assert_eq!(snapshot.namespace_id, namespace);
    assert_eq!(snapshot.signers.len(), 1);
    assert_eq!(snapshot.signers[0].id, SignerKeyId("key_primary".into()));

    // Unknown namespace yields an empty signer list (200 OK).
    let empty_resp = embedded
        .oneshot(
            Request::builder()
                .uri("/v1/namespaces/unknown-ns/signers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::OK);
    let empty: SignerSetSnapshot = serde_json::from_value(read_json(empty_resp).await).unwrap();
    assert_eq!(empty.namespace_id, NamespaceId("unknown-ns".into()));
    assert!(empty.signers.is_empty());

    // 2. Daemon signers_router serves the same contract over SharedDaemonState.
    let store = Arc::new(sqlite_in_memory_store("iam_signers_test").expect("sqlite store"));
    let state = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            AuthzApi::new(),
            AdminAuthPolicy::deny_all(),
            store.clone(),
            (*store).clone(),
            AuthApi::new().token_authority(),
        )
        .expect("daemon state"),
    ));
    let daemon_signers = signers_router(state);
    let response = daemon_signers
        .oneshot(
            Request::builder()
                .uri("/v1/namespaces/acme/signers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let daemon_snapshot: SignerSetSnapshot =
        serde_json::from_value(read_json(response).await).unwrap();
    assert_eq!(daemon_snapshot.namespace_id, namespace);
    assert!(daemon_snapshot.signers.is_empty());
}
