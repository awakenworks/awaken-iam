//! End-to-end verification of durable refresh-token rotation/reuse detection,
//! durable access-token `jti` revocation, durable auth audit with bounded
//! in-memory ring, refresh-time local-password / `enforce_sso` policy
//! enforcement, and symmetric external-identity `unlink` with local passwords.

use std::sync::Arc;

use awaken_iam_contract::{
    AMR_FEDERATED, AMR_PASSWORD, Account, AccountId, AccountStatus, ClientLoginPolicy,
    ExternalIdentity, ExternalIdentityClaims, ExternalIdentityId, ExternalIdentityKey,
    ExternalSubject, IdentityProviderKey, OrgId, OrganizationLoginPolicy, Timestamp,
    UserAuthentication,
};
use awaken_iam_core::{
    AccountIdentityRepository, AccountRepository, AuditSink, ExternalIdentityRepository, IamError,
    LocalPasswordCredential, LocalPasswordRepository, OAuthClientRepository,
    OrganizationLoginPolicyRepository, RefreshTokenRepository, RegisteredClient, RepositoryError,
};
use awaken_iam_server::{
    AccessTokenAuthority, AccessTokenError, AuthApi, AuthApiError, DEFAULT_AUTH_AUDIT_BUFFER_LIMIT,
    InMemoryStore, IssueTokenGrant, LocalSeedSigner, ProviderLoginRouteOwner, RefreshGrant,
    RevokeToken, RevokeTokenHint, SqlStore, SqliteBackend, op_router, sqlite_in_memory_store,
};
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use tower::ServiceExt as _;

fn ts(value: &str) -> Timestamp {
    Timestamp(value.to_owned())
}

fn shared_authority() -> AccessTokenAuthority {
    AccessTokenAuthority::new(LocalSeedSigner::new("durability-kid-1", [42u8; 32]))
}

fn wire_durable_auth(
    store: Arc<SqlStore<SqliteBackend>>,
    authority: AccessTokenAuthority,
    allow_local_password: bool,
) -> AuthApi {
    AuthApi::new()
        .with_issuer("https://iam.example")
        .with_access_token_authority(authority)
        .with_identity_repositories(store.clone(), store.clone(), store.clone())
        .with_login_repository(store.clone())
        .with_session_repository(store.clone())
        .with_oauth_repositories(store.clone(), store.clone())
        .with_local_password_repository(store.clone())
        .with_org_login_policy_repository(store.clone())
        .with_refresh_token_repository(store.clone())
        .with_access_token_revocation_repository(store.clone())
        .with_audit_sink(store)
        .with_platform_allow_local_password(allow_local_password)
}

fn seed_account(store: &dyn AccountRepository, id: &str) -> AccountId {
    let account_id = AccountId(id.to_owned());
    store
        .upsert(Account {
            id: account_id.clone(),
            status: AccountStatus::Active,
            display_name: Some("Fixture Account".into()),
            created_at: ts("2026-12-01T00:00:00Z"),
            updated_at: ts("2026-12-01T00:00:00Z"),
        })
        .unwrap();
    account_id
}

fn make_external_identity(
    id: &str,
    account_id: &AccountId,
    provider: &str,
    subject: &str,
) -> ExternalIdentity {
    ExternalIdentity {
        id: ExternalIdentityId(id.to_owned()),
        account_id: account_id.clone(),
        provider_key: IdentityProviderKey(provider.to_owned()),
        claims: ExternalIdentityClaims {
            subject: ExternalSubject(subject.to_owned()),
            email: Some(format!("{subject}@example.com")),
            email_verified: Some(true),
            display_name: Some("Fixture User".into()),
            username: None,
            avatar_url: None,
            locale: None,
        },
        first_seen_at: ts("2026-12-01T00:00:00Z"),
        last_seen_at: ts("2026-12-01T00:00:00Z"),
    }
}

fn fixture_local_credential(account_id: &AccountId) -> LocalPasswordCredential {
    let digest = format!("$argon2id$v=19$m=19456,t=2,p=1$fixture${}", account_id.0);
    LocalPasswordCredential {
        account_id: account_id.clone(),
        login_identifier: format!("{}@example.com", account_id.0),
        password_hash: digest,
        must_change_password: false,
        failed_attempts: 0,
        locked_until: None,
        password_updated_at: ts("2026-12-01T00:00:00Z"),
        updated_at: ts("2026-12-01T00:00:00Z"),
    }
}

#[tokio::test]
async fn refresh_rotation_and_reuse_detection_persist_across_auth_api_instances() {
    let store = Arc::new(sqlite_in_memory_store("iam").unwrap());
    let authority = shared_authority();
    let account_id = seed_account(store.as_ref(), "acct_ha_1");

    let mut replica_a = wire_durable_auth(store.clone(), authority.clone(), true);
    let mut replica_b = wire_durable_auth(store.clone(), authority, true);

    let grant1 = replica_a
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: "https://iam.example".into(),
            subject: account_id.0.clone(),
            audience: "web-client".into(),
            scopes: vec!["openid".into(), "profile".into()],
            issued_at: 1_700_000_000,
            access_expires_at: 1_700_000_900,
            now: ts("2026-12-01T00:00:00Z"),
            refresh_expires_at: ts("2026-12-31T00:00:00Z"),
            authentication: Some(UserAuthentication {
                auth_time: 1_700_000_000,
                amr: vec![AMR_FEDERATED.into()],
            }),
        })
        .await
        .unwrap();
    let chain_id = grant1.refresh_token_view.chain_id.clone();

    // Replica B (independent AuthApi instance, empty process memory) rotates token 1 -> token 2.
    let grant2 = replica_b
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: grant1.refresh_token.clone(),
            issuer: "https://iam.example".into(),
            issued_at: 1_700_001_000,
            access_expires_at: 1_700_001_900,
            now: ts("2026-12-02T00:00:00Z"),
            refresh_expires_at: ts("2027-01-01T00:00:00Z"),
        })
        .await
        .unwrap();
    assert_eq!(grant2.refresh_token_view.chain_id, chain_id);
    assert_eq!(grant2.refresh_token_view.audience, "web-client");
    assert_ne!(grant2.refresh_token, grant1.refresh_token);

    // Replica A rotates token 2 -> token 3 across the same SQLite store.
    let grant3 = replica_a
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: grant2.refresh_token.clone(),
            issuer: "https://iam.example".into(),
            issued_at: 1_700_002_000,
            access_expires_at: 1_700_002_900,
            now: ts("2026-12-03T00:00:00Z"),
            refresh_expires_at: ts("2027-01-02T00:00:00Z"),
        })
        .await
        .unwrap();
    assert_eq!(grant3.refresh_token_view.chain_id, chain_id);

    // Replaying retired token 1 on Replica B triggers reuse detection and revokes the whole chain.
    let replay_err = replica_b
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: grant1.refresh_token,
            issuer: "https://iam.example".into(),
            issued_at: 1_700_003_000,
            access_expires_at: 1_700_003_900,
            now: ts("2026-12-04T00:00:00Z"),
            refresh_expires_at: ts("2027-01-03T00:00:00Z"),
        })
        .await
        .unwrap_err();
    assert_eq!(
        replay_err,
        AuthApiError::Login(IamError::RefreshTokenReuseDetected {
            chain_id: chain_id.clone(),
        })
    );

    // Every token in the chain is durably revoked in SQLite.
    let chain = RefreshTokenRepository::list_chain(store.as_ref(), &chain_id).unwrap();
    assert_eq!(chain.len(), 3);
    assert!(chain.iter().all(|row| row.is_revoked()));

    // Presenting the previously-live token 3 on Replica A now fails closed as invalid.
    let blocked = replica_a
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: grant3.refresh_token,
            issuer: "https://iam.example".into(),
            issued_at: 1_700_004_000,
            access_expires_at: 1_700_004_900,
            now: ts("2026-12-05T00:00:00Z"),
            refresh_expires_at: ts("2027-01-04T00:00:00Z"),
        })
        .await
        .unwrap_err();
    assert_eq!(blocked, AuthApiError::Login(IamError::RefreshTokenInvalid));
}

#[tokio::test]
async fn access_token_jti_revocation_via_http_persists_across_instances() {
    let store = Arc::new(sqlite_in_memory_store("iam").unwrap());
    let authority = shared_authority();
    let account_id = seed_account(store.as_ref(), "acct_rev_1");

    let mut api_a = wire_durable_auth(store.clone(), authority.clone(), true);
    let api_b = wire_durable_auth(store.clone(), authority, true);

    let now_unix = 2_000_000_000i64;
    let grant = api_a
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: "https://iam.example".into(),
            subject: account_id.0.clone(),
            audience: "app-client".into(),
            scopes: vec!["openid".into()],
            issued_at: now_unix - 10,
            access_expires_at: now_unix + 3_600,
            now: ts("2026-12-01T00:00:00Z"),
            refresh_expires_at: ts("2026-12-31T00:00:00Z"),
            authentication: None,
        })
        .await
        .unwrap();

    // Before revoke: Replica B verifies the access token and serves userinfo.
    assert!(api_b.verify_access_token(&grant.access_token).is_ok());
    assert!(api_b.userinfo_for_access_token(&grant.access_token).is_ok());

    let router_a = op_router(
        Arc::new(tokio::sync::Mutex::new(api_a)),
        "https://iam.example",
        ProviderLoginRouteOwner::Iam,
    );
    let router_b = op_router(
        Arc::new(tokio::sync::Mutex::new(api_b)),
        "https://iam.example",
        ProviderLoginRouteOwner::Iam,
    );

    // Revoke via POST /v1/oauth/revoke on Replica A.
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", &grant.access_token)
        .append_pair("token_type_hint", "access_token")
        .finish();
    let revoke_resp = router_a
        .oneshot(
            Request::post("/v1/oauth/revoke")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    // Replica B rejects the revoked access token on /v1/oauth/userinfo and direct verification.
    let userinfo_resp = router_b
        .oneshot(
            Request::get("/v1/oauth/userinfo")
                .header("authorization", format!("Bearer {}", grant.access_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(userinfo_resp.status(), StatusCode::UNAUTHORIZED);
    let payload: serde_json::Value =
        serde_json::from_slice(&to_bytes(userinfo_resp.into_body(), 65_536).await.unwrap())
            .unwrap();
    assert_eq!(payload["error"], "invalid_token");

    // A third brand-new instance (simulating full restart) still sees the revocation.
    let api_after_restart = wire_durable_auth(store, shared_authority(), true);
    assert!(api_after_restart.is_access_token_revoked(&grant.access_token_jti));
    assert_eq!(
        api_after_restart
            .verify_access_token(&grant.access_token)
            .unwrap_err(),
        AccessTokenError::Revoked(grant.access_token_jti.clone())
    );
    assert_eq!(
        api_after_restart
            .verify_delegated_access_token(&grant.access_token)
            .unwrap_err(),
        AccessTokenError::Revoked(grant.access_token_jti)
    );
}

#[tokio::test]
async fn auth_audit_persists_to_audit_sink_and_bounds_in_memory_buffer_at_1024() {
    assert_eq!(DEFAULT_AUTH_AUDIT_BUFFER_LIMIT, 1_024);
    let store = Arc::new(sqlite_in_memory_store("iam").unwrap());
    let mut auth = wire_durable_auth(store.clone(), shared_authority(), true);
    let account_id = seed_account(store.as_ref(), "acct_audit_1");

    // Emit 1,100 audit events without overriding the default in-memory limit.
    let total_grants = 1_100usize;
    for idx in 0..total_grants {
        let now_str = format!(
            "2026-12-01T{:02}:{:02}:{:02}Z",
            idx / 3600,
            (idx / 60) % 60,
            idx % 60
        );
        let grant = auth
            .issue_token_grant(IssueTokenGrant {
                account_id: account_id.clone(),
                issuer: "https://iam.example".into(),
                subject: account_id.0.clone(),
                audience: "audit-client".into(),
                scopes: vec!["openid".into()],
                issued_at: 1_700_000_000 + idx as i64,
                access_expires_at: 1_700_003_600 + idx as i64,
                now: ts(&now_str),
                refresh_expires_at: ts("2027-01-01T00:00:00Z"),
                authentication: None,
            })
            .await
            .unwrap();
        if idx == total_grants - 1 {
            auth.revoke_token(RevokeToken {
                token: grant.access_token,
                token_type_hint: Some(RevokeTokenHint::AccessToken),
                now: ts("2026-12-01T23:59:59Z"),
            });
        }
    }

    // In-memory ring is capped at 1024 and retains the most recent events.
    assert_eq!(auth.audit_log().len(), 1_024);
    assert!(matches!(
        auth.audit_log().last(),
        Some(awaken_iam_server::AuthAuditEvent::AccessTokenRevoked { .. })
    ));

    // All 1,101 events were durably appended to iam_audit_events.
    let durable_events = AuditSink::events(store.as_ref()).unwrap();
    assert_eq!(durable_events.len(), total_grants + 1);
    assert_eq!(durable_events[0].action, "auth.refresh_token_issued");
    assert_eq!(
        durable_events.last().unwrap().action,
        "auth.access_token_revoked"
    );
}

#[tokio::test]
async fn password_refresh_rotation_enforces_platform_client_and_org_sso_policies() {
    let store = Arc::new(sqlite_in_memory_store("iam").unwrap());
    let authority = shared_authority();
    let account_id = seed_account(store.as_ref(), "acct_sso_1");

    // Register two OP clients:
    // - `client_no_pwd`: disallows local password directly on ClientLoginPolicy
    // - `client_org_pinned`: pinned to `org_strict` whose OrganizationLoginPolicy enforces SSO
    let mut client_no_pwd = RegisteredClient::public(
        "client_no_pwd",
        vec!["https://app.example/cb".into()],
        ["openid"],
    );
    client_no_pwd.login_policy = ClientLoginPolicy {
        allow_local_password: false,
        ..Default::default()
    };
    OAuthClientRepository::upsert(store.as_ref(), client_no_pwd).unwrap();

    let mut client_org_pinned = RegisteredClient::public(
        "client_org_pinned",
        vec!["https://enterprise.example/cb".into()],
        ["openid"],
    );
    client_org_pinned.login_policy = ClientLoginPolicy {
        allow_local_password: true,
        pinned_org_id: Some(OrgId("org_strict".into())),
        ..Default::default()
    };
    OAuthClientRepository::upsert(store.as_ref(), client_org_pinned).unwrap();

    let org_policy = OrganizationLoginPolicy {
        org_id: OrgId("org_strict".into()),
        verified_domains: Vec::new(),
        enforce_sso: true,
        allow_local_password: false,
        allow_platform_providers: false,
        public_sso_discovery: false,
        enabled_connection_ids: vec!["corp-oidc".into()],
        default_connection_id: Some("corp-oidc".into()),
        version: 1,
        updated_at: ts("2026-12-01T00:00:00Z"),
    };
    OrganizationLoginPolicyRepository::put(store.as_ref(), org_policy, None).unwrap();

    let mut auth_allow = wire_durable_auth(store.clone(), authority.clone(), true);
    let mut auth_deny_platform = wire_durable_auth(store.clone(), authority, false);

    // Helper to issue a token grant with specified audience and AMR.
    let pwd_auth = Some(UserAuthentication {
        auth_time: 1_700_000_000,
        amr: vec![AMR_PASSWORD.into()],
    });
    let fed_auth = Some(UserAuthentication {
        auth_time: 1_700_000_000,
        amr: vec![AMR_FEDERATED.into()],
    });

    // 1. Platform-wide local-password disable rejects AMR_PASSWORD refresh fail-closed.
    let pwd_grant_generic = auth_allow
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: "https://iam.example".into(),
            subject: account_id.0.clone(),
            audience: "unregistered-generic".into(),
            scopes: vec!["openid".into()],
            issued_at: 1_700_000_000,
            access_expires_at: 1_700_000_900,
            now: ts("2026-12-01T00:00:00Z"),
            refresh_expires_at: ts("2026-12-31T00:00:00Z"),
            authentication: pwd_auth.clone(),
        })
        .await
        .unwrap();
    let platform_err = auth_deny_platform
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: pwd_grant_generic.refresh_token.clone(),
            issuer: "https://iam.example".into(),
            issued_at: 1_700_001_000,
            access_expires_at: 1_700_001_900,
            now: ts("2026-12-02T00:00:00Z"),
            refresh_expires_at: ts("2027-01-01T00:00:00Z"),
        })
        .await
        .unwrap_err();
    assert_eq!(platform_err, AuthApiError::ReauthenticationRequired);
    // Token was NOT rotated on policy rejection (still only 1 row in chain).
    assert_eq!(
        RefreshTokenRepository::list_chain(
            store.as_ref(),
            &pwd_grant_generic.refresh_token_view.chain_id
        )
        .unwrap()
        .len(),
        1
    );

    // 2. Client policy disallowing local password rejects AMR_PASSWORD refresh even when platform allows it.
    let pwd_grant_client = auth_allow
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: "https://iam.example".into(),
            subject: account_id.0.clone(),
            audience: "client_no_pwd".into(),
            scopes: vec!["openid".into()],
            issued_at: 1_700_000_000,
            access_expires_at: 1_700_000_900,
            now: ts("2026-12-01T00:00:00Z"),
            refresh_expires_at: ts("2026-12-31T00:00:00Z"),
            authentication: pwd_auth.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        auth_allow
            .refresh_token_grant(RefreshGrant {
                presented_refresh_token: pwd_grant_client.refresh_token,
                issuer: "https://iam.example".into(),
                issued_at: 1_700_001_000,
                access_expires_at: 1_700_001_900,
                now: ts("2026-12-02T00:00:00Z"),
                refresh_expires_at: ts("2027-01-01T00:00:00Z"),
            })
            .await
            .unwrap_err(),
        AuthApiError::ReauthenticationRequired
    );

    // 3. Pinned org with enforce_sso=true rejects AMR_PASSWORD refresh, but allows AMR_FEDERATED refresh.
    let pwd_grant_org = auth_allow
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: "https://iam.example".into(),
            subject: account_id.0.clone(),
            audience: "client_org_pinned".into(),
            scopes: vec!["openid".into()],
            issued_at: 1_700_000_000,
            access_expires_at: 1_700_000_900,
            now: ts("2026-12-01T00:00:00Z"),
            refresh_expires_at: ts("2026-12-31T00:00:00Z"),
            authentication: pwd_auth,
        })
        .await
        .unwrap();
    assert_eq!(
        auth_allow
            .refresh_token_grant(RefreshGrant {
                presented_refresh_token: pwd_grant_org.refresh_token,
                issuer: "https://iam.example".into(),
                issued_at: 1_700_001_000,
                access_expires_at: 1_700_001_900,
                now: ts("2026-12-02T00:00:00Z"),
                refresh_expires_at: ts("2027-01-01T00:00:00Z"),
            })
            .await
            .unwrap_err(),
        AuthApiError::ReauthenticationRequired
    );

    let fed_grant_org = auth_allow
        .issue_token_grant(IssueTokenGrant {
            account_id: account_id.clone(),
            issuer: "https://iam.example".into(),
            subject: account_id.0.clone(),
            audience: "client_org_pinned".into(),
            scopes: vec!["openid".into()],
            issued_at: 1_700_000_000,
            access_expires_at: 1_700_000_900,
            now: ts("2026-12-01T00:00:00Z"),
            refresh_expires_at: ts("2026-12-31T00:00:00Z"),
            authentication: fed_auth,
        })
        .await
        .unwrap();
    let fed_rotated = auth_deny_platform
        .refresh_token_grant(RefreshGrant {
            presented_refresh_token: fed_grant_org.refresh_token,
            issuer: "https://iam.example".into(),
            issued_at: 1_700_001_000,
            access_expires_at: 1_700_001_900,
            now: ts("2026-12-02T00:00:00Z"),
            refresh_expires_at: ts("2027-01-01T00:00:00Z"),
        })
        .await
        .unwrap();

    // 4. Targeted password-chain revocation revokes only AMR_PASSWORD chains, leaving AMR_FEDERATED live.
    let revoked_pwd = auth_allow
        .revoke_password_refresh_tokens_for_account(&account_id, &ts("2026-12-03T00:00:00Z"));
    assert_eq!(revoked_pwd, 3);
    // Generic password token is now revoked even on an instance that allows local password.
    assert_eq!(
        auth_allow
            .refresh_token_grant(RefreshGrant {
                presented_refresh_token: pwd_grant_generic.refresh_token,
                issuer: "https://iam.example".into(),
                issued_at: 1_700_002_000,
                access_expires_at: 1_700_002_900,
                now: ts("2026-12-04T00:00:00Z"),
                refresh_expires_at: ts("2027-01-02T00:00:00Z"),
            })
            .await
            .unwrap_err(),
        AuthApiError::Login(IamError::RefreshTokenInvalid)
    );
    // Federated chain remains rotatable!
    assert!(
        auth_allow
            .refresh_token_grant(RefreshGrant {
                presented_refresh_token: fed_rotated.refresh_token,
                issuer: "https://iam.example".into(),
                issued_at: 1_700_002_000,
                access_expires_at: 1_700_002_900,
                now: ts("2026-12-04T00:00:00Z"),
                refresh_expires_at: ts("2027-01-02T00:00:00Z"),
            })
            .await
            .is_ok()
    );
}

fn assert_unlink_symmetry<S>(store: &S)
where
    S: AccountRepository
        + ExternalIdentityRepository
        + AccountIdentityRepository
        + LocalPasswordRepository,
{
    // Account A: 1 external identity, NO local password -> unlink must fail closed.
    let acct_a = seed_account(store, "acct_unlink_a");
    let ext_a = make_external_identity("ext_a1", &acct_a, "google", "sub_a1");
    ExternalIdentityRepository::link(store, ext_a.clone()).unwrap();
    let key_a = ExternalIdentityKey {
        provider_key: ext_a.provider_key,
        subject: ext_a.claims.subject,
    };
    assert!(matches!(
        AccountIdentityRepository::unlink(store, &key_a, &acct_a),
        Err(RepositoryError::Conflict(_))
    ));
    assert_eq!(
        ExternalIdentityRepository::list_for_account(store, &acct_a)
            .unwrap()
            .len(),
        1
    );

    // Adding a local password credential unlocks unlinking the sole external identity.
    LocalPasswordRepository::upsert(store, fixture_local_credential(&acct_a)).unwrap();
    let detached = AccountIdentityRepository::unlink(store, &key_a, &acct_a).unwrap();
    assert_eq!(detached.id, ExternalIdentityId("ext_a1".into()));
    assert!(
        ExternalIdentityRepository::list_for_account(store, &acct_a)
            .unwrap()
            .is_empty()
    );

    // Account B: 2 external identities, NO local password -> first unlink succeeds, second fails.
    let acct_b = seed_account(store, "acct_unlink_b");
    let ext_b1 = make_external_identity("ext_b1", &acct_b, "google", "sub_b1");
    let ext_b2 = make_external_identity("ext_b2", &acct_b, "github", "sub_b2");
    ExternalIdentityRepository::link(store, ext_b1.clone()).unwrap();
    ExternalIdentityRepository::link(store, ext_b2.clone()).unwrap();

    let key_b1 = ExternalIdentityKey {
        provider_key: ext_b1.provider_key,
        subject: ext_b1.claims.subject,
    };
    let key_b2 = ExternalIdentityKey {
        provider_key: ext_b2.provider_key,
        subject: ext_b2.claims.subject,
    };
    AccountIdentityRepository::unlink(store, &key_b1, &acct_b).unwrap();
    assert!(matches!(
        AccountIdentityRepository::unlink(store, &key_b2, &acct_b),
        Err(RepositoryError::Conflict(_))
    ));
}

#[test]
fn unlink_symmetry_holds_for_both_sqlite_and_in_memory_stores() {
    let sql_store = sqlite_in_memory_store("iam").unwrap();
    assert_unlink_symmetry(&sql_store);

    let mem_store = InMemoryStore::new();
    assert_unlink_symmetry(&mem_store);
}

#[tokio::test]
async fn durable_pruning_and_account_revocation_preserve_reuse_invariants() {
    let sql_store = Arc::new(sqlite_in_memory_store("iam").unwrap());
    let mem_store = Arc::new(InMemoryStore::new());
    let authority = shared_authority();

    for use_sql in [true, false] {
        let mut api = if use_sql {
            wire_durable_auth(sql_store.clone(), authority.clone(), true)
        } else {
            AuthApi::new()
                .with_issuer("https://iam.example")
                .with_access_token_authority(authority.clone())
                .with_identity_repositories(mem_store.clone(), mem_store.clone(), mem_store.clone())
                .with_refresh_token_repository(mem_store.clone())
                .with_access_token_revocation_repository(mem_store.clone())
                .with_audit_sink(mem_store.clone())
        };
        let account_id = AccountId(format!("acct_prune_{use_sql}"));

        let base_unix = awaken_iam_core::canonical_unix_seconds(&ts("2026-12-01T00:00:00Z"))
            .expect("canonical unix seconds");
        // Chain A: first token expires at 2026-12-10, rotated successor expires at 2027-01-10.
        let a1 = api
            .issue_token_grant(IssueTokenGrant {
                account_id: account_id.clone(),
                issuer: "https://iam.example".into(),
                subject: account_id.0.clone(),
                audience: "client-a".into(),
                scopes: vec!["openid".into()],
                issued_at: base_unix,
                access_expires_at: base_unix + 500,
                now: ts("2026-12-01T00:00:00Z"),
                refresh_expires_at: ts("2026-12-10T00:00:00Z"),
                authentication: None,
            })
            .await
            .unwrap();
        let a2 = api
            .refresh_token_grant(RefreshGrant {
                presented_refresh_token: a1.refresh_token.clone(),
                issuer: "https://iam.example".into(),
                issued_at: base_unix + 100,
                access_expires_at: base_unix + 5_000,
                now: ts("2026-12-05T00:00:00Z"),
                refresh_expires_at: ts("2027-01-10T00:00:00Z"),
            })
            .await
            .unwrap();

        // Chain B: single token expires at 2026-12-10.
        let _b1 = api
            .issue_token_grant(IssueTokenGrant {
                account_id: account_id.clone(),
                issuer: "https://iam.example".into(),
                subject: account_id.0.clone(),
                audience: "client-a".into(),
                scopes: vec!["openid".into()],
                issued_at: base_unix,
                access_expires_at: base_unix + 500,
                now: ts("2026-12-01T00:00:00Z"),
                refresh_expires_at: ts("2026-12-10T00:00:00Z"),
                authentication: None,
            })
            .await
            .unwrap();

        // Revoke both access tokens while both are still unexpired (at base_unix + 200).
        api.revoke_token(RevokeToken {
            token: a1.access_token,
            token_type_hint: Some(RevokeTokenHint::AccessToken),
            now: ts("2026-12-01T00:03:20Z"),
        });
        api.revoke_token(RevokeToken {
            token: a2.access_token,
            token_type_hint: Some(RevokeTokenHint::AccessToken),
            now: ts("2026-12-01T00:03:20Z"),
        });

        // Prune at 2026-12-15 / base_unix + 1_000:
        // - Chain B is evicted (1 row), Chain A stays intact (both retired a1 and live a2).
        // - First access revocation is pruned (1 row), second stays revoked.
        let (refresh_removed, access_removed) =
            api.prune_expired_tokens(&ts("2026-12-15T00:00:00Z"), base_unix + 1_000);
        assert_eq!(refresh_removed, 1);
        assert_eq!(access_removed, 1);
        assert!(!api.is_access_token_revoked(&a1.access_token_jti));
        assert!(api.is_access_token_revoked(&a2.access_token_jti));

        // Account-wide revocation revokes remaining tokens in Chain A durably.
        let revoked_all =
            api.revoke_refresh_tokens_for_account(&account_id, &ts("2026-12-16T00:00:00Z"));
        assert_eq!(revoked_all, 2);
        assert_eq!(
            api.refresh_token_grant(RefreshGrant {
                presented_refresh_token: a2.refresh_token,
                issuer: "https://iam.example".into(),
                issued_at: 1_700_002_000,
                access_expires_at: 1_700_003_000,
                now: ts("2026-12-17T00:00:00Z"),
                refresh_expires_at: ts("2027-02-01T00:00:00Z"),
            })
            .await
            .unwrap_err(),
            AuthApiError::Login(IamError::RefreshTokenInvalid)
        );
    }
}
