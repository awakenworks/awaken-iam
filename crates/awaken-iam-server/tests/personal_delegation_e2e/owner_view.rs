//! ADR-0030 D1: the owner reads one own consent with the direct token they
//! presented at its recipient audience. V1-V7 of the ADR's test design.
use super::*;

const VIEW_KEYS: [&str; 11] = [
    "actions",
    "audience",
    "id",
    "observed_at",
    "owner",
    "recipient_client_id",
    "revoked_at",
    "scopes",
    "status",
    "valid_from",
    "valid_until",
];

async fn view(app: &Router, token: Option<&str>, id: &str) -> (StatusCode, Option<String>, Value) {
    let mut request = Request::builder()
        .method("GET")
        .uri(format!("/v1/personal-delegations/{id}/owner-view"));
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        cache,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn stored(id: &str, owner: &str, valid_from: i64, valid_until: i64) -> PersonalDelegation {
    let mut value = record();
    value.id = id.into();
    value.owner = AccountId(owner.into());
    value.consent.request_key = format!("intent-{id}");
    value.consent.valid_from = valid_from;
    value.consent.valid_until = valid_until;
    value
}

fn account(id: &str, status: AccountStatus) -> Account {
    Account {
        id: AccountId(id.into()),
        status,
        display_name: None,
        created_at: Timestamp("2026-11-16T00:00:00Z".into()),
        updated_at: Timestamp("2026-11-16T00:00:00Z".into()),
    }
}

pub(super) async fn exercise_owner_view<B>(store: Arc<SqlStore<B>>)
where
    B: SqlConn + Clone + Send + Sync + 'static,
{
    for id in ["ada", "grace"] {
        AccountRepository::upsert(&*store, account(id, AccountStatus::Active)).unwrap();
    }
    OAuthClientRepository::upsert(
        &*store,
        RegisteredClient::confidential(
            "business",
            "test-recipient-secret",
            vec!["https://business.example/cb".into()],
            [PERSONAL_DELEGATION_CLIENT_SCOPE],
        )
        .with_token_exchange(ClientTokenExchangePolicy {
            audiences: Default::default(),
            delegation: Some(ClientDelegation {
                service_id: "business-service".into(),
                audiences: ["flow".into()].into(),
                subject_audiences: Default::default(),
            }),
        }),
    )
    .unwrap();
    let t = now();
    for value in [
        stored("pd-active", "ada", t - 10, t + 3600),
        stored("pd-future", "ada", t + 600, t + 3600),
        stored("pd-expired", "ada", t - 3600, t - 10),
        stored("pd-revoked", "ada", t - 10, t + 3600),
        stored("pd-grace", "grace", t - 10, t + 3600),
    ] {
        store.create_personal_delegation(value).unwrap();
    }
    store
        .revoke_personal_delegation("pd-revoked", &AccountId("ada".into()), t)
        .unwrap();

    let mut auth = AuthApi::new()
        .with_issuer(ISSUER)
        .with_identity_repositories(store.clone(), store.clone(), store.clone())
        .with_oauth_repositories(store.clone(), store.clone());
    let direct = |subject: &str, audience: &str, issued_at: i64, expires_at: i64| MintAccessToken {
        issuer: ISSUER.into(),
        subject: subject.into(),
        audience: audience.into(),
        issued_at,
        expires_at,
        scopes: vec![],
    };
    let owner = auth
        .mint_access_token(direct("ada", "flow", t - 1, t + 600))
        .await
        .unwrap();
    let grace = auth
        .mint_access_token(direct("grace", "flow", t - 1, t + 600))
        .await
        .unwrap();
    let other_audience = auth
        .mint_access_token(direct("ada", "business", t - 1, t + 600))
        .await
        .unwrap();
    let mut management = direct("ada", PERSONAL_DELEGATION_CONSENT_AUDIENCE, t - 1, t + 600);
    management.scopes = vec![PERSONAL_DELEGATION_CONSENT_SCOPE.into()];
    let management = auth.mint_access_token(management).await.unwrap();
    let expired = auth
        .mint_access_token(direct("ada", "flow", t - 600, t - 1))
        .await
        .unwrap();
    let authority = auth.token_authority();
    let claims = |subject_kind: AccessTokenSubjectKind, jti: &str| AccessTokenClaims {
        iss: ISSUER.into(),
        sub: "ada".into(),
        subject_kind,
        aud: "flow".into(),
        exp: t + 600,
        iat: t - 1,
        jti: jti.into(),
        scope: vec![],
    };
    let service = authority
        .mint(&claims(
            AccessTokenSubjectKind::Service,
            "owner-view-service",
        ))
        .await
        .unwrap();
    let agent_chain = authority
        .mint_delegated(&DelegatedAccessTokenClaims {
            claims: claims(AccessTokenSubjectKind::Account, "owner-view-chain"),
            act: Some(AccessTokenActor {
                sub: "business-service".into(),
                subject_kind: AccessTokenSubjectKind::Service,
            }),
            auth_time: None,
            amr: vec![],
        })
        .await
        .unwrap();
    let daemon = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            AuthzApi::new(),
            AdminAuthPolicy::deny_all(),
            store.clone(),
            (*store).clone(),
            authority,
        )
        .unwrap(),
    ));
    let app = personal_delegation_router(
        Arc::new(tokio::sync::Mutex::new(auth)),
        daemon,
        store.clone(),
        ISSUER.into(),
    );
    let (status, issued) = call(
        &app,
        None,
        "POST",
        "/v1/personal-delegations/token",
        json!({"client_id":"business","client_secret":"test-recipient-secret","binding":{"grant_id":"pd-active","action":ACTION,"scope":scope(),"target":{"id":"native-task","revision":1},"purpose":"execute","original_key":null}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let personal_credential = issued["access_token"].as_str().unwrap().to_owned();

    // V1: the owner's own direct token for the consent audience.
    let before = now();
    let (status, cache, body) = view(&app, Some(&owner), "pd-active").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(cache.as_deref(), Some("no-store"));
    let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys, VIEW_KEYS,
        "minimal view without intent key or service"
    );
    let parsed: PersonalDelegationOwnerView = serde_json::from_value(body).unwrap();
    assert_eq!(parsed.id, "pd-active");
    assert_eq!(parsed.owner, AccountId("ada".into()));
    assert_eq!(parsed.recipient_client_id, "business");
    assert_eq!(parsed.audience, "flow");
    assert_eq!(parsed.actions, vec![ActionKey(ACTION.into())]);
    assert_eq!(parsed.scopes, vec![scope()]);
    assert_eq!((parsed.valid_from, parsed.valid_until), (t - 10, t + 3600));
    assert_eq!(parsed.revoked_at, None);
    assert_eq!(parsed.status, PersonalDelegationStatus::Active);
    assert!((before..=now()).contains(&parsed.observed_at));

    // V6: every lifecycle remains visible with its status.
    for (id, status) in [
        ("pd-future", PersonalDelegationStatus::NotYetEffective),
        ("pd-expired", PersonalDelegationStatus::Expired),
        ("pd-revoked", PersonalDelegationStatus::Revoked),
    ] {
        let (code, _, body) = view(&app, Some(&owner), id).await;
        assert_eq!(code, StatusCode::OK, "{id} {body}");
        let parsed: PersonalDelegationOwnerView = serde_json::from_value(body).unwrap();
        assert_eq!(parsed.status, status, "{id}");
    }
    let (_, _, revoked) = view(&app, Some(&owner), "pd-revoked").await;
    assert_eq!(revoked["revoked_at"], t);

    // V2-V5: one indistinguishable refusal for every other presenter.
    for (token, id, why) in [
        (Some(grace.as_str()), "pd-active", "V2 another account"),
        (
            Some(owner.as_str()),
            "pd-grace",
            "V2 another owner's consent",
        ),
        (Some(service.as_str()), "pd-active", "V3 service subject"),
        (Some(agent_chain.as_str()), "pd-active", "V3 agent chain"),
        (
            Some(personal_credential.as_str()),
            "pd-active",
            "V3 personal-delegation credential",
        ),
        (
            Some(other_audience.as_str()),
            "pd-active",
            "V4 other audience",
        ),
        (
            Some(management.as_str()),
            "pd-active",
            "V4 management audience",
        ),
        (Some(expired.as_str()), "pd-active", "V5 expired token"),
        (Some(owner.as_str()), "pd-missing", "V5 unknown id"),
        (Some("not-a-token"), "pd-active", "V5 garbage"),
        (None, "pd-active", "V5 no bearer"),
    ] {
        let (status, cache, body) = view(&app, token, id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{why}");
        assert_eq!(body, json!({"error":"personal_delegation_denied"}), "{why}");
        assert_eq!(cache, None, "{why}");
    }
    AccountRepository::upsert(&*store, account("ada", AccountStatus::Disabled)).unwrap();
    assert_eq!(
        view(&app, Some(&owner), "pd-active").await.0,
        StatusCode::FORBIDDEN,
        "V5 disabled owner"
    );
    AccountRepository::upsert(&*store, account("ada", AccountStatus::Active)).unwrap();
    assert_eq!(
        view(&app, Some(&owner), "pd-active").await.0,
        StatusCode::OK
    );

    // The view grants nothing: the record is unchanged after every read.
    let unchanged = store.personal_delegation("pd-active").unwrap().unwrap();
    assert_eq!(unchanged.version, 1);
    assert_eq!(unchanged.revoked_at, None);
}

#[tokio::test]
async fn owner_view_on_sqlite() {
    exercise_owner_view(Arc::new(sqlite_in_memory_store("iam").unwrap())).await;
}

#[tokio::test]
async fn owner_view_on_postgres() {
    let Ok(url) = std::env::var("IAM_TEST_POSTGRES_URL") else {
        return;
    };
    let prefix = format!(
        "ov_{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    exercise_owner_view(Arc::new(postgres_migrated_store(&url, &prefix).unwrap())).await;
}
