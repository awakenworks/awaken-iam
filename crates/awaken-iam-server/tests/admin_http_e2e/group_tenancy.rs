//! ADR-0031: tenant-isolated Group administration over the daemon router, with
//! the real administrator and product credentials, on SQLite and (with
//! `IAM_TEST_POSTGRES_URL`) PostgreSQL.
use super::*;
use awaken_iam_contract::{OrgId, PrincipalRef, Timestamp};
use awaken_iam_core::{AuditSink, Group, GroupId, GroupRepository, RepositoryError};
use awaken_iam_server::{GROUP_ORG_MISMATCH, GroupAdministrationStore, SqlConn};

fn member(id: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "account", "account_id": id })
}

fn group_body(org: &str, members: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "id": "eng",
        "org": org,
        "display_name": "Engineering",
        "members": members.iter().map(|id| member(id)).collect::<Vec<_>>(),
        "created_at": "2026-11-20T00:00:00Z",
        "updated_at": "2026-11-20T00:00:00Z"
    })
}

fn call(token: &str, method: &str, path: &str, body: Option<serde_json::Value>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    builder
        .body(body.map_or_else(Body::empty, |json| Body::from(json.to_string())))
        .expect("build request")
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let response = router.clone().oneshot(request).await.expect("dispatch");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

fn node<B: SqlConn + Clone + 'static>(store: &SqlStore<B>) -> Router {
    let profiles: Arc<dyn AuthorizationProfileRepository> = Arc::new(store.clone());
    let auth = AdminAuthPolicy::new([ADMIN_TOKEN.to_owned()])
        .with_product_token(ProductId::new("agents").unwrap(), AGENTS_TOKEN);
    let state = DaemonState::with_policy_store(
        AuthzApi::new(),
        auth,
        profiles,
        store.clone(),
        AuthApi::new().token_authority(),
    )
    .expect("hydrate daemon");
    daemon_router(Arc::new(Mutex::new(state)))
}

async fn seed_orgs(router: &Router) {
    for org in ["acme", "globex"] {
        let (status, _) = send(
            router,
            call(ADMIN_TOKEN, "POST", "/v1/admin/orgs", Some(org_body(org))),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}

/// The stored Group as the read route reports it: (org, member ids, revision).
async fn read_eng(router: &Router) -> (String, Vec<String>, u64) {
    let (status, body) = send(
        router,
        call(ADMIN_TOKEN, "GET", "/v1/admin/groups/eng", None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (
        body["org"].as_str().unwrap().to_owned(),
        body["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member["account_id"].as_str().unwrap().to_owned())
            .collect(),
        body["revision"].as_u64().unwrap(),
    )
}

fn unique(prefix: &str) -> String {
    format!(
        "{prefix}_{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

async fn exercise_group_tenancy<B: SqlConn + Clone + 'static>(store: SqlStore<B>) {
    let app = node(&store);
    seed_orgs(&app).await;
    let expect = |(status, body): (StatusCode, serde_json::Value), want: StatusCode, code: &str| {
        assert_eq!(status, want, "{body}");
        if !code.is_empty() {
            assert_eq!(body["error"], code, "{body}");
        }
        body
    };

    // H7 create at revision 1; H6 a second create, even naming another Org.
    let created = expect(
        send(
            &app,
            call(
                ADMIN_TOKEN,
                "POST",
                "/v1/admin/groups",
                Some(group_body("acme", &["ada"])),
            ),
        )
        .await,
        StatusCode::OK,
        "",
    );
    assert_eq!(created["revision"], 1);
    assert!(created["version"].as_u64().unwrap() > 0);
    expect(
        send(
            &app,
            call(
                ADMIN_TOKEN,
                "POST",
                "/v1/admin/groups",
                Some(group_body("globex", &["mallory"])),
            ),
        )
        .await,
        StatusCode::CONFLICT,
        "already_exists",
    );
    let response = app
        .clone()
        .oneshot(call(ADMIN_TOKEN, "GET", "/v1/admin/groups/eng", None))
        .await
        .unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let record = body_json(response).await;
    assert_eq!(record["id"], "eng");
    assert_eq!(record["display_name"], "Engineering");
    assert_eq!(read_eng(&app).await, ("acme".into(), vec!["ada".into()], 1));
    expect(
        send(
            &app,
            call(ADMIN_TOKEN, "GET", "/v1/admin/groups/ghost", None),
        )
        .await,
        StatusCode::NOT_FOUND,
        "group_not_found",
    );

    // H4 an update naming another Org never moves the Group or its roster,
    // with or without a revision.
    for expected in [Some(1), None] {
        let mut body = group_body("globex", &["mallory"]);
        if let Some(revision) = expected {
            body["expected_revision"] = revision.into();
        }
        expect(
            send(
                &app,
                call(ADMIN_TOKEN, "PUT", "/v1/admin/groups/eng", Some(body)),
            )
            .await,
            StatusCode::CONFLICT,
            "org_mismatch",
        );
    }
    assert_eq!(read_eng(&app).await, ("acme".into(), vec!["ada".into()], 1));

    // H5 stale revision; H7 matching and unconditioned updates advance it.
    let mut stale = group_body("acme", &["ada", "bob"]);
    stale["expected_revision"] = 7.into();
    expect(
        send(
            &app,
            call(ADMIN_TOKEN, "PUT", "/v1/admin/groups/eng", Some(stale)),
        )
        .await,
        StatusCode::CONFLICT,
        "stale_group_revision",
    );
    let mut current = group_body("acme", &["ada", "bob"]);
    current["expected_revision"] = 1.into();
    let updated = expect(
        send(
            &app,
            call(ADMIN_TOKEN, "PUT", "/v1/admin/groups/eng", Some(current)),
        )
        .await,
        StatusCode::OK,
        "",
    );
    assert_eq!(updated["revision"], 2);
    let legacy = expect(
        send(
            &app,
            call(
                ADMIN_TOKEN,
                "PUT",
                "/v1/admin/groups/eng",
                Some(group_body("acme", &["bob"])),
            ),
        )
        .await,
        StatusCode::OK,
        "",
    );
    assert_eq!(legacy["revision"], 3);
    expect(
        send(
            &app,
            call(
                ADMIN_TOKEN,
                "PUT",
                "/v1/admin/groups/ghost",
                Some(group_body("acme", &[])),
            ),
        )
        .await,
        StatusCode::NOT_FOUND,
        "group_not_found",
    );

    // Delete conditions: another Org, a stale revision and an unknown key
    // change nothing.
    expect(
        send(
            &app,
            call(
                ADMIN_TOKEN,
                "DELETE",
                "/v1/admin/groups/eng?org_id=globex",
                None,
            ),
        )
        .await,
        StatusCode::CONFLICT,
        "org_mismatch",
    );
    expect(
        send(
            &app,
            call(
                ADMIN_TOKEN,
                "DELETE",
                "/v1/admin/groups/eng?expected_revision=2",
                None,
            ),
        )
        .await,
        StatusCode::CONFLICT,
        "stale_group_revision",
    );
    let (status, _) = send(
        &app,
        call(
            ADMIN_TOKEN,
            "DELETE",
            "/v1/admin/groups/eng?org=globex",
            None,
        ),
    )
    .await;
    assert!(
        status.is_client_error() && status != StatusCode::NOT_FOUND,
        "{status}"
    );
    assert_eq!(read_eng(&app).await, ("acme".into(), vec!["bob".into()], 3));

    // H2 a product credential administers no Group: create, read, update and
    // delete are refused and change nothing.
    for (method, path, body) in [
        (
            "POST",
            "/v1/admin/groups",
            Some(group_body("acme", &["mallory"])),
        ),
        ("GET", "/v1/admin/groups/eng", None),
        (
            "PUT",
            "/v1/admin/groups/eng",
            Some(group_body("acme", &["mallory"])),
        ),
        ("DELETE", "/v1/admin/groups/eng", None),
        (
            "DELETE",
            "/v1/admin/groups/eng?org_id=acme&expected_revision=3",
            None,
        ),
    ] {
        expect(
            send(&app, call(AGENTS_TOKEN, method, path, body)).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    // H1 without a credential.
    let anonymous = Request::builder()
        .method("GET")
        .uri("/v1/admin/groups/eng")
        .body(Body::empty())
        .unwrap();
    expect(
        send(&app, anonymous).await,
        StatusCode::UNAUTHORIZED,
        "missing_admin_credential",
    );
    assert_eq!(read_eng(&app).await, ("acme".into(), vec!["bob".into()], 3));

    // The conditioned delete applies; the Group is gone.
    let deleted = expect(
        send(
            &app,
            call(
                ADMIN_TOKEN,
                "DELETE",
                "/v1/admin/groups/eng?org_id=acme&expected_revision=3",
                None,
            ),
        )
        .await,
        StatusCode::OK,
        "",
    );
    assert!(deleted["version"].as_u64().unwrap() > created["version"].as_u64().unwrap());
    expect(
        send(
            &app,
            call(ADMIN_TOKEN, "DELETE", "/v1/admin/groups/eng", None),
        )
        .await,
        StatusCode::NOT_FOUND,
        "group_not_found",
    );

    // D5 one audit row per committed write, with Org, revision and the
    // administrator credential's fingerprint; refusals left none.
    let events = store.events().unwrap();
    let groups: Vec<_> = events
        .iter()
        .filter(|event| event.action.starts_with("group."))
        .collect();
    assert_eq!(
        groups
            .iter()
            .map(|event| (event.action.as_str(), event.detail.as_str()))
            .collect::<Vec<_>>(),
        [
            ("group.create", "group eng org acme revision 1"),
            ("group.update", "group eng org acme revision 2"),
            ("group.update", "group eng org acme revision 3"),
            ("group.delete", "group eng org acme revision 3"),
        ]
    );
    for event in groups {
        assert!(matches!(
            &event.actor,
            Some(PrincipalRef::Service { service_id }) if service_id.starts_with("iam-admin:")
        ));
    }

    // V2 the raw repository replace keeps the Org and advances the revision.
    let at = Timestamp("2026-11-20T00:00:00Z".into());
    let raw = |org: &str| Group {
        id: GroupId("raw".into()),
        org: OrgId(org.into()),
        display_name: None,
        members: Vec::new(),
        created_at: at.clone(),
        updated_at: at.clone(),
    };
    GroupRepository::upsert(&store, raw("acme")).unwrap();
    assert!(matches!(
        GroupRepository::upsert(&store, raw("globex")),
        Err(RepositoryError::Conflict(message)) if message.starts_with(GROUP_ORG_MISMATCH)
    ));
    GroupRepository::upsert(&store, raw("acme")).unwrap();
    let stored = store.group_record(&GroupId("raw".into())).unwrap().unwrap();
    assert_eq!((stored.group.org.0.as_str(), stored.revision), ("acme", 2));
}

/// V5: two daemons over one store write the same revision concurrently;
/// exactly one wins.
async fn exercise_concurrent_writers<B: SqlConn + Clone + 'static>(store: SqlStore<B>) {
    let (first, second) = (node(&store), node(&store));
    seed_orgs(&first).await;
    let (status, _) = send(
        &first,
        call(
            ADMIN_TOKEN,
            "POST",
            "/v1/admin/groups",
            Some(group_body("acme", &[])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let writers = [(first.clone(), "ada"), (second, "bob")].map(|(router, who)| {
        let barrier = barrier.clone();
        tokio::spawn(async move {
            let mut body = group_body("acme", &[who]);
            body["expected_revision"] = 1.into();
            barrier.wait().await;
            let (status, body) = send(
                &router,
                call(ADMIN_TOKEN, "PUT", "/v1/admin/groups/eng", Some(body)),
            )
            .await;
            (status, body, who)
        })
    });
    let mut outcomes = Vec::new();
    for writer in writers {
        outcomes.push(writer.await.unwrap());
    }
    outcomes.sort_by_key(|(status, _, _)| status.as_u16());
    assert_eq!(outcomes[0].0, StatusCode::OK, "{:?}", outcomes[0].1);
    assert_eq!(outcomes[1].0, StatusCode::CONFLICT, "{:?}", outcomes[1].1);
    assert_eq!(outcomes[1].1["error"], "stale_group_revision");
    let winner = outcomes[0].2;
    assert_eq!(
        read_eng(&first).await,
        ("acme".into(), vec![winner.to_owned()], 2)
    );
}

#[tokio::test]
async fn group_administration_is_tenant_isolated_on_sqlite() {
    exercise_group_tenancy(sqlite_in_memory_store("group_tenancy").unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_group_writers_on_sqlite_have_one_winner() {
    exercise_concurrent_writers(sqlite_in_memory_store("group_race").unwrap()).await;
}

#[tokio::test]
async fn postgres_group_administration_is_tenant_isolated() {
    let Ok(url) = std::env::var("IAM_TEST_POSTGRES_URL") else {
        return;
    };
    let prefix = unique("group_tenancy_pg");
    exercise_group_tenancy(awaken_iam_server::postgres_migrated_store(&url, &prefix).unwrap())
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_concurrent_group_writers_have_one_winner() {
    let Ok(url) = std::env::var("IAM_TEST_POSTGRES_URL") else {
        return;
    };
    let prefix = unique("group_race_pg");
    exercise_concurrent_writers(awaken_iam_server::postgres_migrated_store(&url, &prefix).unwrap())
        .await;
}
