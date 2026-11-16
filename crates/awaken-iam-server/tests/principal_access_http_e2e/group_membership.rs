//! ADR-0030 D2 over real HTTP and SQLite: the exact-Group membership read,
//! its credential table and Org fence (V8-V11 of the ADR's test design).
use super::*;
use awaken_iam_contract::{GroupMembership, ProductId};
use awaken_iam_server::ACTION_GROUP_MEMBERSHIP_READ;
use serde_json::{Value, json};

async fn serve_with_product(store: SqlStore<SqliteBackend>) -> String {
    let profiles: Arc<dyn AuthorizationProfileRepository> = Arc::new(store.clone());
    let state = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            AuthzApi::new(),
            AdminAuthPolicy::new(["admin-key".to_owned()])
                .with_product_token(ProductId::new("agents").unwrap(), "product-key"),
            profiles,
            store,
            AuthApi::new().token_authority(),
        )
        .unwrap(),
    ));
    let router = daemon_router(state.clone()).merge(principal_access_router(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { http::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

fn question(workspace: &str, group: &str, account: &str) -> Value {
    json!({
        "workspace_id": workspace,
        "group_id": group,
        "principal": {"kind": "account", "account_id": account},
    })
}

async fn ask(
    client: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    body: &Value,
) -> (u16, Option<String>, Value) {
    let mut request = client
        .post(format!("{base}/v1/admin/principal-access/group-membership"))
        .json(body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let cache = response
        .headers()
        .get("cache-control")
        .map(|value| value.to_str().unwrap().to_owned());
    (status, cache, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_group_membership_read_is_fenced_and_live() {
    let store = sqlite_in_memory_store("iam_group_membership").unwrap();
    let tokens = seed(&store);
    OrgRepository::upsert(
        &store,
        Organization {
            id: OrgId("o2".into()),
            display_name: None,
            owner: alice(),
            created_at: at(),
            updated_at: at(),
        },
    )
    .unwrap();
    GroupRepository::upsert(
        &store,
        Group {
            id: GroupId("awaken.flow:foreign".into()),
            org: OrgId("o2".into()),
            display_name: None,
            members: vec![PrincipalRef::Account {
                account_id: AccountId("bob".into()),
            }],
            created_at: at(),
            updated_at: at(),
        },
    )
    .unwrap();
    for (id, principal, scope) in [
        ("flow-membership", service("flow-personnel"), workspace()),
        ("unowned-membership", service("unowned"), workspace()),
        ("account-membership", alice(), workspace()),
        (
            "flow-membership-w2",
            service("flow-personnel"),
            ScopeRef::Workspace {
                workspace_id: WorkspaceId("w2".into()),
            },
        ),
    ] {
        GrantRepository::put(
            &store,
            allow(id, principal, ACTION_GROUP_MEMBERSHIP_READ, scope),
        )
        .unwrap();
    }
    let base = serve_with_product(store.clone()).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let bob_in_sales = question("w1", "awaken.flow:sales", "bob");

    // V9: the credential table (ADR-0018 C1-C5 with the read action).
    for (token, expected, rule) in [
        (Some("admin-key"), 200, "C1 administrator"),
        (Some(tokens.flow.as_str()), 200, "C2 owned granted service"),
        (None, 401, "C3 missing"),
        (Some("awk_garbage"), 401, "C3 unknown"),
        (Some(tokens.unowned.as_str()), 403, "C4 unowned token"),
        (Some(tokens.account.as_str()), 403, "C4 account token"),
        (Some(tokens.ungranted.as_str()), 403, "C4 ungranted service"),
        (Some("product-key"), 403, "C5 product credential"),
    ] {
        let (status, cache, body) = ask(&client, &base, token, &bob_in_sales).await;
        assert_eq!(status, expected, "{rule} {body}");
        if status == 200 {
            assert_eq!(cache.as_deref(), Some("no-store"), "{rule}");
            let membership: GroupMembership = serde_json::from_value(body).unwrap();
            assert!(membership.member, "{rule}");
        }
    }

    // V8: member, non-member, missing and other-Org Groups.
    let flow = Some(tokens.flow.as_str());
    let (status, _, body) = ask(
        &client,
        &base,
        flow,
        &question("w1", "awaken.flow:sales", "alice"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["member"], false);
    assert_eq!(
        body["principal"],
        json!({"kind":"account","account_id":"alice"})
    );
    for group in ["awaken.flow:missing", "awaken.flow:foreign"] {
        let (status, cache, body) = ask(&client, &base, flow, &question("w1", group, "bob")).await;
        assert_eq!(status, 404, "{group} {body}");
        assert_eq!(body["error"], "group_not_found", "{group}");
        assert_eq!(cache, None, "{group}");
    }

    // V10: an unbound Workspace and an unknown body field.
    let (status, _, body) = ask(
        &client,
        &base,
        flow,
        &question("w2", "awaken.flow:sales", "bob"),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "unbound_workspace");
    let mut widened = bob_in_sales.clone();
    widened["members"] = json!(true);
    assert_eq!(ask(&client, &base, flow, &widened).await.0, 422);

    // V11: a roster change is visible on the very next read; nothing cached.
    let alice_in_sales = question("w1", "awaken.flow:sales", "alice");
    let join = command(&["sales"], false, 1, "membership:join");
    assert_eq!(
        replace(&client, &base, Some("admin-key"), &join).await.0,
        200
    );
    assert_eq!(
        ask(&client, &base, flow, &alice_in_sales).await.2["member"],
        true
    );
    let leave = command(&[], false, 2, "membership:leave");
    assert_eq!(
        replace(&client, &base, Some("admin-key"), &leave).await.0,
        200
    );
    assert_eq!(
        ask(&client, &base, flow, &alice_in_sales).await.2["member"],
        false
    );
    assert_eq!(
        ask(&client, &base, flow, &bob_in_sales).await.2["member"],
        true,
        "other members are untouched"
    );
}
