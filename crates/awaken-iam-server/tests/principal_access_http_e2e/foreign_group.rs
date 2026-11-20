//! ADR-0031 V6: a team replacement admitted at one Workspace never edits a
//! Group of another Org, whoever sends it.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn team_replacement_refuses_a_managed_group_of_another_org() {
    let store = sqlite_in_memory_store("team_foreign_group").unwrap();
    let tokens = seed(&store);
    OrgRepository::upsert(
        &store,
        Organization {
            id: OrgId("o2".into()),
            display_name: Some("o2".into()),
            owner: alice(),
            created_at: at(),
            updated_at: at(),
        },
    )
    .unwrap();
    let foreign = Group {
        id: GroupId("awaken.flow:support".into()),
        org: OrgId("o2".into()),
        display_name: Some("Support".into()),
        members: vec![alice()],
        created_at: at(),
        updated_at: at(),
    };
    GroupRepository::upsert(&store, foreign.clone()).unwrap();
    let own = GroupRepository::get(&store, &GroupId("awaken.flow:sales".into()))
        .unwrap()
        .unwrap();
    let base = serve(store.clone()).await;
    let client = reqwest::Client::new();
    // Joining or leaving the foreign Group, with the Workspace-scoped service
    // token or the administrator key: refused before any write.
    for (token, teams) in [
        (tokens.flow.as_str(), &["support"][..]),
        (tokens.flow.as_str(), &[][..]),
        ("admin-key", &["sales"][..]),
    ] {
        let (status, body) = replace(
            &client,
            &base,
            Some(token),
            &command(teams, false, 1, "foreign"),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(body["error"], "org_mismatch");
    }
    assert_eq!(
        GroupRepository::get(&store, &foreign.id).unwrap(),
        Some(foreign)
    );
    assert_eq!(GroupRepository::get(&store, &own.id).unwrap(), Some(own));
    // No fence was recorded: the same generation applies once the foreign
    // Group is no longer managed.
    let mut own_only = command(&["sales"], false, 1, "own");
    own_only.managed = vec!["awaken.flow:sales".into()];
    let (status, body) = replace(&client, &base, Some(tokens.flow.as_str()), &own_only).await;
    assert_eq!(status, 200, "{body}");
}
