//! Regression tests for IAM memory bounds, metadata-only profile reads,
//! snapshot response caching, conditional `?since=` sync, same-store native
//! evaluator cache invalidation, and bounded in-memory audit/event retention.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use awaken_iam_client::{HttpAuthzTransport, HttpTransportConfig, SnapshotCache, SyncStatus};
use awaken_iam_contract::{
    AccountId, ActionKey, ActionScopeRule, ActivateAuthorizationProfile, AuthorizationDecision,
    AuthorizationProfile, AuthorizationProfileDocument, AuthorizationRequest,
    CreateAuthorizationProfile, GrantEffect, GrantSnapshot, GrantSubjectRef, NamespaceId, OrgId,
    PrepareScopedAuthorizationProfile, PrincipalRef, ProductId, ProfileLifecycle,
    ResourceAuthorizationBatchRequest, ResourceAuthorizationMode, ResourceAuthorizationRequest,
    ScopeKind, ScopeRef, Timestamp, WorkspaceId, WorkspaceOrgEdge,
};
use awaken_iam_core::{
    AccountRepository, ApiTokenMinter, ApiTokenOwnerRepository, ApiTokenRepository, AuditSink,
    AuthorizationProfileRepository, Grant, GrantId, GrantSubject, MintApiToken, OrgRepository,
    Organization, OsEntropy, RegisteredClient, RepositoryResult, ResourceModelRepository,
    RoleBinding, RoleBindingRepository, RoleId,
};
use awaken_iam_server::{
    AccessTokenAuthority, AdminAuthPolicy, AuthApi, AuthorizationProfileAdmin, AuthzApi,
    DaemonState, InMemoryStore, IssueTokenGrant, LocalSeedSigner, OAuthClientAdminApi,
    PolicyAdminApi, ProfileAdminError, RevokeToken, RevokeTokenHint, SqliteBackend, daemon_router,
    scoped_profile_router, sqlite_migrated_store,
};
use axum::http::StatusCode;
use axum::middleware;

fn ts(value: &str) -> Timestamp {
    Timestamp(value.into())
}

fn authority() -> AccessTokenAuthority {
    AccessTokenAuthority::new(LocalSeedSigner::new("test-key", [11u8; 32]))
}

fn scoped_doc(namespace: &str, workspace: &str, account: &str) -> AuthorizationProfileDocument {
    AuthorizationProfileDocument {
        resource_model: awaken_iam_contract::ResourceModelRegistration {
            actions: vec![ActionKey(format!("{namespace}::read"))],
            ..Default::default()
        },
        action_scope_rules: vec![ActionScopeRule {
            action_pattern: format!("{namespace}::read"),
            allowed_scope_kinds: vec![ScopeKind::Workspace],
        }],
        grants: vec![GrantSnapshot {
            id: format!("{namespace}:allow:{account}"),
            subject: GrantSubjectRef::Principal {
                principal: PrincipalRef::Account {
                    account_id: AccountId(account.into()),
                },
            },
            action_pattern: format!("{namespace}::read"),
            scope: ScopeRef::Workspace {
                workspace_id: WorkspaceId(workspace.into()),
            },
            effect: GrantEffect::Allow,
        }],
        ..Default::default()
    }
}

#[derive(Default)]
struct ProfileCallCounts {
    list_profiles: AtomicUsize,
    get_profile: AtomicUsize,
    active_profile: AtomicUsize,
    has_published_revision: AtomicUsize,
    max_profile_revision: AtomicUsize,
    active_profile_revision: AtomicUsize,
    profile_metadata: AtomicUsize,
}

impl ProfileCallCounts {
    fn reset(&self) {
        self.list_profiles.store(0, Ordering::SeqCst);
        self.get_profile.store(0, Ordering::SeqCst);
        self.active_profile.store(0, Ordering::SeqCst);
        self.has_published_revision.store(0, Ordering::SeqCst);
        self.max_profile_revision.store(0, Ordering::SeqCst);
        self.active_profile_revision.store(0, Ordering::SeqCst);
        self.profile_metadata.store(0, Ordering::SeqCst);
    }
}

struct CountingProfileRepo<R> {
    inner: R,
    counts: Arc<ProfileCallCounts>,
}

impl<R: AuthorizationProfileRepository> AuthorizationProfileRepository for CountingProfileRepo<R> {
    fn profile_publication_workspace(
        &self,
        namespace: &NamespaceId,
    ) -> RepositoryResult<Option<WorkspaceId>> {
        self.inner.profile_publication_workspace(namespace)
    }
    fn prepare_profile_publication(
        &self,
        request: PrepareScopedAuthorizationProfile,
        publisher: PrincipalRef,
        request_digest: String,
        checksum: String,
    ) -> RepositoryResult<awaken_iam_contract::ScopedAuthorizationProfileIntent> {
        self.inner
            .prepare_profile_publication(request, publisher, request_digest, checksum)
    }
    fn profile_publication(
        &self,
        namespace: &NamespaceId,
        request_key: &str,
    ) -> RepositoryResult<Option<awaken_iam_contract::ScopedAuthorizationProfileIntent>> {
        self.inner.profile_publication(namespace, request_key)
    }
    fn create_profile(&self, profile: AuthorizationProfile) -> RepositoryResult<()> {
        self.inner.create_profile(profile)
    }
    fn get_profile(
        &self,
        namespace: &NamespaceId,
        revision: u64,
    ) -> RepositoryResult<Option<AuthorizationProfile>> {
        self.counts.get_profile.fetch_add(1, Ordering::SeqCst);
        self.inner.get_profile(namespace, revision)
    }
    fn list_profiles(
        &self,
        namespace: &NamespaceId,
    ) -> RepositoryResult<Vec<AuthorizationProfile>> {
        self.counts.list_profiles.fetch_add(1, Ordering::SeqCst);
        self.inner.list_profiles(namespace)
    }
    fn has_published_revision(&self, namespace: &NamespaceId) -> RepositoryResult<bool> {
        self.counts
            .has_published_revision
            .fetch_add(1, Ordering::SeqCst);
        self.inner.has_published_revision(namespace)
    }
    fn max_profile_revision(&self, namespace: &NamespaceId) -> RepositoryResult<Option<u64>> {
        self.counts
            .max_profile_revision
            .fetch_add(1, Ordering::SeqCst);
        self.inner.max_profile_revision(namespace)
    }
    fn active_profile_revision(&self, namespace: &NamespaceId) -> RepositoryResult<Option<u64>> {
        self.counts
            .active_profile_revision
            .fetch_add(1, Ordering::SeqCst);
        self.inner.active_profile_revision(namespace)
    }
    fn profile_metadata(
        &self,
        namespace: &NamespaceId,
        revision: u64,
    ) -> RepositoryResult<Option<(ProfileLifecycle, String)>> {
        self.counts.profile_metadata.fetch_add(1, Ordering::SeqCst);
        self.inner.profile_metadata(namespace, revision)
    }
    fn set_profile_lifecycle(
        &self,
        namespace: &NamespaceId,
        revision: u64,
        lifecycle: ProfileLifecycle,
    ) -> RepositoryResult<()> {
        self.inner
            .set_profile_lifecycle(namespace, revision, lifecycle)
    }
    fn activate_profile(
        &self,
        namespace: &NamespaceId,
        revision: u64,
        expected_active_revision: Option<u64>,
    ) -> RepositoryResult<(Option<u64>, u64)> {
        self.inner
            .activate_profile(namespace, revision, expected_active_revision)
    }
    fn activate_scoped_profile(
        &self,
        namespace: &NamespaceId,
        revision: u64,
        expected_active_revision: Option<u64>,
    ) -> RepositoryResult<(Option<u64>, u64)> {
        self.inner
            .activate_scoped_profile(namespace, revision, expected_active_revision)
    }
    fn activate_scoped_profiles(
        &self,
        intents: &[awaken_iam_contract::ScopedAuthorizationProfileIntent],
        expected_policy_version: u64,
    ) -> RepositoryResult<u64> {
        self.inner
            .activate_scoped_profiles(intents, expected_policy_version)
    }
    fn retire_active_profile(
        &self,
        namespace: &NamespaceId,
        expected_active_revision: u64,
    ) -> RepositoryResult<(AuthorizationProfile, u64)> {
        self.inner
            .retire_active_profile(namespace, expected_active_revision)
    }
    fn active_profile(
        &self,
        namespace: &NamespaceId,
    ) -> RepositoryResult<Option<AuthorizationProfile>> {
        self.counts.active_profile.fetch_add(1, Ordering::SeqCst);
        self.inner.active_profile(namespace)
    }
    fn active_profiles(&self) -> RepositoryResult<Vec<AuthorizationProfile>> {
        self.inner.active_profiles()
    }
}

fn assert_metadata_only_profile_paths<R: AuthorizationProfileRepository + 'static>(repo: R) {
    let counts = Arc::new(ProfileCallCounts::default());
    let spy = Arc::new(CountingProfileRepo {
        inner: repo,
        counts: counts.clone(),
    });
    let admin = AuthorizationProfileAdmin::new(spy);
    let mut authz = AuthzApi::new();
    let base = authz.snapshot();
    let ns = NamespaceId("tenant.finance".into());
    let ws = WorkspaceId("ws-1".into());
    let publisher = PrincipalRef::Service {
        service_id: "publisher".into(),
    };

    // 1. Empty namespace: publication_state must NOT call list_profiles/get_profile/active_profile.
    counts.reset();
    assert!(!admin.publication_state(&ns).unwrap().has_published_revision);
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 0);
    assert_eq!(counts.get_profile.load(Ordering::SeqCst), 0);
    assert_eq!(counts.active_profile.load(Ordering::SeqCst), 0);
    assert_eq!(counts.has_published_revision.load(Ordering::SeqCst), 1);

    // 2. Draft-only namespace: create_draft must use max_profile_revision, NOT list_profiles.
    counts.reset();
    let draft1 = admin
        .create_draft(CreateAuthorizationProfile {
            namespace: ns.clone(),
            document: scoped_doc("tenant.finance", "ws-1", "acct-1"),
            created_at: ts("2026-12-01T00:00:00Z"),
        })
        .unwrap();
    assert_eq!(draft1.revision, 1);
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 0);
    assert_eq!(counts.max_profile_revision.load(Ordering::SeqCst), 1);

    counts.reset();
    assert!(!admin.publication_state(&ns).unwrap().has_published_revision);
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 0);

    // 3. Validate + activate revision 1 -> publication_state is true with 0 full-document loads.
    assert!(admin.validate(&ns, 1).unwrap().valid);
    admin
        .activate(
            &mut authz,
            &base,
            &ns,
            1,
            ActivateAuthorizationProfile {
                expected_active_revision: None,
            },
        )
        .unwrap();
    counts.reset();
    assert!(admin.publication_state(&ns).unwrap().has_published_revision);
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 0);
    assert_eq!(counts.get_profile.load(Ordering::SeqCst), 0);
    assert_eq!(counts.active_profile.load(Ordering::SeqCst), 0);

    // 4. Second draft gets revision 2 via max_profile_revision (0 list_profiles calls).
    counts.reset();
    let draft2 = admin
        .create_draft(CreateAuthorizationProfile {
            namespace: ns.clone(),
            document: scoped_doc("tenant.finance", "ws-1", "acct-2"),
            created_at: ts("2026-12-01T00:01:00Z"),
        })
        .unwrap();
    assert_eq!(draft2.revision, 2);
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 0);

    // 5. Scoped publication receipt reads metadata + active_profile_revision ONLY (0 full-document loads).
    let prepared = admin
        .prepare_scoped_publication(
            PrepareScopedAuthorizationProfile {
                workspace_id: ws.clone(),
                request_key: "req-3".into(),
                expected_active_revision: Some(1),
                profile: CreateAuthorizationProfile {
                    namespace: ns.clone(),
                    document: scoped_doc("tenant.finance", "ws-1", "acct-3"),
                    created_at: ts("2026-12-01T00:02:00Z"),
                },
            },
            publisher,
        )
        .unwrap();
    assert_eq!(prepared.revision, 3);
    counts.reset();
    let receipt = admin.scoped_publication_receipt(&ns, "req-3").unwrap();
    assert_eq!(receipt.current_active_revision, Some(1));
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 0);
    assert_eq!(counts.get_profile.load(Ordering::SeqCst), 0);
    assert_eq!(counts.active_profile.load(Ordering::SeqCst), 0);
    assert_eq!(counts.profile_metadata.load(Ordering::SeqCst), 1);
    assert_eq!(counts.active_profile_revision.load(Ordering::SeqCst), 1);

    // 6. scoped_publication_baseline loads history ONCE (not twice!) and never calls active_profile.
    counts.reset();
    let baseline = admin.scoped_publication_baseline(&ns, &ws).unwrap();
    assert_eq!(baseline.active.as_ref().map(|p| p.revision), Some(1));
    assert!(baseline.has_published_revision);
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 1);
    assert_eq!(counts.active_profile.load(Ordering::SeqCst), 0);

    // 7. Retire active revision 1 -> publication_state remains true with 0 full-document loads.
    admin.retire(&mut authz, &base, &ns, 1).unwrap();
    counts.reset();
    assert!(admin.publication_state(&ns).unwrap().has_published_revision);
    assert_eq!(counts.list_profiles.load(Ordering::SeqCst), 0);
    assert_eq!(counts.get_profile.load(Ordering::SeqCst), 0);
    assert_eq!(counts.active_profile.load(Ordering::SeqCst), 0);
}

#[test]
fn p0_profile_metadata_paths_never_deserialize_full_history_on_sqlite_or_memory() {
    let sqlite = sqlite_migrated_store(SqliteBackend::open_in_memory().unwrap(), "iam").unwrap();
    assert_metadata_only_profile_paths(sqlite);
    assert_metadata_only_profile_paths(InMemoryStore::new());
}

#[test]
fn p0_resource_product_owner_projection_still_enforces_immutability_on_sqlite() {
    let store =
        Arc::new(sqlite_migrated_store(SqliteBackend::open_in_memory().unwrap(), "iam").unwrap());
    let admin = AuthorizationProfileAdmin::new(store);
    let ns = NamespaceId("prod.owned".into());

    let owned_doc = AuthorizationProfileDocument {
        resource_product: Some(ProductId::new("desk").unwrap()),
        ..Default::default()
    };
    admin
        .create_draft(CreateAuthorizationProfile {
            namespace: ns.clone(),
            document: owned_doc.clone(),
            created_at: ts("2026-12-01T00:00:00Z"),
        })
        .unwrap();

    // Keeping the same resource_product succeeds.
    assert!(
        admin
            .create_draft(CreateAuthorizationProfile {
                namespace: ns.clone(),
                document: owned_doc,
                created_at: ts("2026-12-01T00:01:00Z"),
            })
            .is_ok()
    );

    // Dropping or changing resource_product is still rejected as Conflict.
    assert!(matches!(
        admin.create_draft(CreateAuthorizationProfile {
            namespace: ns.clone(),
            document: AuthorizationProfileDocument::default(),
            created_at: ts("2026-12-01T00:02:00Z"),
        }),
        Err(ProfileAdminError::Conflict(_))
    ));
    let foreign = AuthorizationProfileDocument {
        resource_product: Some(ProductId::new("other").unwrap()),
        ..Default::default()
    };
    assert!(matches!(
        admin.create_draft(CreateAuthorizationProfile {
            namespace: ns,
            document: foreign,
            created_at: ts("2026-12-01T00:03:00Z"),
        }),
        Err(ProfileAdminError::Conflict(_))
    ));
}

#[tokio::test]
async fn p1_snapshot_cache_and_http_client_since_304_stay_fresh_across_mutations() {
    let store =
        Arc::new(sqlite_migrated_store(SqliteBackend::open_in_memory().unwrap(), "iam").unwrap());
    let state = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            AuthzApi::new(),
            AdminAuthPolicy::new(["admin-secret".into()]),
            store.clone(),
            (*store).clone(),
            authority(),
        )
        .unwrap(),
    ));

    let snapshot_200 = Arc::new(AtomicUsize::new(0));
    let snapshot_304 = Arc::new(AtomicUsize::new(0));
    let c200 = snapshot_200.clone();
    let c304 = snapshot_304.clone();

    let app = daemon_router(state).layer(middleware::from_fn(
        move |req: axum::extract::Request, next: middleware::Next| {
            let c200 = c200.clone();
            let c304 = c304.clone();
            let is_snapshot = req.uri().path() == "/v1/authz/snapshot";
            async move {
                let res = next.run(req).await;
                if is_snapshot {
                    match res.status() {
                        StatusCode::OK => {
                            c200.fetch_add(1, Ordering::SeqCst);
                        }
                        StatusCode::NOT_MODIFIED => {
                            c304.fetch_add(1, Ordering::SeqCst);
                        }
                        _ => {}
                    }
                }
                res
            }
        },
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let base_url = format!("http://{addr}");
    // Initial sync fetches HTTP 200; repeated syncs hit HTTP 304 via ?since=.
    let (mut cache, v1) = tokio::task::spawn_blocking({
        let base_url = base_url.clone();
        move || {
            let transport = HttpAuthzTransport::new(HttpTransportConfig::new(&base_url)).unwrap();
            let mut cache = SnapshotCache::new(transport);
            let first = cache.sync().unwrap();
            let v1 = match first {
                SyncStatus::Updated { version } => version,
                other => panic!("expected initial Updated, got {other:?}"),
            };
            for _ in 0..4 {
                assert_eq!(cache.sync().unwrap(), SyncStatus::Unchanged { version: v1 });
            }
            (cache, v1)
        }
    })
    .await
    .unwrap();
    assert_eq!(snapshot_200.load(Ordering::SeqCst), 1);
    assert_eq!(snapshot_304.load(Ordering::SeqCst), 4);

    // Metadata-only mutation (PolicyDelta::Unchanged) advances version and invalidates cached bytes.
    let http = reqwest::Client::new();
    let res = http
        .post(format!("{base_url}/v1/admin/orgs"))
        .bearer_auth("admin-secret")
        .json(&serde_json::json!({
            "id": "org-cache",
            "display_name": "Cache Org",
            "owner": { "kind": "account", "account_id": "owner-1" },
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let (mut cache, v2) = tokio::task::spawn_blocking(move || {
        let updated = cache.sync().unwrap();
        let v2 = match updated {
            SyncStatus::Updated { version } => version,
            other => panic!("expected Updated after org create, got {other:?}"),
        };
        assert!(v2 > v1);
        assert_eq!(cache.sync().unwrap(), SyncStatus::Unchanged { version: v2 });
        (cache, v2)
    })
    .await
    .unwrap();
    assert_eq!(snapshot_200.load(Ordering::SeqCst), 2);
    assert_eq!(snapshot_304.load(Ordering::SeqCst), 5);

    // Grant mutation invalidates cached snapshot bytes immediately.
    let res = http
        .post(format!("{base_url}/v1/admin/grants"))
        .bearer_auth("admin-secret")
        .json(&GrantSnapshot {
            id: "g-cache-1".into(),
            subject: GrantSubjectRef::Principal {
                principal: PrincipalRef::Account {
                    account_id: AccountId("ada".into()),
                },
            },
            action_pattern: "desk::read".into(),
            scope: ScopeRef::Global,
            effect: GrantEffect::Allow,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    tokio::task::spawn_blocking(move || {
        let updated = cache.sync().unwrap();
        let v3 = match updated {
            SyncStatus::Updated { version } => version,
            other => panic!("expected Updated after grant create, got {other:?}"),
        };
        assert!(v3 > v2);
        let outcome = cache.authorize_outcome(&AuthorizationRequest::direct(
            PrincipalRef::Account {
                account_id: AccountId("ada".into()),
            },
            ActionKey("desk::read".into()),
            ScopeRef::Global,
        ));
        assert_eq!(outcome.decision, AuthorizationDecision::Allow);
        drop(cache);
    })
    .await
    .unwrap();
    assert_eq!(snapshot_200.load(Ordering::SeqCst), 3);

    server.abort();
}

#[tokio::test]
async fn p1_native_evaluator_cache_and_scoped_batch_invalidate_on_out_of_band_fence_change() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("iam.sqlite");
    let store = Arc::new(
        sqlite_migrated_store(SqliteBackend::open_path(&db_path).unwrap(), "iam").unwrap(),
    );
    let org_id = OrgId("org-batch".into());
    let ws = WorkspaceId("ws-batch".into());
    let ns = NamespaceId("desk.batch".into());
    let account = AccountId("acct-batch".into());
    let account_principal = PrincipalRef::Account {
        account_id: account.clone(),
    };
    let publisher = PrincipalRef::Service {
        service_id: "svc-batch".into(),
    };

    OrgRepository::upsert(
        store.as_ref(),
        Organization {
            id: org_id.clone(),
            display_name: Some("Batch Org".into()),
            owner: account_principal.clone(),
            created_at: ts("2026-12-01T00:00:00Z"),
            updated_at: ts("2026-12-01T00:00:00Z"),
        },
    )
    .unwrap();
    ResourceModelRepository::put_workspace_org(
        store.as_ref(),
        WorkspaceOrgEdge {
            workspace_id: ws.clone(),
            org_id: org_id.clone(),
        },
    )
    .unwrap();
    AccountRepository::upsert(
        store.as_ref(),
        awaken_iam_contract::Account {
            id: account.clone(),
            status: awaken_iam_contract::AccountStatus::Active,
            display_name: None,
            created_at: ts("2026-12-01T00:00:00Z"),
            updated_at: ts("2026-12-01T00:00:00Z"),
        },
    )
    .unwrap();
    RoleBindingRepository::add(
        store.as_ref(),
        RoleBinding {
            principal: account_principal.clone(),
            role: RoleId("member".into()),
            scope: ScopeRef::Org {
                org_id: org_id.clone(),
            },
        },
    )
    .unwrap();

    // Grant exact scoped read capability to service publisher + mint API token.
    let read_action = format!("iam.authorization-profile.read:{}", ns.0);
    awaken_iam_core::GrantRepository::put(
        store.as_ref(),
        Grant {
            id: GrantId("svc-read-cap".into()),
            subject: GrantSubject::Principal(publisher.clone()),
            action_pattern: awaken_iam_core::ActionPattern(read_action),
            scope: ScopeRef::Workspace {
                workspace_id: ws.clone(),
            },
            effect: awaken_iam_core::Effect::Allow,
        },
    )
    .unwrap();
    let mut minter = ApiTokenMinter::new(OsEntropy);
    let mut token_dir = awaken_iam_core::ApiTokenDirectory::new();
    let mut token_policy = awaken_iam_core::PolicySet::default();
    let issued_token = minter
        .mint(
            &mut token_dir,
            &mut token_policy,
            MintApiToken {
                id: awaken_iam_contract::ApiTokenId("tok-batch".into()),
                principal: publisher.clone(),
                workspace: ws.clone(),
                role: RoleId("viewer".into()),
                created_at: ts("2026-12-01T00:00:00Z"),
                expires_at: None,
            },
        )
        .unwrap();
    ApiTokenRepository::create(store.as_ref(), issued_token.token.clone()).unwrap();
    ApiTokenOwnerRepository::record_api_token_owner(
        store.as_ref(),
        &issued_token.token.id,
        &account,
    )
    .unwrap();

    // Prepare & activate scoped profile granting `desk.batch::read` to `acct-batch`.
    let profile_admin = AuthorizationProfileAdmin::new(store.clone());
    let mut bootstrap_authz = AuthzApi::new();
    let base = bootstrap_authz.snapshot();
    profile_admin
        .prepare_scoped_publication(
            PrepareScopedAuthorizationProfile {
                workspace_id: ws.clone(),
                request_key: "pub-1".into(),
                expected_active_revision: None,
                profile: CreateAuthorizationProfile {
                    namespace: ns.clone(),
                    document: scoped_doc(&ns.0, &ws.0, &account.0),
                    created_at: ts("2026-12-01T00:00:00Z"),
                },
            },
            publisher,
        )
        .unwrap();
    profile_admin
        .activate_scoped_publication(&mut bootstrap_authz, &base, &ns, "pub-1")
        .unwrap();

    let state = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            AuthzApi::new(),
            AdminAuthPolicy::new(["admin-secret".into()]),
            store.clone(),
            (*store).clone(),
            authority(),
        )
        .unwrap(),
    ));
    let app = daemon_router(state.clone()).merge(scoped_profile_router(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let batch_url = format!(
        "http://{addr}/v1/scoped-authz/workspaces/{}/profiles/{}/authorize-resources",
        ws.0, ns.0
    );
    let batch_body = ResourceAuthorizationBatchRequest {
        mode: ResourceAuthorizationMode::Scoped,
        requests: (0..4)
            .map(|_| ResourceAuthorizationRequest {
                request: AuthorizationRequest::direct(
                    account_principal.clone(),
                    ActionKey("desk.batch::read".into()),
                    ScopeRef::Workspace {
                        workspace_id: ws.clone(),
                    },
                ),
                context: Default::default(),
            })
            .collect(),
    };

    let http = reqwest::Client::new();
    let first: awaken_iam_contract::ResourceAuthorizationBatchEvaluation = http
        .post(&batch_url)
        .bearer_auth(&issued_token.secret)
        .json(&batch_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first.outcomes.len(), 4);
    assert!(
        first
            .outcomes
            .iter()
            .all(|o| o.decision == AuthorizationDecision::Allow)
    );

    // Out-of-band replica opens the same SQLite DB and retires the active profile.
    let replica =
        sqlite_migrated_store(SqliteBackend::open_path(&db_path).unwrap(), "iam").unwrap();
    replica.retire_active_profile(&ns, 1).unwrap();

    // Immediately re-run the batch on the original daemon: cached native evaluator
    // MUST invalidate on the fence advance and return Deny for every item.
    let second: awaken_iam_contract::ResourceAuthorizationBatchEvaluation = http
        .post(&batch_url)
        .bearer_auth(&issued_token.secret)
        .json(&batch_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second.outcomes.len(), 4);
    assert!(
        second
            .outcomes
            .iter()
            .all(|o| o.decision == AuthorizationDecision::Deny)
    );

    server.abort();
}

#[tokio::test]
async fn p2_in_memory_audit_and_event_buffers_stay_bounded_while_durable_audit_is_complete() {
    // 1. PolicyAdminApi bounded events vs complete durable SQL AuditSink.
    let store = sqlite_migrated_store(SqliteBackend::open_in_memory().unwrap(), "iam").unwrap();
    let mut pap = PolicyAdminApi::new(store).with_event_retention_limit(5);
    for idx in 0..20 {
        pap.create_org(
            Organization {
                id: OrgId(format!("org-{idx:02}")),
                display_name: Some(format!("Org {idx}")),
                owner: PrincipalRef::Account {
                    account_id: AccountId("owner".into()),
                },
                created_at: ts("2026-12-01T00:00:00Z"),
                updated_at: ts("2026-12-01T00:00:00Z"),
            },
            ts("2026-12-01T00:00:00Z"),
        )
        .unwrap();
    }
    assert_eq!(pap.events().len(), 5);
    assert_eq!(pap.store().events().unwrap().len(), 20);

    // 2. OAuthClientAdminApi bounded events.
    let oauth_store = InMemoryStore::new();
    let mut oauth_admin = OAuthClientAdminApi::new(oauth_store).with_event_retention_limit(4);
    for idx in 0..10 {
        oauth_admin
            .register(
                RegisteredClient::public(
                    format!("client-{idx}"),
                    vec!["https://app.example/cb".into()],
                    ["openid"],
                ),
                ts("2026-12-01T00:00:00Z"),
            )
            .unwrap();
    }
    assert_eq!(oauth_admin.events().len(), 4);

    // 3. AuthApi bounded audit log + automatic expired access revocation pruning + refresh pruning.
    let mut auth = AuthApi::new().with_audit_log_limit(5);
    let first_grant = auth
        .issue_token_grant(IssueTokenGrant {
            account_id: AccountId("u1".into()),
            issuer: "https://iam.example".into(),
            subject: "u1".into(),
            audience: "desk".into(),
            scopes: vec!["read".into()],
            issued_at: 1_000,
            access_expires_at: 1_100,
            now: ts("2026-01-01T00:00:00Z"),
            refresh_expires_at: ts("2026-01-02T00:00:00Z"),
            authentication: None,
        })
        .await
        .unwrap();
    auth.revoke_token(RevokeToken {
        token: first_grant.access_token.clone(),
        token_type_hint: Some(RevokeTokenHint::AccessToken),
        now: ts("1970-01-01T00:17:00Z"), // unix 1020 < exp 1100
    });
    assert!(auth.is_access_token_revoked(&first_grant.access_token_jti));

    // Mint + revoke 10 more tokens at unix 5000 (> first_grant.exp 1100):
    // first_grant's expired revocation is automatically pruned, and audit_log stays capped at 5.
    for idx in 0..10 {
        let grant = auth
            .issue_token_grant(IssueTokenGrant {
                account_id: AccountId(format!("u-next-{idx}")),
                issuer: "https://iam.example".into(),
                subject: format!("u-next-{idx}"),
                audience: "desk".into(),
                scopes: vec!["read".into()],
                issued_at: 5_000,
                access_expires_at: 6_000,
                now: ts("2026-06-01T00:00:00Z"),
                refresh_expires_at: ts("2026-06-02T00:00:00Z"),
                authentication: None,
            })
            .await
            .unwrap();
        auth.revoke_token(RevokeToken {
            token: grant.access_token,
            token_type_hint: Some(RevokeTokenHint::AccessToken),
            now: ts("1970-01-01T01:23:20Z"), // unix 5000 > 1100
        });
    }
    assert!(!auth.is_access_token_revoked(&first_grant.access_token_jti));
    assert_eq!(auth.access_revocations().len(), 10);
    assert_eq!(auth.audit_log().len(), 5);

    // Explicit prune_expired_tokens removes the expired 2026-01-02 refresh chain
    // while retaining the live 2026-06-02 refresh chains.
    let (refresh_removed, access_removed) =
        auth.prune_expired_tokens(&ts("2026-03-01T00:00:00Z"), 6_500);
    assert_eq!(refresh_removed, 1);
    assert_eq!(access_removed, 10);
    assert_eq!(auth.refresh_tokens().len(), 10);
    assert!(auth.access_revocations().is_empty());
}
