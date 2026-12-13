//! Self-service read projections authenticated by the caller's own Account Bearer token (ADR-0032).
//!
//! Unlike the stateless embedded PDP router ([`crate::http`]), this router holds
//! the canonical [`SharedAuthApi`] verifier, [`SharedDaemonState`] (for HA-fenced
//! policy freshness), and [`AccountRepository`] (for live account status).

use std::sync::Arc;

use awaken_iam_contract::{AccountId, AccountStatus, PrincipalRef, ScopedRolesQuery};
use awaken_iam_core::AccountRepository;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

use crate::{AccessTokenSubjectKind, PolicyStore, SharedAuthApi, SharedDaemonState};

#[derive(Clone)]
struct MeState<S> {
    auth: SharedAuthApi,
    daemon: SharedDaemonState<S>,
    accounts: Arc<S>,
    issuer: String,
}

/// Mount `GET /v1/me/scoped-roles` beside the OP and authorization routes.
pub fn me_router<S>(
    auth: SharedAuthApi,
    daemon: SharedDaemonState<S>,
    accounts: Arc<S>,
    issuer: String,
) -> Router
where
    S: PolicyStore + AccountRepository + Clone + 'static,
{
    Router::new()
        .route("/v1/me/scoped-roles", get(scoped_roles::<S>))
        .with_state(MeState {
            auth,
            daemon,
            accounts,
            issuer,
        })
}

fn error_response(status: StatusCode, code: &'static str, detail: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": code, "detail": detail })),
    )
        .into_response()
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
}

async fn scoped_roles<S>(
    State(state): State<MeState<S>>,
    headers: HeaderMap,
    query: Result<Query<ScopedRolesQuery>, QueryRejection>,
) -> Response
where
    S: PolicyStore + AccountRepository + Clone + 'static,
{
    let Ok(Query(query)) = query else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "unsupported or malformed scoped-roles query parameter",
        );
    };
    if let Err(detail) = query.validate() {
        return error_response(StatusCode::BAD_REQUEST, "invalid_query", detail);
    }

    let Some(token) = bearer_token(&headers) else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "missing_bearer_token",
            "a direct account bearer access token is required",
        );
    };

    let Ok(now) = i64::try_from(crate::clock::unix_seconds()) else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "clock_unavailable",
            "server clock is out of range",
        );
    };

    let verified = match state.auth.lock().await.verify_delegated_access_token(token) {
        Ok(verified) => verified,
        Err(_) => {
            return error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "access token is invalid or revoked",
            );
        }
    };

    let claims = verified.claims;
    if claims.iss != state.issuer || claims.iat > now || claims.exp <= now {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "access token is expired or from a foreign issuer",
        );
    }
    if verified.act.is_some() || claims.subject_kind != AccessTokenSubjectKind::Account {
        return error_response(
            StatusCode::FORBIDDEN,
            "direct_account_required",
            "scoped-roles observation requires a direct non-delegated account token",
        );
    }

    let account_id = AccountId(claims.sub);
    match AccountRepository::get(state.accounts.as_ref(), &account_id) {
        Ok(Some(account)) if account.status == AccountStatus::Active => {}
        Ok(_) => {
            return error_response(
                StatusCode::FORBIDDEN,
                "account_disabled",
                "account is missing or disabled",
            );
        }
        Err(_) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_unavailable",
                "account storage is temporarily unavailable",
            );
        }
    }

    let principal = PrincipalRef::Account { account_id };
    let Ok(mut daemon) = state.daemon.lock() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "state_unavailable",
            "authorization state is temporarily unavailable",
        );
    };

    daemon.with_fresh_authorization(|authz| {
        let view = authz.effective_scoped_roles(&principal, &query, now);
        ([(header::CACHE_CONTROL, "no-store")], Json(view)).into_response()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use awaken_iam_contract::{
        Account, MeScopedRolesView, OrgId, ProjectId, ScopeRef, Timestamp, WorkspaceId,
        WorkspaceOrgEdge,
    };
    use awaken_iam_core::{
        Group, GroupId, GroupRepository, GroupRoleBinding, OrgRepository, Organization,
        ResourceModelRepository, RoleBinding, RoleBindingRepository, RoleId,
    };
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use crate::{
        AccessTokenActor, AccessTokenClaims, AdminAuthPolicy, AuthApi, AuthzApi, DaemonState,
        DelegatedAccessTokenClaims, MintAccessToken, sqlite_in_memory_store,
    };

    const ISSUER: &str = "https://iam.test";

    fn now_ts() -> Timestamp {
        Timestamp("2026-12-13T00:00:00Z".into())
    }

    async fn setup() -> (
        Router,
        SharedAuthApi,
        Arc<crate::SqlStore<crate::SqliteBackend>>,
    ) {
        let store = Arc::new(sqlite_in_memory_store("me_scoped_roles_http").unwrap());
        let mut auth = AuthApi::new().with_issuer(ISSUER);
        auth = auth.with_identity_repositories(store.clone(), store.clone(), store.clone());

        AccountRepository::upsert(
            store.as_ref(),
            Account {
                id: AccountId("zhangwei".into()),
                status: AccountStatus::Active,
                display_name: Some("Zhang Wei".into()),
                created_at: now_ts(),
                updated_at: now_ts(),
            },
        )
        .unwrap();
        AccountRepository::upsert(
            store.as_ref(),
            Account {
                id: AccountId("disabled_user".into()),
                status: AccountStatus::Disabled,
                display_name: None,
                created_at: now_ts(),
                updated_at: now_ts(),
            },
        )
        .unwrap();

        OrgRepository::upsert(
            store.as_ref(),
            Organization {
                id: OrgId("acme".into()),
                display_name: Some("Acme".into()),
                owner: PrincipalRef::Account {
                    account_id: AccountId("zhangwei".into()),
                },
                created_at: now_ts(),
                updated_at: now_ts(),
            },
        )
        .unwrap();
        ResourceModelRepository::put_workspace_org(
            store.as_ref(),
            WorkspaceOrgEdge {
                workspace_id: WorkspaceId("ws_rd".into()),
                org_id: OrgId("acme".into()),
            },
        )
        .unwrap();

        let zhang = PrincipalRef::Account {
            account_id: AccountId("zhangwei".into()),
        };
        let proj = ScopeRef::Project {
            workspace_id: WorkspaceId("ws_rd".into()),
            project_id: ProjectId("proj_1".into()),
        };
        RoleBindingRepository::add(
            store.as_ref(),
            RoleBinding {
                principal: zhang.clone(),
                role: RoleId("member".into()),
                scope: ScopeRef::Org {
                    org_id: OrgId("acme".into()),
                },
            },
        )
        .unwrap();
        RoleBindingRepository::add(
            store.as_ref(),
            RoleBinding {
                principal: zhang.clone(),
                role: RoleId("dev".into()),
                scope: proj.clone(),
            },
        )
        .unwrap();
        GroupRepository::upsert(
            store.as_ref(),
            Group {
                id: GroupId("arch_group".into()),
                org: OrgId("acme".into()),
                display_name: Some("Architects".into()),
                members: vec![zhang.clone(), zhang.clone()],
                created_at: now_ts(),
                updated_at: now_ts(),
            },
        )
        .unwrap();
        GroupRepository::upsert(
            store.as_ref(),
            Group {
                id: GroupId("alpha_group".into()),
                org: OrgId("acme".into()),
                display_name: Some("Alpha".into()),
                members: vec![zhang.clone()],
                created_at: now_ts(),
                updated_at: now_ts(),
            },
        )
        .unwrap();
        GroupRepository::upsert(
            store.as_ref(),
            Group {
                id: GroupId("unrelated_group".into()),
                org: OrgId("acme".into()),
                display_name: Some("Unrelated".into()),
                members: vec![PrincipalRef::Account {
                    account_id: AccountId("disabled_user".into()),
                }],
                created_at: now_ts(),
                updated_at: now_ts(),
            },
        )
        .unwrap();

        let mut authz = AuthzApi::new();
        authz.policy_mut().bind_group_role(GroupRoleBinding {
            group: GroupId("arch_group".into()),
            role: RoleId("arch".into()),
            scope: proj,
        });

        let token_authority = auth.token_authority();
        let auth: SharedAuthApi = Arc::new(tokio::sync::Mutex::new(auth));
        let daemon_state = Arc::new(Mutex::new(
            DaemonState::with_policy_store(
                authz,
                AdminAuthPolicy::default(),
                store.clone(),
                (*store).clone(),
                token_authority,
            )
            .unwrap(),
        ));

        let router = me_router(auth.clone(), daemon_state, store.clone(), ISSUER.into());
        (router, auth, store)
    }

    async fn mint_account_token(auth: &SharedAuthApi, account_id: &str) -> String {
        let now = i64::try_from(crate::clock::unix_seconds()).unwrap();
        auth.lock()
            .await
            .mint_access_token(MintAccessToken {
                issuer: ISSUER.into(),
                subject: account_id.into(),
                audience: "rd-desk".into(),
                scopes: vec!["openid".into()],
                issued_at: now - 5,
                expires_at: now + 300,
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn returns_effective_roles_with_policy_version_and_filtering() {
        let (router, auth, store) = setup().await;
        let token = mint_account_token(&auth, "zhangwei").await;
        let expected_fence_version = crate::FenceStore::fence(store.as_ref()).unwrap().version;

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/me/scoped-roles?scope_kind=project&org_id=acme")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let view: MeScopedRolesView = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            view.principal,
            PrincipalRef::Account {
                account_id: AccountId("zhangwei".into())
            }
        );
        assert_eq!(view.policy_version, expected_fence_version);
        assert_eq!(view.group_ids, vec!["alpha_group", "arch_group"]);
        assert_eq!(view.bindings.len(), 1);
        assert_eq!(
            view.bindings[0].scope,
            ScopeRef::Project {
                workspace_id: WorkspaceId("ws_rd".into()),
                project_id: ProjectId("proj_1".into()),
            }
        );
        assert_eq!(view.bindings[0].roles, vec!["dev"]);
    }

    #[tokio::test]
    async fn refuses_missing_delegated_disabled_and_malformed_requests() {
        let (router, auth, _) = setup().await;

        // Missing bearer -> 401
        let unauth = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/me/scoped-roles")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Disabled account -> 403
        let disabled_token = mint_account_token(&auth, "disabled_user").await;
        let disabled = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/me/scoped-roles")
                    .header(header::AUTHORIZATION, format!("Bearer {disabled_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled.status(), StatusCode::FORBIDDEN);

        // Delegated token (carrying `act`) -> 403
        let now = i64::try_from(crate::clock::unix_seconds()).unwrap();
        let authority = auth.lock().await.token_authority();
        let delegated_token = authority
            .mint_delegated(&DelegatedAccessTokenClaims {
                claims: AccessTokenClaims {
                    iss: ISSUER.into(),
                    sub: "zhangwei".into(),
                    subject_kind: AccessTokenSubjectKind::Account,
                    aud: "rd-desk".into(),
                    exp: now + 300,
                    iat: now - 5,
                    jti: "jti-del".into(),
                    scope: vec!["openid".into()],
                },
                act: Some(AccessTokenActor {
                    sub: "svc-agent".into(),
                    subject_kind: AccessTokenSubjectKind::Service,
                }),
                auth_time: None,
                amr: Vec::new(),
            })
            .await
            .unwrap();
        let delegated = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/me/scoped-roles")
                    .header(header::AUTHORIZATION, format!("Bearer {delegated_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delegated.status(), StatusCode::FORBIDDEN);

        // Unknown query parameter -> 400
        let valid_token = mint_account_token(&auth, "zhangwei").await;
        let bad_query = router
            .oneshot(
                Request::builder()
                    .uri("/v1/me/scoped-roles?scope_prefix=project:")
                    .header(header::AUTHORIZATION, format!("Bearer {valid_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_query.status(), StatusCode::BAD_REQUEST);
    }
}
