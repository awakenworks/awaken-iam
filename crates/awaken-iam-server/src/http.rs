//! Axum/hyper binding of the canonical `/v1` route manifest.
//!
//! [`assembly`](crate::assembly) emits a framework-agnostic [`RouteSpec`]
//! manifest; this module is the deployment that maps the authorization/
//! entitlement half of that manifest onto a real [`axum::Router`] and dispatches
//! each route to the matching [`AuthzApi`] method (see
//! [remote-protocol](../../../../docs/design/remote-protocol.md)). It is what the
//! standalone [`iam-daemon`](../bin/iam-daemon.rs) serves and what a remote
//! [`RemoteIamClient`](awaken_iam_client::RemoteIamClient) reaches over the wire.
//!
//! | Route | Method on [`AuthzApi`] |
//! |---|---|
//! | `POST /v1/authorize` | [`AuthzApi::authorize`] |
//! | `POST /v1/authorize/batch` | [`AuthzApi::authorize_batch`] |
//! | `POST /v1/entitlements/check` | [`AuthzApi::check_entitlement`] |
//! | `GET /v1/authz/snapshot` | [`AuthzApi::snapshot`] / [`AuthzApi::snapshot_since`] |
//! | `GET /v1/namespaces/{namespace_id}/signers` | [`AuthzApi::signers`] |
//! | `POST /v1/tokens/introspect` | [`AuthzApi::introspect_token`] |
//!
//! Every served route reads the engines through a shared [`AuthzState`]; the
//! authorization plane never mutates per request, so the engines are shared
//! read-only across connections behind an [`Arc`]. The browser-facing
//! authentication half of the manifest ([`AuthApi`](crate::AuthApi)) is bound
//! separately and is not mounted here.
//!
//! [`RouteSpec`]: crate::RouteSpec

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use awaken_iam_contract::{
    AuthorizationOutcome, AuthorizationRequest, BatchAuthorizationRequest,
    BatchAuthorizationResponse, EntitlementCheckResponse, EntitlementRequest, NamespaceId,
    ResourceAuthorizationRequest, SignerSetSnapshot, Timestamp, TokenIntrospectionRequest,
    TokenIntrospectionResponse,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;

use crate::{AuthzApi, MigrationExecutor, Readiness, SqlConn, SqlStore};

/// Shared, read-only handle to the authorization/entitlement engines every
/// `/v1` request is dispatched to.
///
/// The served routes are all reads, so one engine is shared across connections
/// behind an [`Arc`] rather than copied or locked per request.
pub type AuthzState = Arc<AuthzApi>;

#[derive(Clone)]
struct RouterState {
    api: AuthzState,
    snapshot_json: Arc<OnceLock<Bytes>>,
}

/// Build the [`axum::Router`] that serves the authorization half of the `/v1`
/// manifest, plus an operational `GET /healthz` liveness probe.
///
/// The returned router is framework-complete: hand it to [`serve`] (or any
/// `axum::serve`) to answer `/v1` over hyper. Bodies are the
/// [`awaken_iam_contract`] wire contracts as JSON; a malformed body is rejected by the
/// `Json` extractor as `400 Bad Request` before reaching the engine.
pub fn authz_router(state: AuthzState) -> Router {
    let router_state = RouterState {
        api: state,
        snapshot_json: Arc::new(OnceLock::new()),
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/authorize", post(authorize))
        .route("/v1/authorize/resource", post(authorize_resource))
        .route("/v1/authorize/batch", post(authorize_batch))
        .route("/v1/entitlements/check", post(check_entitlement))
        .route("/v1/authz/snapshot", get(snapshot))
        .route(
            "/v1/namespaces/{namespace_id}/signers",
            get(namespace_signers),
        )
        .route("/v1/tokens/introspect", post(introspect_token))
        .with_state(router_state)
}

/// Render a [`Readiness`] check as the canonical `/readyz` HTTP response:
/// `200 OK` `{"status":"ready"}` when ready, or `503 Service Unavailable`
/// `{"status":"not_ready","reason":...}` otherwise.
pub fn readiness_response(readiness: &Readiness) -> Response {
    if readiness.is_ready() {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ready" })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "not_ready",
                "reason": readiness.detail().unwrap_or("not ready"),
            })),
        )
            .into_response()
    }
}

/// Build the operational `GET /readyz` router backed by `store.migrations_applied()`.
pub fn readiness_router<B>(store: Arc<SqlStore<B>>) -> Router
where
    B: SqlConn + MigrationExecutor + 'static,
{
    Router::new()
        .route("/readyz", get(readyz::<B>))
        .with_state(store)
}

async fn readyz<B>(State(store): State<Arc<SqlStore<B>>>) -> Response
where
    B: SqlConn + MigrationExecutor + 'static,
{
    let readiness = tokio::task::spawn_blocking(move || store.readiness())
        .await
        .unwrap_or_else(|_| Readiness::not_ready("readiness probe task failed"));
    readiness_response(&readiness)
}

/// Serve `router` on an already-bound listener until the process is signalled
/// (SIGINT / Ctrl-C), then drain in-flight requests gracefully.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
}

async fn shutdown_signal() {
    // A failure to install the handler should not keep the process alive forever;
    // treat it as an immediate shutdown request rather than panicking.
    let _ = tokio::signal::ctrl_c().await;
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

/// `POST /v1/authorize`.
async fn authorize(
    State(state): State<RouterState>,
    Json(request): Json<AuthorizationRequest>,
) -> Json<AuthorizationOutcome> {
    Json(state.api.authorize(&request))
}

/// `POST /v1/authorize/resource`.
async fn authorize_resource(
    State(state): State<RouterState>,
    Json(request): Json<ResourceAuthorizationRequest>,
) -> Json<AuthorizationOutcome> {
    Json(state.api.authorize_resource(&request))
}

/// `POST /v1/authorize/batch`.
async fn authorize_batch(
    State(state): State<RouterState>,
    Json(request): Json<BatchAuthorizationRequest>,
) -> Json<BatchAuthorizationResponse> {
    Json(state.api.authorize_batch(&request))
}

/// `POST /v1/entitlements/check`.
async fn check_entitlement(
    State(state): State<RouterState>,
    Json(request): Json<EntitlementRequest>,
) -> Json<EntitlementCheckResponse> {
    Json(state.api.check_entitlement(&request))
}

/// Query string for `GET /v1/authz/snapshot?since={version}`.
#[derive(Debug, Default, Deserialize)]
struct SnapshotQuery {
    /// Last policy version the caller already holds; the snapshot is skipped when
    /// the policy has not advanced past it.
    since: Option<u64>,
}

/// `GET /v1/authz/snapshot` — full snapshot, or a conditional fetch when `since`
/// is supplied (`304 Not Modified` while the policy is unchanged).
async fn snapshot(
    State(state): State<RouterState>,
    Query(query): Query<SnapshotQuery>,
) -> Response {
    if query
        .since
        .is_some_and(|since| state.api.policy_version() <= since)
    {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    let body = state
        .snapshot_json
        .get_or_init(|| {
            Bytes::from(
                serde_json::to_vec(&state.api.snapshot())
                    .expect("PolicySnapshot JSON serialization is infallible"),
            )
        })
        .clone();
    ([(CONTENT_TYPE, "application/json")], body).into_response()
}

/// `GET /v1/namespaces/{namespace_id}/signers` — return the namespace's active
/// signer set under the current policy version fence.
async fn namespace_signers(
    State(state): State<RouterState>,
    Path(namespace_id): Path<String>,
) -> Json<SignerSetSnapshot> {
    Json(state.api.signers(&NamespaceId(namespace_id)))
}

/// `POST /v1/tokens/introspect` — verify a bearer API token and return its
/// principal + workspace, or `401 Unauthorized` for any invalid/expired/revoked token.
async fn introspect_token(
    State(state): State<RouterState>,
    Json(request): Json<TokenIntrospectionRequest>,
) -> Response {
    match state.api.introspect_token(&request, &now_timestamp()) {
        Ok(response) => Json::<TokenIntrospectionResponse>(response).into_response(),
        Err(_) => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// Wall-clock instant as an RFC 3339 UTC [`Timestamp`] string.
fn now_timestamp() -> Timestamp {
    crate::clock::now_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HttpMethod, RouteSpec};
    use awaken_iam_contract::{
        AuthorizationDecision, EntitlementDecision, PolicySnapshot, PrincipalRef, ScopeRef,
    };
    use awaken_iam_core::{ActionPattern, Effect, Grant, GrantId, GrantSubject};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn service(id: &str) -> PrincipalRef {
        PrincipalRef::Service {
            service_id: id.into(),
        }
    }

    fn allow_grant(action: &str) -> Grant {
        Grant {
            id: GrantId("g1".into()),
            subject: GrantSubject::Principal(service("svc")),
            action_pattern: ActionPattern(action.into()),
            scope: ScopeRef::Global,
            effect: Effect::Allow,
        }
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        serde_json::from_slice(&bytes).expect("decode json")
    }

    fn post(path: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("build request")
    }

    #[tokio::test]
    async fn authorize_route_reports_the_engine_decision() {
        let mut api = AuthzApi::new();
        api.policy_mut().add_grant(allow_grant("pack.publish"));
        let router = authz_router(Arc::new(api));

        let request = serde_json::json!({
            "principal": { "kind": "service", "service_id": "svc" },
            "on_behalf_of": [],
            "action": "pack.publish",
            "scope": { "kind": "global" }
        });
        let response = router
            .oneshot(post("/v1/authorize", request))
            .await
            .expect("dispatch");
        assert_eq!(response.status(), StatusCode::OK);
        let outcome: AuthorizationOutcome =
            serde_json::from_value(body_json(response).await).expect("outcome");
        assert_eq!(outcome.decision, AuthorizationDecision::Allow);
        assert_eq!(outcome.matched_grants, vec!["g1".to_owned()]);
    }

    #[tokio::test]
    async fn authorize_route_fails_closed_to_default_deny() {
        let router = authz_router(Arc::new(AuthzApi::new()));
        let request = serde_json::json!({
            "principal": { "kind": "service", "service_id": "svc" },
            "on_behalf_of": [],
            "action": "pack.publish",
            "scope": { "kind": "global" }
        });
        let response = router
            .oneshot(post("/v1/authorize", request))
            .await
            .expect("dispatch");
        let outcome: AuthorizationOutcome =
            serde_json::from_value(body_json(response).await).expect("outcome");
        assert_eq!(outcome.decision, AuthorizationDecision::Deny);
        assert_eq!(outcome.reason, "default_deny");
    }

    #[tokio::test]
    async fn resource_route_does_not_accept_a_caller_clock_to_extend_a_binding() {
        use awaken_iam_contract::{
            AuthorizationContext, AuthorizationProfile, AuthorizationProfileDocument, GrantEffect,
            GrantSnapshot, GrantSubjectRef, NamespaceId, ProfileLifecycle, RoleBindingLimit,
            RoleBindingSnapshot, WorkspaceId,
        };
        let scope = ScopeRef::Workspace {
            workspace_id: WorkspaceId("w".into()),
        };
        let document = AuthorizationProfileDocument {
            action_scope_rules: vec![awaken_iam_contract::ActionScopeRule {
                action_pattern: "business::customer.read".into(),
                allowed_scope_kinds: vec![awaken_iam_contract::ScopeKind::Workspace],
            }],
            grants: vec![GrantSnapshot {
                id: "business:g".into(),
                subject: GrantSubjectRef::Role {
                    role_id: "business:r".into(),
                },
                action_pattern: "business::customer.read".into(),
                scope: ScopeRef::Global,
                effect: GrantEffect::Allow,
            }],
            role_bindings: vec![RoleBindingSnapshot {
                principal: service("svc"),
                role_id: "business:r".into(),
                scope: scope.clone(),
            }],
            binding_limits: vec![RoleBindingLimit {
                subject: GrantSubjectRef::Principal {
                    principal: service("svc"),
                },
                role_id: "business:r".into(),
                scope: scope.clone(),
                expires_at: Some(200),
                resource_ids: None,
            }],
            ..Default::default()
        };
        let profile = AuthorizationProfile {
            namespace: NamespaceId("business".into()),
            revision: 1,
            lifecycle: ProfileLifecycle::Active,
            document,
            checksum: "test".into(),
            created_at: Timestamp("2026-10-12T00:00:00Z".into()),
        };
        let mut api = AuthzApi::new();
        api.replace_policy_at_version(awaken_iam_core::PolicySet::from_profile(&profile), 1);
        let request = ResourceAuthorizationRequest {
            request: AuthorizationRequest::direct(
                service("svc"),
                awaken_iam_contract::ActionKey("business::customer.read".into()),
                scope,
            ),
            context: AuthorizationContext {
                evaluated_at: Some(100),
                ..Default::default()
            },
        };
        assert_eq!(
            api.policy_mut().evaluate_resource(&request).decision,
            AuthorizationDecision::Allow
        );
        let response = authz_router(Arc::new(api))
            .oneshot(post(
                "/v1/authorize/resource",
                serde_json::to_value(request).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let outcome: AuthorizationOutcome =
            serde_json::from_value(body_json(response).await).unwrap();
        assert_eq!(outcome.decision, AuthorizationDecision::Deny);
    }

    #[tokio::test]
    async fn batch_route_preserves_request_order() {
        let mut api = AuthzApi::new();
        api.policy_mut().add_grant(allow_grant("pack.read"));
        let router = authz_router(Arc::new(api));

        let req = |action: &str| {
            serde_json::json!({
                "principal": { "kind": "service", "service_id": "svc" },
                "on_behalf_of": [],
                "action": action,
                "scope": { "kind": "global" }
            })
        };
        let body = serde_json::json!({ "requests": [req("pack.read"), req("pack.delete")] });
        let response = router
            .oneshot(post("/v1/authorize/batch", body))
            .await
            .expect("dispatch");
        let decoded: BatchAuthorizationResponse =
            serde_json::from_value(body_json(response).await).expect("batch");
        assert_eq!(decoded.outcomes.len(), 2);
        assert_eq!(decoded.outcomes[0].decision, AuthorizationDecision::Allow);
        assert_eq!(decoded.outcomes[1].decision, AuthorizationDecision::Deny);
    }

    #[tokio::test]
    async fn entitlement_route_evaluates_live() {
        // Cause/effect rule: no explicit entitlement provider/license is the
        // production unlicensed baseline, so an HTTP commercial check must deny.
        // Explicit licensed/local providers are covered by their focused tests.
        let router = authz_router(Arc::new(AuthzApi::new()));
        let body = serde_json::json!({
            "principal": { "kind": "service", "service_id": "svc" },
            "entitlement": "pack.read",
            "resource": null
        });
        let response = router
            .oneshot(post("/v1/entitlements/check", body))
            .await
            .expect("dispatch");
        let decoded: EntitlementCheckResponse =
            serde_json::from_value(body_json(response).await).expect("entitlement");
        assert_eq!(decoded.decision, EntitlementDecision::Deny);
    }

    #[tokio::test]
    async fn snapshot_route_serves_and_conditionally_skips() {
        let mut api = AuthzApi::new();
        api.policy_mut().add_grant(allow_grant("pack.*"));
        let version = api.policy_version();
        let router = authz_router(Arc::new(api));

        // Full fetch returns the current snapshot.
        let full = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/authz/snapshot")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("dispatch");
        assert_eq!(full.status(), StatusCode::OK);
        let snapshot: PolicySnapshot =
            serde_json::from_value(body_json(full).await).expect("snapshot");
        assert_eq!(snapshot.version, version);
        assert_eq!(snapshot.grants.len(), 1);

        // A caller already at the current version is told nothing changed.
        let unchanged = router
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/authz/snapshot?since={version}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("dispatch");
        assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
    }

    #[tokio::test]
    async fn malformed_body_is_rejected_before_the_engine() {
        let router = authz_router(Arc::new(AuthzApi::new()));
        let response = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/authorize")
                    .header("content-type", "application/json")
                    .body(Body::from("not json"))
                    .unwrap(),
            )
            .await
            .expect("dispatch");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn healthz_reports_ok() {
        let router = authz_router(Arc::new(AuthzApi::new()));
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("dispatch");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["status"], "ok");
    }

    #[tokio::test]
    async fn introspect_route_returns_401_for_unknown_token() {
        let router = authz_router(Arc::new(AuthzApi::new()));
        let body = serde_json::json!({ "token": "sk-awaken-ZZZZZZZZ.deadbeef" });
        let response = router
            .oneshot(post("/v1/tokens/introspect", body))
            .await
            .expect("dispatch");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn introspect_route_resolves_a_registered_token() {
        use awaken_iam_contract::{ApiTokenId, Timestamp};
        use awaken_iam_contract::{ApiTokenStatus, WorkspaceId};
        use awaken_iam_core::{
            ApiTokenDirectory, ApiTokenMinter, EntropySource, MintApiToken, PolicySet, RoleId,
        };

        struct SeqEntropy(u8);
        impl EntropySource for SeqEntropy {
            fn fill_bytes(&mut self, buf: &mut [u8]) {
                for b in buf.iter_mut() {
                    *b = self.0;
                    self.0 = self.0.wrapping_add(1);
                }
            }
        }

        let mut minter = ApiTokenMinter::new(SeqEntropy(0));
        let mut dir = ApiTokenDirectory::new();
        let mut policy = PolicySet::new();
        let issued = minter
            .mint(
                &mut dir,
                &mut policy,
                MintApiToken {
                    id: ApiTokenId("tok_http_test".into()),
                    principal: PrincipalRef::Service {
                        service_id: "fen".into(),
                    },
                    workspace: WorkspaceId("ws_fen".into()),
                    role: RoleId("workspace_developer".into()),
                    created_at: Timestamp("2026-06-19T00:00:00Z".into()),
                    expires_at: None,
                },
            )
            .unwrap();

        let mut api = AuthzApi::new();
        api.register_api_token(issued.token.clone());
        let router = authz_router(Arc::new(api));

        let body = serde_json::json!({ "token": issued.secret });
        let response = router
            .oneshot(post("/v1/tokens/introspect", body))
            .await
            .expect("dispatch");
        assert_eq!(response.status(), StatusCode::OK);
        let decoded: TokenIntrospectionResponse =
            serde_json::from_value(body_json(response).await).expect("decode introspection");
        assert_eq!(
            decoded.principal,
            PrincipalRef::Service {
                service_id: "fen".into()
            }
        );
        assert_eq!(decoded.workspace, WorkspaceId("ws_fen".into()));
        assert_eq!(decoded.status, ApiTokenStatus::Active);
    }

    /// The router binds every authorization route the assembly's manifest
    /// declares: the manifest and the served surface stay in lockstep.
    #[tokio::test]
    async fn router_binds_every_authz_manifest_route() {
        let router = authz_router(Arc::new(AuthzApi::new()));
        let authz_routes = [
            RouteSpec {
                method: HttpMethod::Post,
                path: "/v1/authorize/resource",
            },
            RouteSpec {
                method: HttpMethod::Post,
                path: "/v1/authorize",
            },
            RouteSpec {
                method: HttpMethod::Post,
                path: "/v1/authorize/batch",
            },
            RouteSpec {
                method: HttpMethod::Post,
                path: "/v1/entitlements/check",
            },
            RouteSpec {
                method: HttpMethod::Get,
                path: "/v1/authz/snapshot",
            },
            RouteSpec {
                method: HttpMethod::Get,
                path: "/v1/namespaces/test-ns/signers",
            },
            RouteSpec {
                method: HttpMethod::Post,
                path: "/v1/tokens/introspect",
            },
        ];
        for spec in authz_routes {
            let builder = Request::builder().uri(spec.path);
            let request = match spec.method {
                HttpMethod::Get => builder.method("GET").body(Body::empty()),
                HttpMethod::Post => builder
                    .method("POST")
                    .header("content-type", "application/json")
                    .body(Body::from("{}")),
                HttpMethod::Put => builder
                    .method("PUT")
                    .header("content-type", "application/json")
                    .body(Body::from("{}")),
                HttpMethod::Delete => builder.method("DELETE").body(Body::empty()),
            }
            .unwrap();
            let status = router
                .clone()
                .oneshot(request)
                .await
                .expect("dispatch")
                .status();
            // A bound route never answers 404/405; it reaches a handler (which may
            // still reject a deliberately empty body as 400/422).
            assert_ne!(status, StatusCode::NOT_FOUND, "unbound route {}", spec.path);
            assert_ne!(
                status,
                StatusCode::METHOD_NOT_ALLOWED,
                "wrong method for {}",
                spec.path
            );
        }
    }

    #[tokio::test]
    async fn max_age_is_judged_by_the_server_clock_on_the_wire() {
        // ADR-0029: the caller's `evaluated_at` never decides freshness, and a
        // stale login is the distinct `reauthentication_required` decision.
        let ada = PrincipalRef::Account {
            account_id: awaken_iam_contract::AccountId("ada".into()),
        };
        let mut api = AuthzApi::new();
        api.policy_mut().add_grant(Grant {
            subject: GrantSubject::Principal(ada.clone()),
            ..allow_grant("resource.reveal")
        });
        let router = authz_router(Arc::new(api));
        let now = i64::try_from(crate::clock::unix_seconds()).unwrap();
        let ask = |auth_time: i64| {
            serde_json::json!({
                "request": {
                    "principal": {"kind": "account", "account_id": "ada"},
                    "action": "resource.reveal",
                    "scope": {"kind": "global"}
                },
                "context": {
                    "evaluated_at": auth_time * 1000,
                    "max_age": 300,
                    "authentication": {"account_id": "ada", "auth_time": auth_time}
                }
            })
        };
        for (auth_time, expected) in [
            (now - 30, "allow"),
            (now - 3_600, "reauthentication_required"),
        ] {
            let response = router
                .clone()
                .oneshot(post("/v1/authorize/resource", ask(auth_time)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let outcome = body_json(response).await;
            assert_eq!(outcome["decision"], expected, "{outcome}");
        }
        let unknown = router
            .oneshot(post(
                "/v1/authorize/resource",
                serde_json::json!({
                    "request": {
                        "principal": {"kind": "account", "account_id": "ada"},
                        "action": "resource.reveal",
                        "scope": {"kind": "global"}
                    },
                    "context": {"max_age": 300, "authentication": {"account_id": "ada"}}
                }),
            ))
            .await
            .unwrap();
        assert!(
            unknown.status().is_client_error(),
            "evidence without auth_time is malformed, never accepted"
        );
    }
}
