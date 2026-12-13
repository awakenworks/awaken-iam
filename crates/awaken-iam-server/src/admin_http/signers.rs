//! Axum binding for `GET /v1/namespaces/{namespace_id}/signers` over the
//! standalone daemon's shared [`DaemonState`](super::DaemonState).

use awaken_iam_contract::NamespaceId;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};

use super::{PolicyStore, SharedDaemonState};

/// Mount `GET /v1/namespaces/{namespace_id}/signers` backed by the daemon's
/// fresh [`AuthzApi::signers`](crate::AuthzApi::signers) snapshot.
pub fn signers_router<S>(state: SharedDaemonState<S>) -> Router
where
    S: PolicyStore + 'static,
{
    Router::new()
        .route(
            "/v1/namespaces/{namespace_id}/signers",
            get(namespace_signers::<S>),
        )
        .with_state(state)
}

async fn namespace_signers<S>(
    State(state): State<SharedDaemonState<S>>,
    Path(namespace_id): Path<String>,
) -> Response
where
    S: PolicyStore,
{
    let Ok(mut guard) = state.lock() else {
        return super::error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "state_unavailable",
            "daemon state lock poisoned",
        );
    };
    guard.with_fresh_authorization(|authz| {
        Json(authz.signers(&NamespaceId(namespace_id))).into_response()
    })
}
