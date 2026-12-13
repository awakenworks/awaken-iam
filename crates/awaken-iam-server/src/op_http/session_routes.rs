//! Canonical neutral IAM browser session, provider discovery, and account
//! identity linking routes mounted alongside [`super::op_router`].

use awaken_iam_contract::{ExternalIdentityClaims, ExternalSubject, IdentityProviderKey};
use awaken_iam_core::{IamError, RepositoryError};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::OpHttpState;
use crate::{AuthApiError, LinkIdentity, UnlinkIdentity};

#[derive(Debug, Deserialize)]
struct LinkIdentityRequest {
    provider_key: IdentityProviderKey,
    claims: ExternalIdentityClaims,
}

#[derive(Debug, Serialize)]
struct SessionRouteError {
    error: &'static str,
}

fn error_response(status: StatusCode, code: &'static str) -> Response {
    (status, Json(SessionRouteError { error: code })).into_response()
}

fn cookie_header(headers: &HeaderMap) -> &str {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

pub(super) fn router(state: OpHttpState) -> Router {
    Router::new()
        .route("/v1/auth/providers", get(list_providers))
        .route("/v1/session", get(current_session).delete(logout))
        .route(
            "/v1/account/identities",
            get(list_identities).post(link_identity),
        )
        .route(
            "/v1/account/identities/{provider}/{subject}",
            delete(unlink_identity),
        )
        .with_state(state)
}

async fn list_providers(State(state): State<OpHttpState>) -> Response {
    let providers = state.auth.lock().await.list_providers();
    Json(providers).into_response()
}

async fn current_session(State(state): State<OpHttpState>, headers: HeaderMap) -> Response {
    let now = crate::clock::now_timestamp();
    let cookie = cookie_header(&headers);
    let result = state.auth.lock().await.current_session(cookie, now);
    match result {
        Ok(session) => (StatusCode::OK, Json(session)).into_response(),
        Err(AuthApiError::Repository(_)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        Err(_) => error_response(StatusCode::UNAUTHORIZED, "unauthenticated"),
    }
}

async fn logout(State(state): State<OpHttpState>, headers: HeaderMap) -> Response {
    let now = crate::clock::now_timestamp();
    let cookie = cookie_header(&headers);
    let result = state.auth.lock().await.logout(cookie, now);
    match result {
        Ok(outcome) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            if let Ok(value) = HeaderValue::from_str(&outcome.clear_session_cookie) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        }
        Err(AuthApiError::Repository(_)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        Err(_) => error_response(StatusCode::UNAUTHORIZED, "unauthenticated"),
    }
}

async fn list_identities(State(state): State<OpHttpState>, headers: HeaderMap) -> Response {
    let now = crate::clock::now_timestamp();
    let cookie = cookie_header(&headers);
    let mut auth = state.auth.lock().await;
    let session = match auth.current_session(cookie, now) {
        Ok(session) => session,
        Err(AuthApiError::Repository(_)) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
        Err(_) => return error_response(StatusCode::UNAUTHORIZED, "unauthenticated"),
    };
    match auth.list_identities(&session.account_id) {
        Ok(identities) => (StatusCode::OK, Json(identities)).into_response(),
        Err(AuthApiError::Repository(_)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        Err(_) => error_response(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}

async fn link_identity(
    State(state): State<OpHttpState>,
    headers: HeaderMap,
    Json(body): Json<LinkIdentityRequest>,
) -> Response {
    let now = crate::clock::now_timestamp();
    let cookie = cookie_header(&headers);
    let mut auth = state.auth.lock().await;
    let session = match auth.current_session(cookie, now.clone()) {
        Ok(session) => session,
        Err(AuthApiError::Repository(_)) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
        Err(_) => return error_response(StatusCode::UNAUTHORIZED, "unauthenticated"),
    };
    let request = LinkIdentity {
        account_id: session.account_id,
        provider_key: body.provider_key,
        claims: body.claims,
        now,
    };
    match auth.link_identity(request) {
        Ok(identity) => (StatusCode::CREATED, Json(identity)).into_response(),
        Err(
            AuthApiError::Login(IamError::DuplicateExternalIdentity { .. })
            | AuthApiError::Repository(RepositoryError::Conflict(_)),
        ) => error_response(StatusCode::CONFLICT, "already_linked"),
        Err(AuthApiError::Repository(RepositoryError::NotFound(_))) => {
            error_response(StatusCode::NOT_FOUND, "not_found")
        }
        Err(AuthApiError::Repository(_)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        Err(_) => error_response(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}

async fn unlink_identity(
    State(state): State<OpHttpState>,
    Path((provider, subject)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let now = crate::clock::now_timestamp();
    let cookie = cookie_header(&headers);
    let mut auth = state.auth.lock().await;
    let session = match auth.current_session(cookie, now.clone()) {
        Ok(session) => session,
        Err(AuthApiError::Repository(_)) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
        Err(_) => return error_response(StatusCode::UNAUTHORIZED, "unauthenticated"),
    };
    let request = UnlinkIdentity {
        account_id: session.account_id,
        provider_key: IdentityProviderKey(provider),
        subject: ExternalSubject(subject),
        now,
    };
    match auth.unlink_identity(request) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(
            AuthApiError::Login(IamError::ExternalIdentityNotFound { .. })
            | AuthApiError::Repository(RepositoryError::NotFound(_)),
        ) => error_response(StatusCode::NOT_FOUND, "not_found"),
        Err(AuthApiError::IdentityAccountMismatch) => {
            error_response(StatusCode::FORBIDDEN, "forbidden")
        }
        Err(
            AuthApiError::Login(IamError::CannotUnlinkLastIdentity { .. })
            | AuthApiError::Repository(RepositoryError::Conflict(_)),
        ) => error_response(StatusCode::CONFLICT, "cannot_unlink_last_identity"),
        Err(AuthApiError::Repository(_)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        Err(_) => error_response(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}
