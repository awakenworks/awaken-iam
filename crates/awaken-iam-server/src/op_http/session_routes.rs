//! Canonical neutral IAM browser session, provider discovery, and account
//! identity linking routes mounted alongside [`super::op_router`].

use awaken_iam_contract::{ExternalSubject, IdentityProviderKey};
use awaken_iam_core::{IamError, RepositoryError};
use axum::extract::{Path, State, rejection::JsonRejection};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::OpHttpState;
use super::csrf::verify_cookie_csrf;
use crate::{AuthApiError, StartLinkIdentity, UnlinkIdentity};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartLinkIdentityRequest {
    provider_key: IdentityProviderKey,
    #[serde(default)]
    return_to: Option<String>,
}

#[derive(Debug, Serialize)]
struct StartLinkIdentityResponse {
    authorize_url: String,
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

fn csrf_rejection(headers: &HeaderMap, issuer: &str) -> Option<Response> {
    verify_cookie_csrf(headers, issuer)
        .err()
        .map(|status| error_response(status, "csrf_origin_mismatch"))
}

pub(super) fn router(state: OpHttpState) -> Router {
    Router::new()
        .route("/v1/auth/providers", get(list_providers))
        .route("/v1/session", get(current_session).delete(logout))
        .route(
            "/v1/account/identities",
            get(list_identities).post(start_link_identity),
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
    if let Some(response) = csrf_rejection(&headers, &state.issuer) {
        return response;
    }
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

async fn start_link_identity(
    State(state): State<OpHttpState>,
    headers: HeaderMap,
    body: Result<Json<StartLinkIdentityRequest>, JsonRejection>,
) -> Response {
    if let Some(response) = csrf_rejection(&headers, &state.issuer) {
        return response;
    }
    let now_secs = crate::clock::unix_seconds();
    let now = crate::clock::timestamp(now_secs);
    let expires_at = crate::clock::timestamp(now_secs + super::LOGIN_TTL_SECS);
    let cookie = cookie_header(&headers);
    let session = match state.auth.lock().await.current_session(cookie, now.clone()) {
        Ok(session) => session,
        Err(AuthApiError::Repository(_)) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        }
        Err(_) => return error_response(StatusCode::UNAUTHORIZED, "unauthenticated"),
    };
    let Json(body) = match body {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
    };
    let request = StartLinkIdentity {
        account_id: session.account_id,
        provider_key: body.provider_key,
        return_to: body.return_to,
        created_at: now,
        expires_at,
        cookie_max_age_secs: Some(super::LOGIN_TTL_SECS),
    };
    let auth = state.auth.clone();
    match tokio::task::spawn_blocking(move || auth.blocking_lock().start_link_identity(request))
        .await
    {
        Ok(Ok(started)) => {
            let mut response = (
                StatusCode::OK,
                Json(StartLinkIdentityResponse {
                    authorize_url: started.redirect_url,
                }),
            )
                .into_response();
            for cookie in [&started.set_cookie, &started.set_proof_cookie] {
                let Ok(value) = HeaderValue::from_str(cookie) else {
                    return error_response(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
                };
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        }
        Ok(Err(error)) => super::provider_login_error(error),
        Err(_) => error_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    }
}

async fn unlink_identity(
    State(state): State<OpHttpState>,
    Path((provider, subject)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = csrf_rejection(&headers, &state.issuer) {
        return response;
    }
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
        Err(AuthApiError::PasswordChangeRequired) => {
            error_response(StatusCode::FORBIDDEN, "password_change_required")
        }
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
