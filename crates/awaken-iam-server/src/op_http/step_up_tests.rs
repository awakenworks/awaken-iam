//! `prompt=login` / `max_age` re-entry through the real OP routes (ADR-0029).
//!
//! | session login vs threshold | request | effect |
//! |---|---|---|
//! | satisfies `max_age` | `max_age=3600` | code issued from the live session |
//! | older than `max_age` | `max_age=10` | provider login; resume carries `auth_after` |
//! | any live session | `prompt=login` | provider login even though a session exists |
//! | older than resumed `auth_after` | resumed URL | provider login again, never a code |
//! | after a completed login | resumed URL | code whose tokens carry the new `auth_time` |
//! | unsupported `prompt`, malformed `max_age` | any | `invalid_request` |

use std::sync::Arc;

use awaken_iam_contract::IdentityProviderKey;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use super::tests::configured_auth;
use super::{ProviderLoginRouteOwner, SharedAuthApi, op_router};

const VERIFIER: &str = "desktop-verifier-with-enough-entropy";

fn now() -> i64 {
    i64::try_from(crate::clock::unix_seconds()).unwrap()
}

fn at(secs: i64) -> awaken_iam_contract::Timestamp {
    crate::clock::timestamp(u64::try_from(secs).unwrap())
}

/// A router whose browser already holds a session logged in at `login_at`.
fn router_with_session(login_at: i64) -> (Router, SharedAuthApi, String) {
    let mut auth = configured_auth(&[("fake", "Fake")]);
    let started = auth
        .start_login(crate::StartLogin {
            provider_key: IdentityProviderKey("fake".into()),
            return_to: None,
            created_at: at(login_at - 1),
            expires_at: at(login_at + 300),
            cookie_max_age_secs: Some(300),
        })
        .unwrap();
    let first = |cookie: &str| cookie.split(';').next().unwrap().to_owned();
    let state = started.redirect_url.split("state=").nth(1).unwrap();
    let completed = auth
        .complete_callback(crate::CallbackRequest {
            provider_key: IdentityProviderKey("fake".into()),
            cookie_header: format!(
                "{}; {}",
                first(&started.set_cookie),
                first(&started.set_proof_cookie)
            ),
            code: "accepted".into(),
            state: state.into(),
            now: at(login_at),
            session_expires_at: at(login_at + 86_400),
            session_cookie_max_age_secs: Some(86_400),
        })
        .unwrap();
    let shared = Arc::new(Mutex::new(auth));
    (
        op_router(
            shared.clone(),
            "https://accounts.example",
            ProviderLoginRouteOwner::Iam,
        ),
        shared,
        first(completed.set_session_cookie.as_deref().unwrap()),
    )
}

fn authorize_uri(extra: &str) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
    format!(
        "/v1/oauth/authorize?client_id=desktop&redirect_uri=http%3A%2F%2F127.0.0.1%3A9234%2Fcallback&response_type=code&scope=openid%20email&state=product-state&code_challenge={challenge}&code_challenge_method=S256{extra}"
    )
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Response {
    let mut request = Request::builder().uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn location(response: &Response) -> String {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned()
}

fn query(uri: &str, key: &str) -> Option<String> {
    url::Url::parse(&format!("https://accounts.example{uri}"))
        .or_else(|_| url::Url::parse(uri))
        .unwrap()
        .query_pairs()
        .find_map(|(name, value)| (name == key).then(|| value.into_owned()))
}

/// The resume URL a provider-login redirect carries.
fn resume_of(login: &str) -> String {
    assert!(
        login.starts_with("/v1/auth/login/fake?return_to="),
        "{login}"
    );
    query(login, "return_to").unwrap()
}

/// Complete the provider login through the real routes; returns the new
/// session cookie and the resumed authorize URL.
async fn login_through_routes(app: &Router, login: &str) -> (String, String) {
    let started = get(app, login, None).await;
    let upstream = location(&started);
    let cookies = started
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| {
            value
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("; ");
    let state = query(&upstream, "state").unwrap();
    let callback = get(
        app,
        &format!("/v1/auth/callback/fake?code=accepted&state={state}"),
        Some(&cookies),
    )
    .await;
    let session = callback
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .find(|value| value.starts_with(crate::DEFAULT_SESSION_COOKIE_NAME))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    (session, location(&callback))
}

/// Redeem the product code in `redirect` and return the grant JSON.
async fn redeem(app: &Router, redirect: &str) -> serde_json::Value {
    assert!(
        redirect.starts_with("http://127.0.0.1:9234/callback?"),
        "{redirect}"
    );
    let code = query(redirect, "code").unwrap();
    let form = format!(
        "grant_type=authorization_code&client_id=desktop&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9234%2Fcallback&code_verifier={VERIFIER}"
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn auth_times(shared: &SharedAuthApi, grant: &serde_json::Value) -> (i64, i64) {
    let auth = shared.lock().await;
    let access = auth
        .verify_delegated_access_token(grant["access_token"].as_str().unwrap())
        .unwrap();
    let id = crate::verify_id_token(grant["id_token"].as_str().unwrap(), &auth.jwks()).unwrap();
    assert_eq!(access.amr, vec!["fed".to_owned()]);
    (access.auth_time.unwrap(), id.auth_time.unwrap())
}

#[tokio::test]
async fn max_age_satisfied_by_the_live_session_issues_a_code_directly() {
    let login_at = now() - 100;
    let (app, shared, cookie) = router_with_session(login_at);
    let response = get(&app, &authorize_uri("&max_age=3600"), Some(&cookie)).await;
    let grant = redeem(&app, &location(&response)).await;
    assert_eq!(auth_times(&shared, &grant).await, (login_at, login_at));
}

#[tokio::test]
async fn an_older_session_re_enters_login_and_the_new_login_reaches_the_tokens() {
    let login_at = now() - 100;
    let (app, shared, cookie) = router_with_session(login_at);
    let started = now();
    let response = get(&app, &authorize_uri("&max_age=10"), Some(&cookie)).await;
    let resume = resume_of(&location(&response));
    assert_eq!(query(&resume, "max_age"), None, "replaced by the threshold");
    let after: i64 = query(&resume, "auth_after").unwrap().parse().unwrap();
    assert!((started - 10..=now() - 10).contains(&after), "{after}");

    // The stale session cannot satisfy the resumed request either.
    let stale = get(&app, &resume, Some(&cookie)).await;
    assert_eq!(resume_of(&location(&stale)), resume);

    let (fresh_cookie, resumed) = login_through_routes(&app, &location(&response)).await;
    assert_eq!(resumed, resume);
    let authorized = get(&app, &resumed, Some(&fresh_cookie)).await;
    let grant = redeem(&app, &location(&authorized)).await;
    let (access, id) = auth_times(&shared, &grant).await;
    assert_eq!(access, id);
    assert!(access >= after && access >= started, "{access} {started}");
}

#[tokio::test]
async fn prompt_login_re_authenticates_even_with_a_live_session_without_looping() {
    let (app, shared, cookie) = router_with_session(now() - 5);
    let started = now();
    let response = get(&app, &authorize_uri("&prompt=login"), Some(&cookie)).await;
    let login = location(&response);
    let resume = resume_of(&login);
    assert_eq!(
        query(&resume, "prompt"),
        None,
        "a resumed request must not loop"
    );
    let after: i64 = query(&resume, "auth_after").unwrap().parse().unwrap();
    assert!(after >= started);

    let (fresh_cookie, resumed) = login_through_routes(&app, &login).await;
    let authorized = get(&app, &resumed, Some(&fresh_cookie)).await;
    let grant = redeem(&app, &location(&authorized)).await;
    assert!(auth_times(&shared, &grant).await.0 >= after);
}

#[tokio::test]
async fn unsupported_prompt_and_malformed_max_age_are_invalid_requests() {
    let (app, _, cookie) = router_with_session(now() - 5);
    for extra in [
        "&prompt=none",
        "&prompt=consent",
        "&prompt=login%20none",
        "&prompt=",
        "&max_age=abc",
        "&max_age=-1",
        "&max_age=",
        "&auth_after=soon",
    ] {
        let response = get(&app, &authorize_uri(extra), Some(&cookie)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{extra}");
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"],
            "invalid_request",
            "{extra}"
        );
    }
}
