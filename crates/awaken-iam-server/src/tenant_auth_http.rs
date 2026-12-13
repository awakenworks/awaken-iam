//! HTTP surface for multi-tenant login policy, anti-enumeration discovery,
//! built-in Argon2id local password authentication, dynamic tenant IdP
//! connections, and client login policy updates (ADR-0032).

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use awaken_iam_contract::{
    AccountId, AccountStatus, AdminSetLocalPasswordRequest, ChangeLocalPasswordRequest,
    ClientLoginPolicy, ConnectionSubjectMapping, ConnectionSubjectsQuery,
    CreateTenantIdpConnection, LocalPasswordLoginRequest, LocalPasswordLoginResponse,
    LocalPasswordLoginStatus, LoginDiscoveryRequest, OrgId, OrganizationLoginPolicy, PrincipalRef,
    ScopeRef, UpdateOrganizationLoginPolicy, UpdateTenantIdpConnection, VerifiedDomain,
};
use awaken_iam_core::{
    AccountRepository, AuditEvent, AuditSink, ExternalIdentityRepository, GrantRepository,
    GrantSubject, GroupId, GroupRepository, LocalPasswordCredential, LocalPasswordPolicy,
    LocalPasswordRepository, LoginPolicyError, OAuthClientRepository, OrgRepository,
    OrganizationLoginPolicyRepository, RepositoryError, ResourceModelRepository,
    RoleBindingRepository, ScopeGraph, SecretEnvelopeCipher, TenantIdpConnection,
    TenantIdpConnectionRepository, build_discovery_response, evaluate_login_policy,
    extract_email_domain, hash_local_password, normalize_domain, normalize_login_identifier,
    tenant_provider_key, validate_organization_login_policy, verify_local_password_or_dummy,
};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};

use crate::rate_limit::{IpRateLimiter, RateLimitDecision, extract_client_ip};
use crate::{PolicyStore, SharedAuthApi, SharedDaemonState};

const BROWSER_SESSION_TTL_SECS: u64 = 24 * 3_600;
const DEFAULT_RATE_LIMIT_PER_MIN: u32 = 60;
const DEFAULT_RATE_LIMIT_BURST: u32 = 30;

/// Runtime configuration for [`tenant_auth_router`].
#[derive(Debug, Clone)]
pub struct TenantAuthConfig {
    pub issuer: String,
    /// Deployment-wide default for built-in local password authentication when
    /// no organization policy overrides it (fail-closed `false` by default).
    pub platform_allow_local_password: bool,
    pub password_policy: LocalPasswordPolicy,
    /// Legacy alias for per-IP `POST /v1/auth/discover` requests per minute.
    /// Used as fallback when `rate_limit_per_minute` is `None`.
    pub discovery_rate_limit_per_min: usize,
    /// Sustained per-IP rate limit (requests per minute) for public auth
    /// endpoints (`/v1/auth/discover` and `/v1/auth/local-password/login`).
    /// `Some(0)` disables rate limiting; `None` falls back to
    /// `discovery_rate_limit_per_min` (default 60/min).
    pub rate_limit_per_minute: Option<u32>,
    /// Token-bucket burst capacity per IP for public auth endpoints.
    /// `None` defaults to `min(effective_rate_per_minute, 30)`.
    pub rate_limit_burst: Option<u32>,
    /// Whether to trust `X-Forwarded-For` when extracting client IP keys.
    /// Fail-closed (`false`) by default so spoofable headers are ignored unless
    /// deployed behind a trusted reverse proxy.
    pub trust_forwarded_for: bool,
}

impl TenantAuthConfig {
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            platform_allow_local_password: false,
            password_policy: LocalPasswordPolicy::default(),
            discovery_rate_limit_per_min: DEFAULT_RATE_LIMIT_PER_MIN as usize,
            rate_limit_per_minute: None,
            rate_limit_burst: None,
            trust_forwarded_for: false,
        }
    }

    fn effective_rate_limit(&self) -> (u32, u32) {
        let per_min = self.rate_limit_per_minute.unwrap_or_else(|| {
            u32::try_from(self.discovery_rate_limit_per_min).unwrap_or(u32::MAX)
        });
        if per_min == 0 {
            return (0, 0);
        }
        let burst = self
            .rate_limit_burst
            .unwrap_or_else(|| per_min.min(DEFAULT_RATE_LIMIT_BURST))
            .max(1);
        (per_min, burst)
    }
}

#[derive(Clone)]
struct TenantAuthState<S> {
    auth: SharedAuthApi,
    daemon: SharedDaemonState<S>,
    store: Arc<S>,
    cipher: Arc<dyn SecretEnvelopeCipher>,
    config: TenantAuthConfig,
    discover_limiter: Arc<IpRateLimiter>,
    login_limiter: Arc<IpRateLimiter>,
}

/// Mount all ADR-0032 public & administrative tenant-auth routes.
pub fn tenant_auth_router<S>(
    auth: SharedAuthApi,
    daemon: SharedDaemonState<S>,
    store: Arc<S>,
    cipher: Arc<dyn SecretEnvelopeCipher>,
    config: TenantAuthConfig,
) -> Router
where
    S: PolicyStore
        + AccountRepository
        + ExternalIdentityRepository
        + OAuthClientRepository
        + LocalPasswordRepository
        + OrganizationLoginPolicyRepository
        + TenantIdpConnectionRepository
        + Clone
        + 'static,
{
    let (rate_per_min, burst) = config.effective_rate_limit();
    Router::new()
        .route("/v1/auth/discover", post(discover::<S>))
        .route(
            "/v1/auth/local-password/login",
            post(local_password_login::<S>),
        )
        .route(
            "/v1/auth/local-password/change",
            post(local_password_change::<S>),
        )
        .route(
            "/v1/admin/orgs/{org_id}/login-policy",
            get(get_org_login_policy::<S>).put(put_org_login_policy::<S>),
        )
        .route(
            "/v1/admin/orgs/{org_id}/idp-connections",
            get(list_idp_connections::<S>).post(create_idp_connection::<S>),
        )
        .route(
            "/v1/admin/orgs/{org_id}/idp-connections/{id}",
            put(update_idp_connection::<S>).delete(delete_idp_connection::<S>),
        )
        .route(
            "/v1/admin/orgs/{org_id}/connection-subjects/query",
            post(query_connection_subjects::<S>),
        )
        .route(
            "/v1/admin/accounts/{account_id}/local-password",
            post(admin_set_local_password::<S>).delete(admin_delete_local_password::<S>),
        )
        .route(
            "/v1/admin/oauth-clients/{id}/login-policy",
            put(update_client_login_policy::<S>),
        )
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(TenantAuthState {
            auth,
            daemon,
            store,
            cipher,
            config,
            discover_limiter: Arc::new(IpRateLimiter::new(rate_per_min, burst)),
            login_limiter: Arc::new(IpRateLimiter::new(rate_per_min, burst)),
        })
}

fn error_json(status: StatusCode, code: &'static str, detail: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": code, "detail": detail.into() })),
    )
        .into_response()
}

fn repo_error(err: RepositoryError) -> Response {
    match err {
        RepositoryError::NotFound(msg) => error_json(StatusCode::NOT_FOUND, "not_found", msg),
        RepositoryError::Conflict(msg) => error_json(StatusCode::CONFLICT, "conflict", msg),
        RepositoryError::Backend(_) => error_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_unavailable",
            "storage backend unavailable",
        ),
    }
}

fn policy_error(err: LoginPolicyError) -> Response {
    error_json(
        StatusCode::BAD_REQUEST,
        "invalid_login_policy",
        err.to_string(),
    )
}

#[allow(clippy::result_large_err)]
fn require_admin<S: PolicyStore>(
    daemon: &SharedDaemonState<S>,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let guard = daemon.lock().map_err(|_| {
        error_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "state_unavailable",
            "daemon state unavailable",
        )
    })?;
    guard.check_admin_headers(headers)
}

fn rate_limited_response(retry_after_secs: u64, message: &'static str) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [
            (header::RETRY_AFTER, HeaderValue::from(retry_after_secs)),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(serde_json::json!({
            "error": "rate_limited",
            "message": message,
        })),
    )
        .into_response()
}

fn csrf_origin_mismatch_response(message: &'static str) -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(serde_json::json!({
            "error": "csrf_origin_mismatch",
            "message": message,
        })),
    )
        .into_response()
}

fn parse_web_origin(raw: &str) -> Option<url::Origin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    match parsed.origin() {
        origin @ url::Origin::Tuple(..) => Some(origin),
        url::Origin::Opaque(_) => None,
    }
}

fn parse_strict_origin_header(raw: &str) -> Option<url::Origin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let (_, rest) = trimmed.split_once("://")?;
    if rest.contains('/') {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    match parsed.origin() {
        origin @ url::Origin::Tuple(..) => Some(origin),
        url::Origin::Opaque(_) => None,
    }
}

/// Fail-closed same-origin CSRF guard for cookie-authenticated mutations.
///
/// Rules:
/// - If `Sec-Fetch-Site` is present, every value must be `same-origin`.
/// - If `Origin` is present, it must exact-match the issuer origin (rejecting
///   `null`, malformed origins, and multiple `Origin` headers).
/// - Else if `Referer` is present, its origin must exact-match the issuer origin.
/// - Otherwise reject with `403 {"error":"csrf_origin_mismatch","message":"..."}`.
#[allow(clippy::result_large_err)]
fn verify_same_origin_cookie_mutation(headers: &HeaderMap, issuer: &str) -> Result<(), Response> {
    for value in headers.get_all("sec-fetch-site") {
        let Ok(raw) = value.to_str() else {
            return Err(csrf_origin_mismatch_response(
                "invalid Sec-Fetch-Site header for cookie-authenticated mutation",
            ));
        };
        if !raw.trim().eq_ignore_ascii_case("same-origin") {
            return Err(csrf_origin_mismatch_response(
                "cross-site Sec-Fetch-Site rejected for cookie-authenticated mutation",
            ));
        }
    }

    let Some(issuer_origin) = parse_web_origin(issuer) else {
        return Err(csrf_origin_mismatch_response(
            "issuer origin is unavailable for same-origin verification",
        ));
    };

    let origins: Vec<&HeaderValue> = headers.get_all(header::ORIGIN).iter().collect();
    if !origins.is_empty() {
        if origins.len() > 1 {
            return Err(csrf_origin_mismatch_response(
                "multiple Origin headers rejected for cookie-authenticated mutation",
            ));
        }
        let Some(origin) = origins[0]
            .to_str()
            .ok()
            .and_then(parse_strict_origin_header)
        else {
            return Err(csrf_origin_mismatch_response(
                "invalid Origin header for cookie-authenticated mutation",
            ));
        };
        if origin != issuer_origin {
            return Err(csrf_origin_mismatch_response(
                "Origin does not match IAM issuer origin",
            ));
        }
        return Ok(());
    }

    let referers: Vec<&HeaderValue> = headers.get_all(header::REFERER).iter().collect();
    if !referers.is_empty() {
        if referers.len() > 1 {
            return Err(csrf_origin_mismatch_response(
                "multiple Referer headers rejected for cookie-authenticated mutation",
            ));
        }
        let Some(referer_origin) = referers[0].to_str().ok().and_then(parse_web_origin) else {
            return Err(csrf_origin_mismatch_response(
                "invalid Referer header for cookie-authenticated mutation",
            ));
        };
        if referer_origin != issuer_origin {
            return Err(csrf_origin_mismatch_response(
                "Referer origin does not match IAM issuer origin",
            ));
        }
        return Ok(());
    }

    Err(csrf_origin_mismatch_response(
        "same-origin Origin or Referer header is required for cookie-authenticated mutation",
    ))
}

/// Resolve every `AccountId` associated with `org_id` across direct role
/// bindings, grants (direct or via group), group ownership, workspace/resource
/// descendants in the `ScopeGraph`, and org ownership.
fn collect_org_associated_accounts<S>(
    daemon: &SharedDaemonState<S>,
    store: &S,
    org_id: &OrgId,
) -> Result<Vec<AccountId>, RepositoryError>
where
    S: PolicyStore,
{
    let mut scope_graph = ScopeGraph::new();
    let mut cached_grants = Vec::new();
    if let Ok(mut guard) = daemon.lock() {
        let _ = guard.with_fresh_authorization(|authz| {
            scope_graph = authz.core().policy().scope_graph().clone();
            cached_grants = authz.core().policy().grants().to_vec();
            StatusCode::OK.into_response()
        });
    }
    for edge in ResourceModelRepository::list_workspace_orgs(store)? {
        scope_graph.assign_workspace(edge.workspace_id, edge.org_id);
    }
    for edge in ResourceModelRepository::list_edges(store)? {
        scope_graph.assign_resource_parent(edge.resource_type, edge.resource_id, edge.parent);
    }

    let org_scope = ScopeRef::Org {
        org_id: org_id.clone(),
    };
    let mut account_ids = BTreeSet::new();

    if let Some(org) = OrgRepository::get(store, org_id)?
        && let PrincipalRef::Account { account_id } = org.owner
    {
        account_ids.insert(account_id.0);
    }

    let mut group_accounts: HashMap<GroupId, Vec<String>> = HashMap::new();
    for group in GroupRepository::list(store)? {
        let member_accounts: Vec<String> = group
            .members
            .into_iter()
            .filter_map(|member| match member {
                PrincipalRef::Account { account_id } => Some(account_id.0),
                _ => None,
            })
            .collect();
        if group.org == *org_id {
            account_ids.extend(member_accounts.iter().cloned());
        }
        group_accounts.insert(group.id, member_accounts);
    }

    for binding in RoleBindingRepository::list(store)? {
        if scope_graph.covers(&org_scope, &binding.scope)
            && let PrincipalRef::Account { account_id } = binding.principal
        {
            account_ids.insert(account_id.0);
        }
    }

    for grant in GrantRepository::list(store)?
        .into_iter()
        .chain(cached_grants)
    {
        if !scope_graph.covers(&org_scope, &grant.scope) {
            continue;
        }
        match grant.subject {
            GrantSubject::Principal(PrincipalRef::Account { account_id }) => {
                account_ids.insert(account_id.0);
            }
            GrantSubject::Group(group_id) => {
                if let Some(members) = group_accounts.get(&group_id) {
                    account_ids.extend(members.iter().cloned());
                }
            }
            GrantSubject::Principal(_) | GrantSubject::Role(_) => {}
        }
    }

    Ok(account_ids.into_iter().map(AccountId).collect())
}

#[allow(clippy::result_large_err)]
fn resolve_client_and_org_policy<S>(
    store: &S,
    client_id: Option<&str>,
    explicit_org: Option<&OrgId>,
    identifier: Option<&str>,
) -> Result<(ClientLoginPolicy, Option<OrganizationLoginPolicy>), Response>
where
    S: OAuthClientRepository + OrganizationLoginPolicyRepository,
{
    let client_policy = match client_id {
        Some(id) => OAuthClientRepository::get(store, id)
            .map_err(repo_error)?
            .map(|c| c.login_policy)
            .unwrap_or_default(),
        None => ClientLoginPolicy::default(),
    };
    let org_policy = if let Some(pinned) = &client_policy.pinned_org_id {
        OrganizationLoginPolicyRepository::get(store, pinned).map_err(repo_error)?
    } else if let Some(org_id) = explicit_org {
        OrganizationLoginPolicyRepository::get(store, org_id).map_err(repo_error)?
    } else if let Some(domain) = identifier.and_then(extract_email_domain) {
        OrganizationLoginPolicyRepository::find_by_verified_domain(store, &domain)
            .map_err(repo_error)?
    } else {
        None
    };
    Ok((client_policy, org_policy))
}

async fn discover<S>(
    State(state): State<TenantAuthState<S>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(request): Json<LoginDiscoveryRequest>,
) -> Response
where
    S: OAuthClientRepository + OrganizationLoginPolicyRepository + TenantIdpConnectionRepository,
{
    let ip = extract_client_ip(
        connect_info.map(|Extension(ConnectInfo(addr))| addr),
        &headers,
        state.config.trust_forwarded_for,
    );
    if let RateLimitDecision::Limited { retry_after_secs } = state.discover_limiter.check(&ip) {
        return rate_limited_response(
            retry_after_secs,
            "too many discovery requests; try again later",
        );
    }

    let (client_policy, org_policy) = match resolve_client_and_org_policy(
        state.store.as_ref(),
        request.client_id.as_deref(),
        request.org_id.as_ref(),
        request.identifier.as_deref(),
    ) {
        Ok(resolved) => resolved,
        Err(resp) => return resp,
    };

    let connections = match &org_policy {
        Some(policy) => {
            match TenantIdpConnectionRepository::list_for_org(state.store.as_ref(), &policy.org_id)
            {
                Ok(list) => list,
                Err(err) => return repo_error(err),
            }
        }
        None => Vec::new(),
    };
    let response = build_discovery_response(&client_policy, org_policy.as_ref(), &connections);
    ([(header::CACHE_CONTROL, "no-store")], Json(response)).into_response()
}

async fn local_password_login<S>(
    State(state): State<TenantAuthState<S>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(request): Json<LocalPasswordLoginRequest>,
) -> Response
where
    S: AccountRepository
        + OAuthClientRepository
        + LocalPasswordRepository
        + OrganizationLoginPolicyRepository
        + TenantIdpConnectionRepository
        + AuditSink,
{
    let ip = extract_client_ip(
        connect_info.map(|Extension(ConnectInfo(addr))| addr),
        &headers,
        state.config.trust_forwarded_for,
    );
    if let RateLimitDecision::Limited { retry_after_secs } = state.login_limiter.check(&ip) {
        return rate_limited_response(
            retry_after_secs,
            "too many sign-in attempts; try again later",
        );
    }
    let (client_policy, org_policy) = match resolve_client_and_org_policy(
        state.store.as_ref(),
        request.client_id.as_deref(),
        request.org_id.as_ref(),
        Some(&request.identifier),
    ) {
        Ok(resolved) => resolved,
        Err(resp) => return resp,
    };
    let connections = match &org_policy {
        Some(policy) => {
            match TenantIdpConnectionRepository::list_for_org(state.store.as_ref(), &policy.org_id)
            {
                Ok(list) => list,
                Err(err) => return repo_error(err),
            }
        }
        None => Vec::new(),
    };
    let effective = evaluate_login_policy(
        state.config.platform_allow_local_password,
        &client_policy,
        org_policy.as_ref(),
        &connections,
    );
    if !effective.allow_local_password {
        return error_json(
            StatusCode::FORBIDDEN,
            "password_login_disabled",
            "local password authentication is disabled by login policy",
        );
    }

    let now_u64 = crate::clock::unix_seconds();
    let Ok(now_i64) = i64::try_from(now_u64) else {
        return error_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "clock_unavailable",
            "server clock out of range",
        );
    };
    let now_ts = crate::clock::timestamp(now_u64);

    let normalized = match normalize_login_identifier(&request.identifier) {
        Ok(id) => id,
        Err(_) => {
            let _ = verify_local_password_or_dummy(&request.password, None);
            return error_json(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "invalid login identifier or password",
            );
        }
    };

    let cred = match LocalPasswordRepository::get_by_identifier(state.store.as_ref(), &normalized) {
        Ok(found) => found,
        Err(err) => return repo_error(err),
    };

    let Some(mut cred) = cred else {
        // Equal-work dummy Argon2id verification prevents identifier enumeration.
        let _ = verify_local_password_or_dummy(&request.password, None);
        return error_json(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "invalid login identifier or password",
        );
    };

    if cred.is_locked_at(now_i64) {
        let _ = verify_local_password_or_dummy(&request.password, None);
        let _ = AuditSink::record(
            state.store.as_ref(),
            AuditEvent {
                at: now_ts,
                actor: Some(PrincipalRef::Account {
                    account_id: cred.account_id.clone(),
                }),
                action: "local_password.locked".into(),
                detail: format!("account {} login blocked during lockout", cred.account_id.0),
            },
        );
        return error_json(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "invalid login identifier or password",
        );
    }

    let verified = verify_local_password_or_dummy(&request.password, Some(&cred.password_hash));
    let account_active = match AccountRepository::get(state.store.as_ref(), &cred.account_id) {
        Ok(Some(account)) => account.status == AccountStatus::Active,
        Ok(None) => false,
        Err(err) => return repo_error(err),
    };

    if !verified || !account_active {
        cred.record_failed_attempt(
            state.config.password_policy,
            now_i64,
            now_ts.clone(),
            |until| crate::clock::timestamp(u64::try_from(until).unwrap_or(now_u64)),
        );
        let _ = LocalPasswordRepository::upsert(state.store.as_ref(), cred.clone());
        let _ = AuditSink::record(
            state.store.as_ref(),
            AuditEvent {
                at: now_ts,
                actor: Some(PrincipalRef::Account {
                    account_id: cred.account_id.clone(),
                }),
                action: "local_password.login_failed".into(),
                detail: format!(
                    "account {} failed_attempts={}",
                    cred.account_id.0, cred.failed_attempts
                ),
            },
        );
        return error_json(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "invalid login identifier or password",
        );
    }

    cred.record_successful_login(now_ts.clone());
    if let Err(err) = LocalPasswordRepository::upsert(state.store.as_ref(), cred.clone()) {
        return repo_error(err);
    }

    let (established, redirect_to) = {
        let mut auth = state.auth.lock().await;
        let return_to = auth
            .resolve_return_to(request.return_to.as_deref())
            .destination()
            .to_owned();
        let established = match auth.establish_local_password_session(
            cred.account_id.clone(),
            now_ts.clone(),
            crate::clock::timestamp(now_u64 + BROWSER_SESSION_TTL_SECS),
            Some(BROWSER_SESSION_TTL_SECS),
        ) {
            Ok(est) => est,
            Err(_) => {
                return error_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "session_unavailable",
                    "failed to establish session",
                );
            }
        };
        (established, return_to)
    };

    let _ = AuditSink::record(
        state.store.as_ref(),
        AuditEvent {
            at: now_ts,
            actor: Some(PrincipalRef::Account {
                account_id: cred.account_id.clone(),
            }),
            action: "local_password.login_succeeded".into(),
            detail: format!(
                "account {} must_change_password={}",
                cred.account_id.0, cred.must_change_password
            ),
        },
    );

    let payload = if cred.must_change_password {
        LocalPasswordLoginResponse {
            status: LocalPasswordLoginStatus::PasswordChangeRequired,
            redirect_to: None,
            change_password_path: Some("/v1/auth/local-password/change".into()),
        }
    } else {
        LocalPasswordLoginResponse {
            status: LocalPasswordLoginStatus::Authenticated,
            redirect_to: Some(redirect_to),
            change_password_path: None,
        }
    };

    let mut response = ([(header::CACHE_CONTROL, "no-store")], Json(payload)).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&established.set_cookie) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

async fn local_password_change<S>(
    State(state): State<TenantAuthState<S>>,
    headers: HeaderMap,
    Json(request): Json<ChangeLocalPasswordRequest>,
) -> Response
where
    S: LocalPasswordRepository + AuditSink,
{
    if let Err(resp) = verify_same_origin_cookie_mutation(&headers, &state.config.issuer) {
        return resp;
    }
    let cookie_header = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let now_ts = crate::clock::now_timestamp();
    let session = match state
        .auth
        .lock()
        .await
        .current_session(cookie_header, now_ts.clone())
    {
        Ok(view) => view,
        Err(_) => {
            return error_json(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "a live IAM session cookie is required to change password",
            );
        }
    };

    let Some(mut cred) =
        (match LocalPasswordRepository::get_by_account(state.store.as_ref(), &session.account_id) {
            Ok(found) => found,
            Err(err) => return repo_error(err),
        })
    else {
        return error_json(
            StatusCode::NOT_FOUND,
            "local_password_not_configured",
            "account has no local password credential",
        );
    };

    if !verify_local_password_or_dummy(&request.current_password, Some(&cred.password_hash)) {
        return error_json(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "current password is incorrect",
        );
    }

    let new_hash = match hash_local_password(&request.new_password, state.config.password_policy) {
        Ok(h) => h,
        Err(err) => {
            return error_json(StatusCode::BAD_REQUEST, "weak_password", err.to_string());
        }
    };

    cred.rotate_password(new_hash, now_ts.clone());
    if let Err(err) = LocalPasswordRepository::upsert(state.store.as_ref(), cred.clone()) {
        return repo_error(err);
    }

    let revoked_chains = state
        .auth
        .lock()
        .await
        .revoke_refresh_tokens_for_account(&session.account_id, &now_ts);

    let _ = AuditSink::record(
        state.store.as_ref(),
        AuditEvent {
            at: now_ts,
            actor: Some(PrincipalRef::Account {
                account_id: session.account_id.clone(),
            }),
            action: "local_password.changed".into(),
            detail: format!(
                "account {} rotated local password (revoked_refresh_tokens={revoked_chains})",
                session.account_id.0
            ),
        },
    );

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(cred.status_view()),
    )
        .into_response()
}

async fn get_org_login_policy<S>(
    State(state): State<TenantAuthState<S>>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    S: PolicyStore + OrganizationLoginPolicyRepository,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    match OrganizationLoginPolicyRepository::get(state.store.as_ref(), &OrgId(org_id)) {
        Ok(Some(policy)) => ([(header::CACHE_CONTROL, "no-store")], Json(policy)).into_response(),
        Ok(None) => error_json(
            StatusCode::NOT_FOUND,
            "login_policy_not_found",
            "organization login policy not configured",
        ),
        Err(err) => repo_error(err),
    }
}

async fn put_org_login_policy<S>(
    State(state): State<TenantAuthState<S>>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpdateOrganizationLoginPolicy>,
) -> Response
where
    S: PolicyStore + OrganizationLoginPolicyRepository + TenantIdpConnectionRepository + AuditSink,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    let org = OrgId(org_id);
    let now_ts = crate::clock::now_timestamp();

    let mut verified_domains = Vec::with_capacity(body.verified_domains.len());
    for raw in &body.verified_domains {
        match normalize_domain(raw) {
            Ok(domain) => verified_domains.push(VerifiedDomain {
                domain,
                verified_at: now_ts.clone(),
            }),
            Err(err) => return policy_error(err),
        }
    }

    // Verify every referenced enabled connection exists under this org.
    if !body.enabled_connection_ids.is_empty() {
        let existing_ids: BTreeSet<String> =
            match TenantIdpConnectionRepository::list_for_org(state.store.as_ref(), &org) {
                Ok(list) => list.into_iter().map(|c| c.id).collect(),
                Err(err) => return repo_error(err),
            };
        for id in &body.enabled_connection_ids {
            if !existing_ids.contains(id) {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "unknown_connection_id",
                    format!(
                        "connection `{id}` does not exist for organization `{}`",
                        org.0
                    ),
                );
            }
        }
    }

    let candidate = OrganizationLoginPolicy {
        org_id: org.clone(),
        verified_domains,
        enforce_sso: body.enforce_sso,
        allow_local_password: body.allow_local_password,
        allow_platform_providers: body.allow_platform_providers,
        public_sso_discovery: body.public_sso_discovery,
        enabled_connection_ids: body.enabled_connection_ids,
        default_connection_id: body.default_connection_id,
        version: body.expected_version.unwrap_or(0),
        updated_at: now_ts.clone(),
    };
    if let Err(err) = validate_organization_login_policy(&candidate) {
        return policy_error(err);
    }

    let saved = match OrganizationLoginPolicyRepository::put(
        state.store.as_ref(),
        candidate,
        body.expected_version,
    ) {
        Ok(policy) => policy,
        Err(err) => return repo_error(err),
    };

    let mut revoked_password_refresh_tokens = 0usize;
    if saved.enforce_sso || !saved.allow_local_password {
        let affected_accounts =
            match collect_org_associated_accounts(&state.daemon, state.store.as_ref(), &org) {
                Ok(accounts) => accounts,
                Err(err) => return repo_error(err),
            };
        if !affected_accounts.is_empty() {
            let mut auth = state.auth.lock().await;
            for account_id in &affected_accounts {
                revoked_password_refresh_tokens +=
                    auth.revoke_password_refresh_tokens_for_account(account_id, &now_ts);
            }
        }
    }

    let mut detail = format!(
        "org={} version={} enforce_sso={} allow_local_password={}",
        org.0, saved.version, saved.enforce_sso, saved.allow_local_password
    );
    if revoked_password_refresh_tokens > 0 {
        detail.push_str(&format!(
            " revoked_password_refresh_tokens={revoked_password_refresh_tokens}"
        ));
    }
    let _ = AuditSink::record(
        state.store.as_ref(),
        AuditEvent {
            at: now_ts,
            actor: None,
            action: "org_login_policy.updated".into(),
            detail,
        },
    );

    ([(header::CACHE_CONTROL, "no-store")], Json(saved)).into_response()
}

async fn list_idp_connections<S>(
    State(state): State<TenantAuthState<S>>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    S: PolicyStore + TenantIdpConnectionRepository,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    match TenantIdpConnectionRepository::list_for_org(state.store.as_ref(), &OrgId(org_id)) {
        Ok(list) => {
            let views: Vec<_> = list
                .iter()
                .map(|c| c.to_view(&state.config.issuer))
                .collect();
            ([(header::CACHE_CONTROL, "no-store")], Json(views)).into_response()
        }
        Err(err) => repo_error(err),
    }
}

async fn create_idp_connection<S>(
    State(state): State<TenantAuthState<S>>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateTenantIdpConnection>,
) -> Response
where
    S: PolicyStore + TenantIdpConnectionRepository + AuditSink,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    if body.client_secret.trim().is_empty() || body.client_secret.len() > 4096 {
        return error_json(
            StatusCode::BAD_REQUEST,
            "invalid_connection",
            "client_secret must be 1-4096 non-blank characters",
        );
    }

    let org = OrgId(org_id);
    let provider_key = tenant_provider_key(&org, &body.id);
    let now_ts = crate::clock::now_timestamp();
    let mut conn = TenantIdpConnection {
        id: body.id,
        org_id: org.clone(),
        provider_key,
        kind: body.kind,
        display_name: body.display_name,
        issuer_url: body.issuer_url,
        authorization_endpoint: body.authorization_endpoint,
        token_endpoint: body.token_endpoint,
        userinfo_endpoint: body.userinfo_endpoint,
        client_id: body.client_id,
        encrypted_secret: vec![0],
        agent_id: body.agent_id,
        tenant_key: body.tenant_key,
        wecom_subject_mode: body.wecom_subject_mode,
        scopes: body.scopes,
        enabled: body.enabled,
        version: 1,
        updated_at: now_ts.clone(),
    };
    let aad = conn.secret_aad();
    conn.encrypted_secret = match state.cipher.seal(body.client_secret.as_bytes(), &aad) {
        Ok(bytes) => bytes,
        Err(_) => {
            return error_json(
                StatusCode::SERVICE_UNAVAILABLE,
                "cipher_unavailable",
                "unable to encrypt connection secret",
            );
        }
    };
    if let Err(err) = conn.validate() {
        return policy_error(err);
    }

    let saved = match TenantIdpConnectionRepository::create(state.store.as_ref(), conn) {
        Ok(c) => c,
        Err(err) => return repo_error(err),
    };

    let _ = AuditSink::record(
        state.store.as_ref(),
        AuditEvent {
            at: now_ts,
            actor: None,
            action: "tenant_idp_connection.created".into(),
            detail: format!("org={} id={} kind={:?}", org.0, saved.id, saved.kind),
        },
    );

    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(saved.to_view(&state.config.issuer)),
    )
        .into_response()
}

async fn update_idp_connection<S>(
    State(state): State<TenantAuthState<S>>,
    Path((org_id, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<UpdateTenantIdpConnection>,
) -> Response
where
    S: PolicyStore + TenantIdpConnectionRepository + AuditSink,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    let org = OrgId(org_id);
    let existing = match TenantIdpConnectionRepository::get(state.store.as_ref(), &org, &id) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return error_json(
                StatusCode::NOT_FOUND,
                "connection_not_found",
                "tenant IdP connection not found",
            );
        }
        Err(err) => return repo_error(err),
    };

    let now_ts = crate::clock::now_timestamp();
    let encrypted_secret = match body.client_secret {
        Some(secret) => {
            if secret.trim().is_empty() || secret.len() > 4096 {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_connection",
                    "client_secret must be 1-4096 non-blank characters",
                );
            }
            match state.cipher.seal(secret.as_bytes(), &existing.secret_aad()) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return error_json(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "cipher_unavailable",
                        "unable to encrypt connection secret",
                    );
                }
            }
        }
        None => existing.encrypted_secret,
    };

    let updated = TenantIdpConnection {
        id: existing.id,
        org_id: existing.org_id,
        provider_key: existing.provider_key,
        kind: existing.kind,
        display_name: body.display_name,
        issuer_url: body.issuer_url,
        authorization_endpoint: body.authorization_endpoint,
        token_endpoint: body.token_endpoint,
        userinfo_endpoint: body.userinfo_endpoint,
        client_id: body.client_id,
        encrypted_secret,
        agent_id: body.agent_id,
        tenant_key: body.tenant_key,
        // WeCom subject mode is permanently locked after creation to prevent identity splits.
        wecom_subject_mode: existing.wecom_subject_mode,
        scopes: body.scopes,
        enabled: body.enabled,
        version: existing.version,
        updated_at: now_ts.clone(),
    };
    if let Err(err) = updated.validate() {
        return policy_error(err);
    }

    let saved = match TenantIdpConnectionRepository::update(
        state.store.as_ref(),
        updated,
        body.expected_version,
    ) {
        Ok(c) => c,
        Err(err) => return repo_error(err),
    };

    let _ = AuditSink::record(
        state.store.as_ref(),
        AuditEvent {
            at: now_ts,
            actor: None,
            action: "tenant_idp_connection.updated".into(),
            detail: format!("org={} id={} version={}", org.0, saved.id, saved.version),
        },
    );

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(saved.to_view(&state.config.issuer)),
    )
        .into_response()
}

async fn delete_idp_connection<S>(
    State(state): State<TenantAuthState<S>>,
    Path((org_id, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response
where
    S: PolicyStore + OrganizationLoginPolicyRepository + TenantIdpConnectionRepository + AuditSink,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    let org = OrgId(org_id);
    if let Ok(Some(policy)) = OrganizationLoginPolicyRepository::get(state.store.as_ref(), &org)
        && policy.enabled_connection_ids.contains(&id)
    {
        return error_json(
            StatusCode::CONFLICT,
            "connection_in_use",
            "remove connection from organization login policy before deleting it",
        );
    }
    match TenantIdpConnectionRepository::delete(state.store.as_ref(), &org, &id) {
        Ok(true) => {
            let _ = AuditSink::record(
                state.store.as_ref(),
                AuditEvent {
                    at: crate::clock::now_timestamp(),
                    actor: None,
                    action: "tenant_idp_connection.deleted".into(),
                    detail: format!("org={} id={id}", org.0),
                },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error_json(
            StatusCode::NOT_FOUND,
            "connection_not_found",
            "tenant IdP connection not found",
        ),
        Err(err) => repo_error(err),
    }
}

async fn query_connection_subjects<S>(
    State(state): State<TenantAuthState<S>>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    Json(query): Json<ConnectionSubjectsQuery>,
) -> Response
where
    S: PolicyStore + TenantIdpConnectionRepository + ExternalIdentityRepository,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    let org = OrgId(org_id);
    let conn = match TenantIdpConnectionRepository::get(
        state.store.as_ref(),
        &org,
        &query.connection_id,
    ) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return error_json(
                StatusCode::NOT_FOUND,
                "connection_not_found",
                "connection does not belong to this organization",
            );
        }
        Err(err) => return repo_error(err),
    };

    let bindings = match RoleBindingRepository::list(state.store.as_ref()) {
        Ok(list) => list,
        Err(err) => return repo_error(err),
    };
    let org_scope = ScopeRef::Org { org_id: org };
    let member_accounts: BTreeSet<String> = bindings
        .into_iter()
        .filter(|b| b.scope == org_scope)
        .filter_map(|b| match b.principal {
            PrincipalRef::Account { account_id } => Some(account_id.0),
            _ => None,
        })
        .collect();

    let mut mappings = Vec::new();
    for id in member_accounts {
        let account_id = AccountId(id);
        let identities =
            match ExternalIdentityRepository::list_for_account(state.store.as_ref(), &account_id) {
                Ok(list) => list,
                Err(err) => return repo_error(err),
            };
        for identity in identities {
            if identity.provider_key == conn.provider_key {
                mappings.push(ConnectionSubjectMapping {
                    account_id: account_id.clone(),
                    external_subject: identity.claims.subject,
                });
            }
        }
    }

    ([(header::CACHE_CONTROL, "no-store")], Json(mappings)).into_response()
}

async fn admin_set_local_password<S>(
    State(state): State<TenantAuthState<S>>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<AdminSetLocalPasswordRequest>,
) -> Response
where
    S: PolicyStore + AccountRepository + LocalPasswordRepository + AuditSink,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    let acct_id = AccountId(account_id);
    match AccountRepository::get(state.store.as_ref(), &acct_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return error_json(
                StatusCode::NOT_FOUND,
                "account_not_found",
                "account does not exist",
            );
        }
        Err(err) => return repo_error(err),
    }

    let normalized = match normalize_login_identifier(&body.login_identifier) {
        Ok(id) => id,
        Err(err) => {
            return error_json(
                StatusCode::BAD_REQUEST,
                "invalid_identifier",
                err.to_string(),
            );
        }
    };
    let hash = match hash_local_password(&body.password, state.config.password_policy) {
        Ok(h) => h,
        Err(err) => return error_json(StatusCode::BAD_REQUEST, "weak_password", err.to_string()),
    };

    let now_ts = crate::clock::now_timestamp();
    let cred = LocalPasswordCredential {
        account_id: acct_id.clone(),
        login_identifier: normalized,
        password_hash: hash,
        must_change_password: body.must_change_password,
        failed_attempts: 0,
        locked_until: None,
        password_updated_at: now_ts.clone(),
        updated_at: now_ts.clone(),
    };
    if let Err(err) = LocalPasswordRepository::upsert(state.store.as_ref(), cred.clone()) {
        return repo_error(err);
    }
    let _ = AuditSink::record(
        state.store.as_ref(),
        AuditEvent {
            at: now_ts,
            actor: None,
            action: "local_password.admin_set".into(),
            detail: format!(
                "account={} must_change_password={}",
                acct_id.0, cred.must_change_password
            ),
        },
    );

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(cred.status_view()),
    )
        .into_response()
}

async fn admin_delete_local_password<S>(
    State(state): State<TenantAuthState<S>>,
    Path(account_id): Path<String>,
    headers: HeaderMap,
) -> Response
where
    S: PolicyStore + ExternalIdentityRepository + LocalPasswordRepository + AuditSink,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    let acct_id = AccountId(account_id);
    // Invariant: an account must retain at least one sign-in method.
    match ExternalIdentityRepository::list_for_account(state.store.as_ref(), &acct_id) {
        Ok(identities) if identities.is_empty() => {
            return error_json(
                StatusCode::CONFLICT,
                "cannot_remove_last_login_method",
                "account has no linked external identity; cannot remove its only password",
            );
        }
        Ok(_) => {}
        Err(err) => return repo_error(err),
    }
    match LocalPasswordRepository::delete_for_account(state.store.as_ref(), &acct_id) {
        Ok(true) => {
            let _ = AuditSink::record(
                state.store.as_ref(),
                AuditEvent {
                    at: crate::clock::now_timestamp(),
                    actor: None,
                    action: "local_password.admin_removed".into(),
                    detail: format!("account={}", acct_id.0),
                },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error_json(
            StatusCode::NOT_FOUND,
            "local_password_not_found",
            "account has no local password credential",
        ),
        Err(err) => repo_error(err),
    }
}

async fn update_client_login_policy<S>(
    State(state): State<TenantAuthState<S>>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    Json(policy): Json<ClientLoginPolicy>,
) -> Response
where
    S: PolicyStore + OAuthClientRepository + AuditSink,
{
    if let Err(resp) = require_admin(&state.daemon, &headers) {
        return resp;
    }
    let mut client = match OAuthClientRepository::get(state.store.as_ref(), &client_id) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return error_json(
                StatusCode::NOT_FOUND,
                "oauth_client_not_found",
                "OAuth client not found",
            );
        }
        Err(err) => return repo_error(err),
    };
    client.login_policy = policy.clone();
    if let Err(err) = OAuthClientRepository::upsert(state.store.as_ref(), client) {
        return repo_error(err);
    }
    let _ = AuditSink::record(
        state.store.as_ref(),
        AuditEvent {
            at: crate::clock::now_timestamp(),
            actor: None,
            action: "oauth_client.login_policy_updated".into(),
            detail: format!("oauth_client={client_id}"),
        },
    );
    ([(header::CACHE_CONTROL, "no-store")], Json(policy)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{
        Account, ExternalIdentity, ExternalIdentityClaims, ExternalIdentityId, ExternalSubject,
        IdentityProviderKind, LoginDiscoveryMode, LoginDiscoveryResponse, TenantIdpConnectionView,
        Timestamp, WeComSubjectMode,
    };
    use awaken_iam_core::{HttpRequest, HttpTransport, RegisteredClient, RoleBinding, RoleId};
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::Mutex;
    use tower::ServiceExt;

    use crate::{
        AdminAuthPolicy, Aes256GcmEnvelopeCipher, AuthApi, AuthzApi, DaemonState,
        ProviderLoginRouteOwner, SessionCookieConfig, TenantIdpResolver, op_router,
        sqlite_in_memory_store,
    };

    const ISSUER: &str = "https://iam.test";
    const ADMIN_TOKEN: &str = "admin-secret-token";

    #[derive(Clone)]
    struct StubImTransport;
    impl HttpTransport for StubImTransport {
        fn execute(&self, request: &HttpRequest) -> Result<Vec<u8>, String> {
            if request.url.contains("oauth/token") {
                Ok(br#"{"code":0,"access_token":"feishu-tok"}"#.to_vec())
            } else {
                Ok(br#"{"code":0,"data":{"union_id":"on_feishu_77","name":"Zhang Wei"}}"#.to_vec())
            }
        }
    }

    fn setup_stack() -> (
        Router,
        Arc<crate::SqlStore<crate::SqliteBackend>>,
        SharedAuthApi,
    ) {
        let store = Arc::new(sqlite_in_memory_store("tenant_auth_http_e2e").unwrap());
        let cipher: Arc<dyn SecretEnvelopeCipher> =
            Arc::new(Aes256GcmEnvelopeCipher::from_key_bytes([9u8; 32]).unwrap());

        let resolver = Arc::new(TenantIdpResolver::new(
            store.clone(),
            cipher.clone(),
            StubImTransport,
            ISSUER,
        ));
        let mut auth = AuthApi::new()
            .with_issuer(ISSUER)
            .with_session_cookie(SessionCookieConfig {
                name: "awaken_session_test".into(),
                secure: false,
                ..SessionCookieConfig::default()
            })
            .with_identity_repositories(store.clone(), store.clone(), store.clone())
            .with_login_repository(store.clone())
            .with_session_repository(store.clone())
            .with_oauth_repositories(store.clone(), store.clone())
            .with_dynamic_provider_resolver(resolver)
            .with_local_password_repository(store.clone())
            .with_org_login_policy_repository(store.clone());

        let token_authority = auth.token_authority();
        let now_ts = Timestamp("2026-12-13T00:00:00Z".into());
        AccountRepository::upsert(
            store.as_ref(),
            Account {
                id: AccountId("zhangwei".into()),
                status: AccountStatus::Active,
                display_name: Some("Zhang Wei".into()),
                created_at: now_ts.clone(),
                updated_at: now_ts.clone(),
            },
        )
        .unwrap();
        OAuthClientRepository::upsert(
            store.as_ref(),
            RegisteredClient::public(
                "rd-desk",
                vec!["https://rd.example/callback".into()],
                ["openid", "email", "profile"],
            ),
        )
        .unwrap();
        auth.set_access_token_authority(token_authority.clone());

        let shared_auth: SharedAuthApi = Arc::new(tokio::sync::Mutex::new(auth));
        let daemon = Arc::new(Mutex::new(
            DaemonState::with_policy_store(
                AuthzApi::new(),
                AdminAuthPolicy::new([ADMIN_TOKEN.into()]),
                store.clone(),
                (*store).clone(),
                token_authority,
            )
            .unwrap(),
        ));

        let mut cfg = TenantAuthConfig::new(ISSUER);
        cfg.platform_allow_local_password = true;
        cfg.discovery_rate_limit_per_min = 10;

        let router =
            tenant_auth_router(shared_auth.clone(), daemon, store.clone(), cipher, cfg).merge(
                op_router(shared_auth.clone(), ISSUER, ProviderLoginRouteOwner::Iam),
            );
        (router, store, shared_auth)
    }

    async fn json_body(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn post_json(uri: &str, body: serde_json::Value, admin: bool) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if admin {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"));
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    fn put_json(uri: &str, body: serde_json::Value, admin: bool) -> Request<Body> {
        let mut builder = Request::builder()
            .method("PUT")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if admin {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"));
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    #[tokio::test]
    async fn full_tenant_idp_discovery_and_enforce_sso_lifecycle() {
        let (router, store, _) = setup_stack();

        // 1. Unknown domain returns uniform neutral anti-enumeration response.
        let unknown = router
            .clone()
            .oneshot(post_json(
                "/v1/auth/discover",
                serde_json::json!({ "identifier": "who@unknown-corp.example" }),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::OK);
        let decoded: LoginDiscoveryResponse =
            serde_json::from_value(json_body(unknown).await).unwrap();
        assert_eq!(decoded, LoginDiscoveryResponse::neutral());

        // 2. Admin provisions Feishu connection for Org `acme` (takes effect immediately).
        let created = router
            .clone()
            .oneshot(post_json(
                "/v1/admin/orgs/acme/idp-connections",
                serde_json::json!({
                    "id": "feishu-main",
                    "kind": "feishu",
                    "display_name": "Acme 飞书",
                    "client_id": "cli_acme_feishu",
                    "client_secret": "feishu-top-secret",
                    "tenant_key": "tenant_acme"
                }),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let conn: TenantIdpConnectionView =
            serde_json::from_value(json_body(created).await).unwrap();
        assert!(conn.credential_configured);
        assert!(conn.callback_uri.contains(&conn.provider_key.0));

        // 3. Configure Org login policy: verified domain + public discovery + enforce_sso=true.
        let policy_resp = router
            .clone()
            .oneshot(put_json(
                "/v1/admin/orgs/acme/login-policy",
                serde_json::json!({
                    "verified_domains": ["acme.com"],
                    "enforce_sso": true,
                    "allow_local_password": false,
                    "allow_platform_providers": false,
                    "public_sso_discovery": true,
                    "enabled_connection_ids": ["feishu-main"],
                    "default_connection_id": "feishu-main"
                }),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(policy_resp.status(), StatusCode::OK);

        // 4. Discovery now resolves `acme.com` to Feishu without exposing org_id or secrets.
        let hit = router
            .clone()
            .oneshot(post_json(
                "/v1/auth/discover",
                serde_json::json!({ "identifier": "zhangwei@acme.com", "client_id": "rd-desk" }),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(hit.status(), StatusCode::OK);
        let hit_body: LoginDiscoveryResponse =
            serde_json::from_value(json_body(hit).await).unwrap();
        assert_eq!(hit_body.mode, LoginDiscoveryMode::Sso);
        assert!(hit_body.enforce_sso);
        assert_eq!(hit_body.options.len(), 1);
        assert_eq!(
            hit_body.options[0].provider_kind,
            IdentityProviderKind::Feishu
        );

        // 5. Dynamic login start works immediately without daemon restart!
        let start = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&hit_body.options[0].login_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::SEE_OTHER);
        let location = start
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(location.contains("feishu.cn"));
        assert!(location.contains("client_id=cli_acme_feishu"));

        // 6. Local password login for `zhangwei@acme.com` is blocked 403 by enforce_sso!
        let blocked = router
            .clone()
            .oneshot(post_json(
                "/v1/auth/local-password/login",
                serde_json::json!({
                    "identifier": "zhangwei@acme.com",
                    "password": "CorrectHorseBatteryStaple!"
                }),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        // 7. Narrow connection-subjects projection returns ONLY exact org members on that connection.
        RoleBindingRepository::add(
            store.as_ref(),
            RoleBinding {
                principal: PrincipalRef::Account {
                    account_id: AccountId("zhangwei".into()),
                },
                role: RoleId("member".into()),
                scope: ScopeRef::Org {
                    org_id: OrgId("acme".into()),
                },
            },
        )
        .unwrap();
        ExternalIdentityRepository::link(
            store.as_ref(),
            ExternalIdentity {
                id: ExternalIdentityId("ext_1".into()),
                account_id: AccountId("zhangwei".into()),
                provider_key: conn.provider_key.clone(),
                claims: ExternalIdentityClaims {
                    subject: ExternalSubject("on_feishu_77".into()),
                    email: Some("zw@acme.com".into()),
                    email_verified: Some(false),
                    display_name: Some("Zhang Wei".into()),
                    username: None,
                    avatar_url: None,
                    locale: None,
                },
                first_seen_at: Timestamp("2026-12-13T00:00:00Z".into()),
                last_seen_at: Timestamp("2026-12-13T00:00:00Z".into()),
            },
        )
        .unwrap();
        let subjects_resp = router
            .clone()
            .oneshot(post_json(
                "/v1/admin/orgs/acme/connection-subjects/query",
                serde_json::json!({ "connection_id": "feishu-main" }),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(subjects_resp.status(), StatusCode::OK);
        let mappings: Vec<ConnectionSubjectMapping> =
            serde_json::from_value(json_body(subjects_resp).await).unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(
            mappings[0].external_subject,
            ExternalSubject("on_feishu_77".into())
        );

        // 8. Updating ClientLoginPolicy (`allow_org_sso: false`) takes effect immediately!
        let client_policy_resp = router
            .clone()
            .oneshot(put_json(
                "/v1/admin/oauth-clients/rd-desk/login-policy",
                serde_json::json!({
                    "allow_org_sso": false,
                    "allow_platform_providers": true,
                    "allow_local_password": true
                }),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(client_policy_resp.status(), StatusCode::OK);
        let narrowed = router
            .clone()
            .oneshot(post_json(
                "/v1/auth/discover",
                serde_json::json!({ "identifier": "zhangwei@acme.com", "client_id": "rd-desk" }),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_value::<LoginDiscoveryResponse>(json_body(narrowed).await).unwrap(),
            LoginDiscoveryResponse::neutral()
        );

        // 9. WeCom connection validates locked subject mode with canonical wire spelling `"wecom"`.
        let bad_wecom = router
            .oneshot(post_json(
                "/v1/admin/orgs/acme/idp-connections",
                serde_json::json!({
                    "id": "wecom-bad",
                    "kind": "wecom",
                    "display_name": "Bad WeCom",
                    "client_id": "ww_corp",
                    "client_secret": "sec",
                    "agent_id": "10001"
                }),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(bad_wecom.status(), StatusCode::BAD_REQUEST);
        let _ = WeComSubjectMode::UserId;
    }

    #[tokio::test]
    async fn local_password_first_login_rotation_blocks_op_until_changed() {
        let (router, _, _) = setup_stack();

        // Admin provisions initial password with must_change_password=true.
        let set_resp = router
            .clone()
            .oneshot(post_json(
                "/v1/admin/accounts/zhangwei/local-password",
                serde_json::json!({
                    "login_identifier": "zhangwei@local.internal",
                    "password": "InitialSecretPassword!2026",
                    "must_change_password": true
                }),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(set_resp.status(), StatusCode::OK);

        // Login succeeds and establishes session cookie, flagging PasswordChangeRequired.
        let login_resp = router
            .clone()
            .oneshot(post_json(
                "/v1/auth/local-password/login",
                serde_json::json!({
                    "identifier": "zhangwei@local.internal",
                    "password": "InitialSecretPassword!2026",
                    "return_to": "/dashboard"
                }),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let cookie = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let login_body: LocalPasswordLoginResponse =
            serde_json::from_value(json_body(login_resp).await).unwrap();
        assert_eq!(
            login_body.status,
            LocalPasswordLoginStatus::PasswordChangeRequired
        );

        // Attempting to bypass rotation via /v1/oauth/authorize is blocked 403!
        let op_blocked = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/oauth/authorize?client_id=rd-desk&redirect_uri=https%3A%2F%2Frd.example%2Fcallback&response_type=code&scope=openid&code_challenge=abc123&code_challenge_method=S256")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(op_blocked.status(), StatusCode::FORBIDDEN);

        // User rotates password -> must_change_password clears.
        let change_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/local-password/change")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, ISSUER)
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        serde_json::json!({
                            "current_password": "InitialSecretPassword!2026",
                            "new_password": "RotatedStrongPassword!2026"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(change_resp.status(), StatusCode::OK);

        // Now /v1/oauth/authorize succeeds with 303 redirect containing authorization code!
        let op_ok = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/oauth/authorize?client_id=rd-desk&redirect_uri=https%3A%2F%2Frd.example%2Fcallback&response_type=code&scope=openid&code_challenge=abc123&code_challenge_method=S256")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(op_ok.status(), StatusCode::SEE_OTHER);
        assert!(
            op_ok
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("https://rd.example/callback?code=")
        );

        // Cannot delete last login method when account has zero external identities.
        let del_blocked = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/v1/admin/accounts/zhangwei/local-password")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_blocked.status(), StatusCode::CONFLICT);
    }
}
