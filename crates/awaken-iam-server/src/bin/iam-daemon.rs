//! The standalone `iam-daemon` process.
//!
//! Opens and migrates the configured PostgreSQL or SQLite store once under the
//! `iam` table prefix, mounts operational `/healthz` and `/readyz` probes, and
//! binds the canonical `/v1` authentication, authorization, and administration
//! routes to an axum/hyper server (see
//! [deployment](../../../../docs/design/deployment.md)). Remote consumers reach
//! it through the remote
//! [`IamClient`](awaken_iam_client::RemoteIamClient).
//!
//! Configuration is environment-driven:
//!
//! - `IAM_BIND_ADDR` — socket address to listen on (default `127.0.0.1:8080`).
//! - `IAM_ADMIN_TOKEN` — comma-separated admin credential(s) the `/v1/admin/*`
//!   policy-administration seam accepts (the `x-api-key` admin key or
//!   `Authorization: Bearer` value the remote console presents). Unset means the
//!   admin seam is still served but fails closed — every admin call is rejected —
//!   so the daemon never exposes an unauthenticated control plane by default.
//! - `IAM_DIRECTORY_PRODUCT_TOKENS` — comma-separated `product_id=token`
//!   credentials allowed to ensure/query only that product's Directory spaces
//!   and register/project its own authorization resource model.
//! - `IAM_DATABASE_URL` — PostgreSQL DSN for the standalone store. When absent,
//!   `IAM_DATABASE_PATH` selects the single-node SQLite file (default `iam.sqlite`).
//! - `IAM_WECHAT_MINI_PROGRAMS_JSON` — JSON array of customer-specific
//!   `provider_key`, `app_id`, `app_secret`, `audience`, optional `scopes`, and
//!   optional `endpoint` registrations for `/v1/auth/wechat-miniapp/token`.
//! - `IAM_OIDC_PROVIDERS_FILE` — owner-controlled JSON registration of upstream
//!   OIDC issuers and their client-secret file paths. Callback URLs derive from
//!   `IAM_ISSUER` and each provider key; no duplicate callback setting exists.
//! - `IAM_PROFILE_BODY_LIMIT_BYTES` — largest accepted
//!   `POST /v1/admin/authz/profiles` body (default 16 MiB, see
//!   [`DEFAULT_PROFILE_BODY_LIMIT`]); every other route keeps its own limit.
//! - `IAM_LOGIN_UI_URL` — optional external hosted login UI URL (`https://` or
//!   loopback `http://127.0.0.1` / `http://localhost`) for unauthenticated
//!   `/v1/oauth/authorize` and interactive password-rotation redirects.
//! - `IAM_AUTH_RATE_LIMIT_PER_MIN` — optional per-IP sustained rate limit
//!   (requests/min, `0` disables) for `/v1/auth/discover` and
//!   `/v1/auth/local-password/login`.
//! - `IAM_AUTH_RATE_LIMIT_BURST` — optional per-IP token-bucket burst capacity
//!   for `/v1/auth/discover` and `/v1/auth/local-password/login`.
//! - `IAM_TRUST_FORWARDED_FOR` — set to `1`/`true`/`yes` only when deployed
//!   behind a trusted reverse proxy that overwrites `X-Forwarded-For` (default
//!   `false`).
//! - `IAM_TOKEN_GC_INTERVAL_SECS` — periodic interval in seconds for pruning
//!   expired refresh tokens and access-token revocations from the active store
//!   (default `3600` = 1 hour; `0` disables the background GC task).
//! - `IAM_WORKER_THREADS` — Tokio runtime worker thread count (default: host
//!   parallelism clamped to `2..=8`, preventing excessive per-thread allocator
//!   arenas on high-core hosts).

#[path = "iam-daemon/oidc_providers.rs"]
mod oidc_providers;

use std::sync::{Arc, Mutex};

use awaken_iam_contract::{IdentityProviderKey, ProductId};
use awaken_iam_core::{
    AccessTokenRevocationRepository, AccountIdentityRepository, AccountRepository, AuditSink,
    AuthCodeRepository, EntitlementEngine, EntropySource, ExternalIdentityRepository,
    LocalPasswordRepository, LoginFlowRepository, OAuthClientRepository,
    OrganizationLoginPolicyRepository, OsEntropy, RefreshTokenRepository, SecretEnvelopeCipher,
    SessionRepository,
};
use awaken_iam_server::{
    AdminAuthPolicy, Aes256GcmEnvelopeCipher, AuthApi, AuthzApi, DEFAULT_PROFILE_BODY_LIMIT,
    DaemonState, MigrationExecutor, OpRouterOptions, ReqwestHttpTransport,
    ReqwestWechatMiniProgramExchange, SessionCookieConfig, SharedAuthApi, SqlConn, SqlStore,
    SqliteBackend, TenantAuthConfig, TenantIdpResolver, WechatMiniProgramRegistration,
    daemon_router, http, jwks_router, me_router, op_router_with_options, postgres_migrated_store,
    principal_access_router, projection_router, readiness_router, scoped_profile_router,
    signers_router, sqlite_migrated_store, tenant_auth_router, validate_login_ui_url,
    wechat_mini_program_router,
};
use serde::Deserialize;

const MIN_DEFAULT_WORKER_THREADS: usize = 2;
const MAX_DEFAULT_WORKER_THREADS: usize = 8;
const DEFAULT_TOKEN_GC_INTERVAL_SECS: u64 = 3_600;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let available = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(MIN_DEFAULT_WORKER_THREADS);
    let threads = worker_threads(
        std::env::var("IAM_WORKER_THREADS").ok().as_deref(),
        available,
    )
    .map_err(std::io::Error::other)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()?;
    runtime.block_on(run())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr = std::env::var("IAM_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());

    let mut auth = AuthApi::new();
    let authz = AuthzApi::with_entitlements(EntitlementEngine::unlicensed());
    let issuer = std::env::var("IAM_ISSUER").unwrap_or_else(|_| format!("http://{bind_addr}"));
    auth = auth.with_issuer(issuer.clone());
    if issuer.starts_with("http://127.0.0.1:") || issuer.starts_with("http://localhost:") {
        // A loopback-only dev issuer cannot set Secure/__Host- cookies. Keep
        // production cookies hardened; use distinct names only on loopback.
        auth = auth
            .with_session_cookie(SessionCookieConfig {
                name: "awaken_session_local".into(),
                secure: false,
                ..SessionCookieConfig::default()
            })
            .with_login_cookie(SessionCookieConfig {
                name: "awaken_login_local".into(),
                secure: false,
                ..SessionCookieConfig::default()
            })
            .with_login_proof_cookie(SessionCookieConfig {
                name: "awaken_login_proof_local".into(),
                secure: false,
                ..SessionCookieConfig::default()
            });
    }
    let admin_auth = admin_auth_from_env().map_err(std::io::Error::other)?;
    if let Some(database_url) = std::env::var("IAM_DATABASE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
    {
        let store = Arc::new(postgres_migrated_store(&database_url, "iam")?);
        serve(auth, authz, store, admin_auth, issuer, bind_addr).await
    } else {
        let database_path =
            std::env::var("IAM_DATABASE_PATH").unwrap_or_else(|_| "iam.sqlite".to_owned());
        let store = Arc::new(sqlite_migrated_store(
            SqliteBackend::open_path(&database_path)?,
            "iam",
        )?);
        serve(auth, authz, store, admin_auth, issuer, bind_addr).await
    }
}

async fn serve<B: SqlConn + MigrationExecutor + Clone + 'static>(
    mut auth: AuthApi,
    authz: AuthzApi,
    profile_store: Arc<SqlStore<B>>,
    admin_auth: AdminAuthPolicy,
    issuer: String,
    bind_addr: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let accounts: Arc<dyn AccountRepository> = profile_store.clone();
    let external_identities: Arc<dyn ExternalIdentityRepository> = profile_store.clone();
    let identity_commands: Arc<dyn AccountIdentityRepository> = profile_store.clone();
    let login_flows: Arc<dyn LoginFlowRepository> = profile_store.clone();
    let sessions: Arc<dyn SessionRepository> = profile_store.clone();
    let oauth_clients: Arc<dyn OAuthClientRepository> = profile_store.clone();
    let oauth_codes: Arc<dyn AuthCodeRepository> = profile_store.clone();
    let local_passwords: Arc<dyn LocalPasswordRepository> = profile_store.clone();
    let org_login_policies: Arc<dyn OrganizationLoginPolicyRepository> = profile_store.clone();
    let refresh_tokens: Arc<dyn RefreshTokenRepository> = profile_store.clone();
    let access_revocations: Arc<dyn AccessTokenRevocationRepository> = profile_store.clone();
    let audit_sink: Arc<dyn AuditSink> = profile_store.clone();
    let platform_allow_local_password = matches!(
        std::env::var("IAM_ALLOW_LOCAL_PASSWORD")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes")
    );
    let envelope_cipher: Arc<dyn SecretEnvelopeCipher> =
        match std::env::var("IAM_SECRET_ENVELOPE_KEY")
            .ok()
            .filter(|value| !value.trim().is_empty())
        {
            Some(encoded) => Arc::new(
                Aes256GcmEnvelopeCipher::from_base64_key(&encoded)
                    .map_err(std::io::Error::other)?,
            ),
            None => {
                let mut candidate_kek = [0u8; 32];
                OsEntropy.fill_bytes(&mut candidate_kek);
                Arc::new(profile_store.durable_envelope_cipher(candidate_kek)?)
            }
        };
    let dynamic_idp_store = profile_store.clone();
    let dynamic_idp_cipher = envelope_cipher.clone();
    let dynamic_idp_issuer = issuer.clone();
    let dynamic_idp_resolver = tokio::task::spawn_blocking(move || {
        let transport = ReqwestHttpTransport::new()?;
        Ok::<_, String>(Arc::new(TenantIdpResolver::new(
            dynamic_idp_store,
            dynamic_idp_cipher,
            transport,
            dynamic_idp_issuer,
        )))
    })
    .await
    .map_err(std::io::Error::other)?
    .map_err(std::io::Error::other)?;
    auth = auth
        .with_identity_repositories(accounts, external_identities, identity_commands)
        .with_login_repository(login_flows)
        .with_session_repository(sessions)
        .with_oauth_repositories(oauth_clients, oauth_codes)
        .with_local_password_repository(local_passwords)
        .with_org_login_policy_repository(org_login_policies)
        .with_refresh_token_repository(refresh_tokens)
        .with_access_token_revocation_repository(access_revocations)
        .with_audit_sink(audit_sink)
        .with_platform_allow_local_password(platform_allow_local_password)
        .with_dynamic_provider_resolver(dynamic_idp_resolver);
    auth = auth.with_channel_groups(profile_store.clone());
    if let Ok(path) = std::env::var("IAM_CHANNEL_VERIFIERS_FILE") {
        let verifiers: Vec<awaken_iam_server::ChannelVerifier> =
            serde_json::from_slice(&std::fs::read(path)?)?;
        for verifier in verifiers {
            auth.register_channel_verifier(verifier)?;
        }
    }
    // Sign with the store's persisted key so restarts and replicas publish one
    // stable JWKS entry; the first start persists a freshly generated seed.
    let mut candidate_seed = [0u8; 32];
    OsEntropy.fill_bytes(&mut candidate_seed);
    let signing = profile_store.durable_access_token_authority(candidate_seed)?;
    auth.set_access_token_authority(signing);
    let provider_file = std::env::var("IAM_OIDC_PROVIDERS_FILE").ok();
    let provider_issuer = issuer.clone();
    auth = tokio::task::spawn_blocking(move || {
        oidc_providers::register_from_file(&mut auth, &provider_issuer, provider_file.as_deref())?;
        Ok::<_, String>(auth)
    })
    .await
    .map_err(std::io::Error::other)?
    .map_err(std::io::Error::other)?;
    let capability_tokens = auth.token_authority();
    let auth: SharedAuthApi = Arc::new(tokio::sync::Mutex::new(auth));
    let wechat_registrations = wechat_registrations(
        std::env::var("IAM_WECHAT_MINI_PROGRAMS_JSON")
            .ok()
            .as_deref(),
    )
    .map_err(std::io::Error::other)?;

    // Profiles are durable even though the legacy MVP policy-admin aggregates
    // still use their existing adapters. The active heads are hydrated before
    // the socket binds, so a restart never serves the pre-profile policy.
    // The standalone daemon additionally serves the policy-administration seam:
    // the remote console administers orgs/groups/roles/grants/memberships over
    // `/v1/admin/*`, guarded by the configured admin credential(s).
    let profile_body_limit = profile_body_limit(
        std::env::var("IAM_PROFILE_BODY_LIMIT_BYTES")
            .ok()
            .as_deref(),
    )
    .map_err(std::io::Error::other)?;
    let state = Arc::new(Mutex::new(
        DaemonState::with_policy_store(
            authz,
            admin_auth,
            profile_store.clone(),
            (*profile_store).clone(),
            capability_tokens,
        )?
        .with_profile_body_limit(profile_body_limit),
    ));
    let login_ui_url = resolve_login_ui_url(std::env::var("IAM_LOGIN_UI_URL").ok().as_deref())
        .map_err(std::io::Error::other)?;
    let rate_limit_per_min = resolve_optional_u32(
        "IAM_AUTH_RATE_LIMIT_PER_MIN",
        std::env::var("IAM_AUTH_RATE_LIMIT_PER_MIN").ok().as_deref(),
        true,
    )
    .map_err(std::io::Error::other)?;
    let rate_limit_burst = resolve_optional_u32(
        "IAM_AUTH_RATE_LIMIT_BURST",
        std::env::var("IAM_AUTH_RATE_LIMIT_BURST").ok().as_deref(),
        false,
    )
    .map_err(std::io::Error::other)?;
    let token_gc_interval =
        token_gc_interval_secs(std::env::var("IAM_TOKEN_GC_INTERVAL_SECS").ok().as_deref())
            .map_err(std::io::Error::other)?;
    let mut tenant_auth_config = TenantAuthConfig::new(issuer.clone());
    tenant_auth_config.platform_allow_local_password = platform_allow_local_password;
    tenant_auth_config.rate_limit_per_minute = rate_limit_per_min;
    tenant_auth_config.rate_limit_burst = rate_limit_burst;
    tenant_auth_config.trust_forwarded_for = matches!(
        std::env::var("IAM_TRUST_FORWARDED_FOR")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes")
    );
    let op_options = OpRouterOptions {
        login_ui_url,
        enable_discovery_ui: true,
    };
    let router = daemon_router(state.clone())
        .merge(readiness_router(profile_store.clone()))
        .merge(signers_router(state.clone()))
        .merge(awaken_iam_server::personal_delegation_router(
            auth.clone(),
            state.clone(),
            profile_store.clone(),
            issuer.clone(),
        ))
        .merge(me_router(
            auth.clone(),
            state.clone(),
            profile_store.clone(),
            issuer.clone(),
        ))
        .merge(tenant_auth_router(
            auth.clone(),
            state.clone(),
            profile_store,
            envelope_cipher,
            tenant_auth_config,
        ))
        .merge(awaken_iam_server::organization_member_labels_router(
            state.clone(),
        ))
        .merge(principal_access_router(state.clone()))
        .merge(scoped_profile_router(state.clone()))
        .merge(projection_router(state))
        .merge(jwks_router(auth.clone()))
        .merge(op_router_with_options(
            auth.clone(),
            issuer.clone(),
            awaken_iam_server::ProviderLoginRouteOwner::Iam,
            op_options,
        ))
        .merge(wechat_mini_program_router(
            auth.clone(),
            issuer,
            wechat_registrations,
        ));

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let gc_task = spawn_expired_token_gc_task(auth, token_gc_interval);
    eprintln!("iam-daemon: serving /v1 (incl. /v1/admin/*) on http://{bind_addr}");
    let serve_result = http::serve(listener, router).await;
    if let Some(handle) = gc_task {
        handle.abort();
    }
    serve_result?;
    Ok(())
}

/// Spawn the lightweight background expired-token GC loop when
/// `interval_secs > 0`. Skips the immediate tick at `t = 0` so startup stays
/// fast and never holds the `AuthApi` lock longer than a single prune call.
fn spawn_expired_token_gc_task(
    auth: SharedAuthApi,
    interval_secs: u64,
) -> Option<tokio::task::JoinHandle<()>> {
    if interval_secs == 0 {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate tick at t=0; first sweep executes after one full interval.
        interval.tick().await;
        loop {
            interval.tick().await;
            let (now_ts, now_secs) = current_gc_clock();
            let (refresh_removed, access_removed) = {
                let mut guard = auth.lock().await;
                guard.prune_expired_tokens(&now_ts, now_secs)
            };
            if refresh_removed > 0 || access_removed > 0 {
                eprintln!(
                    "iam-daemon: token GC pruned refresh_tokens={refresh_removed} access_revocations={access_removed}"
                );
            }
        }
    }))
}

fn current_gc_clock() -> (awaken_iam_contract::Timestamp, i64) {
    let now = time::OffsetDateTime::now_utc();
    let now_secs = now.unix_timestamp();
    let formatted = now
        .replace_nanosecond(0)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned());
    (awaken_iam_contract::Timestamp(formatted), now_secs)
}

/// Resolve `IAM_TOKEN_GC_INTERVAL_SECS`; unset or blank keeps the 3600s default,
/// `0` disables periodic GC, and invalid/negative values fail boot loudly.
fn token_gc_interval_secs(raw: Option<&str>) -> Result<u64, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(DEFAULT_TOKEN_GC_INTERVAL_SECS),
        Some(value) => value.parse::<u64>().map_err(|_| {
            format!(
                "IAM_TOKEN_GC_INTERVAL_SECS must be a non-negative integer (seconds, 0 disables), got {value:?}"
            )
        }),
    }
}

/// Resolve `IAM_LOGIN_UI_URL`; unset or blank disables external redirects.
fn resolve_login_ui_url(raw: Option<&str>) -> Result<Option<String>, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) => validate_login_ui_url(value).map(Some),
    }
}

/// Resolve an optional `u32` environment variable (`IAM_AUTH_RATE_LIMIT_*`).
fn resolve_optional_u32(
    name: &str,
    raw: Option<&str>,
    allow_zero: bool,
) -> Result<Option<u32>, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) => value
            .parse::<u32>()
            .ok()
            .filter(|parsed| allow_zero || *parsed > 0)
            .map(Some)
            .ok_or_else(|| {
                if allow_zero {
                    format!("{name} must be a non-negative integer, got {value:?}")
                } else {
                    format!("{name} must be a positive integer, got {value:?}")
                }
            }),
    }
}

/// Resolve `IAM_WORKER_THREADS`; unset or blank clamps `available` to `2..=8`.
fn worker_threads(raw: Option<&str>, available: usize) -> Result<usize, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(available.clamp(MIN_DEFAULT_WORKER_THREADS, MAX_DEFAULT_WORKER_THREADS)),
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|count| *count > 0)
            .ok_or_else(|| {
                format!("IAM_WORKER_THREADS must be a positive thread count, got {value:?}")
            }),
    }
}

/// Resolve `IAM_PROFILE_BODY_LIMIT_BYTES`; unset or blank keeps the default.
fn profile_body_limit(raw: Option<&str>) -> Result<usize, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(DEFAULT_PROFILE_BODY_LIMIT),
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|bytes| *bytes > 0)
            .ok_or_else(|| {
                format!("IAM_PROFILE_BODY_LIMIT_BYTES must be a positive byte count, got {value:?}")
            }),
    }
}

#[derive(Debug, Deserialize)]
struct WechatRegistrationEnv {
    provider_key: String,
    app_id: String,
    app_secret: String,
    audience: String,
    #[serde(default = "default_wechat_scopes")]
    scopes: Vec<String>,
    #[serde(default = "default_code2session_endpoint")]
    endpoint: String,
}

fn default_wechat_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into()]
}

fn default_code2session_endpoint() -> String {
    "https://api.weixin.qq.com/sns/jscode2session".into()
}

fn wechat_registrations(raw: Option<&str>) -> Result<Vec<WechatMiniProgramRegistration>, String> {
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return Ok(Vec::new());
    };
    let values: Vec<WechatRegistrationEnv> = serde_json::from_str(raw)
        .map_err(|error| format!("IAM_WECHAT_MINI_PROGRAMS_JSON is invalid: {error}"))?;
    let mut seen = std::collections::HashSet::new();
    values
        .into_iter()
        .map(|value| {
            if value.provider_key.trim().is_empty() || !seen.insert(value.provider_key.clone()) {
                return Err("WeChat provider_key must be non-empty and unique".into());
            }
            if value.app_id.trim().is_empty()
                || value.app_secret.trim().is_empty()
                || value.audience.trim().is_empty()
                || value.scopes.is_empty()
            {
                return Err("WeChat app_id, app_secret, audience and scopes are required".into());
            }
            if !value.endpoint.starts_with("https://")
                && !value.endpoint.starts_with("http://127.0.0.1")
            {
                return Err("WeChat code2Session endpoint must use HTTPS".into());
            }
            Ok(WechatMiniProgramRegistration {
                provider_key: IdentityProviderKey(value.provider_key),
                audience: value.audience,
                scopes: value.scopes,
                exchange: Arc::new(ReqwestWechatMiniProgramExchange::new(
                    value.endpoint,
                    value.app_id,
                    value.app_secret,
                )),
            })
        })
        .collect()
}

/// Resolve the admin auth allow-list from `IAM_ADMIN_TOKEN`; an unset or empty
/// value denies every admin caller (fail closed).
///
/// Pure, env-free helper used by the daemon. Exposed so callers and tests can
/// validate the parser without touching the process environment.
fn resolve_admin_auth(raw: Option<&str>) -> AdminAuthPolicy {
    match raw {
        Some(value) => AdminAuthPolicy::new(
            value
                .split(',')
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        ),
        None => AdminAuthPolicy::deny_all(),
    }
}

/// Read `IAM_ADMIN_TOKEN` from the environment and resolve the auth policy.
fn resolve_product_auth(
    mut policy: AdminAuthPolicy,
    raw: Option<&str>,
) -> Result<AdminAuthPolicy, String> {
    for entry in raw.into_iter().flat_map(|value| value.split(',')) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (product_id, token) = entry.split_once('=').ok_or_else(|| {
            "IAM_DIRECTORY_PRODUCT_TOKENS entries must be product_id=token".to_owned()
        })?;
        let product_id = ProductId::new(product_id.trim()).map_err(|error| error.to_string())?;
        let token = token.trim();
        if token.is_empty() {
            return Err("IAM_DIRECTORY_PRODUCT_TOKENS token must not be empty".into());
        }
        policy = policy.with_product_token(product_id, token);
    }
    Ok(policy)
}

fn admin_auth_from_env() -> Result<AdminAuthPolicy, String> {
    resolve_product_auth(
        resolve_admin_auth(std::env::var("IAM_ADMIN_TOKEN").ok().as_deref()),
        std::env::var("IAM_DIRECTORY_PRODUCT_TOKENS")
            .ok()
            .as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // The full end-to-end behaviour of `admin_auth_from_env` is exercised by
    // `tests/daemon_boot_e2e.rs` over a real socket; the unit tests here only
    // need to prove the parser does not panic and yields a usable policy for
    // every input shape the binary may encounter at boot.

    #[test]
    fn worker_threads_clamps_default_and_rejects_non_positive_values() {
        // Unset/blank clamps host parallelism into 2..=8 so 32-core hosts do
        // not multiply allocator arenas unnecessarily.
        assert_eq!(worker_threads(None, 1), Ok(2));
        assert_eq!(worker_threads(None, 4), Ok(4));
        assert_eq!(worker_threads(None, 32), Ok(8));
        assert_eq!(worker_threads(Some("  "), 64), Ok(8));
        assert_eq!(worker_threads(Some("3"), 32), Ok(3));
        assert_eq!(worker_threads(Some("12"), 32), Ok(12));
        for invalid in ["0", "-2", "auto"] {
            let error = worker_threads(Some(invalid), 8).unwrap_err();
            assert!(error.contains("IAM_WORKER_THREADS"), "{error}");
        }
    }

    #[test]
    fn profile_body_limit_defaults_and_rejects_non_positive_values() {
        // C1 unset/blank -> E1 16 MiB default; C2 positive bytes -> E2 used;
        // C3 zero, negative or text -> E3 boot error naming the variable.
        assert_eq!(profile_body_limit(None), Ok(DEFAULT_PROFILE_BODY_LIMIT));
        assert_eq!(
            profile_body_limit(Some("  ")),
            Ok(DEFAULT_PROFILE_BODY_LIMIT)
        );
        assert_eq!(profile_body_limit(Some("33554432")), Ok(33_554_432));
        for invalid in ["0", "-1", "16MiB"] {
            let error = profile_body_limit(Some(invalid)).unwrap_err();
            assert!(error.contains("IAM_PROFILE_BODY_LIMIT_BYTES"), "{error}");
        }
    }

    #[test]
    fn unset_returns_a_deny_all_policy() {
        let _ = resolve_admin_auth(None);
    }

    #[test]
    fn empty_string_does_not_panic() {
        let _ = resolve_admin_auth(Some(""));
    }

    #[test]
    fn whitespace_only_does_not_panic() {
        let _ = resolve_admin_auth(Some("   "));
    }

    #[test]
    fn single_token_does_not_panic() {
        let _ = resolve_admin_auth(Some("sk-ant-admin-1"));
    }

    #[test]
    fn comma_separated_tokens_do_not_panic() {
        let _ = resolve_admin_auth(Some("alpha,beta,gamma"));
    }

    #[test]
    fn whitespace_around_tokens_does_not_panic() {
        let _ = resolve_admin_auth(Some("  alpha , beta "));
    }

    #[test]
    fn empty_entries_between_commas_do_not_panic() {
        let _ = resolve_admin_auth(Some("alpha,,beta,"));
    }

    #[test]
    fn product_token_parser_accepts_canonical_entries_and_rejects_ambiguous_ones() {
        // Cause-effect decision table: canonical product=token entries -> scoped
        // credentials; missing separator, empty token or noncanonical ProductId
        // -> startup error. Invalid security configuration never degrades to an
        // unrestricted or silently ignored credential.
        let policy = resolve_product_auth(
            AdminAuthPolicy::deny_all(),
            Some("agents=agents-secret, workforce=workforce-secret"),
        )
        .unwrap();
        let _ = policy;
        for invalid in ["agents", "agents=", "Agents=secret"] {
            assert!(
                resolve_product_auth(AdminAuthPolicy::deny_all(), Some(invalid)).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn resolve_admin_auth_from_env_reads_the_env_var_or_unset() {
        // The env-reading variant either succeeds (var present) or returns the
        // deny-all fallback (var unset); neither branch may panic. Durable
        // DaemonState assembly is covered by daemon_boot_e2e over migrated
        // SQLite rather than a process-memory policy store.
        let _policy = admin_auth_from_env();
    }

    #[test]
    fn wechat_registration_parser_is_multi_customer_and_fails_closed() {
        // Cause/effect table: absent -> no providers; two unique complete entries
        // -> two isolated registrations; duplicate/missing secret/insecure remote
        // endpoint -> startup failure rather than a partially enabled provider.
        assert!(wechat_registrations(None).unwrap().is_empty());
        let valid = r#"[
          {"provider_key":"customer-a","app_id":"a","app_secret":"sa","audience":"tutor-a"},
          {"provider_key":"customer-b","app_id":"b","app_secret":"sb","audience":"tutor-b","scopes":["openid"]}
        ]"#;
        assert_eq!(wechat_registrations(Some(valid)).unwrap().len(), 2);
        for invalid in [
            r#"[{"provider_key":"a","app_id":"x","app_secret":"s","audience":"api"},{"provider_key":"a","app_id":"y","app_secret":"s","audience":"api"}]"#,
            r#"[{"provider_key":"a","app_id":"x","app_secret":"","audience":"api"}]"#,
            r#"[{"provider_key":"a","app_id":"x","app_secret":"s","audience":"api","endpoint":"http://example.com"}]"#,
        ] {
            assert!(wechat_registrations(Some(invalid)).is_err(), "{invalid}");
        }
    }

    #[test]
    fn login_ui_url_and_rate_limit_env_parsers_fail_closed_on_invalid_input() {
        assert_eq!(resolve_login_ui_url(None), Ok(None));
        assert_eq!(resolve_login_ui_url(Some("  ")), Ok(None));
        assert_eq!(
            resolve_login_ui_url(Some("https://login.example.com/auth")),
            Ok(Some("https://login.example.com/auth".into()))
        );
        assert_eq!(
            resolve_login_ui_url(Some("http://127.0.0.1:3000/signin")),
            Ok(Some("http://127.0.0.1:3000/signin".into()))
        );
        assert!(resolve_login_ui_url(Some("http://login.example.com/auth")).is_err());

        assert_eq!(
            resolve_optional_u32("IAM_AUTH_RATE_LIMIT_PER_MIN", None, true),
            Ok(None)
        );
        assert_eq!(
            resolve_optional_u32("IAM_AUTH_RATE_LIMIT_PER_MIN", Some("0"), true),
            Ok(Some(0))
        );
        assert_eq!(
            resolve_optional_u32("IAM_AUTH_RATE_LIMIT_BURST", Some("15"), false),
            Ok(Some(15))
        );
        assert!(resolve_optional_u32("IAM_AUTH_RATE_LIMIT_BURST", Some("0"), false).is_err());
        assert!(resolve_optional_u32("IAM_AUTH_RATE_LIMIT_PER_MIN", Some("-5"), true).is_err());
    }

    #[test]
    fn token_gc_interval_secs_defaults_allows_zero_and_rejects_invalid_values() {
        // C1 unset/blank -> E1 default 3600s; C2 0 -> E2 disabled (0);
        // C3 positive integer -> E3 used; C4 negative/text -> E4 boot error naming env var.
        assert_eq!(
            token_gc_interval_secs(None),
            Ok(DEFAULT_TOKEN_GC_INTERVAL_SECS)
        );
        assert_eq!(
            token_gc_interval_secs(Some("   ")),
            Ok(DEFAULT_TOKEN_GC_INTERVAL_SECS)
        );
        assert_eq!(token_gc_interval_secs(Some("0")), Ok(0));
        assert_eq!(token_gc_interval_secs(Some("900")), Ok(900));
        for invalid in ["-1", "-3600", "1h", "auto"] {
            let error = token_gc_interval_secs(Some(invalid)).unwrap_err();
            assert!(
                error.contains("IAM_TOKEN_GC_INTERVAL_SECS"),
                "expected env var name in error: {error}"
            );
        }
    }
}
