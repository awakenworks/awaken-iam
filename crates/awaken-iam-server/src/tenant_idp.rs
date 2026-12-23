//! Dynamic multi-tenant IdP resolution over [`TenantIdpConnectionRepository`]
//! and AEAD-encrypted secrets (ADR-0032).
//!
//! Under the one-store rule, every login start and callback resolves the
//! connection from the shared store so tenant configuration updates take effect
//! immediately across all replicas without daemon restarts. Only WeCom's
//! 2-hour corp `access_token` is cached in memory, keyed by
//! `(provider_key, connection_version)` so any connection update naturally
//! invalidates stale tokens.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use awaken_iam_contract::{
    IdentityProviderConfig, IdentityProviderConfigId, IdentityProviderKey, IdentityProviderKind,
};
use awaken_iam_core::{
    DEFAULT_WECOM_GETTOKEN_ENDPOINT, DingTalkProvider, DingTalkSecrets, DirectWeComAppTokenSource,
    FeishuProvider, FeishuSecrets, GenericOAuthProvider, GenericOAuthSecrets, HttpTransport,
    IdentityProviderAdapter, ProviderError, SecretEnvelopeCipher, TenantIdpConnection,
    TenantIdpConnectionRepository, WeChatOpenProvider, WeChatOpenSecrets, WeComAppTokenSource,
    WeComProvider, WeComSecrets,
};

use crate::{AuthApiError, ProviderRegistration};

const WECOM_TOKEN_CACHE_TTL_SECS: u64 = 6_600; // 110 minutes (< WeCom's 7200s TTL)

/// Runtime seam allowing [`AuthApi`](crate::AuthApi) to resolve dynamic
/// tenant-owned providers on demand alongside static platform providers.
pub trait DynamicProviderResolver: Send + Sync {
    fn resolve(
        &self,
        key: &IdentityProviderKey,
    ) -> Result<Option<ProviderRegistration>, AuthApiError>;
}

#[derive(Clone)]
struct CachedWeComToken {
    token: String,
    expires_at_unix: u64,
}

type WeComTokenCache = Arc<Mutex<HashMap<(String, u64), CachedWeComToken>>>;

struct CachedWeComTokenSource<T> {
    cache: WeComTokenCache,
    cache_key: (String, u64),
    inner: DirectWeComAppTokenSource<T>,
}

impl<T: HttpTransport + Send + Sync> WeComAppTokenSource for CachedWeComTokenSource<T> {
    fn app_access_token(&self) -> Result<String, ProviderError> {
        let now = crate::clock::unix_seconds();
        if let Ok(guard) = self.cache.lock()
            && let Some(cached) = guard.get(&self.cache_key)
            && now < cached.expires_at_unix
        {
            return Ok(cached.token.clone());
        }
        let fresh = self.inner.app_access_token()?;
        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= 256 {
                guard.retain(|_, entry| now < entry.expires_at_unix);
            }
            guard.insert(
                self.cache_key.clone(),
                CachedWeComToken {
                    token: fresh.clone(),
                    expires_at_unix: now.saturating_add(WECOM_TOKEN_CACHE_TTL_SECS),
                },
            );
        }
        Ok(fresh)
    }
}

/// Shared-store resolver translating persisted [`TenantIdpConnection`] rows
/// into live [`ProviderRegistration`]s with decrypted secrets.
pub struct TenantIdpResolver<S, T> {
    store: Arc<S>,
    cipher: Arc<dyn SecretEnvelopeCipher>,
    transport: T,
    iam_issuer: String,
    wecom_cache: WeComTokenCache,
}

impl<S, T> TenantIdpResolver<S, T>
where
    S: TenantIdpConnectionRepository + 'static,
    T: HttpTransport + Clone + Send + Sync + 'static,
{
    pub fn new(
        store: Arc<S>,
        cipher: Arc<dyn SecretEnvelopeCipher>,
        transport: T,
        iam_issuer: impl Into<String>,
    ) -> Self {
        Self {
            store,
            cipher,
            transport,
            iam_issuer: iam_issuer.into(),
            wecom_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn build_registration(
        &self,
        conn: TenantIdpConnection,
    ) -> Result<ProviderRegistration, AuthApiError> {
        let secret_bytes = self
            .cipher
            .open(&conn.encrypted_secret, &conn.secret_aad())
            .map_err(|reason| {
                AuthApiError::Provider(ProviderError::ExchangeRejected {
                    reason: format!("unable to decrypt tenant IdP secret: {reason}"),
                })
            })?;
        let client_secret = String::from_utf8(secret_bytes).map_err(|_| {
            AuthApiError::Provider(ProviderError::MalformedClaims {
                reason: "decrypted tenant IdP secret is not valid UTF-8".into(),
            })
        })?;

        let callback_uri = format!(
            "{}/v1/auth/callback/{}",
            self.iam_issuer.trim_end_matches('/'),
            conn.provider_key.0
        );
        let config = IdentityProviderConfig {
            id: IdentityProviderConfigId(format!("tenant:{}:{}", conn.org_id.0, conn.id)),
            provider_key: conn.provider_key.clone(),
            kind: conn.kind,
            display_name: conn.display_name.clone(),
            issuer_url: conn.issuer_url.clone(),
            authorization_endpoint: conn.authorization_endpoint.clone(),
            token_endpoint: conn.token_endpoint.clone(),
            client_id: Some(conn.client_id.clone()),
            enabled: conn.enabled,
        };

        let (adapter, include_nonce, include_pkce, default_scopes): (
            Box<dyn IdentityProviderAdapter + Send + Sync>,
            bool,
            bool,
            Vec<String>,
        ) = match conn.kind {
            IdentityProviderKind::Oidc | IdentityProviderKind::OAuth2 => {
                let mut secrets = match conn.userinfo_endpoint.clone() {
                    Some(userinfo) => GenericOAuthSecrets::new(client_secret, userinfo),
                    None => GenericOAuthSecrets::discovered(client_secret),
                };
                if !conn.scopes.is_empty() {
                    secrets = secrets.with_default_scopes(conn.scopes.clone());
                }
                let is_oidc = conn.kind == IdentityProviderKind::Oidc;
                (
                    Box::new(GenericOAuthProvider::new(secrets, self.transport.clone())),
                    is_oidc,
                    true,
                    if conn.scopes.is_empty() {
                        vec!["openid".into(), "email".into(), "profile".into()]
                    } else {
                        conn.scopes.clone()
                    },
                )
            }
            IdentityProviderKind::Feishu => (
                Box::new(FeishuProvider::new(
                    FeishuSecrets {
                        client_secret,
                        userinfo_endpoint: conn.userinfo_endpoint.clone(),
                        trust_enterprise_email: false,
                    },
                    self.transport.clone(),
                )),
                false,
                true,
                conn.scopes.clone(),
            ),
            IdentityProviderKind::DingTalk => (
                Box::new(DingTalkProvider::new(
                    DingTalkSecrets {
                        client_secret,
                        userinfo_endpoint: conn.userinfo_endpoint.clone(),
                        trust_enterprise_email: false,
                    },
                    self.transport.clone(),
                )),
                false,
                false,
                if conn.scopes.is_empty() {
                    vec!["openid".into()]
                } else {
                    conn.scopes.clone()
                },
            ),
            IdentityProviderKind::WeCom => {
                let agent_id = conn.agent_id.clone().ok_or(AuthApiError::Provider(
                    ProviderError::MissingConfiguration { field: "agent_id" },
                ))?;
                let subject_mode = conn.wecom_subject_mode.ok_or(AuthApiError::Provider(
                    ProviderError::MissingConfiguration {
                        field: "wecom_subject_mode",
                    },
                ))?;
                let token_source = CachedWeComTokenSource {
                    cache: self.wecom_cache.clone(),
                    cache_key: (conn.provider_key.0.clone(), conn.version),
                    inner: DirectWeComAppTokenSource {
                        corpid: conn.client_id.clone(),
                        corpsecret: client_secret,
                        token_endpoint: conn
                            .token_endpoint
                            .clone()
                            .unwrap_or_else(|| DEFAULT_WECOM_GETTOKEN_ENDPOINT.to_owned()),
                        transport: self.transport.clone(),
                    },
                };
                (
                    Box::new(WeComProvider::new(
                        WeComSecrets {
                            agent_id,
                            subject_mode,
                            userinfo_endpoint: conn.userinfo_endpoint.clone(),
                            userdetail_endpoint: None,
                            trust_enterprise_email: false,
                        },
                        self.transport.clone(),
                        token_source,
                    )),
                    false,
                    false,
                    conn.scopes.clone(),
                )
            }
            IdentityProviderKind::WeChatOpen => (
                Box::new(WeChatOpenProvider::new(
                    WeChatOpenSecrets {
                        app_secret: client_secret,
                        userinfo_endpoint: conn.userinfo_endpoint.clone(),
                    },
                    self.transport.clone(),
                )),
                false,
                false,
                if conn.scopes.is_empty() {
                    vec!["snsapi_login".into()]
                } else {
                    conn.scopes.clone()
                },
            ),
            IdentityProviderKind::Fake | IdentityProviderKind::WechatMiniProgram => {
                return Err(AuthApiError::UnknownProvider(conn.provider_key));
            }
        };

        Ok(ProviderRegistration {
            config,
            adapter,
            redirect_uri: callback_uri,
            scopes: default_scopes,
            include_nonce,
            include_pkce,
        })
    }
}

impl<S, T> DynamicProviderResolver for TenantIdpResolver<S, T>
where
    S: TenantIdpConnectionRepository + 'static,
    T: HttpTransport + Clone + Send + Sync + 'static,
{
    fn resolve(
        &self,
        key: &IdentityProviderKey,
    ) -> Result<Option<ProviderRegistration>, AuthApiError> {
        let Some(conn) = self.store.get_by_provider_key(key)? else {
            return Ok(None);
        };
        Ok(Some(self.build_registration(conn)?))
    }
}
