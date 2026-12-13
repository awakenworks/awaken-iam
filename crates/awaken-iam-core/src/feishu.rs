//! Feishu / Lark enterprise OAuth login provider adapter (ADR-0032).
//!
//! Pure domain ACL over [`HttpTransport`]: builds Feishu authorization redirects,
//! exchanges codes via `/open-apis/authen/v2/oauth/token`, reads user claims
//! from `/open-apis/authen/v1/user_info`, and normalizes the deterministic
//! `union_id` into [`ExternalIdentityClaims`].

use awaken_iam_contract::{
    ExternalIdentityClaims, ExternalSubject, IdentityProviderConfig, IdentityProviderKind,
};
use serde::Deserialize;

use crate::google::{HttpRequest, HttpTransport};
use crate::login::PkceMethod;
use crate::provider::{
    AuthorizationRedirect, AuthorizationUrlRequest, CallbackExchange, IdentityProviderAdapter,
    ProviderError,
};

/// Default Feishu OAuth authorization endpoint.
pub const DEFAULT_FEISHU_AUTHORIZE_ENDPOINT: &str =
    "https://accounts.feishu.cn/open-apis/authen/v1/authorize";
/// Default Feishu OAuth v2 token exchange endpoint.
pub const DEFAULT_FEISHU_TOKEN_ENDPOINT: &str =
    "https://open.feishu.cn/open-apis/authen/v2/oauth/token";
/// Default Feishu user info endpoint.
pub const DEFAULT_FEISHU_USERINFO_ENDPOINT: &str =
    "https://open.feishu.cn/open-apis/authen/v1/user_info";

/// Deployment-supplied secret material for a Feishu connection.
#[derive(Clone)]
pub struct FeishuSecrets {
    pub client_secret: String,
    pub userinfo_endpoint: Option<String>,
    /// Only mark `enterprise_email` verified when the tenant explicitly opts in.
    pub trust_enterprise_email: bool,
}

impl std::fmt::Debug for FeishuSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeishuSecrets")
            .field("client_secret", &"[redacted]")
            .field("userinfo_endpoint", &self.userinfo_endpoint)
            .field("trust_enterprise_email", &self.trust_enterprise_email)
            .finish()
    }
}

/// Pure Feishu [`IdentityProviderAdapter`] over [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct FeishuProvider<T> {
    secrets: FeishuSecrets,
    transport: T,
}

impl<T> FeishuProvider<T> {
    pub fn new(secrets: FeishuSecrets, transport: T) -> Self {
        Self { secrets, transport }
    }
}

#[derive(Debug, Deserialize)]
struct FeishuTokenResponse {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FeishuUserInfoEnvelope {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    msg: Option<String>,
    #[serde(default)]
    data: Option<FeishuUserInfo>,
}

#[derive(Debug, Deserialize)]
struct FeishuUserInfo {
    #[serde(default)]
    union_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    en_name: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    enterprise_email: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

impl<T: HttpTransport> IdentityProviderAdapter for FeishuProvider<T> {
    fn provider_kind(&self) -> IdentityProviderKind {
        IdentityProviderKind::Feishu
    }

    fn authorization_url(
        &self,
        config: &IdentityProviderConfig,
        request: &AuthorizationUrlRequest,
    ) -> Result<AuthorizationRedirect, ProviderError> {
        self.ensure_kind(config)?;
        let endpoint = config
            .authorization_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_FEISHU_AUTHORIZE_ENDPOINT);
        let client_id = config
            .client_id
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .ok_or(ProviderError::MissingConfiguration { field: "client_id" })?;

        let mut pairs = vec![
            ("client_id", client_id.to_owned()),
            ("redirect_uri", request.redirect_uri.clone()),
            ("response_type", "code".to_owned()),
            ("state", request.state.clone()),
        ];
        if !request.scopes.is_empty() {
            pairs.push(("scope", request.scopes.join(" ")));
        }
        if let Some(pkce) = &request.pkce_challenge {
            let method = match pkce.method {
                PkceMethod::S256 => "S256",
            };
            pairs.push(("code_challenge", pkce.challenge.clone()));
            pairs.push(("code_challenge_method", method.to_owned()));
        }
        Ok(AuthorizationRedirect {
            url: build_query_url(endpoint, &pairs),
        })
    }

    fn exchange_callback(
        &self,
        config: &IdentityProviderConfig,
        callback: &CallbackExchange,
    ) -> Result<ExternalIdentityClaims, ProviderError> {
        self.ensure_kind(config)?;
        if callback.code.trim().is_empty() {
            return Err(ProviderError::ExchangeRejected {
                reason: "empty authorization code".into(),
            });
        }
        let client_id = config
            .client_id
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .ok_or(ProviderError::MissingConfiguration { field: "client_id" })?;
        let token_endpoint = config
            .token_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_FEISHU_TOKEN_ENDPOINT);
        let userinfo_endpoint = self
            .secrets
            .userinfo_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_FEISHU_USERINFO_ENDPOINT);

        let mut body = serde_json::json!({
            "grant_type": "authorization_code",
            "client_id": client_id,
            "client_secret": self.secrets.client_secret,
            "code": callback.code,
            "redirect_uri": callback.redirect_uri,
        });
        if let Some(verifier) = &callback.pkce_verifier {
            body["code_verifier"] = serde_json::Value::String(verifier.clone());
        }

        let token_req = HttpRequest::post(token_endpoint.to_owned(), body.to_string())
            .with_header("content-type", "application/json; charset=utf-8");
        let token_bytes = self
            .transport
            .execute(&token_req)
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let token_resp: FeishuTokenResponse =
            serde_json::from_slice(&token_bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("feishu token response was not valid JSON: {err}"),
            })?;
        if token_resp.code != 0 || token_resp.error.is_some() {
            let reason = token_resp
                .error_description
                .or(token_resp.error)
                .unwrap_or_else(|| format!("feishu token error code {}", token_resp.code));
            return Err(ProviderError::ExchangeRejected { reason });
        }
        let access_token = token_resp
            .access_token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "feishu token response omitted access_token".into(),
            })?;

        let user_req = HttpRequest::get(userinfo_endpoint.to_owned())
            .with_header("authorization", &format!("Bearer {access_token}"));
        let user_bytes = self
            .transport
            .execute(&user_req)
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let envelope: FeishuUserInfoEnvelope =
            serde_json::from_slice(&user_bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("feishu userinfo response was not valid JSON: {err}"),
            })?;
        if envelope.code != 0 {
            return Err(ProviderError::ExchangeRejected {
                reason: envelope
                    .msg
                    .unwrap_or_else(|| format!("feishu userinfo error code {}", envelope.code)),
            });
        }
        let user = envelope
            .data
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "feishu userinfo omitted data".into(),
            })?;
        // Strict invariant: Feishu subject MUST be `union_id`, never `open_id`.
        let union_id = user
            .union_id
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "feishu userinfo omitted required union_id".into(),
            })?;

        let enterprise_email = user
            .enterprise_email
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let fallback_email = user
            .email
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let (email, email_verified) = match enterprise_email {
            Some(addr) => (Some(addr), Some(self.secrets.trust_enterprise_email)),
            None => (fallback_email, Some(false)),
        };

        Ok(ExternalIdentityClaims {
            subject: ExternalSubject(union_id),
            email,
            email_verified,
            display_name: user.name.or(user.en_name),
            username: None,
            avatar_url: user.avatar_url.filter(|v| !v.trim().is_empty()),
            locale: None,
        })
    }
}

pub(crate) fn build_query_url(base: &str, pairs: &[(&str, String)]) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut url = String::from(base);
    for (idx, (k, v)) in pairs.iter().enumerate() {
        url.push(if idx == 0 { sep } else { '&' });
        url.push_str(&percent_encode(k));
        url.push('=');
        url.push_str(&percent_encode(v));
    }
    url
}

pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{IdentityProviderConfigId, IdentityProviderKey};

    struct StubTransport {
        token_body: Vec<u8>,
        userinfo_body: Vec<u8>,
    }

    impl HttpTransport for StubTransport {
        fn execute(&self, request: &HttpRequest) -> Result<Vec<u8>, String> {
            if request.url.contains("oauth/token") {
                Ok(self.token_body.clone())
            } else {
                Ok(self.userinfo_body.clone())
            }
        }
    }

    fn cfg() -> IdentityProviderConfig {
        IdentityProviderConfig {
            id: IdentityProviderConfigId("cfg_feishu".into()),
            provider_key: IdentityProviderKey("org-abc-feishu".into()),
            kind: IdentityProviderKind::Feishu,
            display_name: "Feishu".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            client_id: Some("cli_a1b2".into()),
            enabled: true,
        }
    }

    #[test]
    fn builds_authorize_url_and_normalizes_union_id() {
        let provider = FeishuProvider::new(
            FeishuSecrets {
                client_secret: "sec".into(),
                userinfo_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                token_body: br#"{"code":0,"access_token":"u-tok-1"}"#.to_vec(),
                userinfo_body: br#"{"code":0,"data":{"union_id":"on_union_99","open_id":"ou_ignored","name":"Zhang Wei","enterprise_email":"zw@acme.com"}}"#.to_vec(),
            },
        );
        let redirect = provider
            .authorization_url(
                &cfg(),
                &AuthorizationUrlRequest {
                    redirect_uri: "https://iam.example/v1/auth/callback/org-abc-feishu".into(),
                    state: "st-1".into(),
                    nonce: None,
                    pkce_challenge: None,
                    scopes: vec!["contact:user.base:readonly".into()],
                },
            )
            .unwrap();
        assert!(redirect.url.starts_with(DEFAULT_FEISHU_AUTHORIZE_ENDPOINT));
        assert!(redirect.url.contains("client_id=cli_a1b2"));

        let claims = provider
            .exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/v1/auth/callback/org-abc-feishu".into(),
                    code: "code-1".into(),
                    pkce_verifier: None,
                },
            )
            .unwrap();
        assert_eq!(claims.subject, ExternalSubject("on_union_99".into()));
        assert_eq!(claims.email.as_deref(), Some("zw@acme.com"));
        assert_eq!(claims.email_verified, Some(false));
    }

    #[test]
    fn fails_closed_when_union_id_is_missing() {
        let provider = FeishuProvider::new(
            FeishuSecrets {
                client_secret: "sec".into(),
                userinfo_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                token_body: br#"{"code":0,"access_token":"u-tok-1"}"#.to_vec(),
                userinfo_body: br#"{"code":0,"data":{"open_id":"ou_only","name":"No Union"}}"#
                    .to_vec(),
            },
        );
        let err = provider
            .exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "code-1".into(),
                    pkce_verifier: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, ProviderError::MalformedClaims { .. }));
    }

    #[test]
    fn rejects_empty_code_provider_errors_and_honors_trust_enterprise_email() {
        let provider = FeishuProvider::new(
            FeishuSecrets {
                client_secret: "sec".into(),
                userinfo_endpoint: None,
                trust_enterprise_email: true,
            },
            StubTransport {
                token_body:
                    br#"{"code":20003,"error":"invalid_grant","error_description":"expired"}"#
                        .to_vec(),
                userinfo_body: Vec::new(),
            },
        );
        assert!(matches!(
            provider.exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "  ".into(),
                    pkce_verifier: None,
                },
            ),
            Err(ProviderError::ExchangeRejected { .. })
        ));
        assert!(matches!(
            provider.exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "expired-code".into(),
                    pkce_verifier: None,
                },
            ),
            Err(ProviderError::ExchangeRejected { .. })
        ));

        // When trust_enterprise_email=true, enterprise_email is verified while personal email stays unverified.
        let trusted = FeishuProvider::new(
            FeishuSecrets {
                client_secret: "sec".into(),
                userinfo_endpoint: None,
                trust_enterprise_email: true,
            },
            StubTransport {
                token_body: br#"{"code":0,"access_token":"tok"}"#.to_vec(),
                userinfo_body:
                    br#"{"code":0,"data":{"union_id":"u1","enterprise_email":"a@acme.com"}}"#
                        .to_vec(),
            },
        );
        let claims = trusted
            .exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "ok".into(),
                    pkce_verifier: None,
                },
            )
            .unwrap();
        assert_eq!(claims.email_verified, Some(true));
    }
}
