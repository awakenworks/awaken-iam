//! DingTalk enterprise OAuth login provider adapter (ADR-0032).
//!
//! Pure domain ACL over [`HttpTransport`]: exchanges authorization codes at
//! `/v1.0/oauth2/userAccessToken`, fetches profile claims from
//! `/v1.0/contact/users/me` using header `x-acs-dingtalk-access-token`, and
//! normalizes the immutable `unionId` into [`ExternalIdentityClaims`].

use awaken_iam_contract::{
    ExternalIdentityClaims, ExternalSubject, IdentityProviderConfig, IdentityProviderKind,
};
use serde::Deserialize;

use crate::feishu::build_query_url;
use crate::google::{HttpRequest, HttpTransport};
use crate::provider::{
    AuthorizationRedirect, AuthorizationUrlRequest, CallbackExchange, IdentityProviderAdapter,
    ProviderError,
};

/// Default DingTalk OAuth2 authorization endpoint.
pub const DEFAULT_DINGTALK_AUTHORIZE_ENDPOINT: &str = "https://login.dingtalk.com/oauth2/auth";
/// Default DingTalk v1.0 userAccessToken endpoint.
pub const DEFAULT_DINGTALK_TOKEN_ENDPOINT: &str =
    "https://api.dingtalk.com/v1.0/oauth2/userAccessToken";
/// Default DingTalk v1.0 contact user profile endpoint.
pub const DEFAULT_DINGTALK_USERINFO_ENDPOINT: &str =
    "https://api.dingtalk.com/v1.0/contact/users/me";

/// Deployment-supplied secret material for a DingTalk connection.
#[derive(Clone)]
pub struct DingTalkSecrets {
    pub client_secret: String,
    pub userinfo_endpoint: Option<String>,
    pub trust_enterprise_email: bool,
}

impl std::fmt::Debug for DingTalkSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DingTalkSecrets")
            .field("client_secret", &"[redacted]")
            .field("userinfo_endpoint", &self.userinfo_endpoint)
            .field("trust_enterprise_email", &self.trust_enterprise_email)
            .finish()
    }
}

/// Pure DingTalk [`IdentityProviderAdapter`] over [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct DingTalkProvider<T> {
    secrets: DingTalkSecrets,
    transport: T,
}

impl<T> DingTalkProvider<T> {
    pub fn new(secrets: DingTalkSecrets, transport: T) -> Self {
        Self { secrets, transport }
    }
}

#[derive(Debug, Deserialize)]
struct DingTalkTokenResponse {
    #[serde(rename = "accessToken", default)]
    access_token: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DingTalkUserResponse {
    #[serde(rename = "unionId", default)]
    union_id: Option<String>,
    #[serde(default)]
    nick: Option<String>,
    #[serde(rename = "avatarUrl", default)]
    avatar_url: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl<T: HttpTransport> IdentityProviderAdapter for DingTalkProvider<T> {
    fn provider_kind(&self) -> IdentityProviderKind {
        IdentityProviderKind::DingTalk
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
            .unwrap_or(DEFAULT_DINGTALK_AUTHORIZE_ENDPOINT);
        let client_id = config
            .client_id
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .ok_or(ProviderError::MissingConfiguration { field: "client_id" })?;

        let scope = if request.scopes.is_empty() {
            "openid".to_owned()
        } else {
            request.scopes.join(" ")
        };
        let pairs = vec![
            ("client_id", client_id.to_owned()),
            ("redirect_uri", request.redirect_uri.clone()),
            ("response_type", "code".to_owned()),
            ("scope", scope),
            ("state", request.state.clone()),
            ("prompt", "consent".to_owned()),
        ];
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
            .unwrap_or(DEFAULT_DINGTALK_TOKEN_ENDPOINT);
        let userinfo_endpoint = self
            .secrets
            .userinfo_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_DINGTALK_USERINFO_ENDPOINT);

        let body = serde_json::json!({
            "clientId": client_id,
            "clientSecret": self.secrets.client_secret,
            "code": callback.code,
            "grantType": "authorization_code",
        });
        let token_req = HttpRequest::post(token_endpoint.to_owned(), body.to_string())
            .with_header("content-type", "application/json");
        let token_bytes = self
            .transport
            .execute(&token_req)
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let token_resp: DingTalkTokenResponse =
            serde_json::from_slice(&token_bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("dingtalk token response was not valid JSON: {err}"),
            })?;
        if token_resp.code.is_some() {
            return Err(ProviderError::ExchangeRejected {
                reason: token_resp
                    .message
                    .or(token_resp.code)
                    .unwrap_or_else(|| "dingtalk token exchange failed".into()),
            });
        }
        let access_token = token_resp
            .access_token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "dingtalk token response omitted accessToken".into(),
            })?;

        let user_req = HttpRequest::get(userinfo_endpoint.to_owned())
            .with_header("x-acs-dingtalk-access-token", &access_token);
        let user_bytes = self
            .transport
            .execute(&user_req)
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let user: DingTalkUserResponse =
            serde_json::from_slice(&user_bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("dingtalk userinfo response was not valid JSON: {err}"),
            })?;
        if user.code.is_some() {
            return Err(ProviderError::ExchangeRejected {
                reason: user
                    .message
                    .or(user.code)
                    .unwrap_or_else(|| "dingtalk userinfo failed".into()),
            });
        }
        let union_id = user
            .union_id
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "dingtalk userinfo omitted required unionId".into(),
            })?;
        let email = user
            .email
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let email_verified = email.as_ref().map(|_| self.secrets.trust_enterprise_email);

        Ok(ExternalIdentityClaims {
            subject: ExternalSubject(union_id),
            email,
            email_verified,
            display_name: user.nick.filter(|v| !v.trim().is_empty()),
            username: None,
            avatar_url: user.avatar_url.filter(|v| !v.trim().is_empty()),
            locale: None,
        })
    }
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
            if request.url.contains("userAccessToken") {
                Ok(self.token_body.clone())
            } else {
                assert!(
                    request
                        .headers
                        .iter()
                        .any(|(k, v)| k == "x-acs-dingtalk-access-token" && v == "dt-tok")
                );
                Ok(self.userinfo_body.clone())
            }
        }
    }

    fn cfg() -> IdentityProviderConfig {
        IdentityProviderConfig {
            id: IdentityProviderConfigId("cfg_dt".into()),
            provider_key: IdentityProviderKey("org-abc-dingtalk".into()),
            kind: IdentityProviderKind::DingTalk,
            display_name: "DingTalk".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            client_id: Some("ding_app".into()),
            enabled: true,
        }
    }

    #[test]
    fn exchanges_dingtalk_code_and_normalizes_union_id() {
        let provider = DingTalkProvider::new(
            DingTalkSecrets {
                client_secret: "dt-sec".into(),
                userinfo_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                token_body: br#"{"accessToken":"dt-tok","expireIn":7200}"#.to_vec(),
                userinfo_body: br#"{"unionId":"dt_union_42","nick":"Li Si","email":"ls@acme.com"}"#
                    .to_vec(),
            },
        );
        let redirect = provider
            .authorization_url(
                &cfg(),
                &AuthorizationUrlRequest {
                    redirect_uri: "https://iam.example/cb".into(),
                    state: "st-2".into(),
                    nonce: None,
                    pkce_challenge: None,
                    scopes: Vec::new(),
                },
            )
            .unwrap();
        assert!(
            redirect
                .url
                .starts_with(DEFAULT_DINGTALK_AUTHORIZE_ENDPOINT)
        );
        assert!(redirect.url.contains("scope=openid"));

        let claims = provider
            .exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "auth-code".into(),
                    pkce_verifier: None,
                },
            )
            .unwrap();
        assert_eq!(claims.subject, ExternalSubject("dt_union_42".into()));
        assert_eq!(claims.display_name.as_deref(), Some("Li Si"));
        assert_eq!(claims.email_verified, Some(false));
    }

    #[test]
    fn fails_closed_on_missing_union_id_or_provider_error() {
        let missing_union = DingTalkProvider::new(
            DingTalkSecrets {
                client_secret: "dt-sec".into(),
                userinfo_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                token_body: br#"{"accessToken":"dt-tok"}"#.to_vec(),
                userinfo_body: br#"{"nick":"No Union"}"#.to_vec(),
            },
        );
        assert!(matches!(
            missing_union.exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "ok".into(),
                    pkce_verifier: None,
                },
            ),
            Err(ProviderError::MalformedClaims { .. })
        ));

        let err_token = DingTalkProvider::new(
            DingTalkSecrets {
                client_secret: "dt-sec".into(),
                userinfo_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                token_body: br#"{"code":"invalidParameter","message":"bad code"}"#.to_vec(),
                userinfo_body: Vec::new(),
            },
        );
        assert!(matches!(
            err_token.exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "bad".into(),
                    pkce_verifier: None,
                },
            ),
            Err(ProviderError::ExchangeRejected { .. })
        ));
    }
}
