//! WeChat Open Platform Web QR OAuth2 (`snsapi_login`) login provider adapter.
//!
//! Pure domain ACL over [`HttpTransport`]: builds WeChat QR authorization
//! redirects (`open.weixin.qq.com/connect/qrconnect?...#wechat_redirect`),
//! redeems authorization codes at `/sns/oauth2/access_token`, reads profile
//! claims from `/sns/userinfo`, and strictly requires the cross-app `unionid`
//! as the immutable [`ExternalSubject`] so Web QR and Mini Program accounts
//! under the same WeChat Open Platform entity never silently split.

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

/// Default WeChat Open Platform Web QR authorization endpoint.
pub const DEFAULT_WECHAT_OPEN_AUTHORIZE_ENDPOINT: &str =
    "https://open.weixin.qq.com/connect/qrconnect";
/// Default WeChat Open Platform OAuth2 code-exchange endpoint.
pub const DEFAULT_WECHAT_OPEN_TOKEN_ENDPOINT: &str =
    "https://api.weixin.qq.com/sns/oauth2/access_token";
/// Default WeChat Open Platform user profile endpoint.
pub const DEFAULT_WECHAT_OPEN_USERINFO_ENDPOINT: &str = "https://api.weixin.qq.com/sns/userinfo";

/// Deployment-supplied secret material for a WeChat Open Platform Web application.
#[derive(Clone)]
pub struct WeChatOpenSecrets {
    pub app_secret: String,
    pub userinfo_endpoint: Option<String>,
}

impl std::fmt::Debug for WeChatOpenSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeChatOpenSecrets")
            .field("app_secret", &"[redacted]")
            .field("userinfo_endpoint", &self.userinfo_endpoint)
            .finish()
    }
}

/// Pure WeChat Open Platform [`IdentityProviderAdapter`] over [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct WeChatOpenProvider<T> {
    secrets: WeChatOpenSecrets,
    transport: T,
}

impl<T> WeChatOpenProvider<T> {
    pub fn new(secrets: WeChatOpenSecrets, transport: T) -> Self {
        Self { secrets, transport }
    }
}

#[derive(Debug, Deserialize)]
struct WeChatTokenResponse {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    openid: Option<String>,
    #[serde(default)]
    unionid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WeChatUserInfoResponse {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: Option<String>,
    #[serde(default)]
    unionid: Option<String>,
    #[serde(default)]
    nickname: Option<String>,
    #[serde(default)]
    headimgurl: Option<String>,
}

impl<T: HttpTransport> IdentityProviderAdapter for WeChatOpenProvider<T> {
    fn provider_kind(&self) -> IdentityProviderKind {
        IdentityProviderKind::WeChatOpen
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
            .unwrap_or(DEFAULT_WECHAT_OPEN_AUTHORIZE_ENDPOINT);
        let app_id = config
            .client_id
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or(ProviderError::MissingConfiguration { field: "client_id" })?;

        let scope = if request.scopes.is_empty() {
            "snsapi_login".to_owned()
        } else {
            request.scopes.join(",")
        };
        let pairs = vec![
            ("appid", app_id.to_owned()),
            ("redirect_uri", request.redirect_uri.clone()),
            ("response_type", "code".to_owned()),
            ("scope", scope),
            ("state", request.state.clone()),
        ];
        let base_url = build_query_url(endpoint, &pairs);
        let url = if base_url.ends_with("#wechat_redirect") {
            base_url
        } else {
            format!("{base_url}#wechat_redirect")
        };
        Ok(AuthorizationRedirect { url })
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
        let app_id = config
            .client_id
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or(ProviderError::MissingConfiguration { field: "client_id" })?;
        let token_endpoint = config
            .token_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_WECHAT_OPEN_TOKEN_ENDPOINT);
        let userinfo_endpoint = self
            .secrets
            .userinfo_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_WECHAT_OPEN_USERINFO_ENDPOINT);

        let token_url = build_query_url(
            token_endpoint,
            &[
                ("appid", app_id.to_owned()),
                ("secret", self.secrets.app_secret.clone()),
                ("code", callback.code.clone()),
                ("grant_type", "authorization_code".to_owned()),
            ],
        );
        let token_bytes = self
            .transport
            .execute(&HttpRequest::get(token_url))
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let token_resp: WeChatTokenResponse =
            serde_json::from_slice(&token_bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("wechat token response was not valid JSON: {err}"),
            })?;
        if token_resp.errcode != 0 {
            return Err(ProviderError::ExchangeRejected {
                reason: token_resp
                    .errmsg
                    .unwrap_or_else(|| format!("wechat token errcode {}", token_resp.errcode)),
            });
        }
        let access_token = token_resp
            .access_token
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "wechat token response omitted access_token".into(),
            })?;
        let openid = token_resp
            .openid
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "wechat token response omitted openid".into(),
            })?;

        let userinfo_url = build_query_url(
            userinfo_endpoint,
            &[
                ("access_token", access_token),
                ("openid", openid),
                ("lang", "zh_CN".to_owned()),
            ],
        );
        let user_bytes = self
            .transport
            .execute(&HttpRequest::get(userinfo_url))
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let user_resp: WeChatUserInfoResponse =
            serde_json::from_slice(&user_bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("wechat userinfo response was not valid JSON: {err}"),
            })?;
        if user_resp.errcode != 0 {
            return Err(ProviderError::ExchangeRejected {
                reason: user_resp
                    .errmsg
                    .unwrap_or_else(|| format!("wechat userinfo errcode {}", user_resp.errcode)),
            });
        }

        // Strict invariant: WeChat Open Platform subject MUST be `unionid`, never app-scoped `openid`.
        let union_id = user_resp
            .unionid
            .or(token_resp.unionid)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "wechat response omitted required unionid".into(),
            })?;

        Ok(ExternalIdentityClaims {
            subject: ExternalSubject(union_id),
            email: None,
            email_verified: None,
            display_name: user_resp
                .nickname
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            username: None,
            avatar_url: user_resp
                .headimgurl
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            locale: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use awaken_iam_contract::{IdentityProviderConfigId, IdentityProviderKey};

    use super::*;

    struct FakeTransport {
        responses: Mutex<Vec<Result<Vec<u8>, String>>>,
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl FakeTransport {
        fn with(responses: Vec<Result<Vec<u8>, String>>) -> Self {
            Self {
                responses: Mutex::new(responses),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    impl HttpTransport for FakeTransport {
        fn execute(&self, request: &HttpRequest) -> Result<Vec<u8>, String> {
            self.requests.lock().unwrap().push(request.clone());
            self.responses.lock().unwrap().remove(0)
        }
    }

    fn wechat_config() -> IdentityProviderConfig {
        IdentityProviderConfig {
            id: IdentityProviderConfigId("cfg_wechat".into()),
            provider_key: IdentityProviderKey("wechat".into()),
            kind: IdentityProviderKind::WeChatOpen,
            display_name: "WeChat".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            client_id: Some("wx_app_123".into()),
            enabled: true,
        }
    }

    #[test]
    fn authorization_url_includes_appid_snsapi_login_and_wechat_redirect_fragment() {
        let provider = WeChatOpenProvider::new(
            WeChatOpenSecrets {
                app_secret: "fixture".into(),
                userinfo_endpoint: None,
            },
            FakeTransport::with(vec![]),
        );
        let redirect = provider
            .authorization_url(
                &wechat_config(),
                &AuthorizationUrlRequest {
                    redirect_uri: "https://cloud.example.cn/v1/auth/callback/wechat".into(),
                    state: "state-xyz".into(),
                    nonce: None,
                    pkce_challenge: None,
                    scopes: vec![],
                },
            )
            .expect("auth url");
        assert!(
            redirect
                .url
                .starts_with(DEFAULT_WECHAT_OPEN_AUTHORIZE_ENDPOINT)
        );
        assert!(redirect.url.contains("appid=wx_app_123"));
        assert!(redirect.url.contains("scope=snsapi_login"));
        assert!(redirect.url.contains("state=state-xyz"));
        assert!(redirect.url.ends_with("#wechat_redirect"));
    }

    #[test]
    fn exchange_callback_extracts_unionid_and_profile_claims() {
        let transport = FakeTransport::with(vec![
            Ok(br#"{"access_token":"wx-tok","openid":"open-1","unionid":"union-1"}"#.to_vec()),
            Ok(br#"{"openid":"open-1","unionid":"union-1","nickname":"Lin","headimgurl":"https://wx.qlogo.cn/a.png"}"#.to_vec()),
        ]);
        let provider = WeChatOpenProvider::new(
            WeChatOpenSecrets {
                app_secret: "fixture".into(),
                userinfo_endpoint: None,
            },
            transport,
        );
        let claims = provider
            .exchange_callback(
                &wechat_config(),
                &CallbackExchange {
                    redirect_uri: "https://cloud.example.cn/v1/auth/callback/wechat".into(),
                    code: "code-123".into(),
                    pkce_verifier: None,
                },
            )
            .expect("claims");
        assert_eq!(claims.subject, ExternalSubject("union-1".into()));
        assert_eq!(claims.display_name.as_deref(), Some("Lin"));
        assert_eq!(
            claims.avatar_url.as_deref(),
            Some("https://wx.qlogo.cn/a.png")
        );
        assert_eq!(claims.email, None);
    }

    #[test]
    fn exchange_callback_fails_closed_when_unionid_is_missing() {
        let transport = FakeTransport::with(vec![
            Ok(br#"{"access_token":"wx-tok","openid":"open-only"}"#.to_vec()),
            Ok(br#"{"openid":"open-only","nickname":"NoUnion"}"#.to_vec()),
        ]);
        let provider = WeChatOpenProvider::new(
            WeChatOpenSecrets {
                app_secret: "fixture".into(),
                userinfo_endpoint: None,
            },
            transport,
        );
        let err = provider
            .exchange_callback(
                &wechat_config(),
                &CallbackExchange {
                    redirect_uri: "https://cloud.example.cn/v1/auth/callback/wechat".into(),
                    code: "code-123".into(),
                    pkce_verifier: None,
                },
            )
            .expect_err("must reject missing unionid");
        assert!(matches!(err, ProviderError::MalformedClaims { .. }));
    }

    #[test]
    fn exchange_callback_maps_wechat_errcode_to_exchange_rejected() {
        let transport = FakeTransport::with(vec![Ok(
            br#"{"errcode":40029,"errmsg":"invalid code"}"#.to_vec(),
        )]);
        let provider = WeChatOpenProvider::new(
            WeChatOpenSecrets {
                app_secret: "fixture".into(),
                userinfo_endpoint: None,
            },
            transport,
        );
        let err = provider
            .exchange_callback(
                &wechat_config(),
                &CallbackExchange {
                    redirect_uri: "https://cloud.example.cn/v1/auth/callback/wechat".into(),
                    code: "expired".into(),
                    pkce_verifier: None,
                },
            )
            .expect_err("must reject errcode");
        assert_eq!(
            err,
            ProviderError::ExchangeRejected {
                reason: "invalid code".into()
            }
        );
    }

    #[test]
    fn secrets_debug_redacts_app_secret() {
        let sentinel = ["redaction", "sentinel", "value"].join("-");
        let secrets = WeChatOpenSecrets {
            app_secret: sentinel.clone(),
            userinfo_endpoint: None,
        };
        let rendered = format!("{secrets:?}");
        assert!(!rendered.contains(&sentinel));
        assert!(rendered.contains("[redacted]"));
    }
}
