//! WeCom (Enterprise WeChat) QR/OAuth login provider adapter (ADR-0032).
//!
//! Pure domain ACL over [`HttpTransport`] and [`WeComAppTokenSource`].
//! Enforces a connection-locked [`WeComSubjectMode`] (`UserId` for internal
//! corp apps, `OpenUserId` for third-party ISV apps) so an account can never
//! silently split across mismatched WeCom identifier spaces.

use awaken_iam_contract::{
    ExternalIdentityClaims, ExternalSubject, IdentityProviderConfig, IdentityProviderKind,
    WeComSubjectMode,
};
use serde::Deserialize;

use crate::feishu::build_query_url;
use crate::google::{HttpRequest, HttpTransport};
use crate::provider::{
    AuthorizationRedirect, AuthorizationUrlRequest, CallbackExchange, IdentityProviderAdapter,
    ProviderError,
};

/// Default WeCom web QR SSO authorization endpoint.
pub const DEFAULT_WECOM_AUTHORIZE_ENDPOINT: &str =
    "https://login.work.weixin.qq.com/wwlogin/sso/login";
/// Default WeCom corp `gettoken` endpoint.
pub const DEFAULT_WECOM_GETTOKEN_ENDPOINT: &str = "https://qyapi.weixin.qq.com/cgi-bin/gettoken";
/// Default WeCom `getuserinfo` endpoint.
pub const DEFAULT_WECOM_GETUSERINFO_ENDPOINT: &str =
    "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo";
/// Default WeCom `getuserdetail` endpoint.
pub const DEFAULT_WECOM_GETUSERDETAIL_ENDPOINT: &str =
    "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserdetail";

/// Seam supplying the corp-level `access_token` required by WeCom `getuserinfo`.
///
/// Server deployments wrap this with TTL caching keyed by `(connection_id, version)`
/// while keeping `awaken-iam-core` stateless and pure.
pub trait WeComAppTokenSource: Send + Sync {
    fn app_access_token(&self) -> Result<String, ProviderError>;
}

/// Direct uncached [`WeComAppTokenSource`] using [`HttpTransport`].
#[derive(Clone)]
pub struct DirectWeComAppTokenSource<T> {
    pub corpid: String,
    pub corpsecret: String,
    pub token_endpoint: String,
    pub transport: T,
}

impl<T> std::fmt::Debug for DirectWeComAppTokenSource<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectWeComAppTokenSource")
            .field("corpid", &self.corpid)
            .field("corpsecret", &"[redacted]")
            .field("token_endpoint", &self.token_endpoint)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct WeComCorpTokenResponse {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

impl<T: HttpTransport + Send + Sync> WeComAppTokenSource for DirectWeComAppTokenSource<T> {
    fn app_access_token(&self) -> Result<String, ProviderError> {
        let url = build_query_url(
            &self.token_endpoint,
            &[
                ("corpid", self.corpid.clone()),
                ("corpsecret", self.corpsecret.clone()),
            ],
        );
        let bytes = self
            .transport
            .execute(&HttpRequest::get(url))
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let resp: WeComCorpTokenResponse =
            serde_json::from_slice(&bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("wecom gettoken response was not valid JSON: {err}"),
            })?;
        if resp.errcode != 0 {
            return Err(ProviderError::ExchangeRejected {
                reason: resp
                    .errmsg
                    .unwrap_or_else(|| format!("wecom gettoken errcode {}", resp.errcode)),
            });
        }
        resp.access_token
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| ProviderError::MalformedClaims {
                reason: "wecom gettoken omitted access_token".into(),
            })
    }
}

/// Deployment-supplied parameters for one WeCom connection.
#[derive(Debug, Clone)]
pub struct WeComSecrets {
    pub agent_id: String,
    pub subject_mode: WeComSubjectMode,
    pub userinfo_endpoint: Option<String>,
    pub userdetail_endpoint: Option<String>,
    pub trust_enterprise_email: bool,
}

/// Pure WeCom [`IdentityProviderAdapter`] over [`HttpTransport`] + [`WeComAppTokenSource`].
#[derive(Debug, Clone)]
pub struct WeComProvider<T, A> {
    secrets: WeComSecrets,
    transport: T,
    app_tokens: A,
}

impl<T, A> WeComProvider<T, A> {
    pub fn new(secrets: WeComSecrets, transport: T, app_tokens: A) -> Self {
        Self {
            secrets,
            transport,
            app_tokens,
        }
    }
}

#[derive(Debug, Deserialize)]
struct WeComUserInfoResponse {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    errmsg: Option<String>,
    #[serde(alias = "UserId", default)]
    userid: Option<String>,
    #[serde(default)]
    open_userid: Option<String>,
    #[serde(default)]
    user_ticket: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WeComUserDetailResponse {
    #[serde(default)]
    errcode: i64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    biz_mail: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

impl<T: HttpTransport, A: WeComAppTokenSource> IdentityProviderAdapter for WeComProvider<T, A> {
    fn provider_kind(&self) -> IdentityProviderKind {
        IdentityProviderKind::WeCom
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
            .unwrap_or(DEFAULT_WECOM_AUTHORIZE_ENDPOINT);
        let appid = config
            .client_id
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .ok_or(ProviderError::MissingConfiguration { field: "client_id" })?;
        if self.secrets.agent_id.trim().is_empty() {
            return Err(ProviderError::MissingConfiguration { field: "agent_id" });
        }

        let pairs = vec![
            ("login_type", "CorpApp".to_owned()),
            ("appid", appid.to_owned()),
            ("agentid", self.secrets.agent_id.clone()),
            ("redirect_uri", request.redirect_uri.clone()),
            ("state", request.state.clone()),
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
        let app_token = self.app_tokens.app_access_token()?;
        let userinfo_endpoint = self
            .secrets
            .userinfo_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_WECOM_GETUSERINFO_ENDPOINT);
        let userinfo_url = build_query_url(
            userinfo_endpoint,
            &[
                ("access_token", app_token.clone()),
                ("code", callback.code.clone()),
            ],
        );
        let bytes = self
            .transport
            .execute(&HttpRequest::get(userinfo_url))
            .map_err(|reason| ProviderError::ExchangeRejected { reason })?;
        let info: WeComUserInfoResponse =
            serde_json::from_slice(&bytes).map_err(|err| ProviderError::MalformedClaims {
                reason: format!("wecom getuserinfo response was not valid JSON: {err}"),
            })?;
        if info.errcode != 0 {
            return Err(ProviderError::ExchangeRejected {
                reason: info
                    .errmsg
                    .unwrap_or_else(|| format!("wecom getuserinfo errcode {}", info.errcode)),
            });
        }

        // Strict deterministic subject selection: never mix userid and open_userid.
        let subject = match self.secrets.subject_mode {
            WeComSubjectMode::UserId => info
                .userid
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ProviderError::MalformedClaims {
                    reason: "wecom getuserinfo omitted required userid for user_id mode".into(),
                })?,
            WeComSubjectMode::OpenUserId => info
                .open_userid
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ProviderError::MalformedClaims {
                    reason: "wecom getuserinfo omitted required open_userid for open_user_id mode"
                        .into(),
                })?,
        };

        let mut display_name = None;
        let mut avatar_url = None;
        let mut email = None;
        let mut email_verified = None;

        if let Some(ticket) = info.user_ticket.filter(|v| !v.trim().is_empty()) {
            let detail_endpoint = self
                .secrets
                .userdetail_endpoint
                .as_deref()
                .unwrap_or(DEFAULT_WECOM_GETUSERDETAIL_ENDPOINT);
            let detail_url = build_query_url(detail_endpoint, &[("access_token", app_token)]);
            let detail_req = HttpRequest::post(
                detail_url,
                serde_json::json!({ "user_ticket": ticket }).to_string(),
            )
            .with_header("content-type", "application/json");
            if let Ok(detail_bytes) = self.transport.execute(&detail_req)
                && let Ok(detail) = serde_json::from_slice::<WeComUserDetailResponse>(&detail_bytes)
                && detail.errcode == 0
            {
                display_name = detail.name.filter(|v| !v.trim().is_empty());
                avatar_url = detail.avatar.filter(|v| !v.trim().is_empty());
                let biz_mail = detail
                    .biz_mail
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty());
                let personal_mail = detail
                    .email
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty());
                match biz_mail {
                    Some(addr) => {
                        email = Some(addr);
                        email_verified = Some(self.secrets.trust_enterprise_email);
                    }
                    None => {
                        email = personal_mail;
                        email_verified = email.as_ref().map(|_| false);
                    }
                }
            }
        }

        Ok(ExternalIdentityClaims {
            subject: ExternalSubject(subject),
            email,
            email_verified,
            display_name,
            username: None,
            avatar_url,
            locale: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{IdentityProviderConfigId, IdentityProviderKey};

    struct StaticToken;
    impl WeComAppTokenSource for StaticToken {
        fn app_access_token(&self) -> Result<String, ProviderError> {
            Ok("corp-tok".into())
        }
    }

    struct StubTransport {
        userinfo_body: Vec<u8>,
        detail_body: Vec<u8>,
    }

    impl HttpTransport for StubTransport {
        fn execute(&self, request: &HttpRequest) -> Result<Vec<u8>, String> {
            if request.url.contains("getuserinfo") {
                Ok(self.userinfo_body.clone())
            } else {
                Ok(self.detail_body.clone())
            }
        }
    }

    fn cfg() -> IdentityProviderConfig {
        IdentityProviderConfig {
            id: IdentityProviderConfigId("cfg_wc".into()),
            provider_key: IdentityProviderKey("org-abc-wecom".into()),
            kind: IdentityProviderKind::WeCom,
            display_name: "WeCom".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            client_id: Some("ww_corp_1".into()),
            enabled: true,
        }
    }

    #[test]
    fn enforces_locked_subject_mode_and_hydrates_optional_detail() {
        let provider = WeComProvider::new(
            WeComSecrets {
                agent_id: "1000002".into(),
                subject_mode: WeComSubjectMode::UserId,
                userinfo_endpoint: None,
                userdetail_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                userinfo_body:
                    br#"{"errcode":0,"userid":"zhangwei","open_userid":"wo_999","user_ticket":"tk-1"}"#
                        .to_vec(),
                detail_body:
                    br#"{"errcode":0,"name":"Zhang Wei","biz_mail":"zw@acme.com"}"#.to_vec(),
            },
            StaticToken,
        );

        let redirect = provider
            .authorization_url(
                &cfg(),
                &AuthorizationUrlRequest {
                    redirect_uri: "https://iam.example/cb".into(),
                    state: "st-3".into(),
                    nonce: None,
                    pkce_challenge: None,
                    scopes: Vec::new(),
                },
            )
            .unwrap();
        assert!(redirect.url.contains("appid=ww_corp_1"));
        assert!(redirect.url.contains("agentid=1000002"));

        let claims = provider
            .exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "code-wc".into(),
                    pkce_verifier: None,
                },
            )
            .unwrap();
        assert_eq!(claims.subject, ExternalSubject("zhangwei".into()));
        assert_eq!(claims.display_name.as_deref(), Some("Zhang Wei"));
        assert_eq!(claims.email.as_deref(), Some("zw@acme.com"));
        assert_eq!(claims.email_verified, Some(false));

        // OpenUserId mode refuses a response that only carries userid.
        let strict_open = WeComProvider::new(
            WeComSecrets {
                agent_id: "1000002".into(),
                subject_mode: WeComSubjectMode::OpenUserId,
                userinfo_endpoint: None,
                userdetail_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                userinfo_body: br#"{"errcode":0,"userid":"zhangwei"}"#.to_vec(),
                detail_body: Vec::new(),
            },
            StaticToken,
        );
        assert!(matches!(
            strict_open.exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "code-wc".into(),
                    pkce_verifier: None,
                },
            ),
            Err(ProviderError::MalformedClaims { .. })
        ));
    }

    #[test]
    fn userid_mode_rejects_open_userid_only_and_direct_token_source_handles_errors() {
        let strict_user = WeComProvider::new(
            WeComSecrets {
                agent_id: "1000002".into(),
                subject_mode: WeComSubjectMode::UserId,
                userinfo_endpoint: None,
                userdetail_endpoint: None,
                trust_enterprise_email: false,
            },
            StubTransport {
                userinfo_body: br#"{"errcode":0,"open_userid":"wo_only"}"#.to_vec(),
                detail_body: Vec::new(),
            },
            StaticToken,
        );
        assert!(matches!(
            strict_user.exchange_callback(
                &cfg(),
                &CallbackExchange {
                    redirect_uri: "https://iam.example/cb".into(),
                    code: "code-wc".into(),
                    pkce_verifier: None,
                },
            ),
            Err(ProviderError::MalformedClaims { .. })
        ));

        struct GetTokenTransport(Vec<u8>);
        impl HttpTransport for GetTokenTransport {
            fn execute(&self, _: &HttpRequest) -> Result<Vec<u8>, String> {
                Ok(self.0.clone())
            }
        }
        let ok_src = DirectWeComAppTokenSource {
            corpid: "ww1".into(),
            corpsecret: "sec".into(),
            token_endpoint: DEFAULT_WECOM_GETTOKEN_ENDPOINT.into(),
            transport: GetTokenTransport(br#"{"errcode":0,"access_token":"corp-live"}"#.to_vec()),
        };
        assert_eq!(ok_src.app_access_token().unwrap(), "corp-live");

        let err_src = DirectWeComAppTokenSource {
            corpid: "ww1".into(),
            corpsecret: "bad".into(),
            token_endpoint: DEFAULT_WECOM_GETTOKEN_ENDPOINT.into(),
            transport: GetTokenTransport(
                br#"{"errcode":40013,"errmsg":"invalid corpid"}"#.to_vec(),
            ),
        };
        assert!(matches!(
            err_src.app_access_token(),
            Err(ProviderError::ExchangeRejected { .. })
        ));
    }
}
