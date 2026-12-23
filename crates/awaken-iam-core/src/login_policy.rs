//! Multi-tenant login policy evaluation, verified-domain ownership, and dynamic
//! tenant IdP connection domain model (ADR-0032).

use std::collections::BTreeSet;

use awaken_iam_contract::{
    AMR_FEDERATED, ClientLoginPolicy, IdentityProviderKey, IdentityProviderKind,
    LoginDiscoveryMode, LoginDiscoveryOption, LoginDiscoveryResponse, OrgId,
    OrganizationLoginPolicy, TenantIdpConnectionView, Timestamp, WeComSubjectMode,
};
use sha2::{Digest, Sha256};

use crate::RepositoryResult;

/// Consumer/public email domains that no single organization may claim exclusively.
const PUBLIC_EMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "yahoo.com",
    "qq.com",
    "foxmail.com",
    "163.com",
    "126.com",
    "yeah.net",
    "sina.com",
    "sohu.com",
    "aliyun.com",
    "proton.me",
    "protonmail.com",
];

/// Domain invariant violations for [`OrganizationLoginPolicy`] and
/// [`TenantIdpConnection`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoginPolicyError {
    #[error("organization id must not be empty")]
    EmptyOrgId,
    #[error("invalid DNS domain `{domain}`")]
    InvalidDomain { domain: String },
    #[error("public email domain `{domain}` cannot be claimed by an organization")]
    PublicEmailDomainForbidden { domain: String },
    #[error("duplicate domain `{domain}` in policy")]
    DuplicateDomain { domain: String },
    #[error("enforce_sso requires at least one enabled SSO/IM connection")]
    EnforceSsoRequiresConnection,
    #[error("enforce_sso cannot be combined with allow_local_password")]
    EnforceSsoForbidsPassword,
    #[error("enforce_sso cannot be combined with allow_platform_providers")]
    EnforceSsoForbidsPlatformProviders,
    #[error("default_connection_id `{connection_id}` must be in enabled_connection_ids")]
    DefaultConnectionNotEnabled { connection_id: String },
    #[error("invalid connection configuration: {reason}")]
    InvalidConnection { reason: &'static str },
}

/// Normalize and validate a DNS domain (lowercase ASCII labels, no trailing dot).
pub fn normalize_domain(raw: &str) -> Result<String, LoginPolicyError> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return Err(LoginPolicyError::InvalidDomain {
            domain: raw.to_owned(),
        });
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(LoginPolicyError::InvalidDomain {
                domain: raw.to_owned(),
            });
        }
    }
    Ok(domain)
}

/// Returns whether `normalized_domain` is a well-known consumer email provider.
pub fn is_public_email_domain(normalized_domain: &str) -> bool {
    PUBLIC_EMAIL_DOMAINS.contains(&normalized_domain)
}

/// Extract and normalize the domain part from an email address (`local@domain`)
/// or bare domain string. Returns `None` if malformed.
pub fn extract_email_domain(identifier: &str) -> Option<String> {
    let trimmed = identifier.trim();
    let candidate = match trimmed.rsplit_once('@') {
        Some((local, domain)) if !local.is_empty() && !local.contains('@') => domain,
        Some(_) => return None,
        None => trimmed,
    };
    normalize_domain(candidate).ok()
}

/// Validate all domain invariants on an [`OrganizationLoginPolicy`].
pub fn validate_organization_login_policy(
    policy: &OrganizationLoginPolicy,
) -> Result<(), LoginPolicyError> {
    if policy.org_id.0.trim().is_empty() || policy.org_id.0.trim() != policy.org_id.0 {
        return Err(LoginPolicyError::EmptyOrgId);
    }
    let mut seen_domains = BTreeSet::new();
    for entry in &policy.verified_domains {
        let normalized = normalize_domain(&entry.domain)?;
        if normalized != entry.domain {
            return Err(LoginPolicyError::InvalidDomain {
                domain: entry.domain.clone(),
            });
        }
        if is_public_email_domain(&normalized) {
            return Err(LoginPolicyError::PublicEmailDomainForbidden { domain: normalized });
        }
        if !seen_domains.insert(normalized.clone()) {
            return Err(LoginPolicyError::DuplicateDomain { domain: normalized });
        }
    }
    if policy.enforce_sso {
        if policy.enabled_connection_ids.is_empty() {
            return Err(LoginPolicyError::EnforceSsoRequiresConnection);
        }
        if policy.allow_local_password {
            return Err(LoginPolicyError::EnforceSsoForbidsPassword);
        }
        if policy.allow_platform_providers {
            return Err(LoginPolicyError::EnforceSsoForbidsPlatformProviders);
        }
    }
    if let Some(default_id) = &policy.default_connection_id
        && !policy.enabled_connection_ids.contains(default_id)
    {
        return Err(LoginPolicyError::DefaultConnectionNotEnabled {
            connection_id: default_id.clone(),
        });
    }
    Ok(())
}

/// Deterministic, tenant-isolated provider key for a tenant IdP connection.
///
/// Format: `org-<12 hex chars of sha256(org_id)>-<sanitized connection_id>`.
/// Distinct orgs can never collide on `provider_key`, isolating `(provider_key, subject)`.
pub fn tenant_provider_key(org_id: &OrgId, connection_id: &str) -> IdentityProviderKey {
    let digest = Sha256::digest(org_id.0.as_bytes());
    let mut prefix = String::with_capacity(12);
    for byte in &digest[..6] {
        prefix.push_str(&format!("{byte:02x}"));
    }
    IdentityProviderKey(format!("org-{prefix}-{connection_id}"))
}

/// Validate a connection id (lowercase ASCII path segment, 1..=48 chars).
pub fn is_valid_connection_id(id: &str) -> bool {
    (1..=48).contains(&id.len())
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Authenticated envelope encryption port for tenant upstream IdP secrets.
///
/// Keeps `awaken-iam-core` free of concrete KMS or cipher implementations.
pub trait SecretEnvelopeCipher: Send + Sync {
    /// Encrypt `plaintext` bound to authenticated associated data `aad`.
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String>;
    /// Authenticate and decrypt `ciphertext` bound to `aad`.
    fn open(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String>;
}

/// Stored tenant-owned upstream IdP connection aggregate (ADR-0032).
///
/// Secret bytes are stored exclusively as AEAD ciphertext and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct TenantIdpConnection {
    pub id: String,
    pub org_id: OrgId,
    pub provider_key: IdentityProviderKey,
    pub kind: IdentityProviderKind,
    pub display_name: String,
    pub issuer_url: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    /// AEAD-encrypted client/app secret bytes; never exposed to contract views.
    pub encrypted_secret: Vec<u8>,
    pub agent_id: Option<String>,
    pub tenant_key: Option<String>,
    pub wecom_subject_mode: Option<WeComSubjectMode>,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub version: u64,
    pub updated_at: Timestamp,
}

impl std::fmt::Debug for TenantIdpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantIdpConnection")
            .field("id", &self.id)
            .field("org_id", &self.org_id)
            .field("provider_key", &self.provider_key)
            .field("kind", &self.kind)
            .field("display_name", &self.display_name)
            .field("client_id", &self.client_id)
            .field("encrypted_secret", &"[redacted]")
            .field("enabled", &self.enabled)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl TenantIdpConnection {
    /// Validate structural invariants for this connection's provider family.
    pub fn validate(&self) -> Result<(), LoginPolicyError> {
        if self.org_id.0.trim().is_empty() || self.org_id.0.trim() != self.org_id.0 {
            return Err(LoginPolicyError::EmptyOrgId);
        }
        if !is_valid_connection_id(&self.id) {
            return Err(LoginPolicyError::InvalidConnection {
                reason: "connection id must be 1-48 lowercase ASCII letters, digits, '-' or '_'",
            });
        }
        if self.provider_key != tenant_provider_key(&self.org_id, &self.id) {
            return Err(LoginPolicyError::InvalidConnection {
                reason: "provider_key does not match tenant connection coordinate",
            });
        }
        if self.display_name.trim().is_empty() || self.display_name.len() > 160 {
            return Err(LoginPolicyError::InvalidConnection {
                reason: "display_name must be 1-160 non-blank characters",
            });
        }
        if self.client_id.trim().is_empty() || self.client_id.len() > 256 {
            return Err(LoginPolicyError::InvalidConnection {
                reason: "client_id must be 1-256 non-blank characters",
            });
        }
        if self.encrypted_secret.is_empty() {
            return Err(LoginPolicyError::InvalidConnection {
                reason: "encrypted secret must not be empty",
            });
        }
        match self.kind {
            IdentityProviderKind::Oidc | IdentityProviderKind::OAuth2 => {
                if self
                    .issuer_url
                    .as_deref()
                    .is_none_or(|url| !is_safe_endpoint(url))
                    && self
                        .authorization_endpoint
                        .as_deref()
                        .is_none_or(|url| !is_safe_endpoint(url))
                {
                    return Err(LoginPolicyError::InvalidConnection {
                        reason: "OIDC/OAuth2 connection requires HTTPS issuer_url or endpoints",
                    });
                }
            }
            IdentityProviderKind::Feishu
            | IdentityProviderKind::DingTalk
            | IdentityProviderKind::WeChatOpen => {}
            IdentityProviderKind::WeCom => {
                if self.wecom_subject_mode.is_none() {
                    return Err(LoginPolicyError::InvalidConnection {
                        reason: "WeCom connection must lock wecom_subject_mode (user_id or open_user_id)",
                    });
                }
                if self.agent_id.as_deref().is_none_or(|v| v.trim().is_empty()) {
                    return Err(LoginPolicyError::InvalidConnection {
                        reason: "WeCom connection requires agent_id",
                    });
                }
            }
            IdentityProviderKind::Fake | IdentityProviderKind::WechatMiniProgram => {
                return Err(LoginPolicyError::InvalidConnection {
                    reason: "unsupported tenant connection provider kind",
                });
            }
        }
        for url in [
            self.issuer_url.as_deref(),
            self.authorization_endpoint.as_deref(),
            self.token_endpoint.as_deref(),
            self.userinfo_endpoint.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !is_safe_endpoint(url) {
                return Err(LoginPolicyError::InvalidConnection {
                    reason: "provider endpoints must use HTTPS (or loopback HTTP in dev)",
                });
            }
        }
        Ok(())
    }

    /// Associated authenticated data binding ciphertext to this exact tenant row.
    pub fn secret_aad(&self) -> Vec<u8> {
        format!(
            "awaken-iam:tenant-idp:{}:{}:{}",
            self.org_id.0, self.id, self.provider_key.0
        )
        .into_bytes()
    }

    /// Project this connection into its secret-free wire view.
    pub fn to_view(&self, iam_issuer: &str) -> TenantIdpConnectionView {
        let base = iam_issuer.trim_end_matches('/');
        TenantIdpConnectionView {
            id: self.id.clone(),
            org_id: self.org_id.clone(),
            provider_key: self.provider_key.clone(),
            kind: self.kind,
            display_name: self.display_name.clone(),
            issuer_url: self.issuer_url.clone(),
            authorization_endpoint: self.authorization_endpoint.clone(),
            token_endpoint: self.token_endpoint.clone(),
            userinfo_endpoint: self.userinfo_endpoint.clone(),
            client_id: self.client_id.clone(),
            agent_id: self.agent_id.clone(),
            tenant_key: self.tenant_key.clone(),
            wecom_subject_mode: self.wecom_subject_mode,
            scopes: self.scopes.clone(),
            callback_uri: format!("{base}/v1/auth/callback/{}", self.provider_key.0),
            credential_configured: !self.encrypted_secret.is_empty(),
            enabled: self.enabled,
            version: self.version,
            updated_at: self.updated_at.clone(),
        }
    }
}

fn is_safe_endpoint(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed != value || trimmed.len() > 2048 || trimmed.contains('#') {
        return false;
    }
    trimmed.starts_with("https://")
        || trimmed.starts_with("http://127.0.0.1:")
        || trimmed.starts_with("http://localhost:")
}

/// Effective authentication decision computed across the 3 orthogonal axes:
/// Platform defaults, Organization policy, and Client policy (ADR-0032).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLoginPolicy {
    pub enforce_sso: bool,
    pub allow_local_password: bool,
    pub allow_platform_providers: bool,
    pub org_connections: Vec<LoginDiscoveryOption>,
    pub default_connection_id: Option<String>,
}

/// Pure 3-axis evaluator: `Candidate(Platform, Org) ∩ ClientLoginPolicy`.
///
/// Invariant: a client can narrow options, never weaken `org_policy.enforce_sso`.
pub fn evaluate_login_policy(
    platform_allow_local_password: bool,
    client_policy: &ClientLoginPolicy,
    org_policy: Option<&OrganizationLoginPolicy>,
    org_connections: &[TenantIdpConnection],
) -> EffectiveLoginPolicy {
    match org_policy {
        Some(policy) => {
            let enabled_set: BTreeSet<&str> = policy
                .enabled_connection_ids
                .iter()
                .map(String::as_str)
                .collect();
            let options: Vec<LoginDiscoveryOption> = if client_policy.allow_org_sso {
                org_connections
                    .iter()
                    .filter(|conn| {
                        conn.org_id == policy.org_id
                            && conn.enabled
                            && enabled_set.contains(conn.id.as_str())
                    })
                    .map(|conn| LoginDiscoveryOption {
                        id: conn.id.clone(),
                        provider_kind: conn.kind,
                        label: conn.display_name.clone(),
                        login_path: format!("/v1/auth/login/{}", conn.provider_key.0),
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let allow_local_password = !policy.enforce_sso
                && policy.allow_local_password
                && client_policy.allow_local_password;
            let allow_platform_providers = !policy.enforce_sso
                && policy.allow_platform_providers
                && client_policy.allow_platform_providers;
            let default_connection_id = policy
                .default_connection_id
                .as_ref()
                .filter(|id| options.iter().any(|opt| &opt.id == *id))
                .cloned();
            EffectiveLoginPolicy {
                enforce_sso: policy.enforce_sso,
                allow_local_password,
                allow_platform_providers,
                org_connections: options,
                default_connection_id,
            }
        }
        None => EffectiveLoginPolicy {
            enforce_sso: false,
            allow_local_password: platform_allow_local_password
                && client_policy.allow_local_password,
            allow_platform_providers: client_policy.allow_platform_providers,
            org_connections: Vec::new(),
            default_connection_id: None,
        },
    }
}

/// Produce the anti-enumeration [`LoginDiscoveryResponse`] for an unauthenticated
/// discovery request.
///
/// Only verified organizations with `public_sso_discovery == true` and at least
/// one eligible connection advertise SSO options; every other case collapses to
/// [`LoginDiscoveryResponse::neutral`].
pub fn build_discovery_response(
    client_policy: &ClientLoginPolicy,
    org_policy: Option<&OrganizationLoginPolicy>,
    org_connections: &[TenantIdpConnection],
) -> LoginDiscoveryResponse {
    let Some(policy) = org_policy else {
        return LoginDiscoveryResponse::neutral();
    };
    if !policy.public_sso_discovery {
        return LoginDiscoveryResponse::neutral();
    }
    let effective = evaluate_login_policy(false, client_policy, Some(policy), org_connections);
    if effective.org_connections.is_empty() {
        return LoginDiscoveryResponse::neutral();
    }
    LoginDiscoveryResponse {
        mode: LoginDiscoveryMode::Sso,
        enforce_sso: effective.enforce_sso,
        options: effective.org_connections,
    }
}

/// Verify whether a live session's `amr` claims satisfy an organization's
/// `enforce_sso` requirement.
pub fn session_satisfies_org_policy(
    session_amr: &[String],
    org_policy: &OrganizationLoginPolicy,
) -> bool {
    if !org_policy.enforce_sso {
        return true;
    }
    session_amr.iter().any(|method| method == AMR_FEDERATED)
}

/// Persistence contract for [`OrganizationLoginPolicy`] (in `iam.identity`).
pub trait OrganizationLoginPolicyRepository: Send + Sync {
    /// Load one organization's login policy, or `None` when not configured.
    fn get(&self, org_id: &OrgId) -> RepositoryResult<Option<OrganizationLoginPolicy>>;
    /// Lookup an organization policy by an exact normalized verified domain.
    fn find_by_verified_domain(
        &self,
        normalized_domain: &str,
    ) -> RepositoryResult<Option<OrganizationLoginPolicy>>;
    /// Atomically persist or replace the policy and its verified domains.
    ///
    /// Fails with `RepositoryError::Conflict` if `expected_version` does not
    /// match the stored version or if any verified domain is already owned by
    /// another organization.
    fn put(
        &self,
        policy: OrganizationLoginPolicy,
        expected_version: Option<u64>,
    ) -> RepositoryResult<OrganizationLoginPolicy>;
    /// Delete the organization's policy and release its verified domains.
    fn delete(&self, org_id: &OrgId) -> RepositoryResult<bool>;
}

/// Persistence contract for [`TenantIdpConnection`] (in `iam.identity`).
pub trait TenantIdpConnectionRepository: Send + Sync {
    fn get(&self, org_id: &OrgId, id: &str) -> RepositoryResult<Option<TenantIdpConnection>>;
    fn get_by_provider_key(
        &self,
        provider_key: &IdentityProviderKey,
    ) -> RepositoryResult<Option<TenantIdpConnection>>;
    fn list_for_org(&self, org_id: &OrgId) -> RepositoryResult<Vec<TenantIdpConnection>>;
    fn create(&self, connection: TenantIdpConnection) -> RepositoryResult<TenantIdpConnection>;
    fn update(
        &self,
        connection: TenantIdpConnection,
        expected_version: u64,
    ) -> RepositoryResult<TenantIdpConnection>;
    fn delete(&self, org_id: &OrgId, id: &str) -> RepositoryResult<bool>;
    fn delete_for_org(&self, org_id: &OrgId) -> RepositoryResult<u64>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::VerifiedDomain;

    fn ts() -> Timestamp {
        Timestamp("2026-12-13T00:00:00Z".into())
    }

    fn feishu_conn(org: &str, id: &str) -> TenantIdpConnection {
        let org_id = OrgId(org.into());
        TenantIdpConnection {
            id: id.into(),
            provider_key: tenant_provider_key(&org_id, id),
            org_id,
            kind: IdentityProviderKind::Feishu,
            display_name: "Feishu".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            client_id: "cli_123".into(),
            encrypted_secret: vec![1, 2, 3],
            agent_id: None,
            tenant_key: Some("tenant_a".into()),
            wecom_subject_mode: None,
            scopes: Vec::new(),
            enabled: true,
            version: 1,
            updated_at: ts(),
        }
    }

    #[test]
    fn enforces_policy_invariants_and_rejects_public_domains() {
        let mut policy = OrganizationLoginPolicy {
            org_id: OrgId("acme".into()),
            verified_domains: vec![VerifiedDomain {
                domain: "gmail.com".into(),
                verified_at: ts(),
            }],
            enforce_sso: false,
            allow_local_password: false,
            allow_platform_providers: true,
            public_sso_discovery: true,
            enabled_connection_ids: vec!["feishu-main".into()],
            default_connection_id: Some("feishu-main".into()),
            version: 1,
            updated_at: ts(),
        };
        assert_eq!(
            validate_organization_login_policy(&policy),
            Err(LoginPolicyError::PublicEmailDomainForbidden {
                domain: "gmail.com".into()
            })
        );

        policy.verified_domains[0].domain = "acme.com".into();
        policy.enforce_sso = true;
        policy.allow_local_password = true;
        assert_eq!(
            validate_organization_login_policy(&policy),
            Err(LoginPolicyError::EnforceSsoForbidsPassword)
        );

        policy.allow_local_password = false;
        policy.allow_platform_providers = false;
        assert!(validate_organization_login_policy(&policy).is_ok());
    }

    #[test]
    fn three_axis_evaluator_intersects_client_and_enforces_sso() {
        let conn = feishu_conn("acme", "feishu-main");
        let policy = OrganizationLoginPolicy {
            org_id: OrgId("acme".into()),
            verified_domains: vec![VerifiedDomain {
                domain: "acme.com".into(),
                verified_at: ts(),
            }],
            enforce_sso: true,
            allow_local_password: false,
            allow_platform_providers: false,
            public_sso_discovery: true,
            enabled_connection_ids: vec!["feishu-main".into()],
            default_connection_id: Some("feishu-main".into()),
            version: 1,
            updated_at: ts(),
        };

        // Even if platform & client allow password, org enforce_sso blocks it.
        let eff = evaluate_login_policy(
            true,
            &ClientLoginPolicy::default(),
            Some(&policy),
            std::slice::from_ref(&conn),
        );
        assert!(eff.enforce_sso);
        assert!(!eff.allow_local_password);
        assert!(!eff.allow_platform_providers);
        assert_eq!(eff.org_connections.len(), 1);

        // A C-side client disabling org SSO narrows options to empty (fail-closed).
        let consumer_client = ClientLoginPolicy {
            allow_org_sso: false,
            ..Default::default()
        };
        let eff = evaluate_login_policy(
            true,
            &consumer_client,
            Some(&policy),
            std::slice::from_ref(&conn),
        );
        assert!(eff.org_connections.is_empty());
        assert!(!eff.allow_local_password);

        // Private discovery collapses to neutral anti-enumeration response.
        let mut private = policy.clone();
        private.public_sso_discovery = false;
        assert_eq!(
            build_discovery_response(&ClientLoginPolicy::default(), Some(&private), &[conn]),
            LoginDiscoveryResponse::neutral()
        );
    }

    #[test]
    fn session_compliance_checks_federated_amr_when_sso_enforced() {
        let policy = OrganizationLoginPolicy {
            org_id: OrgId("acme".into()),
            verified_domains: Vec::new(),
            enforce_sso: true,
            allow_local_password: false,
            allow_platform_providers: false,
            public_sso_discovery: false,
            enabled_connection_ids: vec!["feishu".into()],
            default_connection_id: None,
            version: 1,
            updated_at: ts(),
        };
        assert!(!session_satisfies_org_policy(&["pwd".into()], &policy));
        assert!(!session_satisfies_org_policy(&[], &policy));
        assert!(session_satisfies_org_policy(
            &[AMR_FEDERATED.into()],
            &policy
        ));
    }

    #[test]
    fn domain_normalization_and_policy_decision_table_boundaries() {
        // Domain boundary values
        assert_eq!(normalize_domain("  ACME.COM. ").unwrap(), "acme.com");
        assert!(normalize_domain(&format!("{}.com", "a".repeat(63))).is_ok());
        assert!(normalize_domain(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(normalize_domain("localhost").is_err());
        assert!(normalize_domain("-bad.com").is_err());
        assert!(normalize_domain("bad-.com").is_err());
        assert!(normalize_domain("a..b.com").is_err());
        assert_eq!(
            extract_email_domain("User@Sub.Acme.COM"),
            Some("sub.acme.com".into())
        );
        assert_eq!(extract_email_domain("@acme.com"), None);
        assert_eq!(extract_email_domain("a@b@acme.com"), None);

        // Enforce SSO with empty connections -> rejected
        let empty_sso = OrganizationLoginPolicy {
            org_id: OrgId("acme".into()),
            verified_domains: Vec::new(),
            enforce_sso: true,
            allow_local_password: false,
            allow_platform_providers: false,
            public_sso_discovery: false,
            enabled_connection_ids: Vec::new(),
            default_connection_id: None,
            version: 1,
            updated_at: ts(),
        };
        assert_eq!(
            validate_organization_login_policy(&empty_sso),
            Err(LoginPolicyError::EnforceSsoRequiresConnection)
        );

        // Default connection outside enabled list -> rejected
        let bad_default = OrganizationLoginPolicy {
            org_id: OrgId("acme".into()),
            verified_domains: Vec::new(),
            enforce_sso: false,
            allow_local_password: true,
            allow_platform_providers: true,
            public_sso_discovery: false,
            enabled_connection_ids: vec!["c1".into()],
            default_connection_id: Some("c2".into()),
            version: 1,
            updated_at: ts(),
        };
        assert_eq!(
            validate_organization_login_policy(&bad_default),
            Err(LoginPolicyError::DefaultConnectionNotEnabled {
                connection_id: "c2".into()
            })
        );

        // Distinct orgs with identical connection id produce distinct provider keys
        assert_ne!(
            tenant_provider_key(&OrgId("org-a".into()), "feishu"),
            tenant_provider_key(&OrgId("org-b".into()), "feishu")
        );
    }
}
