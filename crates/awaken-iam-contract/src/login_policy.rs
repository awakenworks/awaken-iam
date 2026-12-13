//! Multi-tenant login policy, anti-enumeration discovery, built-in local
//! password authentication, and dynamic tenant IdP connection contracts
//! (ADR-0032).

use serde::{Deserialize, Serialize};

use crate::{
    AccountId, ExternalSubject, IdentityProviderKey, IdentityProviderKind, OrgId, Timestamp,
};

/// Downstream product-level authentication admission policy attached to a
/// registered OAuth client.
///
/// A client may narrow which authentication families are accepted on its login
/// surface, but can never weaken an organization's `enforce_sso` requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientLoginPolicy {
    /// Permit organization-owned SSO and enterprise IM connections.
    #[serde(default = "default_true")]
    pub allow_org_sso: bool,
    /// Permit deployment-wide platform identity providers (e.g. Google/GitHub).
    #[serde(default = "default_true")]
    pub allow_platform_providers: bool,
    /// Permit built-in Argon2id local password authentication when policy allows.
    #[serde(default = "default_true")]
    pub allow_local_password: bool,
    /// Optional organization pin for single-tenant or dedicated product clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_org_id: Option<OrgId>,
}

const fn default_true() -> bool {
    true
}

impl Default for ClientLoginPolicy {
    fn default() -> Self {
        Self {
            allow_org_sso: true,
            allow_platform_providers: true,
            allow_local_password: true,
            pinned_org_id: None,
        }
    }
}

impl ClientLoginPolicy {
    /// Returns whether this policy matches the unconstrained backward-compatible default.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Verified email domain claimed exclusively by one organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedDomain {
    /// Canonical lowercase DNS domain (e.g. `acme.com`).
    pub domain: String,
    /// Timestamp when domain ownership was recorded/verified.
    pub verified_at: Timestamp,
}

/// Organization-scoped authentication policy aggregate view (ADR-0032).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationLoginPolicy {
    pub org_id: OrgId,
    #[serde(default)]
    pub verified_domains: Vec<VerifiedDomain>,
    /// When `true`, local passwords and platform providers are refused and
    /// sessions accessing this organization must carry federated authentication.
    #[serde(default)]
    pub enforce_sso: bool,
    /// Explicit opt-in for built-in local password authentication (fail-closed default).
    #[serde(default)]
    pub allow_local_password: bool,
    /// Whether deployment-wide platform providers remain permitted for this org.
    #[serde(default = "default_true")]
    pub allow_platform_providers: bool,
    /// Explicit opt-in to advertise SSO options on unauthenticated `POST /v1/auth/discover`.
    #[serde(default)]
    pub public_sso_discovery: bool,
    /// Organization-owned connection identifiers currently enabled for login.
    #[serde(default)]
    pub enabled_connection_ids: Vec<String>,
    /// Optional default connection selected automatically when redirecting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_connection_id: Option<String>,
    /// Optimistic-concurrency revision counter (1 on initial save, +1 per update).
    pub version: u64,
    pub updated_at: Timestamp,
}

/// Administrative command to replace an organization's login policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrganizationLoginPolicy {
    #[serde(default)]
    pub verified_domains: Vec<String>,
    #[serde(default)]
    pub enforce_sso: bool,
    #[serde(default)]
    pub allow_local_password: bool,
    #[serde(default = "default_true")]
    pub allow_platform_providers: bool,
    #[serde(default)]
    pub public_sso_discovery: bool,
    #[serde(default)]
    pub enabled_connection_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_connection_id: Option<String>,
    /// Optional optimistic-concurrency version last read by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<u64>,
}

/// Public anti-enumeration login discovery request (`POST /v1/auth/discover`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginDiscoveryRequest {
    /// User email or domain hint (e.g. `zhangwei@acme.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// Optional explicit organization id (e.g. from a dedicated subdomain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<OrgId>,
    /// Optional downstream OAuth `client_id` to intersect `ClientLoginPolicy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// Coarse discovery mode returned by `POST /v1/auth/discover`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginDiscoveryMode {
    /// Uniform neutral response for unknown, unverified, or non-public domains.
    Standard,
    /// Verified organization with `public_sso_discovery = true` and active options.
    Sso,
}

/// Safe public login option returned when discovery selects an organization SSO route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginDiscoveryOption {
    pub id: String,
    pub provider_kind: IdentityProviderKind,
    pub label: String,
    /// Relative IAM login path (e.g. `/v1/auth/login/{provider_key}`).
    pub login_path: String,
}

/// Uniform anti-enumeration response from `POST /v1/auth/discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginDiscoveryResponse {
    pub mode: LoginDiscoveryMode,
    pub enforce_sso: bool,
    #[serde(default)]
    pub options: Vec<LoginDiscoveryOption>,
}

impl LoginDiscoveryResponse {
    /// Uniform neutral response preventing customer/domain enumeration.
    pub fn neutral() -> Self {
        Self {
            mode: LoginDiscoveryMode::Standard,
            enforce_sso: false,
            options: Vec::new(),
        }
    }
}

/// Built-in local password sign-in request (`POST /v1/auth/local-password/login`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPasswordLoginRequest {
    pub identifier: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<OrgId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

impl std::fmt::Debug for LocalPasswordLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPasswordLoginRequest")
            .field("identifier", &self.identifier)
            .field("password", &"[redacted]")
            .field("return_to", &self.return_to)
            .field("org_id", &self.org_id)
            .field("client_id", &self.client_id)
            .finish()
    }
}

/// Outcome status of a local password sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalPasswordLoginStatus {
    Authenticated,
    PasswordChangeRequired,
}

/// Response returned after establishing a local password session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPasswordLoginResponse {
    pub status: LocalPasswordLoginStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_password_path: Option<String>,
}

/// Self-service password rotation request (`POST /v1/auth/local-password/change`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeLocalPasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

impl std::fmt::Debug for ChangeLocalPasswordRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeLocalPasswordRequest")
            .field("current_password", &"[redacted]")
            .field("new_password", &"[redacted]")
            .finish()
    }
}

/// Admin command to provision or reset an account's local password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSetLocalPasswordRequest {
    pub login_identifier: String,
    pub password: String,
    #[serde(default = "default_true")]
    pub must_change_password: bool,
}

impl std::fmt::Debug for AdminSetLocalPasswordRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminSetLocalPasswordRequest")
            .field("login_identifier", &self.login_identifier)
            .field("password", &"[redacted]")
            .field("must_change_password", &self.must_change_password)
            .finish()
    }
}

/// Secret-free projection of a local password credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPasswordStatusView {
    pub account_id: AccountId,
    pub login_identifier: String,
    pub must_change_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<Timestamp>,
    pub password_updated_at: Timestamp,
}

/// Deterministic subject mode locked on a WeCom connection to prevent identity splits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeComSubjectMode {
    /// Internal corp app (`UserId` / `userid`).
    UserId,
    /// Third-party / ISV app (`open_userid`).
    OpenUserId,
}

/// Secret-free public view of a tenant-owned upstream IdP connection (ADR-0032).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantIdpConnectionView {
    pub id: String,
    pub org_id: OrgId,
    pub provider_key: IdentityProviderKey,
    pub kind: IdentityProviderKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    /// WeCom `agentid` (required for WeCom corp QR/OAuth).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Feishu `tenant_key`, DingTalk `corpId`, or WeCom `corpid` metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_key: Option<String>,
    /// Locked subject mode for WeCom connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wecom_subject_mode: Option<WeComSubjectMode>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub callback_uri: String,
    pub credential_configured: bool,
    pub enabled: bool,
    pub version: u64,
    pub updated_at: Timestamp,
}

/// Admin command to create a tenant-owned IdP connection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenantIdpConnection {
    pub id: String,
    pub kind: IdentityProviderKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    pub client_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wecom_subject_mode: Option<WeComSubjectMode>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl std::fmt::Debug for CreateTenantIdpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateTenantIdpConnection")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("display_name", &self.display_name)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

/// Admin command to update a tenant-owned IdP connection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantIdpConnection {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    /// Omit to retain the currently encrypted secret; supply to rotate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_key: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub expected_version: u64,
}

impl std::fmt::Debug for UpdateTenantIdpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateTenantIdpConnection")
            .field("display_name", &self.display_name)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("enabled", &self.enabled)
            .field("expected_version", &self.expected_version)
            .finish_non_exhaustive()
    }
}

/// Narrow org-scoped query for member subjects under one org-owned connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionSubjectsQuery {
    pub connection_id: String,
}

/// Secret-free, privacy-bounded `(account_id, external_subject)` projection for
/// one organization-owned connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSubjectMapping {
    pub account_id: AccountId,
    pub external_subject: ExternalSubject,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bearing_commands_redact_secrets_in_debug() {
        let sample_input = ["redaction", "probe", "one"].join("-");
        let req = LocalPasswordLoginRequest {
            identifier: "ada@acme.com".into(),
            password: sample_input.clone(),
            return_to: None,
            org_id: None,
            client_id: None,
        };
        let rendered = format!("{req:?}");
        assert!(!rendered.contains(&sample_input));
        assert!(rendered.contains("[redacted]"));

        let sample_cred = ["redaction", "probe", "two"].join("_");
        let conn = CreateTenantIdpConnection {
            id: "feishu-main".into(),
            kind: IdentityProviderKind::Feishu,
            display_name: "Feishu".into(),
            issuer_url: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            client_id: "cli_123".into(),
            client_secret: sample_cred.clone(),
            agent_id: None,
            tenant_key: Some("tenant_1".into()),
            wecom_subject_mode: None,
            scopes: Vec::new(),
            enabled: true,
        };
        let rendered = format!("{conn:?}");
        assert!(!rendered.contains(&sample_cred));
    }

    #[test]
    fn client_login_policy_defaults_backward_compatibly() {
        let policy: ClientLoginPolicy = serde_json::from_str("{}").unwrap();
        assert!(policy.is_default());
        assert!(policy.allow_org_sso);
        assert!(policy.allow_platform_providers);
        assert!(policy.allow_local_password);
        assert!(policy.pinned_org_id.is_none());
    }
}
