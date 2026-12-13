//! Wire credential parsing and policy allow-list for the standalone daemon's
//! guarded administrative and product-projection routes.

use std::collections::HashMap;

use awaken_iam_contract::ProductId;

/// Prefix of the cleartext credential an `x-api-key` admin key carries.
pub const ADMIN_API_KEY_PREFIX: &str = "sk-ant-admin";

/// A presented admin or product credential, recognised by shape on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCredential {
    /// An `x-api-key: sk-ant-admin...` admin key.
    ApiKey(String),
    /// An `Authorization: Bearer <token>` credential.
    Bearer(String),
}

impl AdminCredential {
    /// Recognise an admin credential from the `x-api-key` and `Authorization`
    /// header values. `x-api-key` takes precedence; a non-`Bearer`
    /// authorization or an `x-api-key` without [`ADMIN_API_KEY_PREFIX`] is not
    /// recognised.
    pub fn from_headers(x_api_key: Option<&str>, authorization: Option<&str>) -> Option<Self> {
        if let Some(key) = x_api_key
            && key.starts_with(ADMIN_API_KEY_PREFIX)
        {
            return Some(AdminCredential::ApiKey(key.to_owned()));
        }
        let token = authorization?.strip_prefix("Bearer ")?.trim();
        if token.is_empty() {
            return None;
        }
        Some(AdminCredential::Bearer(token.to_owned()))
    }
}

/// Who may administer policy over the wire.
///
/// AuthN/AuthZ for the admin seam: a presented [`AdminCredential`] is accepted
/// only when its token is in this allow-list. An empty policy fails closed —
/// every admin call is rejected — so a daemon started without an admin secret
/// never silently exposes an unauthenticated control plane.
#[derive(Debug, Clone, Default)]
pub struct AdminAuthPolicy {
    accepted: HashMap<String, DirectoryCredentialAccess>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DirectoryCredentialAccess {
    Administrator,
    Product(ProductId),
}

impl AdminAuthPolicy {
    /// Accept exactly the given credential tokens (the `x-api-key` admin key or
    /// `Authorization: Bearer` value). No token means deny-all.
    pub fn new(tokens: impl IntoIterator<Item = String>) -> Self {
        Self {
            accepted: tokens
                .into_iter()
                .filter(|token| !token.is_empty())
                .map(|token| (token, DirectoryCredentialAccess::Administrator))
                .collect(),
        }
    }

    /// Add one credential that may ensure and query only its own product spaces.
    pub fn with_product_token(mut self, product_id: ProductId, token: impl Into<String>) -> Self {
        let token = token.into();
        if !token.is_empty() {
            self.accepted
                .insert(token, DirectoryCredentialAccess::Product(product_id));
        }
        self
    }

    /// Resolve a configured product credential through the native matcher.
    /// An unrestricted administrator is deliberately not a product principal;
    /// embedded hosts must not infer an arbitrary product from that authority.
    pub fn authenticated_product(&self, credential: &AdminCredential) -> Option<&ProductId> {
        match self.access(credential) {
            Some(DirectoryCredentialAccess::Product(product)) => Some(product),
            Some(DirectoryCredentialAccess::Administrator) | None => None,
        }
    }

    /// A policy that rejects every admin caller (the secure default before an
    /// admin secret is configured).
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub(super) fn access(
        &self,
        credential: &AdminCredential,
    ) -> Option<&DirectoryCredentialAccess> {
        let token = match credential {
            AdminCredential::ApiKey(token) | AdminCredential::Bearer(token) => token,
        };
        self.accepted.get(token)
    }

    /// Whether `credential` carries unrestricted administration authority.
    #[cfg(test)]
    pub(super) fn accepts(&self, credential: &AdminCredential) -> bool {
        self.access(credential) == Some(&DirectoryCredentialAccess::Administrator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_from_headers_prefers_prefixed_api_key_over_bearer() {
        let cred =
            AdminCredential::from_headers(Some("sk-ant-admin-abc"), Some("Bearer something"));
        assert_eq!(
            cred,
            Some(AdminCredential::ApiKey("sk-ant-admin-abc".into()))
        );

        let cred = AdminCredential::from_headers(Some("sk-ant-user"), Some("Bearer tok"));
        assert_eq!(cred, Some(AdminCredential::Bearer("tok".into())));

        assert_eq!(AdminCredential::from_headers(None, Some("Basic x")), None);
        assert_eq!(AdminCredential::from_headers(None, None), None);
    }
}
