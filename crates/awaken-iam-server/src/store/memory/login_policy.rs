//! In-memory repository adapters for ADR-0032 (tests and local dev).

use awaken_iam_contract::{
    AccountId, IdentityProviderKey, OrgId, OrganizationLoginPolicy, ScopeRef,
};
use awaken_iam_core::{
    LocalPasswordCredential, LocalPasswordRepository, OrganizationLoginPolicyRepository,
    RepositoryError, RepositoryResult, TenantIdpConnection, TenantIdpConnectionRepository,
};

use super::{InMemoryStore, checked_lock, ensure_admitted};

impl LocalPasswordRepository for InMemoryStore {
    fn get_by_identifier(
        &self,
        normalized_identifier: &str,
    ) -> RepositoryResult<Option<LocalPasswordCredential>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard
            .local_passwords
            .values()
            .find(|cred| cred.login_identifier == normalized_identifier)
            .cloned())
    }

    fn get_by_account(
        &self,
        account_id: &AccountId,
    ) -> RepositoryResult<Option<LocalPasswordCredential>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard.local_passwords.get(&account_id.0).cloned())
    }

    fn upsert(&self, credential: LocalPasswordCredential) -> RepositoryResult<()> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        if guard.local_passwords.values().any(|existing| {
            existing.login_identifier == credential.login_identifier
                && existing.account_id != credential.account_id
        }) {
            return Err(RepositoryError::Conflict(format!(
                "duplicate local login identifier {}",
                credential.login_identifier
            )));
        }
        guard
            .local_passwords
            .insert(credential.account_id.0.clone(), credential);
        Ok(())
    }

    fn delete_for_account(&self, account_id: &AccountId) -> RepositoryResult<bool> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        Ok(guard.local_passwords.remove(&account_id.0).is_some())
    }
}

impl OrganizationLoginPolicyRepository for InMemoryStore {
    fn get(&self, org_id: &OrgId) -> RepositoryResult<Option<OrganizationLoginPolicy>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard.org_login_policies.get(&org_id.0).cloned())
    }

    fn find_by_verified_domain(
        &self,
        normalized_domain: &str,
    ) -> RepositoryResult<Option<OrganizationLoginPolicy>> {
        let guard = checked_lock(&self.identity, "identity")?;
        let Some(org_id) = guard.org_verified_domains.get(normalized_domain) else {
            return Ok(None);
        };
        Ok(guard.org_login_policies.get(org_id).cloned())
    }

    fn put(
        &self,
        mut policy: OrganizationLoginPolicy,
        expected_version: Option<u64>,
    ) -> RepositoryResult<OrganizationLoginPolicy> {
        // Canonical lock order: authz -> identity (matches privacy erasure).
        let authz = checked_lock(&self.authz, "authz")?;
        ensure_admitted(
            &authz,
            &[ScopeRef::Org {
                org_id: policy.org_id.clone(),
            }],
            &[],
        )?;
        let mut guard = checked_lock(&self.identity, "identity")?;
        let existing_version = guard
            .org_login_policies
            .get(&policy.org_id.0)
            .map(|p| p.version);
        let next_version = match (existing_version, expected_version) {
            (None, None | Some(0)) => 1,
            (None, Some(expected)) => {
                return Err(RepositoryError::Conflict(format!(
                    "organization login policy does not exist (expected version {expected})"
                )));
            }
            (Some(current), Some(expected)) if current != expected => {
                return Err(RepositoryError::Conflict(format!(
                    "stale organization login policy version: expected {expected}, current {current}"
                )));
            }
            (Some(current), _) => current.saturating_add(1),
        };
        for entry in &policy.verified_domains {
            if let Some(owner) = guard.org_verified_domains.get(&entry.domain)
                && owner != &policy.org_id.0
            {
                return Err(RepositoryError::Conflict(format!(
                    "domain {} is already verified by another organization",
                    entry.domain
                )));
            }
        }
        guard
            .org_verified_domains
            .retain(|_, owner| owner != &policy.org_id.0);
        for entry in &policy.verified_domains {
            guard
                .org_verified_domains
                .insert(entry.domain.clone(), policy.org_id.0.clone());
        }
        policy.version = next_version;
        guard
            .org_login_policies
            .insert(policy.org_id.0.clone(), policy.clone());
        Ok(policy)
    }

    fn delete(&self, org_id: &OrgId) -> RepositoryResult<bool> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        guard
            .org_verified_domains
            .retain(|_, owner| owner != &org_id.0);
        Ok(guard.org_login_policies.remove(&org_id.0).is_some())
    }
}

impl TenantIdpConnectionRepository for InMemoryStore {
    fn get(&self, org_id: &OrgId, id: &str) -> RepositoryResult<Option<TenantIdpConnection>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard
            .tenant_idp_connections
            .get(&(org_id.0.clone(), id.to_owned()))
            .cloned())
    }

    fn get_by_provider_key(
        &self,
        provider_key: &IdentityProviderKey,
    ) -> RepositoryResult<Option<TenantIdpConnection>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard
            .tenant_idp_connections
            .values()
            .find(|conn| &conn.provider_key == provider_key)
            .cloned())
    }

    fn list_for_org(&self, org_id: &OrgId) -> RepositoryResult<Vec<TenantIdpConnection>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard
            .tenant_idp_connections
            .iter()
            .filter(|((owner, _), _)| owner == &org_id.0)
            .map(|(_, conn)| conn.clone())
            .collect())
    }

    fn create(&self, mut connection: TenantIdpConnection) -> RepositoryResult<TenantIdpConnection> {
        // Canonical lock order: authz -> identity (matches privacy erasure).
        let authz = checked_lock(&self.authz, "authz")?;
        ensure_admitted(
            &authz,
            &[ScopeRef::Org {
                org_id: connection.org_id.clone(),
            }],
            &[],
        )?;
        let mut guard = checked_lock(&self.identity, "identity")?;
        let key = (connection.org_id.0.clone(), connection.id.clone());
        if guard.tenant_idp_connections.contains_key(&key)
            || guard
                .tenant_idp_connections
                .values()
                .any(|c| c.provider_key == connection.provider_key)
        {
            return Err(RepositoryError::Conflict(format!(
                "tenant IdP connection {}/{} already exists",
                connection.org_id.0, connection.id
            )));
        }
        connection.version = 1;
        guard.tenant_idp_connections.insert(key, connection.clone());
        Ok(connection)
    }

    fn update(
        &self,
        mut connection: TenantIdpConnection,
        expected_version: u64,
    ) -> RepositoryResult<TenantIdpConnection> {
        // Canonical lock order: authz -> identity (matches privacy erasure).
        let authz = checked_lock(&self.authz, "authz")?;
        ensure_admitted(
            &authz,
            &[ScopeRef::Org {
                org_id: connection.org_id.clone(),
            }],
            &[],
        )?;
        let mut guard = checked_lock(&self.identity, "identity")?;
        let key = (connection.org_id.0.clone(), connection.id.clone());
        let Some(existing) = guard.tenant_idp_connections.get(&key) else {
            return Err(RepositoryError::NotFound(format!(
                "tenant IdP connection {}/{} not found",
                connection.org_id.0, connection.id
            )));
        };
        if existing.version != expected_version {
            return Err(RepositoryError::Conflict(format!(
                "stale tenant IdP connection version: expected {expected_version}, current {}",
                existing.version
            )));
        }
        connection.version = expected_version.saturating_add(1);
        guard.tenant_idp_connections.insert(key, connection.clone());
        Ok(connection)
    }

    fn delete(&self, org_id: &OrgId, id: &str) -> RepositoryResult<bool> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        Ok(guard
            .tenant_idp_connections
            .remove(&(org_id.0.clone(), id.to_owned()))
            .is_some())
    }

    fn delete_for_org(&self, org_id: &OrgId) -> RepositoryResult<u64> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        let before = guard.tenant_idp_connections.len();
        guard
            .tenant_idp_connections
            .retain(|(owner, _), _| owner != &org_id.0);
        Ok((before - guard.tenant_idp_connections.len()) as u64)
    }
}
