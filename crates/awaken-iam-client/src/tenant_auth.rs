//! Typed ADR-0032 tenant authentication, local-password, IdP-connection, and
//! self-observation (`/v1/me/scoped-roles`) client capability.

use awaken_iam_contract::{
    AccountId, AdminSetLocalPasswordRequest, ChangeLocalPasswordRequest, ClientLoginPolicy,
    ConnectionSubjectMapping, ConnectionSubjectsQuery, CreateTenantIdpConnection,
    LocalPasswordLoginRequest, LocalPasswordLoginResponse, LocalPasswordStatusView,
    LoginDiscoveryRequest, LoginDiscoveryResponse, MeScopedRolesView, OrgId,
    OrganizationLoginPolicy, ScopedRolesQuery, TenantIdpConnectionView,
    UpdateOrganizationLoginPolicy, UpdateTenantIdpConnection,
};

use crate::{RemoteError, RemoteIamClient};

/// Transport capability for ADR-0032 public login discovery, local password
/// flows, `/v1/me/scoped-roles` self observation, and administrative tenant
/// login / IdP connection management.
pub trait TenantAuthTransport {
    /// `POST /v1/auth/discover`: anti-enumeration public login discovery.
    fn discover_login(
        &self,
        request: &LoginDiscoveryRequest,
    ) -> Result<LoginDiscoveryResponse, RemoteError>;

    /// `POST /v1/auth/local-password/login`: built-in local password sign-in.
    fn local_password_login(
        &self,
        request: &LocalPasswordLoginRequest,
    ) -> Result<LocalPasswordLoginResponse, RemoteError>;

    /// `POST /v1/auth/local-password/change`: self-service password rotation
    /// authenticated by the caller's live IAM session `Cookie` header value.
    fn change_local_password(
        &self,
        session_cookie: &str,
        request: &ChangeLocalPasswordRequest,
    ) -> Result<LocalPasswordStatusView, RemoteError>;

    /// `GET /v1/me/scoped-roles`: caller's non-authoritative scoped-role and
    /// group-membership projection using their direct account Bearer token.
    fn me_scoped_roles(
        &self,
        bearer_token: &str,
        query: &ScopedRolesQuery,
    ) -> Result<MeScopedRolesView, RemoteError>;

    /// `GET /v1/admin/orgs/{org_id}/login-policy`: read an organization's login
    /// policy, returning `Ok(None)` when unconfigured (`404`).
    fn get_org_login_policy(
        &self,
        org_id: &OrgId,
    ) -> Result<Option<OrganizationLoginPolicy>, RemoteError>;

    /// `PUT /v1/admin/orgs/{org_id}/login-policy`: create or update an
    /// organization's login policy.
    fn put_org_login_policy(
        &self,
        org_id: &OrgId,
        request: &UpdateOrganizationLoginPolicy,
    ) -> Result<OrganizationLoginPolicy, RemoteError>;

    /// `GET /v1/admin/orgs/{org_id}/idp-connections`: list all tenant-owned
    /// upstream IdP connections for `org_id`.
    fn list_tenant_idp_connections(
        &self,
        org_id: &OrgId,
    ) -> Result<Vec<TenantIdpConnectionView>, RemoteError>;

    /// `POST /v1/admin/orgs/{org_id}/idp-connections`: create a tenant-owned
    /// upstream IdP connection.
    fn create_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        request: &CreateTenantIdpConnection,
    ) -> Result<TenantIdpConnectionView, RemoteError>;

    /// `PUT /v1/admin/orgs/{org_id}/idp-connections/{id}`: update a tenant-owned
    /// upstream IdP connection.
    fn update_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        connection_id: &str,
        request: &UpdateTenantIdpConnection,
    ) -> Result<TenantIdpConnectionView, RemoteError>;

    /// `DELETE /v1/admin/orgs/{org_id}/idp-connections/{id}`: remove a
    /// tenant-owned upstream IdP connection.
    fn delete_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        connection_id: &str,
    ) -> Result<(), RemoteError>;

    /// `POST /v1/admin/orgs/{org_id}/connection-subjects/query`: query bounded
    /// `(account_id, external_subject)` mappings for one org-owned connection.
    fn query_connection_subjects(
        &self,
        org_id: &OrgId,
        query: &ConnectionSubjectsQuery,
    ) -> Result<Vec<ConnectionSubjectMapping>, RemoteError>;

    /// `POST /v1/admin/accounts/{account_id}/local-password`: provision or reset
    /// an account's local password credential.
    fn admin_set_local_password(
        &self,
        account_id: &AccountId,
        request: &AdminSetLocalPasswordRequest,
    ) -> Result<LocalPasswordStatusView, RemoteError>;

    /// `DELETE /v1/admin/accounts/{account_id}/local-password`: remove an
    /// account's local password credential.
    fn admin_delete_local_password(&self, account_id: &AccountId) -> Result<(), RemoteError>;

    /// `GET /v1/admin/accounts/{account_id}/local-password`: read an account's
    /// local password status projection, returning `Ok(None)` on `404`.
    fn admin_get_local_password_status(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<LocalPasswordStatusView>, RemoteError>;

    /// `PUT /v1/admin/oauth-clients/{id}/login-policy`: replace an OAuth
    /// client's authentication admission policy.
    fn update_oauth_client_login_policy(
        &self,
        client_id: &str,
        policy: &ClientLoginPolicy,
    ) -> Result<ClientLoginPolicy, RemoteError>;
}

fn require_non_empty(value: &str, label: &str) -> Result<(), RemoteError> {
    if value.trim().is_empty() {
        return Err(RemoteError::new(format!("{label} must not be empty")));
    }
    Ok(())
}

impl<T: TenantAuthTransport> RemoteIamClient<T> {
    /// Discover safe public login options for an identifier, org, or client.
    pub fn discover_login(
        &self,
        request: &LoginDiscoveryRequest,
    ) -> Result<LoginDiscoveryResponse, RemoteError> {
        self.transport().discover_login(request)
    }

    /// Authenticate with a built-in local password credential.
    pub fn local_password_login(
        &self,
        request: &LocalPasswordLoginRequest,
    ) -> Result<LocalPasswordLoginResponse, RemoteError> {
        self.transport().local_password_login(request)
    }

    /// Rotate the signed-in account's local password using its live IAM session cookie.
    pub fn change_local_password(
        &self,
        session_cookie: &str,
        request: &ChangeLocalPasswordRequest,
    ) -> Result<LocalPasswordStatusView, RemoteError> {
        require_non_empty(session_cookie, "session_cookie")?;
        self.transport()
            .change_local_password(session_cookie, request)
    }

    /// Fetch the caller's read-only scoped-role and group-membership projection.
    pub fn me_scoped_roles(
        &self,
        bearer_token: &str,
        query: &ScopedRolesQuery,
    ) -> Result<MeScopedRolesView, RemoteError> {
        require_non_empty(bearer_token, "bearer_token")?;
        query
            .validate()
            .map_err(|detail| RemoteError::new(detail.to_owned()))?;
        self.transport().me_scoped_roles(bearer_token, query)
    }

    /// Read an organization's login policy (`Ok(None)` if not yet configured).
    pub fn get_org_login_policy(
        &self,
        org_id: &OrgId,
    ) -> Result<Option<OrganizationLoginPolicy>, RemoteError> {
        require_non_empty(&org_id.0, "org_id")?;
        self.transport().get_org_login_policy(org_id)
    }

    /// Create or replace an organization's login policy.
    pub fn put_org_login_policy(
        &self,
        org_id: &OrgId,
        request: &UpdateOrganizationLoginPolicy,
    ) -> Result<OrganizationLoginPolicy, RemoteError> {
        require_non_empty(&org_id.0, "org_id")?;
        self.transport().put_org_login_policy(org_id, request)
    }

    /// List all tenant-owned upstream IdP connections configured for `org_id`.
    pub fn list_tenant_idp_connections(
        &self,
        org_id: &OrgId,
    ) -> Result<Vec<TenantIdpConnectionView>, RemoteError> {
        require_non_empty(&org_id.0, "org_id")?;
        self.transport().list_tenant_idp_connections(org_id)
    }

    /// Create a new tenant-owned upstream IdP connection under `org_id`.
    pub fn create_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        request: &CreateTenantIdpConnection,
    ) -> Result<TenantIdpConnectionView, RemoteError> {
        require_non_empty(&org_id.0, "org_id")?;
        self.transport()
            .create_tenant_idp_connection(org_id, request)
    }

    /// Update an existing tenant-owned upstream IdP connection.
    pub fn update_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        connection_id: &str,
        request: &UpdateTenantIdpConnection,
    ) -> Result<TenantIdpConnectionView, RemoteError> {
        require_non_empty(&org_id.0, "org_id")?;
        require_non_empty(connection_id, "connection_id")?;
        self.transport()
            .update_tenant_idp_connection(org_id, connection_id, request)
    }

    /// Delete a tenant-owned upstream IdP connection.
    pub fn delete_tenant_idp_connection(
        &self,
        org_id: &OrgId,
        connection_id: &str,
    ) -> Result<(), RemoteError> {
        require_non_empty(&org_id.0, "org_id")?;
        require_non_empty(connection_id, "connection_id")?;
        self.transport()
            .delete_tenant_idp_connection(org_id, connection_id)
    }

    /// Query bounded `(account_id, external_subject)` mappings for one connection.
    pub fn query_connection_subjects(
        &self,
        org_id: &OrgId,
        query: &ConnectionSubjectsQuery,
    ) -> Result<Vec<ConnectionSubjectMapping>, RemoteError> {
        require_non_empty(&org_id.0, "org_id")?;
        require_non_empty(&query.connection_id, "connection_id")?;
        self.transport().query_connection_subjects(org_id, query)
    }

    /// Administratively set or reset an account's local password credential.
    pub fn admin_set_local_password(
        &self,
        account_id: &AccountId,
        request: &AdminSetLocalPasswordRequest,
    ) -> Result<LocalPasswordStatusView, RemoteError> {
        require_non_empty(&account_id.0, "account_id")?;
        self.transport()
            .admin_set_local_password(account_id, request)
    }

    /// Administratively delete an account's local password credential.
    pub fn admin_delete_local_password(&self, account_id: &AccountId) -> Result<(), RemoteError> {
        require_non_empty(&account_id.0, "account_id")?;
        self.transport().admin_delete_local_password(account_id)
    }

    /// Administratively read an account's local password status projection.
    pub fn admin_get_local_password_status(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<LocalPasswordStatusView>, RemoteError> {
        require_non_empty(&account_id.0, "account_id")?;
        self.transport().admin_get_local_password_status(account_id)
    }

    /// Replace an OAuth client's login admission policy.
    pub fn update_oauth_client_login_policy(
        &self,
        client_id: &str,
        policy: &ClientLoginPolicy,
    ) -> Result<ClientLoginPolicy, RemoteError> {
        require_non_empty(client_id, "client_id")?;
        self.transport()
            .update_oauth_client_login_policy(client_id, policy)
    }
}
