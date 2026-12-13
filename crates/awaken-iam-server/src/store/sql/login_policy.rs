//! SQLite/Postgres repository adapters for ADR-0032: local password credentials,
//! organization login policies & verified domains, tenant IdP connections, and
//! the durable self-hosted AEAD envelope key.

use awaken_iam_contract::{
    AccountId, IdentityProviderKey, IdentityProviderKind, OrgId, OrganizationLoginPolicy, ScopeRef,
    Timestamp, VerifiedDomain, WeComSubjectMode,
};
use awaken_iam_core::{
    LocalPasswordCredential, LocalPasswordRepository, OrganizationLoginPolicyRepository,
    RepositoryError, RepositoryResult, TenantIdpConnection, TenantIdpConnectionRepository,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::{SqlConn, SqlParam, SqlRow, SqlStore, json_decode, json_encode, opt, p, req};
use crate::secret_cipher::Aes256GcmEnvelopeCipher;

fn bool_to_param(value: bool) -> SqlParam {
    p(if value { "1" } else { "0" })
}

fn decode_bool(row: &SqlRow, idx: usize, what: &str) -> RepositoryResult<bool> {
    match req(row, idx, what)?.as_str() {
        "0" | "false" | "f" => Ok(false),
        "1" | "true" | "t" => Ok(true),
        other => Err(RepositoryError::Backend(format!(
            "invalid boolean {what}: {other}"
        ))),
    }
}

fn decode_u64(row: &SqlRow, idx: usize, what: &str) -> RepositoryResult<u64> {
    req(row, idx, what)?
        .parse::<u64>()
        .map_err(|err| RepositoryError::Backend(format!("invalid integer {what}: {err}")))
}

fn decode_u32(row: &SqlRow, idx: usize, what: &str) -> RepositoryResult<u32> {
    req(row, idx, what)?
        .parse::<u32>()
        .map_err(|err| RepositoryError::Backend(format!("invalid integer {what}: {err}")))
}

fn decode_local_password(row: &SqlRow) -> RepositoryResult<LocalPasswordCredential> {
    Ok(LocalPasswordCredential {
        account_id: AccountId(req(row, 0, "local_password.account_id")?),
        login_identifier: req(row, 1, "local_password.login_identifier")?,
        password_hash: req(row, 2, "local_password.password_hash")?,
        must_change_password: decode_bool(row, 3, "local_password.must_change_password")?,
        failed_attempts: decode_u32(row, 4, "local_password.failed_attempts")?,
        locked_until: opt(row, 5).map(Timestamp),
        password_updated_at: Timestamp(req(row, 6, "local_password.password_updated_at")?),
        updated_at: Timestamp(req(row, 7, "local_password.updated_at")?),
    })
}

fn decode_tenant_connection(row: &SqlRow) -> RepositoryResult<TenantIdpConnection> {
    let kind: IdentityProviderKind = json_decode(
        &format!("\"{}\"", req(row, 3, "tenant_idp.kind")?),
        "tenant idp kind",
    )?;
    let encrypted_secret = URL_SAFE_NO_PAD
        .decode(req(row, 10, "tenant_idp.encrypted_secret")?)
        .map_err(|err| {
            RepositoryError::Backend(format!("decode tenant idp encrypted_secret: {err}"))
        })?;
    let wecom_subject_mode = opt(row, 13)
        .map(|raw| json_decode::<WeComSubjectMode>(&format!("\"{raw}\""), "wecom subject mode"))
        .transpose()?;
    let scopes: Vec<String> = json_decode(&req(row, 14, "tenant_idp.scopes")?, "tenant scopes")?;
    Ok(TenantIdpConnection {
        org_id: OrgId(req(row, 0, "tenant_idp.org_id")?),
        id: req(row, 1, "tenant_idp.id")?,
        provider_key: IdentityProviderKey(req(row, 2, "tenant_idp.provider_key")?),
        kind,
        display_name: req(row, 4, "tenant_idp.display_name")?,
        issuer_url: opt(row, 5),
        authorization_endpoint: opt(row, 6),
        token_endpoint: opt(row, 7),
        userinfo_endpoint: opt(row, 8),
        client_id: req(row, 9, "tenant_idp.client_id")?,
        encrypted_secret,
        agent_id: opt(row, 11),
        tenant_key: opt(row, 12),
        wecom_subject_mode,
        scopes,
        enabled: decode_bool(row, 15, "tenant_idp.enabled")?,
        version: decode_u64(row, 16, "tenant_idp.version")?,
        updated_at: Timestamp(req(row, 17, "tenant_idp.updated_at")?),
    })
}

fn enum_wire_token<T: serde::Serialize>(value: &T, what: &str) -> RepositoryResult<String> {
    let encoded = json_encode(value, what)?;
    Ok(encoded.trim_matches('"').to_owned())
}

impl<B: SqlConn> SqlStore<B> {
    /// Return the deployment's durable self-hosted AEAD envelope cipher,
    /// persisting `candidate_key` if no envelope key exists yet.
    pub fn durable_envelope_cipher(
        &self,
        candidate_key: [u8; 32],
    ) -> RepositoryResult<Aes256GcmEnvelopeCipher> {
        let table = self.table("envelope_keys");
        let select = format!("SELECT key_material FROM {table} WHERE kid = 'v1'");
        if self.backend.query(&select, &[])?.is_empty() {
            let insert = format!(
                "INSERT INTO {table} (kid, key_material, created_at) VALUES ('v1', ?, ?) \
                 ON CONFLICT (kid) DO NOTHING"
            );
            self.backend.execute(
                &insert,
                &[
                    p(URL_SAFE_NO_PAD.encode(candidate_key)),
                    p(crate::clock::now_timestamp().0),
                ],
            )?;
        }
        let rows = self.backend.query(&select, &[])?;
        let row = rows
            .first()
            .ok_or_else(|| RepositoryError::Backend("envelope key was not persisted".into()))?;
        let raw = req(row, 0, "envelope_key.key_material")?;
        Aes256GcmEnvelopeCipher::from_base64_key(&raw).map_err(RepositoryError::Backend)
    }

    fn load_verified_domains(&self, org_id: &OrgId) -> RepositoryResult<Vec<VerifiedDomain>> {
        let sql = format!(
            "SELECT domain, verified_at FROM {} WHERE org_id = ? ORDER BY domain",
            self.table("org_verified_domains")
        );
        self.backend
            .query(&sql, &[p(org_id.0.clone())])?
            .iter()
            .map(|row| {
                Ok(VerifiedDomain {
                    domain: req(row, 0, "verified_domain.domain")?,
                    verified_at: Timestamp(req(row, 1, "verified_domain.verified_at")?),
                })
            })
            .collect()
    }
}

impl<B: SqlConn> LocalPasswordRepository for SqlStore<B> {
    fn get_by_identifier(
        &self,
        normalized_identifier: &str,
    ) -> RepositoryResult<Option<LocalPasswordCredential>> {
        let sql = format!(
            "SELECT account_id, login_identifier, password_hash, CAST(must_change_password AS TEXT), \
             CAST(failed_attempts AS TEXT), locked_until, password_updated_at, updated_at \
             FROM {} WHERE login_identifier = ?",
            self.table("local_password_credentials")
        );
        self.backend
            .query(&sql, &[p(normalized_identifier)])?
            .first()
            .map(decode_local_password)
            .transpose()
    }

    fn get_by_account(
        &self,
        account_id: &AccountId,
    ) -> RepositoryResult<Option<LocalPasswordCredential>> {
        let sql = format!(
            "SELECT account_id, login_identifier, password_hash, CAST(must_change_password AS TEXT), \
             CAST(failed_attempts AS TEXT), locked_until, password_updated_at, updated_at \
             FROM {} WHERE account_id = ?",
            self.table("local_password_credentials")
        );
        self.backend
            .query(&sql, &[p(account_id.0.clone())])?
            .first()
            .map(decode_local_password)
            .transpose()
    }

    fn upsert(&self, credential: LocalPasswordCredential) -> RepositoryResult<()> {
        let sql = format!(
            "INSERT INTO {t} (account_id, login_identifier, password_hash, must_change_password, \
             failed_attempts, locked_until, password_updated_at, updated_at) \
             VALUES (?, ?, ?, CAST(? AS INTEGER), CAST(? AS INTEGER), ?, ?, ?) \
             ON CONFLICT (account_id) DO UPDATE SET \
             login_identifier = excluded.login_identifier, \
             password_hash = excluded.password_hash, \
             must_change_password = excluded.must_change_password, \
             failed_attempts = excluded.failed_attempts, \
             locked_until = excluded.locked_until, \
             password_updated_at = excluded.password_updated_at, \
             updated_at = excluded.updated_at",
            t = self.table("local_password_credentials")
        );
        self.backend.execute(
            &sql,
            &[
                p(credential.account_id.0),
                p(credential.login_identifier),
                p(credential.password_hash),
                bool_to_param(credential.must_change_password),
                p(credential.failed_attempts.to_string()),
                credential.locked_until.map(|ts| ts.0),
                p(credential.password_updated_at.0),
                p(credential.updated_at.0),
            ],
        )?;
        Ok(())
    }

    fn delete_for_account(&self, account_id: &AccountId) -> RepositoryResult<bool> {
        let sql = format!(
            "DELETE FROM {} WHERE account_id = ?",
            self.table("local_password_credentials")
        );
        Ok(self.backend.execute(&sql, &[p(account_id.0.clone())])? > 0)
    }
}

impl<B: SqlConn> OrganizationLoginPolicyRepository for SqlStore<B> {
    fn get(&self, org_id: &OrgId) -> RepositoryResult<Option<OrganizationLoginPolicy>> {
        let sql = format!(
            "SELECT org_id, CAST(enforce_sso AS TEXT), CAST(allow_local_password AS TEXT), \
             CAST(allow_platform_providers AS TEXT), CAST(public_sso_discovery AS TEXT), \
             CAST(enabled_connection_ids AS TEXT), default_connection_id, \
             CAST(version AS TEXT), updated_at \
             FROM {} WHERE org_id = ?",
            self.table("org_login_policies")
        );
        let rows = self.backend.query(&sql, &[p(org_id.0.clone())])?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let verified_domains = self.load_verified_domains(org_id)?;
        Ok(Some(OrganizationLoginPolicy {
            org_id: OrgId(req(row, 0, "org_login_policy.org_id")?),
            verified_domains,
            enforce_sso: decode_bool(row, 1, "org_login_policy.enforce_sso")?,
            allow_local_password: decode_bool(row, 2, "org_login_policy.allow_local_password")?,
            allow_platform_providers: decode_bool(
                row,
                3,
                "org_login_policy.allow_platform_providers",
            )?,
            public_sso_discovery: decode_bool(row, 4, "org_login_policy.public_sso_discovery")?,
            enabled_connection_ids: json_decode(
                &req(row, 5, "org_login_policy.enabled_connection_ids")?,
                "enabled_connection_ids",
            )?,
            default_connection_id: opt(row, 6),
            version: decode_u64(row, 7, "org_login_policy.version")?,
            updated_at: Timestamp(req(row, 8, "org_login_policy.updated_at")?),
        }))
    }

    fn find_by_verified_domain(
        &self,
        normalized_domain: &str,
    ) -> RepositoryResult<Option<OrganizationLoginPolicy>> {
        let sql = format!(
            "SELECT org_id FROM {} WHERE domain = ?",
            self.table("org_verified_domains")
        );
        let rows = self.backend.query(&sql, &[p(normalized_domain)])?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let org_id = OrgId(req(row, 0, "verified_domain.org_id")?);
        OrganizationLoginPolicyRepository::get(self, &org_id)
    }

    fn put(
        &self,
        mut policy: OrganizationLoginPolicy,
        expected_version: Option<u64>,
    ) -> RepositoryResult<OrganizationLoginPolicy> {
        let policies_table = self.table("org_login_policies");
        let domains_table = self.table("org_verified_domains");
        let enabled_json = json_encode(&policy.enabled_connection_ids, "enabled_connection_ids")?;
        let org_id = policy.org_id.0.clone();

        let org_scope = ScopeRef::Org {
            org_id: policy.org_id.clone(),
        };
        let committed_version = self.with_policy_transaction(|tx, _| {
            self.ensure_scope_admission(tx, std::slice::from_ref(&org_scope), &[])?;
            let select = format!(
                "SELECT CAST(version AS TEXT) FROM {policies_table} WHERE org_id = ?"
            );
            let existing_version = tx
                .query(&select, &[p(org_id.clone())])?
                .first()
                .map(|row| decode_u64(row, 0, "org_login_policy.version"))
                .transpose()?;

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

            if existing_version.is_none() {
                let insert = format!(
                    "INSERT INTO {policies_table} (org_id, enforce_sso, allow_local_password, \
                     allow_platform_providers, public_sso_discovery, enabled_connection_ids, \
                     default_connection_id, version, updated_at) \
                     VALUES (?, CAST(? AS INTEGER), CAST(? AS INTEGER), CAST(? AS INTEGER), \
                     CAST(? AS INTEGER), ?j, ?, CAST(? AS BIGINT), ?)"
                );
                tx.execute(
                    &insert,
                    &[
                        p(org_id.clone()),
                        bool_to_param(policy.enforce_sso),
                        bool_to_param(policy.allow_local_password),
                        bool_to_param(policy.allow_platform_providers),
                        bool_to_param(policy.public_sso_discovery),
                        p(enabled_json.clone()),
                        policy.default_connection_id.clone(),
                        p(next_version.to_string()),
                        p(policy.updated_at.0.clone()),
                    ],
                )?;
            } else {
                let update = format!(
                    "UPDATE {policies_table} SET enforce_sso = CAST(? AS INTEGER), \
                     allow_local_password = CAST(? AS INTEGER), \
                     allow_platform_providers = CAST(? AS INTEGER), \
                     public_sso_discovery = CAST(? AS INTEGER), \
                     enabled_connection_ids = ?j, \
                     default_connection_id = ?, \
                     version = CAST(? AS BIGINT), \
                     updated_at = ? WHERE org_id = ?"
                );
                tx.execute(
                    &update,
                    &[
                        bool_to_param(policy.enforce_sso),
                        bool_to_param(policy.allow_local_password),
                        bool_to_param(policy.allow_platform_providers),
                        bool_to_param(policy.public_sso_discovery),
                        p(enabled_json.clone()),
                        policy.default_connection_id.clone(),
                        p(next_version.to_string()),
                        p(policy.updated_at.0.clone()),
                        p(org_id.clone()),
                    ],
                )?;
            }

            let clear_domains = format!("DELETE FROM {domains_table} WHERE org_id = ?");
            tx.execute(&clear_domains, &[p(org_id.clone())])?;

            let insert_domain = format!(
                "INSERT INTO {domains_table} (domain, org_id, verified_at) VALUES (?, ?, ?)"
            );
            for entry in &policy.verified_domains {
                tx.execute(
                    &insert_domain,
                    &[
                        p(entry.domain.clone()),
                        p(org_id.clone()),
                        p(entry.verified_at.0.clone()),
                    ],
                )?;
            }
            Ok(next_version)
        })?;

        policy.version = committed_version;
        Ok(policy)
    }

    fn delete(&self, org_id: &OrgId) -> RepositoryResult<bool> {
        let policies_table = self.table("org_login_policies");
        let domains_table = self.table("org_verified_domains");
        let id = org_id.0.clone();
        let mut removed = false;
        self.backend.with_transaction(&mut |tx| {
            tx.execute(
                &format!("DELETE FROM {domains_table} WHERE org_id = ?"),
                &[p(id.clone())],
            )?;
            let deleted = tx.execute(
                &format!("DELETE FROM {policies_table} WHERE org_id = ?"),
                &[p(id.clone())],
            )?;
            removed = deleted > 0;
            Ok(())
        })?;
        Ok(removed)
    }
}

impl<B: SqlConn> TenantIdpConnectionRepository for SqlStore<B> {
    fn get(&self, org_id: &OrgId, id: &str) -> RepositoryResult<Option<TenantIdpConnection>> {
        let sql = format!(
            "SELECT org_id, id, provider_key, kind, display_name, issuer_url, \
             authorization_endpoint, token_endpoint, userinfo_endpoint, client_id, \
             encrypted_secret, agent_id, tenant_key, wecom_subject_mode, \
             CAST(scopes AS TEXT), CAST(enabled AS TEXT), CAST(version AS TEXT), updated_at \
             FROM {} WHERE org_id = ? AND id = ?",
            self.table("tenant_idp_connections")
        );
        self.backend
            .query(&sql, &[p(org_id.0.clone()), p(id)])?
            .first()
            .map(decode_tenant_connection)
            .transpose()
    }

    fn get_by_provider_key(
        &self,
        provider_key: &IdentityProviderKey,
    ) -> RepositoryResult<Option<TenantIdpConnection>> {
        let sql = format!(
            "SELECT org_id, id, provider_key, kind, display_name, issuer_url, \
             authorization_endpoint, token_endpoint, userinfo_endpoint, client_id, \
             encrypted_secret, agent_id, tenant_key, wecom_subject_mode, \
             CAST(scopes AS TEXT), CAST(enabled AS TEXT), CAST(version AS TEXT), updated_at \
             FROM {} WHERE provider_key = ?",
            self.table("tenant_idp_connections")
        );
        self.backend
            .query(&sql, &[p(provider_key.0.clone())])?
            .first()
            .map(decode_tenant_connection)
            .transpose()
    }

    fn list_for_org(&self, org_id: &OrgId) -> RepositoryResult<Vec<TenantIdpConnection>> {
        let sql = format!(
            "SELECT org_id, id, provider_key, kind, display_name, issuer_url, \
             authorization_endpoint, token_endpoint, userinfo_endpoint, client_id, \
             encrypted_secret, agent_id, tenant_key, wecom_subject_mode, \
             CAST(scopes AS TEXT), CAST(enabled AS TEXT), CAST(version AS TEXT), updated_at \
             FROM {} WHERE org_id = ? ORDER BY id",
            self.table("tenant_idp_connections")
        );
        self.backend
            .query(&sql, &[p(org_id.0.clone())])?
            .iter()
            .map(decode_tenant_connection)
            .collect()
    }

    fn create(&self, mut connection: TenantIdpConnection) -> RepositoryResult<TenantIdpConnection> {
        connection.version = 1;
        let kind = enum_wire_token(&connection.kind, "tenant idp kind")?;
        let wecom_mode = connection
            .wecom_subject_mode
            .as_ref()
            .map(|m| enum_wire_token(m, "wecom subject mode"))
            .transpose()?;
        let scopes = json_encode(&connection.scopes, "tenant idp scopes")?;
        let secret_b64 = URL_SAFE_NO_PAD.encode(&connection.encrypted_secret);
        let sql = format!(
            "INSERT INTO {t} (org_id, id, provider_key, kind, display_name, issuer_url, \
             authorization_endpoint, token_endpoint, userinfo_endpoint, client_id, \
             encrypted_secret, agent_id, tenant_key, wecom_subject_mode, scopes, enabled, \
             version, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?j, CAST(? AS INTEGER), \
             CAST(? AS BIGINT), ?)",
            t = self.table("tenant_idp_connections")
        );
        let org_scope = ScopeRef::Org {
            org_id: connection.org_id.clone(),
        };
        let params = vec![
            p(connection.org_id.0.clone()),
            p(connection.id.clone()),
            p(connection.provider_key.0.clone()),
            p(kind),
            p(connection.display_name.clone()),
            connection.issuer_url.clone(),
            connection.authorization_endpoint.clone(),
            connection.token_endpoint.clone(),
            connection.userinfo_endpoint.clone(),
            p(connection.client_id.clone()),
            p(secret_b64),
            connection.agent_id.clone(),
            connection.tenant_key.clone(),
            wecom_mode,
            p(scopes),
            bool_to_param(connection.enabled),
            p(connection.version.to_string()),
            p(connection.updated_at.0.clone()),
        ];
        self.with_policy_transaction(|tx, _| {
            self.ensure_scope_admission(tx, std::slice::from_ref(&org_scope), &[])?;
            tx.execute(&sql, &params)?;
            Ok(())
        })?;
        Ok(connection)
    }

    fn update(
        &self,
        mut connection: TenantIdpConnection,
        expected_version: u64,
    ) -> RepositoryResult<TenantIdpConnection> {
        let next_version = expected_version.saturating_add(1);
        let scopes = json_encode(&connection.scopes, "tenant idp scopes")?;
        let secret_b64 = URL_SAFE_NO_PAD.encode(&connection.encrypted_secret);
        let table = self.table("tenant_idp_connections");
        let sql = format!(
            "UPDATE {table} SET display_name = ?, issuer_url = ?, authorization_endpoint = ?, \
             token_endpoint = ?, userinfo_endpoint = ?, client_id = ?, encrypted_secret = ?, \
             agent_id = ?, tenant_key = ?, scopes = ?j, enabled = CAST(? AS INTEGER), \
             version = CAST(? AS BIGINT), updated_at = ? \
             WHERE org_id = ? AND id = ? AND version = CAST(? AS BIGINT)"
        );
        let exists_sql = format!("SELECT id FROM {table} WHERE org_id = ? AND id = ?");
        let org_scope = ScopeRef::Org {
            org_id: connection.org_id.clone(),
        };
        let params = vec![
            p(connection.display_name.clone()),
            connection.issuer_url.clone(),
            connection.authorization_endpoint.clone(),
            connection.token_endpoint.clone(),
            connection.userinfo_endpoint.clone(),
            p(connection.client_id.clone()),
            p(secret_b64),
            connection.agent_id.clone(),
            connection.tenant_key.clone(),
            p(scopes),
            bool_to_param(connection.enabled),
            p(next_version.to_string()),
            p(connection.updated_at.0.clone()),
            p(connection.org_id.0.clone()),
            p(connection.id.clone()),
            p(expected_version.to_string()),
        ];
        let org_id_raw = connection.org_id.0.clone();
        let conn_id_raw = connection.id.clone();
        self.with_policy_transaction(|tx, _| {
            self.ensure_scope_admission(tx, std::slice::from_ref(&org_scope), &[])?;
            let affected = tx.execute(&sql, &params)?;
            if affected == 0 {
                if tx
                    .query(
                        &exists_sql,
                        &[p(org_id_raw.clone()), p(conn_id_raw.clone())],
                    )?
                    .is_empty()
                {
                    return Err(RepositoryError::NotFound(format!(
                        "tenant IdP connection {org_id_raw}/{conn_id_raw} not found"
                    )));
                }
                return Err(RepositoryError::Conflict(format!(
                    "stale tenant IdP connection version (expected {expected_version})"
                )));
            }
            Ok(())
        })?;
        connection.version = next_version;
        Ok(connection)
    }

    fn delete(&self, org_id: &OrgId, id: &str) -> RepositoryResult<bool> {
        let sql = format!(
            "DELETE FROM {} WHERE org_id = ? AND id = ?",
            self.table("tenant_idp_connections")
        );
        Ok(self.backend.execute(&sql, &[p(org_id.0.clone()), p(id)])? > 0)
    }

    fn delete_for_org(&self, org_id: &OrgId) -> RepositoryResult<u64> {
        let sql = format!(
            "DELETE FROM {} WHERE org_id = ?",
            self.table("tenant_idp_connections")
        );
        self.backend.execute(&sql, &[p(org_id.0.clone())])
    }
}
