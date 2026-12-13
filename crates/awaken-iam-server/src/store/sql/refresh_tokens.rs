//! SQLite/Postgres repository adapters for durable refresh tokens and
//! access-token `jti` revocations (`IDENTITY_0011`).

use awaken_iam_contract::{
    AccountId, RefreshToken, RefreshTokenChainId, RefreshTokenId, Timestamp, UserAuthentication,
};
use awaken_iam_core::{
    AccessTokenRevocationRepository, RefreshTokenRepository, RefreshTokenRotation, RepositoryError,
    RepositoryResult,
};

use super::{SqlConn, SqlRow, SqlStore, SqlTransaction, json_decode, json_encode, opt, p, req};

const REFRESH_SELECT_COLUMNS: &str = "\
id, chain_id, account_id, token_hash, subject, audience, \
CAST(scope AS TEXT), created_at, expires_at, rotated_at, revoked_at, \
CAST(authentication AS TEXT)";

fn decode_refresh_token(row: &SqlRow) -> RepositoryResult<RefreshToken> {
    let authentication = match opt(row, 11) {
        Some(raw) => Some(json_decode::<UserAuthentication>(
            &raw,
            "refresh_token.authentication",
        )?),
        None => None,
    };
    Ok(RefreshToken {
        id: RefreshTokenId(req(row, 0, "refresh_token.id")?),
        chain_id: RefreshTokenChainId(req(row, 1, "refresh_token.chain_id")?),
        account_id: AccountId(req(row, 2, "refresh_token.account_id")?),
        token_hash: req(row, 3, "refresh_token.token_hash")?,
        subject: req(row, 4, "refresh_token.subject")?,
        audience: req(row, 5, "refresh_token.audience")?,
        scope: json_decode(&req(row, 6, "refresh_token.scope")?, "refresh_token.scope")?,
        created_at: Timestamp(req(row, 7, "refresh_token.created_at")?),
        expires_at: Timestamp(req(row, 8, "refresh_token.expires_at")?),
        rotated_at: opt(row, 9).map(Timestamp),
        revoked_at: opt(row, 10).map(Timestamp),
        authentication,
    })
}

fn insert_refresh_token_tx(
    tx: &mut dyn SqlTransaction,
    table: &str,
    token: &RefreshToken,
) -> RepositoryResult<()> {
    let scope_json = json_encode(&token.scope, "refresh_token.scope")?;
    let auth_json = token
        .authentication
        .as_ref()
        .map(|auth| json_encode(auth, "refresh_token.authentication"))
        .transpose()?;
    let sql = format!(
        "INSERT INTO {table} \
         (id, chain_id, account_id, token_hash, subject, audience, scope, \
          created_at, expires_at, rotated_at, revoked_at, authentication) \
         VALUES (?, ?, ?, ?, ?, ?, ?j, ?, ?, ?, ?, ?j)"
    );
    tx.execute(
        &sql,
        &[
            p(token.id.0.clone()),
            p(token.chain_id.0.clone()),
            p(token.account_id.0.clone()),
            p(token.token_hash.clone()),
            p(token.subject.clone()),
            p(token.audience.clone()),
            p(scope_json),
            p(token.created_at.0.clone()),
            p(token.expires_at.0.clone()),
            token.rotated_at.as_ref().map(|ts| ts.0.clone()),
            token.revoked_at.as_ref().map(|ts| ts.0.clone()),
            auth_json,
        ],
    )?;
    Ok(())
}

fn revoke_chain_and_count_tx(
    tx: &mut dyn SqlTransaction,
    table: &str,
    chain_id: &RefreshTokenChainId,
    now: &Timestamp,
) -> RepositoryResult<usize> {
    tx.execute(
        &format!("UPDATE {table} SET revoked_at = ? WHERE chain_id = ? AND revoked_at IS NULL"),
        &[p(now.0.clone()), p(chain_id.0.clone())],
    )?;
    let rows = tx.query(
        &format!(
            "SELECT CAST(COUNT(*) AS TEXT) FROM {table} \
             WHERE chain_id = ? AND revoked_at IS NOT NULL"
        ),
        &[p(chain_id.0.clone())],
    )?;
    let count = rows
        .first()
        .map(|row| req(row, 0, "refresh_token.revoked_count"))
        .transpose()?
        .unwrap_or_else(|| "0".to_owned())
        .parse::<usize>()
        .map_err(|err| RepositoryError::Backend(format!("decode revoked_count: {err}")))?;
    Ok(count)
}

impl<B: SqlConn> RefreshTokenRepository for SqlStore<B> {
    fn create(&self, token: RefreshToken) -> RepositoryResult<()> {
        let table = self.table("refresh_tokens");
        let scope_json = json_encode(&token.scope, "refresh_token.scope")?;
        let auth_json = token
            .authentication
            .as_ref()
            .map(|auth| json_encode(auth, "refresh_token.authentication"))
            .transpose()?;
        let sql = format!(
            "INSERT INTO {table} \
             (id, chain_id, account_id, token_hash, subject, audience, scope, \
              created_at, expires_at, rotated_at, revoked_at, authentication) \
             VALUES (?, ?, ?, ?, ?, ?, ?j, ?, ?, ?, ?, ?j)"
        );
        self.backend.execute(
            &sql,
            &[
                p(token.id.0),
                p(token.chain_id.0),
                p(token.account_id.0),
                p(token.token_hash),
                p(token.subject),
                p(token.audience),
                p(scope_json),
                p(token.created_at.0),
                p(token.expires_at.0),
                token.rotated_at.map(|ts| ts.0),
                token.revoked_at.map(|ts| ts.0),
                auth_json,
            ],
        )?;
        Ok(())
    }

    fn get(&self, id: &RefreshTokenId) -> RepositoryResult<Option<RefreshToken>> {
        let sql = format!(
            "SELECT {REFRESH_SELECT_COLUMNS} FROM {} WHERE id = ?",
            self.table("refresh_tokens")
        );
        self.backend
            .query(&sql, &[p(id.0.clone())])?
            .first()
            .map(decode_refresh_token)
            .transpose()
    }

    fn get_by_hash(&self, token_hash: &str) -> RepositoryResult<Option<RefreshToken>> {
        let sql = format!(
            "SELECT {REFRESH_SELECT_COLUMNS} FROM {} WHERE token_hash = ?",
            self.table("refresh_tokens")
        );
        self.backend
            .query(&sql, &[p(token_hash)])?
            .first()
            .map(decode_refresh_token)
            .transpose()
    }

    fn list_chain(&self, chain_id: &RefreshTokenChainId) -> RepositoryResult<Vec<RefreshToken>> {
        let sql = format!(
            "SELECT {REFRESH_SELECT_COLUMNS} FROM {} \
             WHERE chain_id = ? ORDER BY created_at, id",
            self.table("refresh_tokens")
        );
        self.backend
            .query(&sql, &[p(chain_id.0.clone())])?
            .iter()
            .map(decode_refresh_token)
            .collect()
    }

    fn rotate_if_live(
        &self,
        presented_hash: &str,
        successor_id: RefreshTokenId,
        successor_hash: String,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> RepositoryResult<RefreshTokenRotation> {
        let table = self.table("refresh_tokens");
        let presented_hash = presented_hash.to_owned();
        let mut outcome = RefreshTokenRotation::Invalid;

        self.backend.with_transaction(&mut |tx| {
            let select =
                format!("SELECT {REFRESH_SELECT_COLUMNS} FROM {table} WHERE token_hash = ?");
            let Some(row) = tx
                .query(&select, &[p(presented_hash.clone())])?
                .into_iter()
                .next()
            else {
                outcome = RefreshTokenRotation::Invalid;
                return Ok(());
            };
            let token = decode_refresh_token(&row)?;
            if token.is_revoked() {
                outcome = RefreshTokenRotation::Invalid;
                return Ok(());
            }
            if token.is_retired() {
                let revoked_count = revoke_chain_and_count_tx(tx, &table, &token.chain_id, &now)?;
                outcome = RefreshTokenRotation::ReuseDetected {
                    chain_id: token.chain_id,
                    revoked_count,
                };
                return Ok(());
            }
            if now.0 >= token.expires_at.0 {
                outcome = RefreshTokenRotation::Expired { id: token.id };
                return Ok(());
            }

            let affected = tx.execute(
                &format!(
                    "UPDATE {table} SET rotated_at = ? \
                     WHERE id = ? AND rotated_at IS NULL AND revoked_at IS NULL"
                ),
                &[p(now.0.clone()), p(token.id.0.clone())],
            )?;
            if affected == 0 {
                // Another concurrent transaction retired or revoked this token first.
                let reread = tx
                    .query(
                        &format!("SELECT {REFRESH_SELECT_COLUMNS} FROM {table} WHERE id = ?"),
                        &[p(token.id.0.clone())],
                    )?
                    .into_iter()
                    .next()
                    .map(|row| decode_refresh_token(&row))
                    .transpose()?;
                match reread {
                    Some(current) if current.is_retired() && !current.is_revoked() => {
                        let revoked_count =
                            revoke_chain_and_count_tx(tx, &table, &current.chain_id, &now)?;
                        outcome = RefreshTokenRotation::ReuseDetected {
                            chain_id: current.chain_id,
                            revoked_count,
                        };
                    }
                    _ => {
                        outcome = RefreshTokenRotation::Invalid;
                    }
                }
                return Ok(());
            }

            let successor = RefreshToken {
                id: successor_id.clone(),
                chain_id: token.chain_id,
                account_id: token.account_id,
                token_hash: successor_hash.clone(),
                subject: token.subject,
                audience: token.audience,
                scope: token.scope,
                created_at: now.clone(),
                expires_at: expires_at.clone(),
                rotated_at: None,
                revoked_at: None,
                authentication: token.authentication,
            };
            insert_refresh_token_tx(tx, &table, &successor)?;
            outcome = RefreshTokenRotation::Rotated {
                retired_token_id: token.id,
                successor: Box::new(successor),
            };
            Ok(())
        })?;

        Ok(outcome)
    }

    fn revoke_chain(
        &self,
        chain_id: &RefreshTokenChainId,
        now: &Timestamp,
    ) -> RepositoryResult<usize> {
        let sql = format!(
            "UPDATE {} SET revoked_at = ? WHERE chain_id = ? AND revoked_at IS NULL",
            self.table("refresh_tokens")
        );
        let affected = self
            .backend
            .execute(&sql, &[p(now.0.clone()), p(chain_id.0.clone())])?;
        Ok(affected as usize)
    }

    fn revoke_for_account(
        &self,
        account_id: &AccountId,
        now: &Timestamp,
    ) -> RepositoryResult<usize> {
        let sql = format!(
            "UPDATE {} SET revoked_at = ? WHERE account_id = ? AND revoked_at IS NULL",
            self.table("refresh_tokens")
        );
        let affected = self
            .backend
            .execute(&sql, &[p(now.0.clone()), p(account_id.0.clone())])?;
        Ok(affected as usize)
    }

    fn revoke_for_account_with_amr(
        &self,
        account_id: &AccountId,
        amr_method: &str,
        now: &Timestamp,
    ) -> RepositoryResult<usize> {
        let table = self.table("refresh_tokens");
        let account_id = account_id.0.clone();
        let amr_method = amr_method.to_owned();
        let now_str = now.0.clone();
        let mut revoked = 0usize;

        self.backend.with_transaction(&mut |tx| {
            let rows = tx.query(
                &format!(
                    "SELECT id, CAST(authentication AS TEXT) FROM {table} \
                     WHERE account_id = ? AND revoked_at IS NULL AND authentication IS NOT NULL"
                ),
                &[p(account_id.clone())],
            )?;
            let mut matching_ids = Vec::new();
            for row in rows {
                let id = req(&row, 0, "refresh_token.id")?;
                if let Some(raw_auth) = opt(&row, 1) {
                    let auth: UserAuthentication =
                        json_decode(&raw_auth, "refresh_token.authentication")?;
                    if auth.amr.iter().any(|method| method == &amr_method) {
                        matching_ids.push(id);
                    }
                }
            }
            let update_sql =
                format!("UPDATE {table} SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL");
            for id in matching_ids {
                revoked += tx.execute(&update_sql, &[p(now_str.clone()), p(id)])? as usize;
            }
            Ok(())
        })?;

        Ok(revoked)
    }

    fn prune_expired(&self, now: &Timestamp) -> RepositoryResult<usize> {
        let table = self.table("refresh_tokens");
        let sql = format!(
            "DELETE FROM {table} WHERE chain_id IN (\
                SELECT chain_id FROM {table} GROUP BY chain_id HAVING MAX(expires_at) <= ?\
             )"
        );
        let affected = self.backend.execute(&sql, &[p(now.0.clone())])?;
        Ok(affected as usize)
    }
}

impl<B: SqlConn> AccessTokenRevocationRepository for SqlStore<B> {
    fn revoke(
        &self,
        jti: &str,
        expires_at_unix_secs: Option<i64>,
        revoked_at: &Timestamp,
    ) -> RepositoryResult<bool> {
        let table = self.table("access_token_revocations");
        let jti = jti.to_owned();
        let revoked_at = revoked_at.0.clone();
        let mut newly_added = false;

        self.backend.with_transaction(&mut |tx| {
            let existed = !tx
                .query(
                    &format!("SELECT jti FROM {table} WHERE jti = ?"),
                    &[p(jti.clone())],
                )?
                .is_empty();
            tx.execute(
                &format!(
                    "INSERT INTO {table} (jti, expires_at_unix_secs, revoked_at) \
                     VALUES (?, CAST(? AS BIGINT), ?) \
                     ON CONFLICT (jti) DO UPDATE SET expires_at_unix_secs = CASE \
                       WHEN {table}.expires_at_unix_secs IS NULL \
                         OR excluded.expires_at_unix_secs IS NULL THEN NULL \
                       WHEN excluded.expires_at_unix_secs > {table}.expires_at_unix_secs \
                         THEN excluded.expires_at_unix_secs \
                       ELSE {table}.expires_at_unix_secs END"
                ),
                &[
                    p(jti.clone()),
                    expires_at_unix_secs.map(|v| v.to_string()),
                    p(revoked_at.clone()),
                ],
            )?;
            newly_added = !existed;
            Ok(())
        })?;

        Ok(newly_added)
    }

    fn is_revoked(&self, jti: &str) -> RepositoryResult<bool> {
        let sql = format!(
            "SELECT jti FROM {} WHERE jti = ?",
            self.table("access_token_revocations")
        );
        Ok(!self.backend.query(&sql, &[p(jti)])?.is_empty())
    }

    fn prune_expired(&self, now_unix_secs: i64) -> RepositoryResult<usize> {
        let sql = format!(
            "DELETE FROM {} \
             WHERE expires_at_unix_secs IS NOT NULL \
               AND expires_at_unix_secs <= CAST(? AS BIGINT)",
            self.table("access_token_revocations")
        );
        let affected = self
            .backend
            .execute(&sql, &[p(now_unix_secs.to_string())])?;
        Ok(affected as usize)
    }
}
