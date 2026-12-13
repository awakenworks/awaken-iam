//! In-memory repository adapters for refresh tokens and access-token `jti`
//! revocations (tests and local dev).

use std::collections::BTreeSet;

use awaken_iam_contract::{
    AccountId, RefreshToken, RefreshTokenChainId, RefreshTokenId, Timestamp,
};
use awaken_iam_core::{
    AccessTokenRevocationRepository, RefreshTokenRepository, RefreshTokenRotation, RepositoryError,
    RepositoryResult,
};

use super::{InMemoryStore, checked_lock};

impl RefreshTokenRepository for InMemoryStore {
    fn create(&self, token: RefreshToken) -> RepositoryResult<()> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        if guard.refresh_tokens.contains_key(&token.id.0) {
            return Err(RepositoryError::Conflict(format!(
                "refresh token {} already exists",
                token.id.0
            )));
        }
        if guard
            .refresh_tokens
            .values()
            .any(|existing| existing.token_hash == token.token_hash)
        {
            return Err(RepositoryError::Conflict(
                "refresh token hash already exists".into(),
            ));
        }
        guard.refresh_tokens.insert(token.id.0.clone(), token);
        Ok(())
    }

    fn get(&self, id: &RefreshTokenId) -> RepositoryResult<Option<RefreshToken>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard.refresh_tokens.get(&id.0).cloned())
    }

    fn get_by_hash(&self, token_hash: &str) -> RepositoryResult<Option<RefreshToken>> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard
            .refresh_tokens
            .values()
            .find(|token| token.token_hash == token_hash)
            .cloned())
    }

    fn list_chain(&self, chain_id: &RefreshTokenChainId) -> RepositoryResult<Vec<RefreshToken>> {
        let guard = checked_lock(&self.identity, "identity")?;
        let mut tokens: Vec<RefreshToken> = guard
            .refresh_tokens
            .values()
            .filter(|token| &token.chain_id == chain_id)
            .cloned()
            .collect();
        tokens.sort_by(|left, right| {
            left.created_at
                .0
                .cmp(&right.created_at.0)
                .then_with(|| left.id.0.cmp(&right.id.0))
        });
        Ok(tokens)
    }

    fn rotate_if_live(
        &self,
        presented_hash: &str,
        successor_id: RefreshTokenId,
        successor_hash: String,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> RepositoryResult<RefreshTokenRotation> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        let Some(token_id) = guard
            .refresh_tokens
            .values()
            .find(|token| token.token_hash == presented_hash)
            .map(|token| token.id.0.clone())
        else {
            return Ok(RefreshTokenRotation::Invalid);
        };

        let existing = guard
            .refresh_tokens
            .get(&token_id)
            .expect("resolved refresh token exists")
            .clone();
        if existing.is_revoked() {
            return Ok(RefreshTokenRotation::Invalid);
        }
        if existing.is_retired() {
            let chain_id = existing.chain_id;
            for token in guard.refresh_tokens.values_mut() {
                if token.chain_id == chain_id && token.revoked_at.is_none() {
                    token.revoked_at = Some(now.clone());
                }
            }
            let revoked_count = guard
                .refresh_tokens
                .values()
                .filter(|token| token.chain_id == chain_id && token.is_revoked())
                .count();
            return Ok(RefreshTokenRotation::ReuseDetected {
                chain_id,
                revoked_count,
            });
        }
        if now.0 >= existing.expires_at.0 {
            return Ok(RefreshTokenRotation::Expired { id: existing.id });
        }

        if guard.refresh_tokens.contains_key(&successor_id.0) {
            return Err(RepositoryError::Conflict(format!(
                "refresh token {} already exists",
                successor_id.0
            )));
        }
        if guard
            .refresh_tokens
            .values()
            .any(|token| token.token_hash == successor_hash)
        {
            return Err(RepositoryError::Conflict(
                "refresh token hash already exists".into(),
            ));
        }

        if let Some(predecessor) = guard.refresh_tokens.get_mut(&token_id) {
            predecessor.rotated_at.get_or_insert(now.clone());
        }

        let successor = RefreshToken {
            id: successor_id,
            chain_id: existing.chain_id,
            account_id: existing.account_id,
            token_hash: successor_hash,
            subject: existing.subject,
            audience: existing.audience,
            scope: existing.scope,
            created_at: now,
            expires_at,
            rotated_at: None,
            revoked_at: None,
            authentication: existing.authentication,
        };
        guard
            .refresh_tokens
            .insert(successor.id.0.clone(), successor.clone());
        Ok(RefreshTokenRotation::Rotated {
            retired_token_id: existing.id,
            successor: Box::new(successor),
        })
    }

    fn revoke_chain(
        &self,
        chain_id: &RefreshTokenChainId,
        now: &Timestamp,
    ) -> RepositoryResult<usize> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        let mut revoked = 0;
        for token in guard.refresh_tokens.values_mut() {
            if &token.chain_id == chain_id && token.revoked_at.is_none() {
                token.revoked_at = Some(now.clone());
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    fn revoke_for_account(
        &self,
        account_id: &AccountId,
        now: &Timestamp,
    ) -> RepositoryResult<usize> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        let mut revoked = 0;
        for token in guard.refresh_tokens.values_mut() {
            if &token.account_id == account_id && token.revoked_at.is_none() {
                token.revoked_at = Some(now.clone());
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    fn revoke_for_account_with_amr(
        &self,
        account_id: &AccountId,
        amr_method: &str,
        now: &Timestamp,
    ) -> RepositoryResult<usize> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        let mut revoked = 0;
        for token in guard.refresh_tokens.values_mut() {
            let has_amr = token
                .authentication
                .as_ref()
                .is_some_and(|auth| auth.amr.iter().any(|method| method == amr_method));
            if &token.account_id == account_id && has_amr && token.revoked_at.is_none() {
                token.revoked_at = Some(now.clone());
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    fn prune_expired(&self, now: &Timestamp) -> RepositoryResult<usize> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        let mut live_chains = BTreeSet::new();
        for token in guard.refresh_tokens.values() {
            if now.0 < token.expires_at.0 {
                live_chains.insert(token.chain_id.0.clone());
            }
        }
        let before = guard.refresh_tokens.len();
        guard
            .refresh_tokens
            .retain(|_, token| live_chains.contains(&token.chain_id.0));
        Ok(before - guard.refresh_tokens.len())
    }
}

impl AccessTokenRevocationRepository for InMemoryStore {
    fn revoke(
        &self,
        jti: &str,
        expires_at_unix_secs: Option<i64>,
        _revoked_at: &Timestamp,
    ) -> RepositoryResult<bool> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        if let Some(existing) = guard.access_revocations.get_mut(jti) {
            match (*existing, expires_at_unix_secs) {
                (None, _) => {}
                (Some(_), None) => *existing = None,
                (Some(prev), Some(next)) => *existing = Some(prev.max(next)),
            }
            return Ok(false);
        }
        guard
            .access_revocations
            .insert(jti.to_owned(), expires_at_unix_secs);
        Ok(true)
    }

    fn is_revoked(&self, jti: &str) -> RepositoryResult<bool> {
        let guard = checked_lock(&self.identity, "identity")?;
        Ok(guard.access_revocations.contains_key(jti))
    }

    fn prune_expired(&self, now_unix_secs: i64) -> RepositoryResult<usize> {
        let mut guard = checked_lock(&self.identity, "identity")?;
        let before = guard.access_revocations.len();
        guard
            .access_revocations
            .retain(|_, exp| exp.is_none_or(|expiry| expiry > now_unix_secs));
        Ok(before - guard.access_revocations.len())
    }
}
