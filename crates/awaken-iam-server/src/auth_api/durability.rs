//! Durable refresh-token, access-token revocation, audit-sink, and refresh
//! login-policy helpers for [`AuthApi`].

use awaken_iam_contract::{
    AMR_PASSWORD, AccountId, PrincipalRef, RefreshToken, RefreshTokenId, Timestamp,
};
use awaken_iam_core::{
    AuditEvent, EntropySource, IamError, IssuedRefreshToken, MintRefreshToken,
    RefreshTokenRotation, RotateRefreshToken, hash_session_token, parse_presented_refresh_token,
    session_satisfies_org_policy,
};

use super::{AuthApi, AuthApiError, AuthAuditEvent, RefreshGrant};

/// Default upper bound on in-memory [`AuthAuditEvent`]s retained on [`AuthApi`].
/// Durable audit records are written to the configured [`AuditSink`]; this cap
/// bounds heap memory on long-lived processes.
pub const DEFAULT_AUTH_AUDIT_BUFFER_LIMIT: usize = 1_024;

impl AuthAuditEvent {
    /// Project this authentication audit event into a durable [`AuditEvent`]
    /// suitable for [`awaken_iam_core::AuditSink`]. Never includes cleartext
    /// secrets or tokens.
    pub(crate) fn to_audit_event(&self) -> AuditEvent {
        let unix_ts = |secs: i64| crate::clock::timestamp(u64::try_from(secs).unwrap_or(0));
        match self {
            Self::ChannelAuthentication { accepted, at } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.channel_authentication".into(),
                detail: format!("accepted={accepted}"),
            },
            Self::LoginStarted {
                provider_key,
                login_state_id,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.login_started".into(),
                detail: format!(
                    "provider={} login_state_id={}",
                    provider_key.0, login_state_id.0
                ),
            },
            Self::LoginSucceeded {
                provider_key,
                account_id,
                session_id,
                external_identity_id,
                registered,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.login_succeeded".into(),
                detail: format!(
                    "provider={} session_id={} external_identity_id={} registered={registered}",
                    provider_key.0, session_id.0, external_identity_id.0
                ),
            },
            Self::MiniProgramLoginSucceeded {
                provider_key,
                account_id,
                external_identity_id,
                registered,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.mini_program_login_succeeded".into(),
                detail: format!(
                    "provider={} external_identity_id={} registered={registered}",
                    provider_key.0, external_identity_id.0
                ),
            },
            Self::LoginFailed {
                provider_key,
                reason,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.login_failed".into(),
                detail: format!("provider={} reason={reason:?}", provider_key.0),
            },
            Self::ReturnToRejected {
                provider_key,
                rejected,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.return_to_rejected".into(),
                detail: format!("provider={} rejected={rejected}", provider_key.0),
            },
            Self::LoggedOut { session_id, at } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.logged_out".into(),
                detail: format!("session_id={}", session_id.0),
            },
            Self::IdentityLinked {
                account_id,
                external_identity_id,
                provider_key,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.identity_linked".into(),
                detail: format!(
                    "provider={} external_identity_id={}",
                    provider_key.0, external_identity_id.0
                ),
            },
            Self::IdentityUnlinked {
                account_id,
                provider_key,
                subject,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.identity_unlinked".into(),
                detail: format!("provider={} subject={}", provider_key.0, subject.0),
            },
            Self::PrincipalResolved { principal, at } => AuditEvent {
                at: at.clone(),
                actor: Some(principal.clone()),
                action: "auth.principal_resolved".into(),
                detail: "session principal resolved".into(),
            },
            Self::PrincipalResolutionFailed { reason, at } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.principal_resolution_failed".into(),
                detail: format!("reason={reason:?}"),
            },
            Self::RefreshTokenIssued {
                account_id,
                chain_id,
                refresh_token_id,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.refresh_token_issued".into(),
                detail: format!(
                    "chain_id={} refresh_token_id={}",
                    chain_id.0, refresh_token_id.0
                ),
            },
            Self::RefreshTokenRotated {
                account_id,
                chain_id,
                retired_token_id,
                issued_token_id,
                access_token_jti,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.refresh_token_rotated".into(),
                detail: format!(
                    "chain_id={} retired_token_id={} issued_token_id={} access_token_jti={access_token_jti}",
                    chain_id.0, retired_token_id.0, issued_token_id.0
                ),
            },
            Self::RefreshTokenReuseDetected { chain_id, at } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.refresh_token_reuse_detected".into(),
                detail: format!("chain_id={}", chain_id.0),
            },
            Self::RefreshChainRevoked {
                chain_id,
                revoked_count,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.refresh_chain_revoked".into(),
                detail: format!("chain_id={} revoked_count={revoked_count}", chain_id.0),
            },
            Self::AccessTokenRevoked { jti, at } => AuditEvent {
                at: at.clone(),
                actor: None,
                action: "auth.access_token_revoked".into(),
                detail: format!("jti={jti}"),
            },
            Self::WorkloadIdentityFederated {
                issuer,
                subject,
                principal,
                jti,
                at,
            } => AuditEvent {
                at: unix_ts(*at),
                actor: Some(principal.clone()),
                action: "auth.workload_identity_federated".into(),
                detail: format!("issuer={issuer} subject={subject} jti={jti}"),
            },
            Self::WorkloadIdentityRejected { reason, at } => AuditEvent {
                at: unix_ts(*at),
                actor: None,
                action: "auth.workload_identity_rejected".into(),
                detail: format!("reason={reason:?}"),
            },
            Self::AccessTokenExchanged {
                client_id,
                subject,
                actor,
                audience,
                scope,
                jti,
                subject_jti,
                at,
            } => AuditEvent {
                at: unix_ts(*at),
                actor: Some(PrincipalRef::Account {
                    account_id: AccountId(subject.clone()),
                }),
                action: "auth.access_token_exchanged".into(),
                detail: format!(
                    "client_id={client_id} audience={audience} actor={} scope={} jti={jti} subject_jti={subject_jti}",
                    actor.as_deref().unwrap_or("none"),
                    scope.join(" ")
                ),
            },
            Self::AccessTokenExchangeRejected {
                client_id,
                reason,
                at,
            } => AuditEvent {
                at: unix_ts(*at),
                actor: None,
                action: "auth.access_token_exchange_rejected".into(),
                detail: format!("client_id={client_id} reason={reason:?}"),
            },
            Self::DownstreamCodeIssued {
                client_id,
                account_id,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.downstream_code_issued".into(),
                detail: format!("client_id={client_id}"),
            },
            Self::DownstreamCodeRedeemed {
                client_id,
                account_id,
                access_token_jti,
                at,
            } => AuditEvent {
                at: at.clone(),
                actor: Some(PrincipalRef::Account {
                    account_id: account_id.clone(),
                }),
                action: "auth.downstream_code_redeemed".into(),
                detail: format!("client_id={client_id} access_token_jti={access_token_jti}"),
            },
        }
    }
}

impl<E: EntropySource + Clone> AuthApi<E> {
    /// Persist `event` to the durable [`AuditSink`] when configured and retain
    /// it in the bounded in-memory ring.
    pub(super) fn record_audit(&mut self, event: AuthAuditEvent) {
        if let Some(sink) = self.audit_sink.as_ref() {
            let _ = sink.record(event.to_audit_event());
        }
        self.audit.push(event);
    }

    /// Issue and persist the first refresh token of a new chain through the
    /// configured durable repository, or the process-local directory when none
    /// is injected.
    pub(super) fn issue_refresh_token(
        &mut self,
        request: MintRefreshToken,
    ) -> Result<IssuedRefreshToken, AuthApiError> {
        if let Some(repo) = self.refresh_token_repo.as_ref() {
            let issued = self.refresh_minter.prepare_issue(request)?;
            repo.create(issued.token.clone())?;
            return Ok(issued);
        }
        if self.refresh_tokens.len() >= 256 {
            self.refresh_tokens.prune_expired(&request.created_at);
        }
        Ok(self
            .refresh_minter
            .issue(&mut self.refresh_tokens, request)?)
    }

    /// Resolve a refresh token by its SHA-256 hash from the active backing
    /// store.
    pub(super) fn lookup_refresh_token_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, AuthApiError> {
        if let Some(repo) = self.refresh_token_repo.as_ref() {
            return Ok(repo.get_by_hash(token_hash)?);
        }
        Ok(self.refresh_tokens.token_by_hash(token_hash).cloned())
    }

    /// Enforce platform, client, and organization local-password / `enforce_sso`
    /// policy before rotating a live refresh token (ADR-0032).
    pub(super) fn enforce_refresh_login_policy(
        &self,
        token: &RefreshToken,
    ) -> Result<(), AuthApiError> {
        let amr: &[String] = token
            .authentication
            .as_ref()
            .map(|auth| auth.amr.as_slice())
            .unwrap_or(&[]);
        let has_pwd = amr.iter().any(|method| method == AMR_PASSWORD);

        if has_pwd && !self.platform_allow_local_password {
            return Err(AuthApiError::ReauthenticationRequired);
        }

        if let Some(client) = self.oauth_provider.get_client(&token.audience)? {
            if has_pwd && !client.login_policy.allow_local_password {
                return Err(AuthApiError::ReauthenticationRequired);
            }
            if let (Some(pinned_org_id), Some(policies)) = (
                client.login_policy.pinned_org_id.as_ref(),
                self.org_login_policies.as_ref(),
            ) && let Some(org_policy) = policies.get(pinned_org_id)?
            {
                if has_pwd && (org_policy.enforce_sso || !org_policy.allow_local_password) {
                    return Err(AuthApiError::ReauthenticationRequired);
                }
                if !session_satisfies_org_policy(amr, &org_policy) {
                    return Err(AuthApiError::ReauthenticationRequired);
                }
            }
        }
        Ok(())
    }

    /// Rotate a presented refresh token after enforcing login policy on live
    /// chains, routing through the durable repository when configured.
    pub(super) fn rotate_refresh_token_inner(
        &mut self,
        request: &RefreshGrant,
        successor_id: RefreshTokenId,
    ) -> Result<(IssuedRefreshToken, RefreshTokenId), AuthApiError> {
        if request.refresh_expires_at.0 <= request.now.0 {
            return Err(AuthApiError::Login(IamError::InvalidRefreshTokenWindow {
                id: successor_id,
            }));
        }
        let secret = parse_presented_refresh_token(&request.presented_refresh_token)
            .ok_or(AuthApiError::Login(IamError::RefreshTokenInvalid))?;
        let presented_hash = hash_session_token(secret);

        if let Some(existing) = self.lookup_refresh_token_by_hash(&presented_hash)?
            && existing.is_live(&request.now)
        {
            self.enforce_refresh_login_policy(&existing)?;
        }

        if let Some(repo) = self.refresh_token_repo.clone() {
            let (successor_secret, successor_hash) = self.refresh_minter.mint_credential();
            match repo.rotate_if_live(
                &presented_hash,
                successor_id,
                successor_hash,
                request.now.clone(),
                request.refresh_expires_at.clone(),
            )? {
                RefreshTokenRotation::Rotated {
                    retired_token_id,
                    successor,
                } => Ok((
                    IssuedRefreshToken {
                        token: *successor,
                        secret: successor_secret,
                    },
                    retired_token_id,
                )),
                RefreshTokenRotation::Invalid => {
                    Err(AuthApiError::Login(IamError::RefreshTokenInvalid))
                }
                RefreshTokenRotation::Expired { id } => {
                    Err(AuthApiError::Login(IamError::RefreshTokenExpired { id }))
                }
                RefreshTokenRotation::ReuseDetected {
                    chain_id,
                    revoked_count,
                } => {
                    self.record_audit(AuthAuditEvent::RefreshTokenReuseDetected {
                        chain_id: chain_id.clone(),
                        at: request.now.clone(),
                    });
                    self.record_audit(AuthAuditEvent::RefreshChainRevoked {
                        chain_id: chain_id.clone(),
                        revoked_count,
                        at: request.now.clone(),
                    });
                    Err(AuthApiError::Login(IamError::RefreshTokenReuseDetected {
                        chain_id,
                    }))
                }
            }
        } else {
            if self.refresh_tokens.len() >= 256 {
                self.refresh_tokens.prune_expired(&request.now);
            }
            let rotated = match self.refresh_minter.rotate(
                &mut self.refresh_tokens,
                RotateRefreshToken {
                    presented: request.presented_refresh_token.clone(),
                    successor_id,
                    now: request.now.clone(),
                    expires_at: request.refresh_expires_at.clone(),
                },
            ) {
                Ok(rotated) => rotated,
                Err(IamError::RefreshTokenReuseDetected { chain_id }) => {
                    let revoked_count = self
                        .refresh_tokens
                        .chain(&chain_id)
                        .iter()
                        .filter(|token| token.is_revoked())
                        .count();
                    self.record_audit(AuthAuditEvent::RefreshTokenReuseDetected {
                        chain_id: chain_id.clone(),
                        at: request.now.clone(),
                    });
                    self.record_audit(AuthAuditEvent::RefreshChainRevoked {
                        chain_id: chain_id.clone(),
                        revoked_count,
                        at: request.now.clone(),
                    });
                    return Err(AuthApiError::Login(IamError::RefreshTokenReuseDetected {
                        chain_id,
                    }));
                }
                Err(err) => return Err(AuthApiError::Login(err)),
            };
            let retired_token_id = self
                .refresh_tokens
                .id_by_hash(&presented_hash)
                .cloned()
                .unwrap_or_else(|| RefreshTokenId(String::new()));
            Ok((rotated, retired_token_id))
        }
    }

    /// Revoke a presented refresh token's chain through the active store.
    pub(super) fn revoke_refresh_inner(&mut self, token: &str, now: &Timestamp) -> bool {
        let Some(secret) = parse_presented_refresh_token(token) else {
            return false;
        };
        let hash = hash_session_token(secret);
        if let Some(repo) = self.refresh_token_repo.clone() {
            let Ok(Some(stored)) = repo.get_by_hash(&hash) else {
                return false;
            };
            let Ok(revoked_count) = repo.revoke_chain(&stored.chain_id, now) else {
                return false;
            };
            self.record_audit(AuthAuditEvent::RefreshChainRevoked {
                chain_id: stored.chain_id,
                revoked_count,
                at: now.clone(),
            });
            return true;
        }
        let Some(chain_id) = self
            .refresh_tokens
            .token_by_hash(&hash)
            .map(|token| token.chain_id.clone())
        else {
            return false;
        };
        let revoked_count = self.refresh_tokens.revoke_chain(&chain_id, now);
        self.record_audit(AuthAuditEvent::RefreshChainRevoked {
            chain_id,
            revoked_count,
            at: now.clone(),
        });
        true
    }

    /// Revoke a presented access token by `jti` through the active store.
    pub(super) fn revoke_access_inner(&mut self, token: &str, now: &Timestamp) -> bool {
        let jwks = self.tokens.jwks();
        let Ok(claims) = crate::access_token::verify_access_token(token, &jwks) else {
            return false;
        };
        if let Some(repo) = self.access_revocation_repo.clone() {
            if let Some(now_secs) = awaken_iam_core::canonical_unix_seconds(now) {
                let _ = repo.prune_expired(now_secs);
            }
            if repo.revoke(&claims.jti, Some(claims.exp), now).is_err() {
                return false;
            }
        } else {
            if let Some(now_secs) = awaken_iam_core::canonical_unix_seconds(now) {
                self.access_revocations.prune_expired(now_secs);
            }
            self.access_revocations
                .revoke_until(claims.jti.clone(), claims.exp);
        }
        self.record_audit(AuthAuditEvent::AccessTokenRevoked {
            jti: claims.jti,
            at: now.clone(),
        });
        true
    }

    /// Check whether `jti` has been revoked. Fails closed (`true`) if a
    /// configured durable repository returns a storage error.
    pub(super) fn is_access_token_revoked_inner(&self, jti: &str) -> bool {
        if let Some(repo) = self.access_revocation_repo.as_ref() {
            return repo.is_revoked(jti).unwrap_or(true);
        }
        self.access_revocations.is_revoked(jti)
    }

    /// Revoke all refresh tokens belonging to `account_id` through the active
    /// store.
    pub(super) fn revoke_refresh_tokens_for_account_inner(
        &mut self,
        account_id: &AccountId,
        now: &Timestamp,
    ) -> usize {
        if let Some(repo) = self.refresh_token_repo.as_ref() {
            return repo.revoke_for_account(account_id, now).unwrap_or(0);
        }
        self.refresh_tokens.revoke_for_account(account_id, now)
    }

    /// Revoke all refresh tokens belonging to `account_id` whose login lineage
    /// carries `AMR_PASSWORD` (`"pwd"`), e.g. when an organization enables
    /// `enforce_sso` or disables local password login (ADR-0032).
    pub fn revoke_password_refresh_tokens_for_account(
        &mut self,
        account_id: &AccountId,
        now: &Timestamp,
    ) -> usize {
        if let Some(repo) = self.refresh_token_repo.as_ref() {
            return repo
                .revoke_for_account_with_amr(account_id, AMR_PASSWORD, now)
                .unwrap_or(0);
        }
        self.refresh_tokens
            .revoke_for_account_with_amr(account_id, AMR_PASSWORD, now)
    }

    /// Prune expired refresh-token chains and access-token revocations across
    /// the active backing store(s).
    pub(super) fn prune_expired_tokens_inner(
        &mut self,
        now: &Timestamp,
        now_unix_secs: i64,
    ) -> (usize, usize) {
        let refresh_removed = if let Some(repo) = self.refresh_token_repo.as_ref() {
            repo.prune_expired(now).unwrap_or(0)
        } else {
            self.refresh_tokens.prune_expired(now)
        };
        let access_removed = if let Some(repo) = self.access_revocation_repo.as_ref() {
            repo.prune_expired(now_unix_secs).unwrap_or(0)
        } else {
            self.access_revocations.prune_expired(now_unix_secs)
        };
        (refresh_removed, access_removed)
    }
}
