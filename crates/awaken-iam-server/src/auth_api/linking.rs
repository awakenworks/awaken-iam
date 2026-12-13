//! Verified OAuth identity-linking handshake helpers for [`AuthApi`].
//!
//! Browser callers must never self-assert external identity claims over HTTP.
//! Instead, `POST /v1/account/identities` starts a full OAuth/OIDC challenge
//! bound to the caller's live `account_id`, and `GET /v1/auth/callback/{provider}`
//! verifies both the one-time challenge and the caller's live session cookie
//! before linking the provider-verified claims.

use awaken_iam_contract::{
    AccountId, ExternalIdentityClaims, IdentityProviderKey, OAuthLoginStateId, SessionView,
    Timestamp,
};
use awaken_iam_core::{AuthorizationUrlRequest, BeginLogin, EntropySource, IamError};

use crate::auth_types::AuthFailureReason;

use super::{
    AuthApi, AuthApiError, AuthAuditEvent, CallbackOutcome, LinkIdentity, LoginCorrelationProof,
    StartLogin, StartLoginOutcome,
};

/// Request to initiate a verified OAuth identity-linking handshake for an
/// already-authenticated account (`POST /v1/account/identities`).
#[derive(Debug, Clone)]
pub struct StartLinkIdentity {
    /// Existing account that will receive the verified external identity.
    pub account_id: AccountId,
    /// Provider selected for the linking handshake.
    pub provider_key: IdentityProviderKey,
    /// Requested post-link destination, validated against the allowlist.
    pub return_to: Option<String>,
    /// Challenge creation timestamp.
    pub created_at: Timestamp,
    /// Challenge expiration timestamp; must be strictly after `created_at`.
    pub expires_at: Timestamp,
    /// Optional `Max-Age` (seconds) bounding the login correlation cookie.
    pub cookie_max_age_secs: Option<u64>,
}

impl<E: EntropySource + Clone> AuthApi<E> {
    /// Fail closed if `account_id` has a local password requiring mandatory
    /// rotation before any non-rotation account mutation is permitted.
    pub(super) fn require_password_not_pending_change(
        &self,
        account_id: &AccountId,
    ) -> Result<(), AuthApiError> {
        if let Some(repo) = self.local_passwords.as_ref()
            && let Some(cred) = repo.get_by_account(account_id)?
            && cred.must_change_password
        {
            return Err(AuthApiError::PasswordChangeRequired);
        }
        Ok(())
    }

    /// `POST /v1/account/identities`: mint a verified OAuth challenge bound to
    /// `request.account_id` so the provider callback links the verified external
    /// identity to that existing account.
    pub fn start_link_identity(
        &mut self,
        request: StartLinkIdentity,
    ) -> Result<StartLoginOutcome, AuthApiError> {
        self.require_active_account(&request.account_id)?;
        self.require_password_not_pending_change(&request.account_id)?;
        let account_id = request.account_id;
        self.start_oauth_flow(
            StartLogin {
                provider_key: request.provider_key,
                return_to: request.return_to,
                created_at: request.created_at,
                expires_at: request.expires_at,
                cookie_max_age_secs: request.cookie_max_age_secs,
            },
            Some(account_id),
        )
    }

    pub(super) fn start_oauth_flow(
        &mut self,
        request: StartLogin,
        link_account_id: Option<AccountId>,
    ) -> Result<StartLoginOutcome, AuthApiError> {
        let dynamic_provider = match self.provider_index(&request.provider_key) {
            Ok(_) => None,
            Err(AuthApiError::UnknownProvider(_)) => {
                let Some(resolver) = self.dynamic_providers.as_ref() else {
                    return Err(AuthApiError::UnknownProvider(request.provider_key));
                };
                match resolver.resolve(&request.provider_key)? {
                    Some(reg) => Some(reg),
                    None => return Err(AuthApiError::UnknownProvider(request.provider_key)),
                }
            }
            Err(err) => return Err(err),
        };

        let (enabled, include_nonce, include_pkce) = if let Some(ref reg) = dynamic_provider {
            (reg.config.enabled, reg.include_nonce, reg.include_pkce)
        } else {
            let index = self.provider_index(&request.provider_key)?;
            let p = &self.providers[index];
            (p.config.enabled, p.include_nonce, p.include_pkce)
        };
        if !enabled {
            return Err(AuthApiError::ProviderDisabled(request.provider_key));
        }

        let return_to = self.return_to.resolve(request.return_to.as_deref());
        if return_to.was_rejected()
            && let Some(rejected) = request.return_to.clone()
        {
            self.record_audit(AuthAuditEvent::ReturnToRejected {
                provider_key: request.provider_key.clone(),
                rejected,
                at: request.created_at.clone(),
            });
        }

        let login_state_id = OAuthLoginStateId(self.mint_id("login"));

        let issued = self.challenge.begin_login(
            self.login_flows.as_ref(),
            BeginLogin {
                id: login_state_id.clone(),
                provider_key: request.provider_key.clone(),
                return_to: Some(return_to.destination().to_owned()),
                include_nonce,
                include_pkce,
                created_at: request.created_at.clone(),
                expires_at: request.expires_at,
                link_account_id,
            },
        )?;

        let redirect = if let Some(ref reg) = dynamic_provider {
            let url_request = AuthorizationUrlRequest {
                redirect_uri: reg.redirect_uri.clone(),
                state: issued.secrets.state.clone(),
                nonce: issued.secrets.nonce.clone(),
                pkce_challenge: issued.secrets.pkce_challenge.clone(),
                scopes: reg.scopes.clone(),
            };
            reg.adapter.authorization_url(&reg.config, &url_request)?
        } else {
            let index = self.provider_index(&request.provider_key)?;
            let provider = &self.providers[index];
            let url_request = AuthorizationUrlRequest {
                redirect_uri: provider.redirect_uri.clone(),
                state: issued.secrets.state.clone(),
                nonce: issued.secrets.nonce.clone(),
                pkce_challenge: issued.secrets.pkce_challenge.clone(),
                scopes: provider.scopes.clone(),
            };
            provider
                .adapter
                .authorization_url(&provider.config, &url_request)?
        };

        let set_cookie = self
            .login_cookie
            .render_set_cookie(&login_state_id.0, request.cookie_max_age_secs);
        let proof = LoginCorrelationProof {
            login_state_id: login_state_id.clone(),
            nonce: issued.secrets.nonce.clone(),
            pkce_verifier: issued.secrets.pkce_verifier.clone(),
        };
        let set_proof_cookie = self
            .login_proof_cookie
            .render_set_cookie(&proof.encode()?, request.cookie_max_age_secs);

        self.record_audit(AuthAuditEvent::LoginStarted {
            provider_key: request.provider_key,
            login_state_id,
            at: request.created_at,
        });

        Ok(StartLoginOutcome {
            redirect_url: redirect.url,
            set_cookie,
            set_proof_cookie,
            return_to,
        })
    }

    /// Login-CSRF defense for identity-linking callbacks: require that the
    /// callback request ALSO presents a live IAM session cookie belonging to
    /// `target_account_id` and that the account is still active.
    pub(super) fn verify_link_session(
        &mut self,
        cookie_header: &str,
        target_account_id: &AccountId,
        provider_key: &IdentityProviderKey,
        now: &Timestamp,
    ) -> Result<SessionView, AuthApiError> {
        let live_session = match self
            .sessions
            .current_session_from_cookie(cookie_header, now.clone())
        {
            Ok(session) if &session.account_id == target_account_id => session,
            Err(IamError::SessionStorageUnavailable) => {
                return Err(AuthApiError::Login(IamError::SessionStorageUnavailable));
            }
            Ok(_) | Err(_) => {
                self.record_failure(provider_key, AuthFailureReason::ChallengeRejected, now);
                return Err(AuthApiError::Unauthenticated);
            }
        };
        self.require_active_account(target_account_id)?;
        self.require_password_not_pending_change(target_account_id)?;
        Ok(live_session)
    }

    /// Complete a verified identity-linking callback without minting a new
    /// session cookie, preserving the caller's existing session.
    pub(super) fn complete_link_callback(
        &mut self,
        target_account_id: AccountId,
        live_session: SessionView,
        provider_key: IdentityProviderKey,
        claims: ExternalIdentityClaims,
        return_to: String,
        now: Timestamp,
    ) -> Result<CallbackOutcome, AuthApiError> {
        self.link_identity(LinkIdentity {
            account_id: target_account_id,
            provider_key,
            claims,
            now,
        })?;
        Ok(CallbackOutcome {
            redirect_to: return_to,
            set_session_cookie: None,
            clear_login_cookie: self.login_cookie.render_clear_cookie(),
            clear_login_proof_cookie: self.login_proof_cookie.render_clear_cookie(),
            session: live_session,
            registered: false,
        })
    }
}
