//! Token-endpoint and downstream authorization request/outcome values.

use awaken_iam_contract::{AccountId, RefreshTokenView, Timestamp, UserAuthentication};
use awaken_iam_core::{OAuthAuthorizationRequest, TokenRedemption};

#[cfg(doc)]
use awaken_iam_core::{AuthorizedGrant, OAuthAuthorizationServer};

#[cfg(doc)]
use super::AuthApiError;

/// Request to mint an asymmetric bearer access token (`POST /v1/tokens`).
///
/// The caller supplies the principal and validity window; IAM mints a unique
/// `jti` (so the token is individually revocable) and signs the JWT with the
/// active rotation key, stamping its `kid` into the header.
#[derive(Debug, Clone)]
pub struct MintAccessToken {
    /// Issuer identifier stamped into the `iss` claim.
    pub issuer: String,
    /// Subject the token authenticates (the IAM account/principal id).
    pub subject: String,
    /// Audience: the service the token is presented to.
    pub audience: String,
    /// Issued-at time as a Unix timestamp (seconds).
    pub issued_at: i64,
    /// Expiration time as a Unix timestamp (seconds); short-lived (≈1h).
    pub expires_at: i64,
    /// Scopes granted to the bearer.
    pub scopes: Vec<String>,
}

/// Request to issue a fresh access + refresh token pair for an authenticated
/// account (the initial OAuth grant from which later refreshes rotate).
///
/// The grant coordinates (`subject`, `audience`, `scopes`) are stamped into the
/// access token and stored on the refresh chain so a later rotation never trusts
/// client-supplied claims. Access-token times are Unix seconds (`issued_at` /
/// `access_expires_at`), while the refresh window is canonical RFC 3339
/// (`now` / `refresh_expires_at`), matching each subsystem's existing form.
#[derive(Debug, Clone)]
pub struct IssueTokenGrant {
    /// Account the tokens authenticate.
    pub account_id: AccountId,
    /// Issuer stamped into the access token's `iss` claim.
    pub issuer: String,
    /// Subject stamped into the access token and the refresh chain.
    pub subject: String,
    /// Audience the tokens are presented to.
    pub audience: String,
    /// Scopes granted to the bearer.
    pub scopes: Vec<String>,
    /// Access-token issued-at (Unix seconds).
    pub issued_at: i64,
    /// Access-token expiry (Unix seconds); short-lived (≈1h).
    pub access_expires_at: i64,
    /// Refresh-token issue time (RFC 3339).
    pub now: Timestamp,
    /// Refresh-token expiry (RFC 3339); must be strictly after `now`.
    pub refresh_expires_at: Timestamp,
    /// Login evidence of an interactive login that just authenticated the
    /// account; `None` for grants without one (ADR-0029).
    pub authentication: Option<UserAuthentication>,
}

/// Request for the `refresh_token` grant on `POST /v1/oauth/token`.
///
/// Only the presented token and the new validity windows are supplied: the
/// rotated successor and the freshly minted access token inherit subject,
/// audience, and scope from the stored refresh chain.
#[derive(Debug, Clone)]
pub struct RefreshGrant {
    /// The cleartext refresh token presented by the client.
    pub presented_refresh_token: String,
    /// Issuer stamped into the new access token's `iss` claim.
    pub issuer: String,
    /// Access-token issued-at (Unix seconds).
    pub issued_at: i64,
    /// Access-token expiry (Unix seconds).
    pub access_expires_at: i64,
    /// Rotation time and the successor's issue time (RFC 3339).
    pub now: Timestamp,
    /// Successor refresh-token expiry (RFC 3339); must be strictly after `now`.
    pub refresh_expires_at: Timestamp,
}

/// Result of an OAuth token grant: a bearer access token plus the rotated
/// refresh token to use next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenGrant {
    /// Signed compact-JWT access token (the `access_token` field).
    pub access_token: String,
    /// `jti` of the issued access token, enabling later revocation.
    pub access_token_jti: String,
    /// OIDC identity proof issued only for an authorization-code grant.
    pub id_token: Option<String>,
    /// One-time cleartext refresh token (the `refresh_token` field).
    pub refresh_token: String,
    /// Public, secret-free view of the issued refresh token.
    pub refresh_token_view: RefreshTokenView,
}

/// Hint about which token family an RFC 7009 revoke targets.
///
/// The hint only orders the lookup; revocation falls through to the other family
/// if the hint is wrong, as RFC 7009 §2.1 allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeTokenHint {
    /// The token is expected to be an access token (revoke by `jti`).
    AccessToken,
    /// The token is expected to be a refresh token (revoke the chain).
    RefreshToken,
}

/// Request to revoke a token (`POST /v1/oauth/revoke`, RFC 7009).
#[derive(Debug, Clone)]
pub struct RevokeToken {
    /// The token to revoke (an access JWT or an opaque refresh token).
    pub token: String,
    /// Optional hint about the token family.
    pub token_type_hint: Option<RevokeTokenHint>,
    /// Revocation timestamp.
    pub now: Timestamp,
}

/// Outcome of an RFC 7009 revoke.
///
/// RFC 7009 §2.2 mandates a `200 OK` even for an unknown or invalid token, so the
/// HTTP layer always succeeds; `revoked` reports whether a live token actually
/// matched, for auditing and tests — it is never leaked to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeOutcome {
    /// Whether a token (access or refresh) was actually matched and revoked.
    pub revoked: bool,
}

/// Request to authorize a downstream product client (`GET /v1/oauth/authorize`).
///
/// IAM is the OpenID Provider here: the end-user is authenticated by their live
/// IAM session cookie, and the resolved account becomes the subject the issued
/// single-use code is bound to. The authorization parameters (client id, redirect
/// URI, requested scopes, PKCE challenge, OIDC `nonce`, opaque `state`) are
/// validated by the core [`OAuthAuthorizationServer`].
#[derive(Debug, Clone)]
pub struct DownstreamAuthorizeRequest {
    /// Raw request `Cookie` header carrying the IAM session cookie that
    /// authenticates the end-user being authorized.
    pub cookie_header: String,
    /// The OAuth authorization-request parameters from the query string.
    pub authorization: OAuthAuthorizationRequest,
    /// Authorization-time timestamp; the code expiry must be strictly after it.
    pub now: Timestamp,
    /// Single-use code expiry; must be strictly after `now`.
    pub code_expires_at: Timestamp,
    /// Unix seconds the session's login must not predate (`prompt=login` /
    /// `max_age`, ADR-0029). An older or unparseable login is refused with
    /// [`AuthApiError::ReauthenticationRequired`].
    pub authenticated_after: Option<i64>,
}

/// Result of a successful downstream authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownstreamAuthorizeOutcome {
    /// Absolute redirect back to the client's registered redirect URI carrying
    /// the `code` (and the echoed `state`, when present).
    pub redirect_to: String,
}

/// Request to redeem an authorization code at the token endpoint
/// (`POST /v1/oauth/token`, `authorization_code` grant).
///
/// The core [`OAuthAuthorizationServer`] validates the redemption (client
/// authentication, redirect-URI match, single-use/expiry, PKCE) and resolves it
/// to an [`AuthorizedGrant`]; IAM then mints an opaque access token plus a fresh
/// refresh-token chain for the granted account and scopes.
#[derive(Debug, Clone)]
pub struct RedeemAuthorizationCode {
    /// The token-endpoint redemption parameters.
    pub redemption: TokenRedemption,
    /// Issuer stamped into the minted access token's `iss` claim.
    pub issuer: String,
    /// Access-token issued-at (Unix seconds).
    pub issued_at: i64,
    /// Access-token expiry (Unix seconds); short-lived (≈1h).
    pub access_expires_at: i64,
    /// Refresh-token issue time (RFC 3339).
    pub now: Timestamp,
    /// Refresh-token expiry (RFC 3339); must be strictly after `now`.
    pub refresh_expires_at: Timestamp,
}
