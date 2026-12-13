//! Built-in Argon2id local password authentication aggregate and state machine
//! for private/air-gapped deployments (ADR-0032).
//!
//! Credentials live in their own aggregate separate from [`Account`] so hashes
//! never appear in public account views and failed-login lockouts do not contend
//! on account rows.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use awaken_iam_contract::{AccountId, LocalPasswordStatusView, Timestamp};

use crate::RepositoryResult;
use crate::session::canonical_unix_seconds;

/// OWASP-recommended Argon2id baseline (`m = 19 MiB, t = 2, p = 1`).
const ARGON2_MEMORY_KIB: u32 = 19_456;
const ARGON2_TIME_COST: u32 = 2;
const ARGON2_PARALLELISM: u32 = 1;

/// Fixed precomputed Argon2id PHC hash used when an identifier is absent so
/// unknown-identifier probes incur the same Argon2id work factor as real accounts.
const DUMMY_ARGON2_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHR2YWx1ZTEyMw$hV8pL8cW5lV9fZ4d8cX3pQ6kL2nR7vT1wY5zA9bC3dE";

/// Tunable local password strength and brute-force lockout policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPasswordPolicy {
    pub min_length: usize,
    pub max_length: usize,
    pub max_failed_attempts: u32,
    pub lockout_seconds: i64,
}

impl Default for LocalPasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 12,
            max_length: 128,
            max_failed_attempts: 5,
            lockout_seconds: 15 * 60,
        }
    }
}

/// Domain errors for local password management and verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocalPasswordError {
    #[error("login identifier must be 3-256 non-blank characters without control chars")]
    InvalidIdentifier,
    #[error("password does not satisfy strength requirements: {reason}")]
    WeakPassword { reason: &'static str },
    #[error("password hashing failed")]
    HashingFailed,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("local password authentication is disabled by policy")]
    DisabledByPolicy,
    #[error("account must retain at least one active sign-in method")]
    CannotRemoveLastLoginMethod,
}

/// Separate `iam.identity` aggregate holding a human account's local Argon2id
/// credential and lockout state. Deliberately non-`Serialize` with redacted `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalPasswordCredential {
    pub account_id: AccountId,
    /// Normalized lowercase login identifier (email or username), globally unique.
    pub login_identifier: String,
    /// Argon2id PHC string; never leaves IAM storage/domain.
    pub password_hash: String,
    /// When `true`, OP code issuance is blocked until the user rotates the password.
    pub must_change_password: bool,
    pub failed_attempts: u32,
    pub locked_until: Option<Timestamp>,
    pub password_updated_at: Timestamp,
    pub updated_at: Timestamp,
}

impl std::fmt::Debug for LocalPasswordCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPasswordCredential")
            .field("account_id", &self.account_id)
            .field("login_identifier", &self.login_identifier)
            .field("password_hash", &"[redacted]")
            .field("must_change_password", &self.must_change_password)
            .field("failed_attempts", &self.failed_attempts)
            .field("locked_until", &self.locked_until)
            .finish_non_exhaustive()
    }
}

impl LocalPasswordCredential {
    /// Whether this credential is currently locked out at `now_unix_secs`.
    pub fn is_locked_at(&self, now_unix_secs: i64) -> bool {
        self.locked_until
            .as_ref()
            .and_then(canonical_unix_seconds)
            .is_some_and(|until| now_unix_secs < until)
    }

    /// Record one failed authentication attempt, locking the credential once
    /// `policy.max_failed_attempts` is reached.
    pub fn record_failed_attempt(
        &mut self,
        policy: LocalPasswordPolicy,
        now_unix_secs: i64,
        now: Timestamp,
        lock_until_ts: impl FnOnce(i64) -> Timestamp,
    ) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= policy.max_failed_attempts {
            self.locked_until = Some(lock_until_ts(
                now_unix_secs.saturating_add(policy.lockout_seconds),
            ));
        }
        self.updated_at = now;
    }

    /// Reset failed-attempt counter and lockout after successful authentication.
    pub fn record_successful_login(&mut self, now: Timestamp) {
        self.failed_attempts = 0;
        self.locked_until = None;
        self.updated_at = now;
    }

    /// Replace the password hash and clear `must_change_password` and lockout state.
    pub fn rotate_password(&mut self, new_hash: String, now: Timestamp) {
        self.password_hash = new_hash;
        self.must_change_password = false;
        self.failed_attempts = 0;
        self.locked_until = None;
        self.password_updated_at = now.clone();
        self.updated_at = now;
    }

    /// Secret-free projection safe for API responses.
    pub fn status_view(&self) -> LocalPasswordStatusView {
        LocalPasswordStatusView {
            account_id: self.account_id.clone(),
            login_identifier: self.login_identifier.clone(),
            must_change_password: self.must_change_password,
            locked_until: self.locked_until.clone(),
            password_updated_at: self.password_updated_at.clone(),
        }
    }
}

/// Normalize and validate a local login identifier (lowercase trimmed string).
pub fn normalize_login_identifier(raw: &str) -> Result<String, LocalPasswordError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() < 3
        || normalized.len() > 256
        || normalized
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(LocalPasswordError::InvalidIdentifier);
    }
    Ok(normalized)
}

/// Validate password length and basic non-blank hygiene against `policy`.
pub fn validate_password_strength(
    password: &str,
    policy: LocalPasswordPolicy,
) -> Result<(), LocalPasswordError> {
    if password.len() < policy.min_length {
        return Err(LocalPasswordError::WeakPassword {
            reason: "password is shorter than the minimum required length",
        });
    }
    if password.len() > policy.max_length {
        return Err(LocalPasswordError::WeakPassword {
            reason: "password exceeds maximum allowed length",
        });
    }
    if password.trim().is_empty() || password.chars().any(char::is_control) {
        return Err(LocalPasswordError::WeakPassword {
            reason: "password must not be blank or contain control characters",
        });
    }
    Ok(())
}

fn argon2_instance() -> Argon2<'static> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        None,
    )
    .expect("static Argon2id parameters are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hash a cleartext password with Argon2id and a fresh random salt.
pub fn hash_local_password(
    password: &str,
    policy: LocalPasswordPolicy,
) -> Result<String, LocalPasswordError> {
    validate_password_strength(password, policy)?;
    let mut salt_bytes = [0u8; 16];
    getrandom::fill(&mut salt_bytes).map_err(|_| LocalPasswordError::HashingFailed)?;
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|_| LocalPasswordError::HashingFailed)?;
    argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| LocalPasswordError::HashingFailed)
}

/// Verify `password` against `stored_hash`, or perform a dummy Argon2id check
/// when `stored_hash` is `None` so absent identifiers do not leak via timing.
pub fn verify_local_password_or_dummy(password: &str, stored_hash: Option<&str>) -> bool {
    let target = stored_hash.unwrap_or(DUMMY_ARGON2_HASH);
    let Ok(parsed) = PasswordHash::new(target) else {
        return false;
    };
    let ok = Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok();
    stored_hash.is_some() && ok
}

/// Persistence contract for [`LocalPasswordCredential`] (in `iam.identity`).
pub trait LocalPasswordRepository: Send + Sync {
    fn get_by_identifier(
        &self,
        normalized_identifier: &str,
    ) -> RepositoryResult<Option<LocalPasswordCredential>>;
    fn get_by_account(
        &self,
        account_id: &AccountId,
    ) -> RepositoryResult<Option<LocalPasswordCredential>>;
    fn upsert(&self, credential: LocalPasswordCredential) -> RepositoryResult<()>;
    fn delete_for_account(&self, account_id: &AccountId) -> RepositoryResult<bool>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        Timestamp(s.into())
    }

    #[test]
    fn hashes_verifies_and_redacts_password() {
        let policy = LocalPasswordPolicy::default();
        assert!(hash_local_password("short", policy).is_err());

        let hash = hash_local_password("CorrectHorseBatteryStaple!", policy).unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_local_password_or_dummy(
            "CorrectHorseBatteryStaple!",
            Some(&hash)
        ));
        assert!(!verify_local_password_or_dummy(
            "wrong-password-123",
            Some(&hash)
        ));
        assert!(!verify_local_password_or_dummy(
            "CorrectHorseBatteryStaple!",
            None
        ));

        let cred = LocalPasswordCredential {
            account_id: AccountId("ada".into()),
            login_identifier: "ada@acme.local".into(),
            password_hash: hash,
            must_change_password: true,
            failed_attempts: 0,
            locked_until: None,
            password_updated_at: ts("2026-12-13T00:00:00Z"),
            updated_at: ts("2026-12-13T00:00:00Z"),
        };
        let debug = format!("{cred:?}");
        assert!(!debug.contains("$argon2id$"));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn locks_after_threshold_and_resets_on_success() {
        let policy = LocalPasswordPolicy {
            max_failed_attempts: 2,
            lockout_seconds: 300,
            ..Default::default()
        };
        let mut cred = LocalPasswordCredential {
            account_id: AccountId("ada".into()),
            login_identifier: "ada@acme.local".into(),
            password_hash: DUMMY_ARGON2_HASH.into(),
            must_change_password: false,
            failed_attempts: 0,
            locked_until: None,
            password_updated_at: ts("2026-12-13T00:00:00Z"),
            updated_at: ts("2026-12-13T00:00:00Z"),
        };
        let now = canonical_unix_seconds(&ts("2026-12-13T00:00:00Z")).unwrap();
        cred.record_failed_attempt(policy, now, ts("2026-12-13T00:00:00Z"), |_| {
            ts("2026-12-13T00:05:00Z")
        });
        assert!(!cred.is_locked_at(now));

        cred.record_failed_attempt(policy, now, ts("2026-12-13T00:00:01Z"), |_| {
            ts("2026-12-13T00:05:00Z")
        });
        assert!(cred.is_locked_at(now + 10));
        assert!(!cred.is_locked_at(now + 301));

        cred.record_successful_login(ts("2026-12-13T00:06:00Z"));
        assert_eq!(cred.failed_attempts, 0);
        assert!(cred.locked_until.is_none());
    }

    #[test]
    fn boundary_values_for_identifier_strength_lockout_and_rotation() {
        let policy = LocalPasswordPolicy::default();

        // Identifier length boundaries: 2 (reject), 3 (ok), 256 (ok), 257 (reject), whitespace/control (reject).
        assert_eq!(
            normalize_login_identifier("ab"),
            Err(LocalPasswordError::InvalidIdentifier)
        );
        assert_eq!(normalize_login_identifier("  Ada ").unwrap(), "ada");
        assert!(normalize_login_identifier(&"a".repeat(256)).is_ok());
        assert!(normalize_login_identifier(&"a".repeat(257)).is_err());
        assert!(normalize_login_identifier("ada lovelace").is_err());
        assert!(normalize_login_identifier("ada\n").is_ok()); // trimmed
        assert!(normalize_login_identifier("ada\0x").is_err());

        // Password length boundaries: 11 (reject), 12 (ok), 128 (ok), 129 (reject), blank/control (reject).
        assert!(validate_password_strength(&"x".repeat(11), policy).is_err());
        assert!(validate_password_strength(&"x".repeat(12), policy).is_ok());
        assert!(validate_password_strength(&"x".repeat(128), policy).is_ok());
        assert!(validate_password_strength(&"x".repeat(129), policy).is_err());
        assert!(validate_password_strength(&" ".repeat(16), policy).is_err());
        assert!(validate_password_strength("valid-pass\nword", policy).is_err());

        // Lockout exact second boundary: locked at until - 1, unlocked at until.
        let mut cred = LocalPasswordCredential {
            account_id: AccountId("ada".into()),
            login_identifier: "ada@acme.local".into(),
            password_hash: DUMMY_ARGON2_HASH.into(),
            must_change_password: true,
            failed_attempts: 5,
            locked_until: Some(ts("2026-12-13T00:15:00Z")),
            password_updated_at: ts("2026-12-13T00:00:00Z"),
            updated_at: ts("2026-12-13T00:00:00Z"),
        };
        let until = canonical_unix_seconds(&ts("2026-12-13T00:15:00Z")).unwrap();
        assert!(cred.is_locked_at(until - 1));
        assert!(!cred.is_locked_at(until));

        // Rotation clears must_change_password, failed_attempts, and locked_until.
        cred.rotate_password("new-hash".into(), ts("2026-12-13T00:20:00Z"));
        assert!(!cred.must_change_password);
        assert_eq!(cred.failed_attempts, 0);
        assert!(cred.locked_until.is_none());
        assert_eq!(cred.password_updated_at, ts("2026-12-13T00:20:00Z"));
    }
}
