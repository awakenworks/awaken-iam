//! Short-lived, revocable scoped delegation grants (STS) and evaluation.
//!
//! [`ScopedGrant`] models a bounded, auditable temporary delegation of actions
//! over hierarchical [`ScopePattern`]s. Issuance via [`issue_scoped_grant`]
//! enforces both structural invariants and the issuer's optional
//! [`PermissionBoundary`] ceiling. Evaluation via [`evaluate_scoped_access`]
//! applies strict fail-closed precedence:
//!
//! 1. Malformed concrete actions are denied.
//! 2. Explicit deny rules always win over both base policy and active grants.
//! 3. Base policy access is capped by any attached [`PermissionBoundary`].
//! 4. An active, non-expired (`issued_at <= now < expires_at`), non-revoked
//!    [`ScopedGrant`] may authorize temporary elevated access (still subject
//!    to explicit denies).
//! 5. Everything else defaults to deny.

use awaken_iam_contract::AuthorizationDecision;
use serde::{Deserialize, Serialize};

use crate::scope_path::{
    BoundaryViolation, PermissionBoundary, ScopePath, ScopePattern, action_pattern_matches,
    is_valid_action_pattern, is_valid_concrete_action,
};

/// Short-lived, revocable temporary grant over hierarchical scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedGrant {
    /// Stable unique identifier of this temporary grant.
    pub grant_id: String,
    /// Tenant identifier owning this grant.
    pub tenant_id: String,
    /// Principal identifier of the issuer.
    pub issuer_id: String,
    /// Principal identifier of the grantee.
    pub grantee_id: String,
    /// Action patterns authorized by this grant (`*`, `<prefix>.*`, or exact).
    pub actions: Vec<String>,
    /// Hierarchical scope patterns authorized by this grant.
    pub scopes: Vec<ScopePattern>,
    /// Inclusive start of the grant validity window (Unix epoch seconds).
    pub issued_at_epoch_secs: u64,
    /// Exclusive end of the grant validity window (Unix epoch seconds).
    pub expires_at_epoch_secs: u64,
    /// Mandatory audit justification for temporary elevation.
    pub reason: String,
    /// Monotonic revocation timestamp (Unix epoch seconds), if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_epoch_secs: Option<u64>,
}

impl ScopedGrant {
    /// Validate all structural invariants of this grant.
    pub fn validate(&self) -> Result<(), ScopedGrantError> {
        if self.grant_id.trim().is_empty() {
            return Err(ScopedGrantError::EmptyField { field: "grant_id" });
        }
        if self.tenant_id.trim().is_empty() {
            return Err(ScopedGrantError::EmptyField { field: "tenant_id" });
        }
        if self.issuer_id.trim().is_empty() {
            return Err(ScopedGrantError::EmptyField { field: "issuer_id" });
        }
        if self.grantee_id.trim().is_empty() {
            return Err(ScopedGrantError::EmptyField {
                field: "grantee_id",
            });
        }
        if self.reason.trim().is_empty() {
            return Err(ScopedGrantError::EmptyField { field: "reason" });
        }
        if self.actions.is_empty() {
            return Err(ScopedGrantError::EmptyField { field: "actions" });
        }
        for action in &self.actions {
            if !is_valid_action_pattern(action) {
                return Err(ScopedGrantError::InvalidActionPattern {
                    action: action.clone(),
                });
            }
        }
        if self.scopes.is_empty() {
            return Err(ScopedGrantError::EmptyField { field: "scopes" });
        }
        if self.expires_at_epoch_secs <= self.issued_at_epoch_secs {
            return Err(ScopedGrantError::InvalidTimeWindow {
                issued_at_epoch_secs: self.issued_at_epoch_secs,
                expires_at_epoch_secs: self.expires_at_epoch_secs,
            });
        }
        Ok(())
    }

    /// Return whether this grant has been revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked_at_epoch_secs.is_some()
    }

    /// Return whether this grant has expired at `now_epoch_secs` (`now >= expires_at`).
    pub fn is_expired(&self, now_epoch_secs: u64) -> bool {
        now_epoch_secs >= self.expires_at_epoch_secs
    }

    /// Return whether this grant is live at `now_epoch_secs`.
    ///
    /// Fails closed when revoked, expired (`now >= expires_at`), not yet
    /// effective (`now < issued_at`), or possessing an invalid window.
    pub fn is_active(&self, now_epoch_secs: u64) -> bool {
        !self.is_revoked()
            && self.expires_at_epoch_secs > self.issued_at_epoch_secs
            && now_epoch_secs >= self.issued_at_epoch_secs
            && now_epoch_secs < self.expires_at_epoch_secs
    }

    /// Mark this grant revoked immediately.
    ///
    /// Revocation is monotonic and idempotent: the first revocation timestamp
    /// is preserved.
    pub fn revoke(&mut self, revoked_at_epoch_secs: u64) {
        self.revoked_at_epoch_secs
            .get_or_insert(revoked_at_epoch_secs);
    }

    /// Return whether this grant is structurally valid, active at
    /// `now_epoch_secs`, and matches `(action, scope)`.
    pub fn permits(&self, action: &str, scope: &ScopePath, now_epoch_secs: u64) -> bool {
        if !self.is_active(now_epoch_secs) || self.validate().is_err() {
            return false;
        }
        let action_matches = self
            .actions
            .iter()
            .any(|pattern| action_pattern_matches(pattern, action));
        let scope_matches = self.scopes.iter().any(|pattern| pattern.matches(scope));
        action_matches && scope_matches
    }
}

/// Request payload for issuing a new [`ScopedGrant`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueScopedGrant {
    /// Stable unique identifier for the new grant.
    pub grant_id: String,
    /// Tenant identifier owning the grant.
    pub tenant_id: String,
    /// Principal identifier of the issuer.
    pub issuer_id: String,
    /// Principal identifier of the grantee.
    pub grantee_id: String,
    /// Action patterns requested for temporary delegation.
    pub actions: Vec<String>,
    /// Scope patterns requested for temporary delegation.
    pub scopes: Vec<ScopePattern>,
    /// Inclusive issuance time (Unix epoch seconds).
    pub issued_at_epoch_secs: u64,
    /// Exclusive expiration time (Unix epoch seconds; must exceed `issued_at_epoch_secs`).
    pub expires_at_epoch_secs: u64,
    /// Mandatory audit justification.
    pub reason: String,
}

/// Errors returned when validating or issuing a [`ScopedGrant`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopedGrantError {
    /// A required field or collection was empty.
    #[error("scoped grant field `{field}` must not be empty")]
    EmptyField {
        /// Name of the empty field.
        field: &'static str,
    },
    /// One of the requested action patterns was malformed.
    #[error("scoped grant contains invalid action pattern `{action}`")]
    InvalidActionPattern {
        /// The rejected action pattern.
        action: String,
    },
    /// The expiry timestamp was not strictly after the issuance timestamp.
    #[error(
        "scoped grant expires_at ({expires_at_epoch_secs}) must be strictly greater than issued_at ({issued_at_epoch_secs})"
    )]
    InvalidTimeWindow {
        /// Issuance timestamp.
        issued_at_epoch_secs: u64,
        /// Expiration timestamp.
        expires_at_epoch_secs: u64,
    },
    /// The requested actions or scopes exceeded the issuer's permission boundary.
    #[error("scoped grant exceeds issuer permission boundary: {0}")]
    BoundaryExceeded(#[from] BoundaryViolation),
}

/// Validate and issue a short-lived [`ScopedGrant`].
///
/// When `issuer_boundary` is `Some`, every requested action pattern and scope
/// pattern MUST fall within that ceiling; any excess fails closed with
/// [`ScopedGrantError::BoundaryExceeded`].
pub fn issue_scoped_grant(
    issuer_boundary: Option<&PermissionBoundary>,
    request: IssueScopedGrant,
) -> Result<ScopedGrant, ScopedGrantError> {
    let grant = ScopedGrant {
        grant_id: request.grant_id,
        tenant_id: request.tenant_id,
        issuer_id: request.issuer_id,
        grantee_id: request.grantee_id,
        actions: request.actions,
        scopes: request.scopes,
        issued_at_epoch_secs: request.issued_at_epoch_secs,
        expires_at_epoch_secs: request.expires_at_epoch_secs,
        reason: request.reason,
        revoked_at_epoch_secs: None,
    };
    grant.validate()?;
    if let Some(boundary) = issuer_boundary {
        boundary.is_within_boundary(&grant.actions, &grant.scopes)?;
    }
    Ok(grant)
}

/// Explicit deny rule evaluated with highest precedence in
/// [`evaluate_scoped_access`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedDenyRule {
    /// Stable identifier surfaced in [`ScopedDecision::matched_deny_rule_id`].
    pub rule_id: String,
    /// Action pattern to deny (`*`, `<prefix>.*`, or exact).
    pub action_pattern: String,
    /// Hierarchical scope pattern to deny.
    pub scope_pattern: ScopePattern,
}

impl ScopedDenyRule {
    /// Construct a new explicit deny rule.
    pub fn new(
        rule_id: impl Into<String>,
        action_pattern: impl Into<String>,
        scope_pattern: ScopePattern,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            action_pattern: action_pattern.into(),
            scope_pattern,
        }
    }

    /// Return whether this deny rule matches `(action, scope)`.
    pub fn matches(&self, action: &str, scope: &ScopePath) -> bool {
        action_pattern_matches(&self.action_pattern, action) && self.scope_pattern.matches(scope)
    }
}

/// Reason explaining why [`evaluate_scoped_access`] allowed or denied a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedDecisionReason {
    /// Allowed by base policy (and permitted by any attached permission boundary).
    AllowedByBasePolicy,
    /// Allowed by an active, non-expired, non-revoked temporary [`ScopedGrant`].
    AllowedByScopedGrant,
    /// Denied by an explicit deny rule (overrides both base policy and active grants).
    ExplicitDeny,
    /// Base policy allowed the request, but the attached [`PermissionBoundary`] blocked it.
    DeniedByBoundary,
    /// Neither base policy nor any active [`ScopedGrant`] permitted the request.
    DefaultDeny,
    /// The requested concrete action was empty or malformed.
    InvalidAction,
}

/// Result of evaluating scoped access under explicit denies, a permission
/// boundary ceiling, and active temporary [`ScopedGrant`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedDecision {
    /// Whether the request is allowed (`true`) or denied (`false`).
    pub allowed: bool,
    /// Deterministic explanation of the decision.
    pub reason: ScopedDecisionReason,
    /// Identifier of the active [`ScopedGrant`] that authorized the request, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_grant_id: Option<String>,
    /// Identifier of the [`ScopedDenyRule`] that blocked the request, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_deny_rule_id: Option<String>,
}

impl ScopedDecision {
    /// Return whether the decision permits the requested operation.
    pub fn is_allowed(&self) -> bool {
        self.allowed
    }

    /// Project this decision onto the core [`AuthorizationDecision`] enum.
    pub fn to_authorization_decision(&self) -> AuthorizationDecision {
        if self.allowed {
            AuthorizationDecision::Allow
        } else {
            AuthorizationDecision::Deny
        }
    }
}

/// Evaluate access to `(request_action, request_scope)` at `now_epoch_secs`.
///
/// Precedence (fail-closed):
/// 1. Invalid concrete `request_action` -> deny ([`ScopedDecisionReason::InvalidAction`]).
/// 2. Any matching rule in `explicit_denies` -> deny ([`ScopedDecisionReason::ExplicitDeny`]).
/// 3. `base_allowed` capped by `boundary` (when present) -> allow
///    ([`ScopedDecisionReason::AllowedByBasePolicy`]).
/// 4. Any active, non-expired, non-revoked grant in `active_grants` matching
///    `(request_action, request_scope)` -> allow
///    ([`ScopedDecisionReason::AllowedByScopedGrant`]).
/// 5. Otherwise -> deny ([`ScopedDecisionReason::DeniedByBoundary`] when base
///    policy allowed but `boundary` capped it, else
///    [`ScopedDecisionReason::DefaultDeny`]).
pub fn evaluate_scoped_access(
    request_action: &str,
    request_scope: &ScopePath,
    now_epoch_secs: u64,
    explicit_denies: &[ScopedDenyRule],
    base_allowed: bool,
    boundary: Option<&PermissionBoundary>,
    active_grants: &[ScopedGrant],
) -> ScopedDecision {
    if !is_valid_concrete_action(request_action) {
        return ScopedDecision {
            allowed: false,
            reason: ScopedDecisionReason::InvalidAction,
            matched_grant_id: None,
            matched_deny_rule_id: None,
        };
    }

    // 1. Explicit DENY always wins, even over active temporary grants.
    for deny in explicit_denies {
        if deny.matches(request_action, request_scope) {
            return ScopedDecision {
                allowed: false,
                reason: ScopedDecisionReason::ExplicitDeny,
                matched_grant_id: None,
                matched_deny_rule_id: Some(deny.rule_id.clone()),
            };
        }
    }

    // 2. Base policy capped by optional PermissionBoundary.
    let blocked_by_boundary = if base_allowed {
        match boundary {
            None => {
                return ScopedDecision {
                    allowed: true,
                    reason: ScopedDecisionReason::AllowedByBasePolicy,
                    matched_grant_id: None,
                    matched_deny_rule_id: None,
                };
            }
            Some(bnd) if bnd.permits(request_action, request_scope) => {
                return ScopedDecision {
                    allowed: true,
                    reason: ScopedDecisionReason::AllowedByBasePolicy,
                    matched_grant_id: None,
                    matched_deny_rule_id: None,
                };
            }
            Some(_) => true,
        }
    } else {
        false
    };

    // 3. Active, non-expired, non-revoked ScopedGrant authorizes temporary elevation.
    for grant in active_grants {
        if grant.permits(request_action, request_scope, now_epoch_secs) {
            return ScopedDecision {
                allowed: true,
                reason: ScopedDecisionReason::AllowedByScopedGrant,
                matched_grant_id: Some(grant.grant_id.clone()),
                matched_deny_rule_id: None,
            };
        }
    }

    // 4. Fail-closed default deny.
    ScopedDecision {
        allowed: false,
        reason: if blocked_by_boundary {
            ScopedDecisionReason::DeniedByBoundary
        } else {
            ScopedDecisionReason::DefaultDeny
        },
        matched_grant_id: None,
        matched_deny_rule_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> IssueScopedGrant {
        IssueScopedGrant {
            grant_id: "sg_01".into(),
            tenant_id: "tenant_a".into(),
            issuer_id: "admin_1".into(),
            grantee_id: "operator_1".into(),
            actions: vec!["field.write".into()],
            scopes: vec![ScopePattern::parse("region:/320500/320506/*").unwrap()],
            issued_at_epoch_secs: 1_700_000_000,
            expires_at_epoch_secs: 1_700_003_600,
            reason: "scheduled maintenance window".into(),
        }
    }

    fn issuer_boundary() -> PermissionBoundary {
        PermissionBoundary {
            boundary_id: "bnd_city".into(),
            allowed_actions: vec!["field.*".into(), "record.read".into()],
            allowed_scopes: vec![ScopePattern::parse("region:/320500/*").unwrap()],
        }
    }

    #[test]
    fn issue_scoped_grant_enforces_invariants_and_issuer_boundary() {
        let bnd = issuer_boundary();

        // Valid request within issuer boundary succeeds.
        let grant = issue_scoped_grant(Some(&bnd), sample_request()).unwrap();
        assert_eq!(grant.grant_id, "sg_01");
        assert!(!grant.is_revoked());
        assert!(grant.is_active(1_700_000_000));
        assert!(grant.is_active(1_700_003_599));
        assert!(!grant.is_active(1_700_003_600));

        // Exceeding issuer action boundary fails closed.
        let mut excess_action = sample_request();
        excess_action.actions = vec!["admin.delete".into()];
        assert_eq!(
            issue_scoped_grant(Some(&bnd), excess_action).unwrap_err(),
            ScopedGrantError::BoundaryExceeded(BoundaryViolation::ActionExceedsBoundary {
                boundary_id: "bnd_city".into(),
                action: "admin.delete".into(),
            })
        );

        // Exceeding issuer scope boundary fails closed.
        let mut excess_scope = sample_request();
        let outside = ScopePattern::parse("region:/320600/*").unwrap();
        excess_scope.scopes = vec![outside.clone()];
        assert_eq!(
            issue_scoped_grant(Some(&bnd), excess_scope).unwrap_err(),
            ScopedGrantError::BoundaryExceeded(BoundaryViolation::ScopeExceedsBoundary {
                boundary_id: "bnd_city".into(),
                scope: outside,
            })
        );

        // Unbounded issuer (None) can issue outside any specific sub-boundary.
        let mut broad = sample_request();
        broad.actions = vec!["admin.delete".into()];
        assert!(issue_scoped_grant(None, broad).is_ok());
    }

    #[test]
    fn issue_scoped_grant_rejects_empty_fields_bad_actions_and_bad_windows() {
        let mut empty_id = sample_request();
        empty_id.grant_id = "  ".into();
        assert_eq!(
            issue_scoped_grant(None, empty_id).unwrap_err(),
            ScopedGrantError::EmptyField { field: "grant_id" }
        );

        let mut empty_tenant = sample_request();
        empty_tenant.tenant_id = "".into();
        assert_eq!(
            issue_scoped_grant(None, empty_tenant).unwrap_err(),
            ScopedGrantError::EmptyField { field: "tenant_id" }
        );

        let mut empty_issuer = sample_request();
        empty_issuer.issuer_id = "".into();
        assert_eq!(
            issue_scoped_grant(None, empty_issuer).unwrap_err(),
            ScopedGrantError::EmptyField { field: "issuer_id" }
        );

        let mut empty_grantee = sample_request();
        empty_grantee.grantee_id = "".into();
        assert_eq!(
            issue_scoped_grant(None, empty_grantee).unwrap_err(),
            ScopedGrantError::EmptyField {
                field: "grantee_id"
            }
        );

        let mut empty_reason = sample_request();
        empty_reason.reason = "\t\n".into();
        assert_eq!(
            issue_scoped_grant(None, empty_reason).unwrap_err(),
            ScopedGrantError::EmptyField { field: "reason" }
        );

        let mut empty_actions = sample_request();
        empty_actions.actions.clear();
        assert_eq!(
            issue_scoped_grant(None, empty_actions).unwrap_err(),
            ScopedGrantError::EmptyField { field: "actions" }
        );

        let mut bad_action = sample_request();
        bad_action.actions = vec!["field*".into()];
        assert_eq!(
            issue_scoped_grant(None, bad_action).unwrap_err(),
            ScopedGrantError::InvalidActionPattern {
                action: "field*".into()
            }
        );

        let mut empty_scopes = sample_request();
        empty_scopes.scopes.clear();
        assert_eq!(
            issue_scoped_grant(None, empty_scopes).unwrap_err(),
            ScopedGrantError::EmptyField { field: "scopes" }
        );

        // expires_at == issued_at and expires_at < issued_at both fail closed.
        for (issued, expires) in [(1000, 1000), (1000, 999)] {
            let mut bad_window = sample_request();
            bad_window.issued_at_epoch_secs = issued;
            bad_window.expires_at_epoch_secs = expires;
            assert_eq!(
                issue_scoped_grant(None, bad_window).unwrap_err(),
                ScopedGrantError::InvalidTimeWindow {
                    issued_at_epoch_secs: issued,
                    expires_at_epoch_secs: expires,
                }
            );
        }
    }

    #[test]
    fn evaluate_enforces_ttl_boundary_and_instant_revocation() {
        let mut grant = issue_scoped_grant(None, sample_request()).unwrap();
        let target = ScopePath::parse("region:/320500/320506/G01").unwrap();

        // Before issued_at -> denied (not yet effective).
        let before = evaluate_scoped_access(
            "field.write",
            &target,
            1_699_999_999,
            &[],
            false,
            None,
            std::slice::from_ref(&grant),
        );
        assert!(!before.is_allowed());
        assert_eq!(before.reason, ScopedDecisionReason::DefaultDeny);

        // At issued_at and one second before expiry -> allowed.
        for now in [1_700_000_000, 1_700_003_599] {
            let allowed = evaluate_scoped_access(
                "field.write",
                &target,
                now,
                &[],
                false,
                None,
                std::slice::from_ref(&grant),
            );
            assert!(allowed.is_allowed());
            assert_eq!(allowed.reason, ScopedDecisionReason::AllowedByScopedGrant);
            assert_eq!(allowed.matched_grant_id.as_deref(), Some("sg_01"));
            assert_eq!(
                allowed.to_authorization_decision(),
                AuthorizationDecision::Allow
            );
        }

        // Exact TTL boundary: now == expires_at -> DENIED (fail-closed).
        let at_expiry = evaluate_scoped_access(
            "field.write",
            &target,
            1_700_003_600,
            &[],
            false,
            None,
            std::slice::from_ref(&grant),
        );
        assert!(!at_expiry.is_allowed());
        assert_eq!(at_expiry.reason, ScopedDecisionReason::DefaultDeny);
        assert_eq!(
            at_expiry.to_authorization_decision(),
            AuthorizationDecision::Deny
        );

        // Instant revocation during active window -> DENIED immediately.
        grant.revoke(1_700_000_500);
        grant.revoke(1_700_000_900); // idempotent: preserves first stamp
        assert_eq!(grant.revoked_at_epoch_secs, Some(1_700_000_500));

        let revoked = evaluate_scoped_access(
            "field.write",
            &target,
            1_700_000_600,
            &[],
            false,
            None,
            std::slice::from_ref(&grant),
        );
        assert!(!revoked.is_allowed());
        assert_eq!(revoked.reason, ScopedDecisionReason::DefaultDeny);
    }

    #[test]
    fn evaluate_applies_boundary_cap_temporary_elevation_and_explicit_deny_precedence() {
        let base_boundary = PermissionBoundary {
            boundary_id: "bnd_readonly".into(),
            allowed_actions: vec!["field.read".into()],
            allowed_scopes: vec![ScopePattern::parse("region:/320500/320506/*").unwrap()],
        };
        let target = ScopePath::parse("region:/320500/320506/G01").unwrap();
        let now = 1_700_001_000;

        // 1. Base allowed within boundary -> AllowedByBasePolicy.
        let base_ok = evaluate_scoped_access(
            "field.read",
            &target,
            now,
            &[],
            true,
            Some(&base_boundary),
            &[],
        );
        assert!(base_ok.is_allowed());
        assert_eq!(base_ok.reason, ScopedDecisionReason::AllowedByBasePolicy);

        // 2. Base allowed, but action exceeds boundary -> DeniedByBoundary.
        let capped = evaluate_scoped_access(
            "field.write",
            &target,
            now,
            &[],
            true,
            Some(&base_boundary),
            &[],
        );
        assert!(!capped.is_allowed());
        assert_eq!(capped.reason, ScopedDecisionReason::DeniedByBoundary);

        // 3. Active ScopedGrant authorizes temporary elevated access even when boundary caps base.
        let grant = issue_scoped_grant(None, sample_request()).unwrap();
        let elevated = evaluate_scoped_access(
            "field.write",
            &target,
            now,
            &[],
            true,
            Some(&base_boundary),
            std::slice::from_ref(&grant),
        );
        assert!(elevated.is_allowed());
        assert_eq!(elevated.reason, ScopedDecisionReason::AllowedByScopedGrant);
        assert_eq!(elevated.matched_grant_id.as_deref(), Some("sg_01"));

        // 4. Explicit DENY ALWAYS wins over BOTH base policy AND active ScopedGrant!
        let deny = ScopedDenyRule::new(
            "deny_freeze",
            "field.*",
            ScopePattern::parse("region:/320500/320506/*").unwrap(),
        );
        let denied_elevated = evaluate_scoped_access(
            "field.write",
            &target,
            now,
            std::slice::from_ref(&deny),
            true,
            None,
            std::slice::from_ref(&grant),
        );
        assert!(!denied_elevated.is_allowed());
        assert_eq!(denied_elevated.reason, ScopedDecisionReason::ExplicitDeny);
        assert_eq!(
            denied_elevated.matched_deny_rule_id.as_deref(),
            Some("deny_freeze")
        );

        // 5. Explicit DENY at a different scope or spoofed prefix does NOT block unrelated scope.
        let unrelated_deny = ScopedDenyRule::new(
            "deny_other_prefix",
            "field.*",
            ScopePattern::parse("region:/320500/3205060/*").unwrap(),
        );
        let unaffected = evaluate_scoped_access(
            "field.write",
            &target,
            now,
            std::slice::from_ref(&unrelated_deny),
            false,
            None,
            std::slice::from_ref(&grant),
        );
        assert!(unaffected.is_allowed());
        assert_eq!(
            unaffected.reason,
            ScopedDecisionReason::AllowedByScopedGrant
        );

        // 6. Malformed concrete request action fails closed.
        let invalid = evaluate_scoped_access(
            "field.*",
            &target,
            now,
            &[],
            true,
            None,
            std::slice::from_ref(&grant),
        );
        assert!(!invalid.is_allowed());
        assert_eq!(invalid.reason, ScopedDecisionReason::InvalidAction);
    }

    #[test]
    fn scoped_grant_serde_round_trips_cleanly() {
        let grant = issue_scoped_grant(None, sample_request()).unwrap();
        let json = serde_json::to_string(&grant).unwrap();
        assert!(!json.contains("revoked_at_epoch_secs"));
        let restored: ScopedGrant = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, grant);
    }

    #[test]
    fn scoped_grant_evaluation_isolates_prefix_and_namespace_and_rejects_tampered_grants() {
        let grant = issue_scoped_grant(None, sample_request()).unwrap();
        let now = 1_700_001_000;

        // Sibling prefix spoofing and cross-namespace paths must be denied.
        for outside in ["region:/320500/3205060", "dept:/320500/320506"] {
            let scope = ScopePath::parse(outside).unwrap();
            let decision = evaluate_scoped_access(
                "field.write",
                &scope,
                now,
                &[],
                false,
                None,
                std::slice::from_ref(&grant),
            );
            assert!(!decision.is_allowed(), "expected {outside} to be denied");
            assert_eq!(decision.reason, ScopedDecisionReason::DefaultDeny);
        }

        // A deserialized/tampered grant with an empty reason fails closed even inside its window.
        let mut tampered = grant;
        tampered.reason = "   ".into();
        let target = ScopePath::parse("region:/320500/320506/G01").unwrap();
        let decision = evaluate_scoped_access(
            "field.write",
            &target,
            now,
            &[],
            false,
            None,
            std::slice::from_ref(&tampered),
        );
        assert!(!decision.is_allowed());
        assert_eq!(decision.reason, ScopedDecisionReason::DefaultDeny);
    }
}
