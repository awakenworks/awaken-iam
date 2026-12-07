//! Hierarchical scope-path evaluation and permission-boundary ceilings.
//!
//! [`ScopePath`] and [`ScopePattern`] are re-exported from
//! `awaken_iam_contract`. [`PermissionBoundary`] defines a domain-agnostic
//! ceiling over allowed action patterns and allowed scope patterns so
//! delegated administrators can never exercise or delegate authority beyond
//! their assigned boundary.

pub use awaken_iam_contract::{ScopePath, ScopePathError, ScopePattern};
use serde::{Deserialize, Serialize};

/// Validate a concrete (non-wildcard) action name.
///
/// Rejects empty strings, wildcards, whitespace, control characters, and
/// leading/trailing or empty dotted segments.
pub(crate) fn is_valid_concrete_action(action: &str) -> bool {
    if action.is_empty()
        || action.contains('*')
        || action
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    !action.starts_with('.') && !action.ends_with('.') && !action.contains("..")
}

/// Validate an action pattern (`*`, `<prefix>.*`, or an exact concrete action).
pub(crate) fn is_valid_action_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return is_valid_concrete_action(prefix);
    }
    is_valid_concrete_action(pattern)
}

/// Return whether `pattern` matches the concrete `action`.
///
/// Supported forms mirror [`crate::ActionPattern`]:
/// - `*` matches any valid concrete action;
/// - `<prefix>.*` matches `<prefix>` and any dotted descendant `<prefix>.<rest>`;
/// - exact strings match identically.
///
/// Malformed patterns or malformed concrete actions fail closed (`false`).
pub(crate) fn action_pattern_matches(pattern: &str, action: &str) -> bool {
    if !is_valid_action_pattern(pattern) || !is_valid_concrete_action(action) {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return action == prefix
            || action
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('.'));
    }
    pattern == action
}

/// Return whether every action matched by `candidate` is also matched by
/// `ceiling` (pattern subset check: `candidate ⊆ ceiling`).
///
/// Malformed ceiling or candidate patterns fail closed (`false`).
pub(crate) fn action_pattern_covers(ceiling: &str, candidate: &str) -> bool {
    if !is_valid_action_pattern(ceiling) || !is_valid_action_pattern(candidate) {
        return false;
    }
    if ceiling == "*" {
        return true;
    }
    if candidate == "*" {
        return false;
    }
    if let Some(ceiling_prefix) = ceiling.strip_suffix(".*") {
        let candidate_base = candidate.strip_suffix(".*").unwrap_or(candidate);
        return candidate_base == ceiling_prefix
            || candidate_base
                .strip_prefix(ceiling_prefix)
                .is_some_and(|rest| rest.starts_with('.'));
    }
    // Exact ceiling can only cover the identical exact candidate.
    if candidate.ends_with(".*") {
        return false;
    }
    ceiling == candidate
}

/// Violation reported when a candidate action or scope exceeds a
/// [`PermissionBoundary`] ceiling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BoundaryViolation {
    /// A candidate action pattern is not covered by the boundary's allowed actions.
    #[error("action `{action}` exceeds permission boundary `{boundary_id}`")]
    ActionExceedsBoundary {
        /// Identifier of the violated boundary.
        boundary_id: String,
        /// Candidate action or action pattern outside the ceiling.
        action: String,
    },
    /// A candidate scope pattern is not covered by the boundary's allowed scopes.
    #[error("scope `{scope}` exceeds permission boundary `{boundary_id}`")]
    ScopeExceedsBoundary {
        /// Identifier of the violated boundary.
        boundary_id: String,
        /// Candidate scope pattern outside the ceiling.
        scope: ScopePattern,
    },
}

/// Generic permission ceiling constraining both runtime evaluation and
/// delegated administration (role creation and temporary grant issuance).
///
/// A boundary never grants permission on its own; it defines the maximum set
/// of actions and hierarchical scopes that may be exercised or delegated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionBoundary {
    /// Stable identifier of this permission boundary.
    pub boundary_id: String,
    /// Action patterns permitted by the ceiling (`*`, `<prefix>.*`, or exact).
    pub allowed_actions: Vec<String>,
    /// Scope patterns permitted by the ceiling.
    pub allowed_scopes: Vec<ScopePattern>,
}

impl PermissionBoundary {
    /// Return whether this boundary permits `action` on concrete `scope`.
    ///
    /// Both the action and scope must be permitted (conjunctive ceiling).
    /// Empty action/scope lists or malformed actions fail closed (`false`).
    pub fn permits(&self, action: &str, scope: &ScopePath) -> bool {
        self.permits_action(action) && self.permits_scope(scope)
    }

    /// Return whether any allowed action pattern in this boundary matches `action`.
    pub fn permits_action(&self, action: &str) -> bool {
        self.allowed_actions
            .iter()
            .any(|pattern| action_pattern_matches(pattern, action))
    }

    /// Return whether any allowed scope pattern in this boundary matches `scope`.
    pub fn permits_scope(&self, scope: &ScopePath) -> bool {
        self.allowed_scopes
            .iter()
            .any(|pattern| pattern.matches(scope))
    }

    /// Verify that every candidate action pattern and every candidate scope
    /// pattern falls strictly within this boundary ceiling.
    ///
    /// Guarantees delegated sub-administrators cannot create roles or issue
    /// grants exceeding their own permission boundary.
    pub fn is_within_boundary(
        &self,
        candidate_actions: &[String],
        candidate_scopes: &[ScopePattern],
    ) -> Result<(), BoundaryViolation> {
        for action in candidate_actions {
            let covered = self
                .allowed_actions
                .iter()
                .any(|ceiling| action_pattern_covers(ceiling, action));
            if !covered {
                return Err(BoundaryViolation::ActionExceedsBoundary {
                    boundary_id: self.boundary_id.clone(),
                    action: action.clone(),
                });
            }
        }
        for scope in candidate_scopes {
            let covered = self
                .allowed_scopes
                .iter()
                .any(|ceiling| ceiling.covers(scope));
            if !covered {
                return Err(BoundaryViolation::ScopeExceedsBoundary {
                    boundary_id: self.boundary_id.clone(),
                    scope: scope.clone(),
                });
            }
        }
        Ok(())
    }

    /// Compute the effective intersection of `requested` scopes with this
    /// boundary's `allowed_scopes`.
    ///
    /// Exact duplicates and patterns strictly covered by a broader retained
    /// intersection are pruned while preserving input order.
    pub fn narrow_scopes(&self, requested: &[ScopePattern]) -> Vec<ScopePattern> {
        let mut intersections = Vec::new();
        for req in requested {
            for allowed in &self.allowed_scopes {
                if let Some(narrowed) = allowed.intersect(req) {
                    intersections.push(narrowed);
                }
            }
        }

        let mut reduced: Vec<ScopePattern> = Vec::with_capacity(intersections.len());
        for (idx, candidate) in intersections.iter().enumerate() {
            let subsumed = intersections.iter().enumerate().any(|(other_idx, other)| {
                if other_idx == idx {
                    return false;
                }
                if other == candidate {
                    other_idx < idx
                } else {
                    other.covers(candidate)
                }
            });
            if !subsumed {
                reduced.push(candidate.clone());
            }
        }
        reduced
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boundary(actions: &[&str], scopes: &[&str]) -> PermissionBoundary {
        PermissionBoundary {
            boundary_id: "bnd_district_ops".into(),
            allowed_actions: actions.iter().map(|a| (*a).to_owned()).collect(),
            allowed_scopes: scopes
                .iter()
                .map(|s| ScopePattern::parse(s).unwrap())
                .collect(),
        }
    }

    #[test]
    fn boundary_permits_matching_actions_and_scopes_and_rejects_spoofing() {
        let bnd = boundary(&["field.*", "record.read"], &["region:/320500/320506/*"]);
        let in_scope = ScopePath::parse("region:/320500/320506/G01").unwrap();
        let exact_root = ScopePath::parse("region:/320500/320506").unwrap();
        let spoof_prefix = ScopePath::parse("region:/320500/3205060").unwrap();
        let cross_ns = ScopePath::parse("dept:/320500/320506").unwrap();

        assert!(bnd.permits("field.read", &in_scope));
        assert!(bnd.permits("field.write.deep", &exact_root));
        assert!(bnd.permits("record.read", &in_scope));

        // Action boundary checks (no prefix spoofing, no undeclared actions, no wildcards/empty).
        assert!(!bnd.permits("field_admin.read", &in_scope));
        assert!(!bnd.permits("record.write", &in_scope));
        assert!(!bnd.permits("admin.delete", &in_scope));
        assert!(!bnd.permits("*", &in_scope));
        assert!(!bnd.permits("", &in_scope));

        // Scope boundary checks (no prefix boundary spoofing, no cross-namespace spoofing).
        assert!(!bnd.permits("field.read", &spoof_prefix));
        assert!(!bnd.permits("field.read", &cross_ns));
    }

    #[test]
    fn boundary_subset_check_enforces_action_and_scope_ceilings() {
        let bnd = boundary(&["field.*", "record.read"], &["region:/320500/320506/*"]);

        // Narrower actions and scopes succeed.
        assert!(
            bnd.is_within_boundary(
                &[
                    "field.read".into(),
                    "field.sub.*".into(),
                    "record.read".into()
                ],
                &[
                    ScopePattern::parse("region:/320500/320506/G01").unwrap(),
                    ScopePattern::parse("region:/320500/320506/*").unwrap(),
                ],
            )
            .is_ok()
        );

        // Trying to widen actions fails closed.
        for forbidden_action in [
            "*",
            "admin.*",
            "field_extra.*",
            "record.*",
            "record.write",
            "field*",
            "",
        ] {
            let err = bnd
                .is_within_boundary(
                    &[forbidden_action.into()],
                    &[ScopePattern::parse("region:/320500/320506/G01").unwrap()],
                )
                .unwrap_err();
            assert_eq!(
                err,
                BoundaryViolation::ActionExceedsBoundary {
                    boundary_id: "bnd_district_ops".into(),
                    action: forbidden_action.into(),
                }
            );
        }

        // Trying to widen scopes or cross namespace fails closed.
        for forbidden_scope in [
            "*",
            "region:/*",
            "region:/320500/*",
            "region:/320500/3205060/*",
            "dept:/320500/320506/*",
        ] {
            let pat = ScopePattern::parse(forbidden_scope).unwrap();
            let err = bnd
                .is_within_boundary(&["field.read".into()], std::slice::from_ref(&pat))
                .unwrap_err();
            assert_eq!(
                err,
                BoundaryViolation::ScopeExceedsBoundary {
                    boundary_id: "bnd_district_ops".into(),
                    scope: pat,
                }
            );
        }
    }

    #[test]
    fn boundary_narrow_scopes_computes_minimal_effective_intersection() {
        let bnd = boundary(
            &["*"],
            &["region:/320500/320506/*", "dept:/ops/north", "zone:/z1/*"],
        );
        let requested = vec![
            ScopePattern::parse("region:/320500/*").unwrap(),
            ScopePattern::parse("region:/320500/320506/G01").unwrap(),
            ScopePattern::parse("dept:/ops/*").unwrap(),
            ScopePattern::parse("region:/320500/3205060/*").unwrap(),
            ScopePattern::parse("zone:/z2/*").unwrap(),
        ];

        let narrowed = bnd.narrow_scopes(&requested);
        assert_eq!(
            narrowed,
            vec![
                ScopePattern::parse("region:/320500/320506/*").unwrap(),
                ScopePattern::parse("dept:/ops/north").unwrap(),
            ]
        );
    }

    #[test]
    fn empty_boundary_fails_closed() {
        let empty = boundary(&[], &[]);
        let path = ScopePath::parse("region:/320500").unwrap();
        assert!(!empty.permits("field.read", &path));
        assert!(
            empty
                .is_within_boundary(&["field.read".into()], &[path.to_exact_pattern()])
                .is_err()
        );
        assert!(empty.narrow_scopes(&[ScopePattern::all()]).is_empty());
    }
}
