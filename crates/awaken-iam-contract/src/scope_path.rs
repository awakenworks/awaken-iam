//! Hierarchical path-prefix scope identifiers and patterns.
//!
//! [`ScopePath`] represents a validated concrete hierarchical path of the form
//! `<namespace>:/<seg1>/<seg2>...` (for example `region:/320500/320506/G01` or
//! `dept:/ops/north`). [`ScopePattern`] represents an exact path or a safe
//! segment-boundary wildcard (`*`, `<namespace>:/*`, or
//! `<namespace>:/<seg1>/.../*`).
//!
//! Matching and subset coverage always operate on segment and namespace
//! boundaries so sibling prefixes (such as `320506` vs `3205060`) and distinct
//! namespaces (such as `region` vs `dept`) can never spoof one another.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Validation failure returned when parsing a [`ScopePath`] or [`ScopePattern`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopePathError {
    /// The input string was empty.
    Empty,
    /// The input contained whitespace, a control character, or a backslash.
    InvalidCharacter,
    /// The input was missing the `<namespace>:/` delimiter.
    MissingDelimiter,
    /// The namespace component was empty.
    EmptyNamespace,
    /// The namespace contained disallowed characters or traversal syntax.
    InvalidNamespace,
    /// One or more path segments were empty (for example trailing or repeated `/`).
    EmptySegment,
    /// A path segment used traversal syntax (`.` or `..`).
    TraversalSegment,
    /// A wildcard `*` appeared where only concrete path segments are permitted.
    WildcardNotAllowed,
}

impl fmt::Display for ScopePathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("scope path must not be empty"),
            Self::InvalidCharacter => formatter.write_str(
                "scope path must not contain whitespace, control characters, or backslashes",
            ),
            Self::MissingDelimiter => {
                formatter.write_str("scope path must use `<namespace>:/<segments>` format")
            }
            Self::EmptyNamespace => formatter.write_str("scope namespace must not be empty"),
            Self::InvalidNamespace => {
                formatter.write_str("scope namespace contains invalid characters")
            }
            Self::EmptySegment => formatter.write_str("scope path must not contain empty segments"),
            Self::TraversalSegment => {
                formatter.write_str("scope path must not contain traversal segments `.` or `..`")
            }
            Self::WildcardNotAllowed => {
                formatter.write_str("wildcard `*` is not allowed in this position")
            }
        }
    }
}

impl std::error::Error for ScopePathError {}

fn has_disallowed_chars(raw: &str) -> bool {
    raw.chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
}

fn validate_namespace(namespace: &str) -> Result<(), ScopePathError> {
    if namespace.is_empty() {
        return Err(ScopePathError::EmptyNamespace);
    }
    if namespace == "." || namespace == ".." {
        return Err(ScopePathError::InvalidNamespace);
    }
    if namespace.contains('*') {
        return Err(ScopePathError::WildcardNotAllowed);
    }
    if namespace.contains(':') || namespace.contains('/') {
        return Err(ScopePathError::InvalidNamespace);
    }
    Ok(())
}

/// A validated concrete hierarchical scope path (`<namespace>:/<seg1>/<seg2>...`).
///
/// Concrete paths never contain wildcards, empty segments, traversal segments
/// (`.` or `..`), whitespace, control characters, or backslashes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ScopePath(String);

impl ScopePath {
    /// Parse and validate a concrete hierarchical scope path.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ScopePathError> {
        let raw = raw.as_ref();
        if raw.is_empty() {
            return Err(ScopePathError::Empty);
        }
        if has_disallowed_chars(raw) {
            return Err(ScopePathError::InvalidCharacter);
        }
        let Some((namespace, rest)) = raw.split_once(":/") else {
            if raw.contains('*') {
                return Err(ScopePathError::WildcardNotAllowed);
            }
            return Err(ScopePathError::MissingDelimiter);
        };
        validate_namespace(namespace)?;
        if rest.is_empty() {
            return Err(ScopePathError::EmptySegment);
        }
        for segment in rest.split('/') {
            if segment.is_empty() {
                return Err(ScopePathError::EmptySegment);
            }
            if segment == "." || segment == ".." {
                return Err(ScopePathError::TraversalSegment);
            }
            if segment.contains('*') {
                return Err(ScopePathError::WildcardNotAllowed);
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the canonical string representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Namespace prefix before `:/`.
    pub fn namespace(&self) -> &str {
        self.0
            .split_once(":/")
            .map(|(namespace, _)| namespace)
            .unwrap_or("")
    }

    /// Path segments after `<namespace>:/`, in root-to-leaf order.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0
            .split_once(":/")
            .map(|(_, rest)| rest)
            .unwrap_or("")
            .split('/')
    }

    /// Number of path segments (always at least 1).
    pub fn depth(&self) -> usize {
        self.segments().count()
    }

    /// Immediate parent path, or `None` when this path has only one segment.
    pub fn parent(&self) -> Option<Self> {
        let (namespace, rest) = self.0.split_once(":/")?;
        let (parent_rest, _) = rest.rsplit_once('/')?;
        Some(Self(format!("{namespace}:/{parent_rest}")))
    }

    /// Convert this concrete path into an exact [`ScopePattern`].
    pub fn to_exact_pattern(&self) -> ScopePattern {
        ScopePattern(ScopePatternInner::Exact(self.clone()))
    }

    /// Convert this concrete path into a subtree wildcard [`ScopePattern`] (`<self>/*`).
    pub fn to_subtree_pattern(&self) -> ScopePattern {
        ScopePattern(ScopePatternInner::Subtree {
            prefix: self.clone(),
        })
    }
}

impl AsRef<str> for ScopePath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ScopePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ScopePath {
    type Err = ScopePathError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl TryFrom<String> for ScopePath {
    type Error = ScopePathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for ScopePath {
    type Error = ScopePathError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl<'de> Deserialize<'de> for ScopePath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ScopePatternInner {
    All,
    NamespaceWildcard { namespace: String },
    Subtree { prefix: ScopePath },
    Exact(ScopePath),
}

/// A validated hierarchical scope pattern supporting exact and subtree matching.
///
/// Supported forms:
/// - `*` — matches every valid [`ScopePath`] in any namespace;
/// - `<namespace>:/*` — matches every valid [`ScopePath`] in `<namespace>`;
/// - `<namespace>:/<seg1>/.../*` — matches `<namespace>:/<seg1>/...` and every
///   descendant path under it on strict `/` segment boundaries;
/// - `<namespace>:/<seg1>/...` — matches only that exact [`ScopePath`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopePattern(ScopePatternInner);

impl ScopePattern {
    /// Global wildcard pattern (`*`) covering all namespaces and paths.
    pub fn all() -> Self {
        Self(ScopePatternInner::All)
    }

    /// Parse and validate a scope pattern.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ScopePathError> {
        let raw = raw.as_ref();
        if raw.is_empty() {
            return Err(ScopePathError::Empty);
        }
        if has_disallowed_chars(raw) {
            return Err(ScopePathError::InvalidCharacter);
        }
        if raw == "*" {
            return Ok(Self(ScopePatternInner::All));
        }
        let Some((namespace, rest)) = raw.split_once(":/") else {
            return Err(ScopePathError::MissingDelimiter);
        };
        validate_namespace(namespace)?;
        if rest == "*" {
            return Ok(Self(ScopePatternInner::NamespaceWildcard {
                namespace: namespace.to_owned(),
            }));
        }
        if let Some(prefix_rest) = rest.strip_suffix("/*") {
            let prefix = ScopePath::parse(format!("{namespace}:/{prefix_rest}"))?;
            return Ok(Self(ScopePatternInner::Subtree { prefix }));
        }
        let exact = ScopePath::parse(raw)?;
        Ok(Self(ScopePatternInner::Exact(exact)))
    }

    /// Return whether this pattern matches the concrete `path`.
    ///
    /// Subtree patterns match both the prefix path itself and strict child
    /// segments beneath it, preventing sibling prefix spoofing and
    /// cross-namespace spoofing.
    pub fn matches(&self, path: &ScopePath) -> bool {
        match &self.0 {
            ScopePatternInner::All => true,
            ScopePatternInner::NamespaceWildcard { namespace } => path.namespace() == namespace,
            ScopePatternInner::Subtree { prefix } => {
                path.namespace() == prefix.namespace()
                    && (path.as_str() == prefix.as_str()
                        || path
                            .as_str()
                            .strip_prefix(prefix.as_str())
                            .is_some_and(|rest| rest.starts_with('/')))
            }
            ScopePatternInner::Exact(exact) => path == exact,
        }
    }

    /// Return whether every concrete [`ScopePath`] matched by `narrower` is
    /// also matched by `self` (set inclusion: `narrower ⊆ self`).
    ///
    /// Used by permission boundaries and delegation ceiling checks to verify
    /// that a candidate scope never exceeds an allowed ceiling.
    pub fn covers(&self, narrower: &ScopePattern) -> bool {
        match (&self.0, &narrower.0) {
            (ScopePatternInner::All, _) => true,
            (
                ScopePatternInner::NamespaceWildcard { namespace },
                ScopePatternInner::NamespaceWildcard {
                    namespace: other_ns,
                },
            ) => namespace == other_ns,
            (
                ScopePatternInner::NamespaceWildcard { namespace },
                ScopePatternInner::Subtree { prefix },
            ) => namespace == prefix.namespace(),
            (
                ScopePatternInner::NamespaceWildcard { namespace },
                ScopePatternInner::Exact(path),
            ) => namespace == path.namespace(),
            (ScopePatternInner::Subtree { .. }, ScopePatternInner::Subtree { prefix }) => {
                self.matches(prefix)
            }
            (ScopePatternInner::Subtree { .. }, ScopePatternInner::Exact(path)) => {
                self.matches(path)
            }
            (ScopePatternInner::Exact(left), ScopePatternInner::Exact(right)) => left == right,
            _ => false,
        }
    }

    /// Compute the exact set intersection of `self` and `other`, or `None` if
    /// the two patterns are disjoint.
    pub fn intersect(&self, other: &ScopePattern) -> Option<ScopePattern> {
        if self.covers(other) {
            Some(other.clone())
        } else if other.covers(self) {
            Some(self.clone())
        } else {
            None
        }
    }
}

impl fmt::Display for ScopePattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ScopePatternInner::All => formatter.write_str("*"),
            ScopePatternInner::NamespaceWildcard { namespace } => {
                write!(formatter, "{namespace}:/*")
            }
            ScopePatternInner::Subtree { prefix } => write!(formatter, "{prefix}/*"),
            ScopePatternInner::Exact(path) => formatter.write_str(path.as_str()),
        }
    }
}

impl FromStr for ScopePattern {
    type Err = ScopePathError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl TryFrom<String> for ScopePattern {
    type Error = ScopePathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for ScopePattern {
    type Error = ScopePathError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl Serialize for ScopePattern {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ScopePattern {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_path_parses_valid_paths_and_exposes_components() {
        let path = ScopePath::parse("region:/320500/320506/G01").unwrap();
        assert_eq!(path.as_str(), "region:/320500/320506/G01");
        assert_eq!(path.namespace(), "region");
        assert_eq!(
            path.segments().collect::<Vec<_>>(),
            vec!["320500", "320506", "G01"]
        );
        assert_eq!(path.depth(), 3);
        assert_eq!(
            path.parent().unwrap(),
            ScopePath::parse("region:/320500/320506").unwrap()
        );
        assert_eq!(
            ScopePath::parse("dept:/power/north").unwrap().namespace(),
            "dept"
        );
        assert_eq!(ScopePath::parse("region:/320500").unwrap().parent(), None);
    }

    #[test]
    fn scope_path_rejects_invalid_and_traversal_inputs() {
        let invalid_cases = [
            ("", ScopePathError::Empty),
            ("region", ScopePathError::MissingDelimiter),
            ("region/320500", ScopePathError::MissingDelimiter),
            (":/320500", ScopePathError::EmptyNamespace),
            ("a:b:/320500", ScopePathError::InvalidNamespace),
            ("a/b:/320500", ScopePathError::InvalidNamespace),
            ("..:/320500", ScopePathError::InvalidNamespace),
            (".:/320500", ScopePathError::InvalidNamespace),
            ("region:/", ScopePathError::EmptySegment),
            ("region://320500", ScopePathError::EmptySegment),
            ("region:/320500/", ScopePathError::EmptySegment),
            ("region:/320500//320506", ScopePathError::EmptySegment),
            ("region:/.", ScopePathError::TraversalSegment),
            ("region:/..", ScopePathError::TraversalSegment),
            ("region:/320500/../320506", ScopePathError::TraversalSegment),
            ("region:/320500/./320506", ScopePathError::TraversalSegment),
            ("region:/320500/*", ScopePathError::WildcardNotAllowed),
            ("*", ScopePathError::WildcardNotAllowed),
            ("region:/320500/a*b", ScopePathError::WildcardNotAllowed),
            ("region:/320500/a b", ScopePathError::InvalidCharacter),
            (" region:/320500", ScopePathError::InvalidCharacter),
            ("region:/320500\n", ScopePathError::InvalidCharacter),
            ("region:/320500\0", ScopePathError::InvalidCharacter),
            ("region:/320500\\G01", ScopePathError::InvalidCharacter),
        ];
        for (raw, expected_err) in invalid_cases {
            assert_eq!(
                ScopePath::parse(raw),
                Err(expected_err),
                "expected {raw:?} to fail"
            );
        }
    }

    #[test]
    fn scope_pattern_enforces_segment_and_namespace_boundaries() {
        let subtree = ScopePattern::parse("region:/320500/320506/*").unwrap();
        assert!(subtree.matches(&ScopePath::parse("region:/320500/320506").unwrap()));
        assert!(subtree.matches(&ScopePath::parse("region:/320500/320506/G01").unwrap()));
        assert!(subtree.matches(&ScopePath::parse("region:/320500/320506/G01/leaf").unwrap()));
        // Sibling prefix spoofing must be rejected.
        assert!(!subtree.matches(&ScopePath::parse("region:/320500/3205060").unwrap()));
        assert!(!subtree.matches(&ScopePath::parse("region:/320500/3205060/G01").unwrap()));
        // Parent is not matched.
        assert!(!subtree.matches(&ScopePath::parse("region:/320500").unwrap()));
        // Cross-namespace spoofing must be rejected.
        assert!(!subtree.matches(&ScopePath::parse("dept:/320500/320506").unwrap()));
        assert!(!subtree.matches(&ScopePath::parse("dept:/320500/320506/G01").unwrap()));

        let exact = ScopePattern::parse("region:/320500/320506").unwrap();
        assert!(exact.matches(&ScopePath::parse("region:/320500/320506").unwrap()));
        assert!(!exact.matches(&ScopePath::parse("region:/320500/320506/G01").unwrap()));

        let ns_all = ScopePattern::parse("region:/*").unwrap();
        assert!(ns_all.matches(&ScopePath::parse("region:/320500").unwrap()));
        assert!(ns_all.matches(&ScopePath::parse("region:/320500/320506/G01").unwrap()));
        assert!(!ns_all.matches(&ScopePath::parse("dept:/320500").unwrap()));

        let global = ScopePattern::parse("*").unwrap();
        assert!(global.matches(&ScopePath::parse("region:/320500").unwrap()));
        assert!(global.matches(&ScopePath::parse("dept:/power/north").unwrap()));
    }

    #[test]
    fn scope_pattern_rejects_malformed_wildcards_and_traversal() {
        for bad in [
            "",
            "**",
            "*/*",
            "*:/*",
            ":/*",
            "region:*",
            "region:/",
            "region://*",
            "region:/320500*",
            "region:/320500*/*",
            "region:/*/320506",
            "region:/320500/*/*",
            "region:/320500/../*",
            "region:/./*",
            "region:/320500/",
            "region:/320500/ *",
            "region:/320500/*\0",
        ] {
            assert!(
                ScopePattern::parse(bad).is_err(),
                "pattern {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn scope_pattern_covers_and_intersects_soundly() {
        let all = ScopePattern::parse("*").unwrap();
        let region_all = ScopePattern::parse("region:/*").unwrap();
        let dept_all = ScopePattern::parse("dept:/*").unwrap();
        let city = ScopePattern::parse("region:/320500/*").unwrap();
        let district = ScopePattern::parse("region:/320500/320506/*").unwrap();
        let spoof = ScopePattern::parse("region:/320500/3205060/*").unwrap();
        let exact_district = ScopePattern::parse("region:/320500/320506").unwrap();
        let grid = ScopePattern::parse("region:/320500/320506/G01").unwrap();

        assert!(all.covers(&all));
        assert!(all.covers(&region_all));
        assert!(all.covers(&district));
        assert!(all.covers(&grid));

        assert!(!region_all.covers(&all));
        assert!(region_all.covers(&region_all));
        assert!(!region_all.covers(&dept_all));
        assert!(region_all.covers(&city));
        assert!(region_all.covers(&grid));

        assert!(city.covers(&district));
        assert!(district.covers(&district));
        assert!(district.covers(&exact_district));
        assert!(district.covers(&grid));
        assert!(!district.covers(&city));
        assert!(!district.covers(&spoof));
        assert!(!exact_district.covers(&district));
        assert!(exact_district.covers(&exact_district));

        assert_eq!(city.intersect(&district), Some(district.clone()));
        assert_eq!(district.intersect(&city), Some(district.clone()));
        assert_eq!(district.intersect(&spoof), None);
        assert_eq!(district.intersect(&dept_all), None);
        assert_eq!(all.intersect(&exact_district), Some(exact_district));
    }

    #[test]
    fn serde_round_trips_and_rejects_invalid_wire_values() {
        let path = ScopePath::parse("region:/320500/320506/G01").unwrap();
        let json = serde_json::to_string(&path).unwrap();
        assert_eq!(json, "\"region:/320500/320506/G01\"");
        assert_eq!(serde_json::from_str::<ScopePath>(&json).unwrap(), path);
        assert!(serde_json::from_str::<ScopePath>("\"region:/320500/../G01\"").is_err());

        let pattern = ScopePattern::parse("region:/320500/320506/*").unwrap();
        let pjson = serde_json::to_string(&pattern).unwrap();
        assert_eq!(pjson, "\"region:/320500/320506/*\"");
        assert_eq!(
            serde_json::from_str::<ScopePattern>(&pjson).unwrap(),
            pattern
        );
        assert!(serde_json::from_str::<ScopePattern>("\"region:/320500*\"").is_err());
    }
}
