//! Composition of dynamic repository policy and immutable profile revisions.

use awaken_iam_contract::{AuthorizationProfile, PolicySnapshot};

use crate::PolicySet;

impl PolicySet {
    /// Build a complete policy from one immutable profile revision.
    pub fn from_profile(profile: &AuthorizationProfile) -> Self {
        Self::from_profiles(std::slice::from_ref(profile))
    }

    /// Build one evaluator from every consumer namespace's active profile.
    pub fn from_profiles(profiles: &[AuthorizationProfile]) -> Self {
        Self::from_snapshot_and_profiles(&PolicySnapshot::default(), profiles)
    }

    /// Layer immutable profile documents over a repository-backed base.
    ///
    /// Keeping this composition in the core prevents server adapters from each
    /// inventing a subtly different merge order.
    pub fn from_snapshot_and_profiles(
        base: &PolicySnapshot,
        profiles: &[AuthorizationProfile],
    ) -> Self {
        let mut policy = Self::from_snapshot_base(base);
        policy.apply_profiles(profiles);
        policy
    }
}
