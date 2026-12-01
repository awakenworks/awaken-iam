//! `max_age` admission over the native decision lattice (ADR-0029).
//!
//! The policy lattice decides first. A requested `max_age` can only withhold a
//! permitted outcome; it never turns a denial into a prompt, and missing,
//! foreign or future evidence never satisfies it.

use awaken_iam_contract::{AuthorizationDecision, PrincipalRef, ResourceAuthorizationRequest};

use super::{AuthorizationTrace, DecisionReason};

/// Withhold a permitted `trace` unless the request's verified evidence is
/// fresh enough for its `max_age`.
pub(super) fn apply_max_age(
    trace: AuthorizationTrace,
    request: &ResourceAuthorizationRequest,
    evaluated_at_override: Option<i64>,
) -> AuthorizationTrace {
    let context = &request.context;
    let Some(max_age) = context.max_age else {
        return trace;
    };
    if !matches!(
        trace.decision,
        AuthorizationDecision::Allow | AuthorizationDecision::RequireApproval
    ) {
        return trace;
    }
    let PrincipalRef::Account { account_id } = &request.request.principal else {
        return withheld(DecisionReason::DirectAccountRequired);
    };
    if !request.request.on_behalf_of.is_empty() {
        return withheld(DecisionReason::DirectAccountRequired);
    }
    let Some(now) = evaluated_at_override
        .or(context.evaluated_at)
        .map(|millis| millis.div_euclid(1_000))
    else {
        return withheld(DecisionReason::RequiredFactsUnavailable);
    };
    let fresh = context.authentication.as_ref().is_some_and(|evidence| {
        &evidence.account_id == account_id
            && evidence.auth_time <= now
            && u64::try_from(now - evidence.auth_time).is_ok_and(|age| age <= max_age)
    });
    if fresh {
        return trace;
    }
    AuthorizationTrace {
        decision: AuthorizationDecision::ReauthenticationRequired,
        reason: DecisionReason::ReauthenticationRequired,
        obligation: None,
        ..trace
    }
}

fn withheld(reason: DecisionReason) -> AuthorizationTrace {
    AuthorizationTrace {
        decision: AuthorizationDecision::Deny,
        reason,
        matched_grants: Vec::new(),
        matched_roles: Vec::new(),
        obligation: None,
    }
}

#[cfg(test)]
mod tests {
    use awaken_iam_contract::{
        AccountId, ActionKey, AuthenticationEvidence, AuthorizationContext, AuthorizationDecision,
        AuthorizationRequest, PrincipalRef, ResourceAuthorizationRequest, ScopeRef,
    };

    use crate::{ActionPattern, DecisionReason, Effect, Grant, GrantId, GrantSubject, PolicySet};

    const NOW: i64 = 1_900_000_000;

    fn ada() -> PrincipalRef {
        PrincipalRef::Account {
            account_id: AccountId("ada".into()),
        }
    }

    fn agent() -> PrincipalRef {
        PrincipalRef::Service {
            service_id: "agent".into(),
        }
    }

    fn grant(id: &str, subject: PrincipalRef, action: &str, effect: Effect) -> Grant {
        Grant {
            id: GrantId(id.into()),
            subject: GrantSubject::Principal(subject),
            action_pattern: ActionPattern(action.into()),
            scope: ScopeRef::Global,
            effect,
        }
    }

    fn policy() -> PolicySet {
        let mut policy = PolicySet::new();
        policy
            .add_grant(grant("reveal", ada(), "resource.reveal", Effect::Allow))
            .add_grant(grant("agent", agent(), "resource.reveal", Effect::Allow))
            .add_grant(grant("pay", ada(), "pay", Effect::RequireApproval))
            .add_grant(grant("close", ada(), "close", Effect::Allow))
            .add_grant(grant("close-deny", ada(), "close", Effect::Deny));
        policy
    }

    fn evidence(account: &str, auth_time: i64) -> Option<AuthenticationEvidence> {
        Some(AuthenticationEvidence {
            account_id: AccountId(account.into()),
            auth_time,
        })
    }

    fn ask(
        principal: PrincipalRef,
        on_behalf_of: Vec<PrincipalRef>,
        action: &str,
        max_age: Option<u64>,
        authentication: Option<AuthenticationEvidence>,
    ) -> ResourceAuthorizationRequest {
        ResourceAuthorizationRequest {
            request: AuthorizationRequest {
                principal,
                on_behalf_of,
                action: ActionKey(action.into()),
                scope: ScopeRef::Global,
            },
            context: AuthorizationContext {
                evaluated_at: Some(NOW * 1_000 + 999),
                max_age,
                authentication,
                ..Default::default()
            },
        }
    }

    fn decide(request: &ResourceAuthorizationRequest) -> (AuthorizationDecision, DecisionReason) {
        let trace = policy().evaluate_resource(request);
        (trace.decision, trace.reason)
    }

    #[test]
    fn without_max_age_the_native_outcome_is_unchanged() {
        let request = ask(ada(), vec![], "resource.reveal", None, None);
        assert_eq!(
            decide(&request),
            (AuthorizationDecision::Allow, DecisionReason::AllowedByGrant)
        );
    }

    #[test]
    fn fresh_evidence_for_the_same_account_keeps_allow_and_approval() {
        for auth_time in [NOW, NOW - 300] {
            let request = ask(
                ada(),
                vec![],
                "resource.reveal",
                Some(300),
                evidence("ada", auth_time),
            );
            let trace = policy().evaluate_resource(&request);
            assert_eq!(trace.decision, AuthorizationDecision::Allow);
            assert_eq!(trace.matched_grants, vec![GrantId("reveal".into())]);
        }
        let approval = policy().evaluate_resource(&ask(
            ada(),
            vec![],
            "pay",
            Some(300),
            evidence("ada", NOW - 10),
        ));
        assert_eq!(approval.decision, AuthorizationDecision::RequireApproval);
        assert!(approval.obligation.is_some());
    }

    #[test]
    fn absent_stale_foreign_or_future_evidence_requires_reauthentication() {
        for (case, authentication) in [
            ("absent", None),
            ("stale", evidence("ada", NOW - 301)),
            ("foreign", evidence("bob", NOW)),
            ("future", evidence("ada", NOW + 1)),
        ] {
            let request = ask(ada(), vec![], "resource.reveal", Some(300), authentication);
            assert_eq!(
                decide(&request),
                (
                    AuthorizationDecision::ReauthenticationRequired,
                    DecisionReason::ReauthenticationRequired
                ),
                "{case}"
            );
        }
        let zero = ask(
            ada(),
            vec![],
            "resource.reveal",
            Some(0),
            evidence("ada", NOW),
        );
        assert_eq!(decide(&zero).0, AuthorizationDecision::Allow);
        let zero_stale = ask(
            ada(),
            vec![],
            "resource.reveal",
            Some(0),
            evidence("ada", NOW - 1),
        );
        assert_eq!(
            decide(&zero_stale).0,
            AuthorizationDecision::ReauthenticationRequired
        );
    }

    #[test]
    fn reauthentication_withholds_an_approval_obligation() {
        let trace = policy().evaluate_resource(&ask(
            ada(),
            vec![],
            "pay",
            Some(60),
            evidence("ada", NOW - 61),
        ));
        assert_eq!(
            trace.decision,
            AuthorizationDecision::ReauthenticationRequired
        );
        assert!(trace.obligation.is_none());
        assert_eq!(
            trace.to_outcome().reason,
            "reauthentication_required",
            "machine-readable reason on the wire"
        );
    }

    #[test]
    fn a_denial_stays_a_denial_and_never_prompts_for_login() {
        let explicit = ask(ada(), vec![], "close", Some(60), None);
        assert_eq!(
            decide(&explicit),
            (AuthorizationDecision::Deny, DecisionReason::DeniedByGrant)
        );
        let unknown = ask(ada(), vec![], "export", Some(60), None);
        assert_eq!(
            decide(&unknown),
            (AuthorizationDecision::Deny, DecisionReason::DefaultDeny)
        );
    }

    #[test]
    fn services_and_delegation_chains_cannot_satisfy_max_age() {
        let service = ask(agent(), vec![], "resource.reveal", Some(300), None);
        assert_eq!(
            decide(&service),
            (
                AuthorizationDecision::Deny,
                DecisionReason::DirectAccountRequired
            )
        );
        let chain = ask(
            agent(),
            vec![ada()],
            "resource.reveal",
            Some(300),
            evidence("ada", NOW),
        );
        assert_eq!(
            decide(&chain),
            (
                AuthorizationDecision::Deny,
                DecisionReason::DirectAccountRequired
            )
        );
        let trace = policy().evaluate_resource(&chain);
        assert!(trace.matched_grants.is_empty());
    }

    #[test]
    fn a_missing_server_clock_fails_closed() {
        let mut request = ask(
            ada(),
            vec![],
            "resource.reveal",
            Some(300),
            evidence("ada", NOW),
        );
        request.context.evaluated_at = None;
        assert_eq!(
            decide(&request),
            (
                AuthorizationDecision::Deny,
                DecisionReason::RequiredFactsUnavailable
            )
        );
    }
}
