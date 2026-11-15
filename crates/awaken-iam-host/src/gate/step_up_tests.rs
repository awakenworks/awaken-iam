//! Verified authentication evidence at the gate (ADR-0029).
//!
//! | credential | `VerifiedBearer.authentication` | `max_age` decision |
//! |---|---|---|
//! | direct Account JWT with fresh `auth_time` | the token's evidence | Allow |
//! | direct Account JWT with stale `auth_time` | the token's evidence | `reauthentication_required` |
//! | direct Account JWT without `auth_time` | none | `reauthentication_required` |
//! | delegated JWT (`act`) with `auth_time` | none | Deny `direct_account_required` |
//! | service JWT | none | Deny `direct_account_required` |
//! | live browser session cookie | the session's login | Allow while fresh |
//! | Open mode | n/a | Deny, never an unverified Allow |

use std::sync::{Arc, Mutex};

use awaken_iam_client::IamClient;
use awaken_iam_contract::{
    AccountId, ActionKey, AuthenticationEvidence, AuthorizationContext, AuthorizationDecision,
    ExternalIdentityId, PrincipalRef, ResourceAuthorizationRequest, ScopeRef, SessionId, Timestamp,
    UserAuthentication,
};
use awaken_iam_core::{
    ActionPattern, Effect, EstablishSession, Grant, GrantId, GrantSubject, OsEntropy,
};
use awaken_iam_server::{
    AccessTokenActor, AccessTokenClaims, AccessTokenSubjectKind, DelegatedAccessTokenClaims,
    SessionCookieConfig, SessionGateway,
};

use crate::{HostConfig, IamGate, VerifiedBearer, embed_local};

const AUDIENCE: &str = "https://api.example.com";

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn claims(sub: &str, kind: AccessTokenSubjectKind) -> AccessTokenClaims {
    AccessTokenClaims {
        iss: "https://iam.example.com".into(),
        sub: sub.into(),
        subject_kind: kind,
        aud: AUDIENCE.into(),
        exp: now() + 300,
        iat: now() - 60,
        jti: format!("jti-{sub}"),
        scope: vec![],
    }
}

fn login(auth_time: i64) -> Option<UserAuthentication> {
    Some(UserAuthentication {
        auth_time,
        amr: vec!["fed".into()],
    })
}

fn reveal(verified: &VerifiedBearer, max_age: u64) -> ResourceAuthorizationRequest {
    let mut context = AuthorizationContext::default();
    verified.require_max_age(&mut context, max_age);
    ResourceAuthorizationRequest {
        request: verified.authorization_request(
            ActionKey("resource.reveal:employee.bank_account".into()),
            ScopeRef::Global,
        ),
        context,
    }
}

#[tokio::test]
async fn only_a_direct_fresh_account_credential_satisfies_max_age() {
    let handle = embed_local(
        &HostConfig::local_in_memory()
            .with_seal_key([9; 32])
            .with_audience(AUDIENCE),
    )
    .unwrap();
    {
        let mut state = handle.state.lock().unwrap();
        for subject in [
            PrincipalRef::Account {
                account_id: AccountId("ada".into()),
            },
            PrincipalRef::Service {
                service_id: "agent".into(),
            },
        ] {
            state.authz.policy_mut().add_grant(Grant {
                id: GrantId(format!("reveal-{subject:?}")),
                subject: GrantSubject::Principal(subject),
                action_pattern: ActionPattern("resource.reveal:employee.bank_account".into()),
                scope: ScopeRef::Global,
                effect: Effect::Allow,
            });
        }
    }
    let authority = handle.jwt_authority.as_ref().unwrap();
    let mint = |payload: DelegatedAccessTokenClaims| async move {
        authority.mint_delegated(&payload).await.unwrap()
    };
    let verify = |token: &str| {
        handle
            .gate
            .authenticate_verified(token, &Timestamp(String::new()), now())
            .unwrap()
    };
    let ada = |authentication| {
        DelegatedAccessTokenClaims::direct(
            claims("ada", AccessTokenSubjectKind::Account),
            authentication,
        )
    };
    let decide = |verified: &VerifiedBearer| {
        handle
            .gate
            .authorize_resource_result(reveal(verified, 300))
            .unwrap()
    };

    let fresh = verify(&mint(ada(login(now() - 30))).await);
    assert_eq!(
        fresh
            .authentication
            .as_ref()
            .map(|evidence| &evidence.account_id),
        Some(&AccountId("ada".into()))
    );
    assert_eq!(decide(&fresh).decision, AuthorizationDecision::Allow);

    let stale = verify(&mint(ada(login(now() - 301))).await);
    assert!(stale.authentication.is_some());
    let outcome = decide(&stale);
    assert_eq!(
        outcome.decision,
        AuthorizationDecision::ReauthenticationRequired
    );
    assert_eq!(outcome.reason, "reauthentication_required");

    let lineage_free = verify(&mint(ada(None)).await);
    assert_eq!(lineage_free.authentication, None);
    assert_eq!(
        decide(&lineage_free).decision,
        AuthorizationDecision::ReauthenticationRequired
    );

    let mut delegated = ada(login(now()));
    delegated.act = Some(AccessTokenActor {
        sub: "agent".into(),
        subject_kind: AccessTokenSubjectKind::Service,
    });
    let delegated = verify(&mint(delegated).await);
    assert_eq!(delegated.authentication, None);
    let outcome = decide(&delegated);
    assert_eq!(outcome.decision, AuthorizationDecision::Deny);
    assert_eq!(outcome.reason, "direct_account_required");

    let service = verify(
        &mint(DelegatedAccessTokenClaims::direct(
            claims("agent", AccessTokenSubjectKind::Service),
            login(now()),
        ))
        .await,
    );
    assert_eq!(service.authentication, None);
    assert_eq!(decide(&service).reason, "direct_account_required");
}

#[test]
fn a_browser_session_supplies_its_own_login_and_open_mode_never_does() {
    let mut sessions = SessionGateway::with_entropy(OsEntropy, SessionCookieConfig::default());
    let created = Timestamp("2026-06-19T00:01:00Z".into());
    let established = sessions
        .establish_session(
            EstablishSession {
                id: SessionId("sess".into()),
                account_id: AccountId("ada".into()),
                external_identity_id: Some(ExternalIdentityId("ext".into())),
                created_at: created,
                expires_at: Timestamp("2099-01-01T00:00:00Z".into()),
            },
            None,
        )
        .unwrap();
    let cookie = established.set_cookie.split(';').next().unwrap().to_owned();
    let gate = IamGate::open()
        .with_browser_sessions(Arc::new(Mutex::new(sessions)))
        .unwrap();
    let now = Timestamp("2026-06-19T00:02:00Z".into());
    let verified = gate
        .authenticate_session_verified(&cookie, now.clone())
        .unwrap();
    assert_eq!(
        verified.authentication,
        Some(AuthenticationEvidence {
            account_id: AccountId("ada".into()),
            auth_time: 1_781_827_260,
        })
    );
    assert_eq!(
        gate.authenticate_session_cookie(&cookie, now.clone())
            .unwrap(),
        verified.principal
    );
    assert!(gate.authenticate_session_verified("other=1", now).is_err());

    let outcome = gate
        .authorize_resource_result(reveal(&verified, 300))
        .unwrap();
    assert_eq!(outcome.decision, AuthorizationDecision::Deny);
    assert_eq!(outcome.reason, "required_facts_unavailable");
}
