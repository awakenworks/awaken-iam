//! Shared IAM contract types.
//!
//! This crate is the stable seam used by product services. It contains wire
//! contracts and identifiers, plus pure, offline verification of the self-describing wire
//! shapes they carry (for example a license-claim signature check against a
//! pinned JWKS); policy evaluation, persistence, and server code live elsewhere.

mod admin;
mod channel;
pub use channel::{
    CHANNEL_ASSERTION_GRANT_TYPE, CHANNEL_MESSAGE_PROOF_TOKEN_TYPE, CHANNEL_MESSAGE_PROOF_TYP,
    ChannelAssertionClaims, ChannelMessageProofClaims, ChannelPrincipalGrant,
};
mod identity;
mod license;
mod login_policy;
pub use login_policy::{
    AdminSetLocalPasswordRequest, ChangeLocalPasswordRequest, ClientLoginPolicy,
    ConnectionSubjectMapping, ConnectionSubjectsQuery, CreateTenantIdpConnection,
    LocalPasswordLoginRequest, LocalPasswordLoginResponse, LocalPasswordLoginStatus,
    LocalPasswordStatusView, LoginDiscoveryMode, LoginDiscoveryOption, LoginDiscoveryRequest,
    LoginDiscoveryResponse, OrganizationLoginPolicy, TenantIdpConnectionView,
    UpdateOrganizationLoginPolicy, UpdateTenantIdpConnection, VerifiedDomain, WeComSubjectMode,
};
mod personal_delegation;
mod protocol;
mod registered_resource;
mod resource_authorization;
mod resource_candidates;
mod scope_path;
mod scoped_roles;
pub use personal_delegation::{
    AuthorizePersonalDelegation, CreatePersonalDelegation, ListPersonalDelegations,
    MintPersonalDelegationToken, PersonalDelegation, PersonalDelegationOwnerView,
    PersonalDelegationPage, PersonalDelegationPurpose, PersonalDelegationStatus,
    PersonalDelegationTarget, PersonalDelegationTokenClaims,
};
pub use registered_resource::{
    RegisteredResourceAuthorizationEvaluation, RegisteredResourceAuthorizationRequest,
    ResourceRegistrationQualification,
};
pub use resource_candidates::{
    RESOURCE_AUTHORIZATION_BATCH_MAX, RESOURCE_AUTHORIZATION_CHAIN_MAX,
    RESOURCE_CANDIDATE_NODE_MAX, RESOURCE_CANDIDATE_VALUE_MAX,
    ResourceAuthorizationBatchEvaluation, ResourceAuthorizationBatchRequest,
    ResourceAuthorizationMode, ResourceCandidateEvaluation, ResourceCandidatePlan,
    ResourceCandidatePredicate, ResourceCandidateReason, ResourceCandidateRequest,
};
pub use scope_path::{ScopePath, ScopePathError, ScopePattern};
pub use scoped_roles::{MeScopedRolesView, ScopeKindFilter, ScopedRoleEntry, ScopedRolesQuery};
mod trust;

pub use resource_authorization::{
    AuthenticationEvidence, AuthorizationAccess, AuthorizationAmount, AuthorizationAmountRange,
    AuthorizationContext, AuthorizationDataScope, AuthorizationPredecessor, GrantConstraint,
    PermissionBundleMetadata, ResourceAuthorizationRequest, RoleBindingLimit,
};

use serde::{Deserialize, Serialize};

mod principal_access;
pub use principal_access::{
    AccessFence, GroupMembership, GroupMembershipQuery, TeamAccessReceipt, TeamAccessReplacement,
};
mod profile;
mod profile_publication;
pub use profile::{
    ActionScopeRule, ActivateAuthorizationProfile, AuthorizationProfile,
    AuthorizationProfileActivated, AuthorizationProfileDocument,
    AuthorizationProfilePublicationState, AuthorizationProfileRetired,
    AuthorizationProfileValidation, CreateAuthorizationProfile, ProfileLifecycle,
    RetireAuthorizationProfile, ScopeKind,
};
pub use profile_publication::{
    ActivateScopedAuthorizationProfiles, ObserveScopedProfileGroups,
    PrepareScopedAuthorizationProfile, ScopedAuthorizationProfileBaseline,
    ScopedAuthorizationProfileIntent, ScopedAuthorizationProfileReceipt,
    ScopedAuthorizationProfileStatus, ScopedProfileGroupSources,
};

pub use admin::{
    AcceptInvitation, AcceptedInvitation, AdminMutationAck, CreateDirectoryNode, CreateInvitation,
    DirectoryChildrenQuery, DirectoryChildrenView, DirectoryMutationAck, DirectoryNodeId,
    DirectoryNodeMutationResult, DirectoryNodeView, DirectoryRevisionQuery,
    EnsureProductSpacePlacement, GroupDeleteCondition, GroupMutationAck, GroupRecord, GroupView,
    InvalidOrgPrivacyReceipt, InvalidProductId, InvitationBinding, InvitationId, InvitationQuery,
    InvitationStatus, InvitationView, IssuedInvitation, MembershipQuery, MoveDirectoryNode,
    ORG_PRIVACY_RECEIPT_VERSION, OrgPrivacyCommitReceipt, OrgView, OrganizationMemberLabel,
    OrganizationMemberLabelsQuery, ProductId, ProductSpaceLifecycleResult, ProductSpacePlacement,
    ProductSpacePlacementQuery, ProductSpacePlacementResult, ProductSpacePlacementStatus,
    ProductSpaceRef, ProvisionOrganization, ReplaceScopedMemberships, ResendInvitation,
    RetireProductSpacePlacement, RoleView, ScopeMembershipQuery, UpdateDirectoryNode, UpdateGroup,
};
pub use identity::{
    AMR_FEDERATED, AMR_PASSWORD, Account, AccountStatus, ApiToken, ApiTokenId, ApiTokenPrefix,
    ApiTokenView, ExternalIdentity, ExternalIdentityClaims, ExternalIdentityId,
    ExternalIdentityKey, ExternalSubject, IdentityProviderConfig, IdentityProviderConfigId,
    IdentityProviderKey, IdentityProviderKind, JsonWebKey, Jwks, OAuthLoginState,
    OAuthLoginStateId, OpenIdProviderMetadata, RefreshToken, RefreshTokenChainId, RefreshTokenId,
    RefreshTokenView, Session, SessionId, SessionView, Timestamp, UserAuthentication, UserInfo,
    WechatMiniProgramTokenRequest, WechatMiniProgramTokenResponse,
};
pub use license::{
    LICENSE_CLAIM_SCHEMA_VERSION, LicenseClaim, LicenseSignature, LicenseVerifyError,
};
pub use protocol::{
    AUTHORIZATION_FRESHNESS_HEADER, ApiTokenStatus, ApprovalAuthority, ApprovalObligation,
    AuthorizationEvaluation, AuthorizationOutcome, BatchAuthorizationRequest,
    BatchAuthorizationResponse, EntitlementCheckResponse, GrantBatch, GrantEffect, GrantSnapshot,
    GrantSubjectRef, GroupRoleBindingSnapshot, GroupRosterSnapshot, NamespaceOrgEdge,
    PolicySnapshot, ProductResourceModelRequest, ResourceModelRegistered,
    ResourceModelRegistration, ResourceParentEdge, ResourceProjectionBatch,
    ResourceProjectionDisposition, ResourceProjectionReceipt, ResourceProvision,
    ResourceProvisionDisposition, ResourceProvisionReceipt, ResourceRetirement,
    ResourceTypeRegistration, RetiredResource, RoleBindingSnapshot, ScopeGraphSnapshot,
    SignerSetSnapshot, TokenIntrospectionRequest, TokenIntrospectionResponse, WorkspaceOrgEdge,
};
pub use trust::{
    NamespaceOwner, SignerKey, SignerKeyAlgorithm, SignerKeyFingerprint, SignerKeyId,
    SignerKeyStatus,
};

/// Global account identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccountId(pub String);

/// Organization / owner identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OrgId(pub String);

/// Namespace identifier used for package publishing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NamespaceId(pub String);

/// Product workspace identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkspaceId(pub String);

/// Product project identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProjectId(pub String);

/// Open resource-type discriminator registered by a product's resource model.
///
/// IAM never enumerates resource types; a product names its own (`"issue"`,
/// `"document"`, `"deployment"`, ...) and registers their scope edges as data,
/// so deep product hierarchies resolve through the same scope-graph walk without
/// the core depending on the product.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceType(pub String);

/// Identifier of a single resource instance within its [`ResourceType`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceId(pub String);

/// Actor making a request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrincipalRef {
    /// A human/global account principal.
    Account { account_id: AccountId },
    /// A service account principal.
    Service { service_id: String },
    /// An API token principal.
    ApiToken { token_id: String },
}

/// Authorization scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScopeRef {
    /// Global platform scope.
    Global,
    /// Organization / owner scope.
    Org { org_id: OrgId },
    /// Package namespace scope.
    Namespace { namespace_id: NamespaceId },
    /// Workspace scope.
    Workspace { workspace_id: WorkspaceId },
    /// Project scope.
    Project {
        workspace_id: WorkspaceId,
        project_id: ProjectId,
    },
    /// Open product-resource scope.
    ///
    /// Anchors a grant at an arbitrary product resource (`issue:42`,
    /// `document:readme`, ...). Its place in the hierarchy is not inferred from
    /// the ids; it comes from parent edges a product registers through its
    /// resource model, so the scope-graph walk resolves arbitrarily deep
    /// hierarchies (leaf resource -> ... -> tenant root) without the core
    /// knowing the product.
    Resource {
        resource_type: ResourceType,
        resource_id: ResourceId,
    },
}

/// Action key checked by IAM.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActionKey(pub String);

impl ActionKey {
    /// Qualify a consumer-local action under its authorization-policy namespace.
    /// The delimiter is part of the portable IAM contract and prevents grants
    /// from one bounded context matching an identically named action in another.
    pub fn in_namespace(namespace: &NamespaceId, local_action: impl AsRef<str>) -> Self {
        Self(format!("{}::{}", namespace.0, local_action.as_ref()))
    }
}

/// Authorization request.
///
/// A request carries a principal *chain*: [`AuthorizationRequest::principal`] is
/// the acting caller, and [`AuthorizationRequest::on_behalf_of`] holds any
/// further links for delegated / on-behalf-of dispatch (for example an agent
/// acting for a human, `[human, agent]`). The chain is conjunctive — every link
/// must be authorized for the request to be allowed. A direct caller leaves
/// `on_behalf_of` empty, which is the common case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// Acting principal (the head of the principal chain).
    pub principal: PrincipalRef,
    /// Additional principals the caller acts on behalf of, evaluated
    /// conjunctively with `principal`. Empty for a direct caller.
    #[serde(default)]
    pub on_behalf_of: Vec<PrincipalRef>,
    /// Action being performed.
    pub action: ActionKey,
    /// Target scope.
    pub scope: ScopeRef,
}

impl AuthorizationRequest {
    /// Build a direct (single-principal) request with an empty delegation chain.
    pub fn direct(principal: PrincipalRef, action: ActionKey, scope: ScopeRef) -> Self {
        Self {
            principal,
            on_behalf_of: Vec::new(),
            action,
            scope,
        }
    }

    /// Iterate the full principal chain, acting principal first followed by each
    /// on-behalf-of link in order.
    pub fn principal_chain(&self) -> impl Iterator<Item = &PrincipalRef> {
        std::iter::once(&self.principal).chain(self.on_behalf_of.iter())
    }
}

/// Authorization decision.
///
/// [`AuthorizationDecision::RequireApproval`] is a real outcome distinct from
/// allow and deny: IAM decides that the action is permitted only once an
/// approval step completes, and the caller executes that approval (prompt,
/// pause, resume). [`AuthorizationDecision::ReauthenticationRequired`] is
/// returned only for a request carrying `max_age` whose verified authentication
/// evidence is absent or too old (ADR-0029). Precedence is
/// `deny > reauthentication_required > require_approval > allow > default-deny`;
/// only `allow` admits the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationDecision {
    /// The operation is allowed.
    Allow,
    /// The operation is denied.
    Deny,
    /// The operation is permitted only after the caller completes an approval.
    RequireApproval,
    /// The person must authenticate again before the operation can be decided
    /// as permitted; the stale or missing evidence never admits it.
    ReauthenticationRequired,
}

/// Entitlement request for account-tier/product-plan checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementRequest {
    /// Requesting principal.
    pub principal: PrincipalRef,
    /// Operation, feature, or SKU key.
    pub entitlement: String,
    /// Optional resource coordinate.
    pub resource: Option<String>,
}

/// Entitlement decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementDecision {
    /// Entitlement permits the operation.
    Allow,
    /// Entitlement blocks the operation.
    Deny,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_request_defaults_to_an_empty_delegation_chain() {
        // A payload written before on-behalf-of existed still deserializes, and
        // the principal chain is just the acting principal.
        let json = r#"{"principal":{"kind":"account","account_id":"ada"},
            "action":"pack.read","scope":{"kind":"global"}}"#;
        let request: AuthorizationRequest = serde_json::from_str(json).unwrap();
        assert!(request.on_behalf_of.is_empty());
        let chain: Vec<&PrincipalRef> = request.principal_chain().collect();
        assert_eq!(chain, vec![&request.principal]);
    }

    #[test]
    fn principal_chain_orders_caller_before_delegates() {
        let human = PrincipalRef::Account {
            account_id: AccountId("ada".into()),
        };
        let agent = PrincipalRef::Service {
            service_id: "agent".into(),
        };
        let request = AuthorizationRequest {
            principal: agent.clone(),
            on_behalf_of: vec![human.clone()],
            action: ActionKey("issue.close".into()),
            scope: ScopeRef::Global,
        };
        let chain: Vec<&PrincipalRef> = request.principal_chain().collect();
        assert_eq!(chain, vec![&agent, &human]);
    }

    #[test]
    fn authorization_decision_is_three_valued() {
        let json = serde_json::to_string(&AuthorizationDecision::RequireApproval).unwrap();
        assert_eq!(json, "\"require_approval\"");
        let restored: AuthorizationDecision = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, AuthorizationDecision::RequireApproval);
    }

    #[test]
    fn reauthentication_required_is_a_distinct_decision_on_the_wire() {
        let json = serde_json::to_string(&AuthorizationDecision::ReauthenticationRequired).unwrap();
        assert_eq!(json, "\"reauthentication_required\"");
        let restored: AuthorizationDecision = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, AuthorizationDecision::ReauthenticationRequired);
        assert_ne!(restored, AuthorizationDecision::Deny);
    }

    #[test]
    fn step_up_context_is_optional_closed_and_round_trips() {
        // ADR-0029: older payloads omit both facts; evidence is a closed shape
        // so a misspelled or extra member cannot be silently dropped.
        let legacy: AuthorizationContext = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.max_age, None);
        assert_eq!(legacy.authentication, None);
        assert_eq!(
            serde_json::to_string(&legacy).unwrap(),
            r#"{"access":"operate"}"#
        );

        let context = AuthorizationContext {
            max_age: Some(300),
            authentication: Some(AuthenticationEvidence {
                account_id: AccountId("ada".into()),
                auth_time: 1_900_000_000,
            }),
            ..Default::default()
        };
        let json = serde_json::to_value(&context).unwrap();
        assert_eq!(json["max_age"], 300);
        assert_eq!(json["authentication"]["account_id"], "ada");
        assert_eq!(json["authentication"]["auth_time"], 1_900_000_000_i64);
        assert_eq!(
            serde_json::from_value::<AuthorizationContext>(json).unwrap(),
            context
        );
        assert!(
            serde_json::from_str::<AuthorizationContext>(
                r#"{"authentication":{"account_id":"ada","auth_time":1,"acr":"x"}}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<AuthorizationContext>(r#"{"max_age":-1}"#).is_err());
    }

    #[test]
    fn personal_delegation_tokens_cannot_carry_a_login_time() {
        // ADR-0029: the personal-delegation family is closed; a payload that
        // claims a human `auth_time` is not a valid member of it.
        let claims = serde_json::json!({
            "iss": "https://iam.example", "aud": "flow", "sub": "ada",
            "service_id": "svc", "client_id": "client", "grant_id": "pd",
            "iat": 1, "exp": 2,
            "binding": {
                "grant_id": "pd", "action": "flow::read", "scope": {"kind": "global"},
                "purpose": "read"
            }
        });
        let parsed = serde_json::from_value::<PersonalDelegationTokenClaims>(claims.clone());
        assert!(parsed.is_ok(), "{parsed:?}");
        let mut with_login = claims;
        with_login["auth_time"] = serde_json::json!(1);
        assert!(serde_json::from_value::<PersonalDelegationTokenClaims>(with_login).is_err());
    }

    #[test]
    fn user_authentication_omits_empty_amr_and_refresh_tokens_default_to_none() {
        let evidence = UserAuthentication {
            auth_time: 7,
            amr: Vec::new(),
        };
        assert_eq!(
            serde_json::to_string(&evidence).unwrap(),
            r#"{"auth_time":7}"#
        );
        let federated: UserAuthentication =
            serde_json::from_str(r#"{"auth_time":7,"amr":["fed"]}"#).unwrap();
        assert_eq!(federated.amr, vec![AMR_FEDERATED.to_owned()]);
        let token: RefreshToken = serde_json::from_value(serde_json::json!({
            "id": "rt", "chain_id": "rtc", "account_id": "ada", "token_hash": "h",
            "subject": "ada", "audience": "app", "scope": [],
            "created_at": "2026-01-01T00:00:00Z", "expires_at": "2026-02-01T00:00:00Z",
            "rotated_at": null, "revoked_at": null
        }))
        .unwrap();
        assert_eq!(token.authentication, None);
    }

    #[test]
    fn scope_ref_serializes_with_kind_tag() {
        let scope = ScopeRef::Namespace {
            namespace_id: NamespaceId("acme".into()),
        };
        let json = serde_json::to_string(&scope).unwrap();
        assert!(json.contains("namespace"));
        assert!(json.contains("acme"));
    }

    #[test]
    fn resource_scope_round_trips_with_kind_tag() {
        let scope = ScopeRef::Resource {
            resource_type: ResourceType("issue".into()),
            resource_id: ResourceId("42".into()),
        };
        let json = serde_json::to_string(&scope).unwrap();
        assert!(json.contains("\"kind\":\"resource\""));
        assert!(json.contains("issue"));
        assert!(json.contains("42"));

        let restored: ScopeRef = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, scope);
    }

    #[test]
    fn account_has_no_email_identity_key() {
        let account = Account {
            id: AccountId("acct_1".into()),
            status: AccountStatus::Active,
            display_name: Some("Ada".into()),
            created_at: Timestamp("2026-06-19T00:00:00Z".into()),
            updated_at: Timestamp("2026-06-19T00:00:00Z".into()),
        };
        let json = serde_json::to_value(account).unwrap();
        assert!(json.get("email").is_none());
    }

    #[test]
    fn session_view_omits_token_hash() {
        let session = Session {
            id: SessionId("sess_1".into()),
            account_id: AccountId("acct_1".into()),
            token_hash: "secret-token-hash".into(),
            external_identity_id: Some(ExternalIdentityId("ext_1".into())),
            created_at: Timestamp("2026-06-19T00:00:00Z".into()),
            last_seen_at: Timestamp("2026-06-19T00:05:00Z".into()),
            expires_at: Timestamp("2026-06-20T00:00:00Z".into()),
            revoked_at: None,
        };
        let view = SessionView::from(&session);
        assert_eq!(view.session_id, session.id);
        assert_eq!(view.account_id, session.account_id);

        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("secret-token-hash"));
        assert!(!json.contains("token_hash"));
        assert!(json.contains("sess_1"));
    }

    #[test]
    fn api_token_view_omits_the_secret_hash() {
        let token = ApiToken {
            id: ApiTokenId("tok_1".into()),
            prefix: ApiTokenPrefix("pfx_abc".into()),
            principal: PrincipalRef::Service {
                service_id: "ci".into(),
            },
            secret_hash: "argon2id$secret-hash".into(),
            workspace: WorkspaceId("wrkspc_default".into()),
            created_at: Timestamp("2026-06-19T00:00:00Z".into()),
            expires_at: Some(Timestamp("2026-07-19T00:00:00Z".into())),
            revoked_at: None,
        };
        let view = ApiTokenView::from(&token);
        assert_eq!(view.id, token.id);
        assert_eq!(view.prefix, token.prefix);
        // The workspace binding survives projection as credential attribution.
        assert_eq!(view.workspace, token.workspace);

        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("argon2id$secret-hash"));
        assert!(!json.contains("secret_hash"));
        assert!(json.contains("pfx_abc"));
        assert!(json.contains("wrkspc_default"));
    }

    #[test]
    fn api_token_liveness_tracks_revocation_and_expiry() {
        let mut token = ApiToken {
            id: ApiTokenId("tok_1".into()),
            prefix: ApiTokenPrefix("pfx_abc".into()),
            principal: PrincipalRef::Service {
                service_id: "ci".into(),
            },
            secret_hash: "hash".into(),
            workspace: WorkspaceId("wrkspc_default".into()),
            created_at: Timestamp("2026-06-19T00:00:00Z".into()),
            expires_at: Some(Timestamp("2026-06-20T00:00:00Z".into())),
            revoked_at: None,
        };
        assert!(token.is_live(&Timestamp("2026-06-19T12:00:00Z".into())));
        // At or past expiry the token is no longer live.
        assert!(!token.is_live(&Timestamp("2026-06-20T00:00:00Z".into())));

        // A token without an expiry only dies on revocation.
        token.expires_at = None;
        assert!(token.is_live(&Timestamp("2030-01-01T00:00:00Z".into())));
        token.revoked_at = Some(Timestamp("2026-06-19T06:00:00Z".into()));
        assert!(!token.is_live(&Timestamp("2026-06-19T12:00:00Z".into())));
    }

    #[test]
    fn external_identity_key_uses_provider_and_subject_not_email() {
        let claims = ExternalIdentityClaims {
            subject: ExternalSubject("sub_123".into()),
            email: Some("first@example.com".into()),
            email_verified: Some(true),
            display_name: Some("First Name".into()),
            username: None,
            avatar_url: None,
            locale: None,
        };
        let key = ExternalIdentityKey::from_claims(IdentityProviderKey("fake".into()), &claims);

        let mut changed_claims = claims.clone();
        changed_claims.email = Some("second@example.com".into());

        assert_eq!(
            key,
            ExternalIdentityKey::from_claims(IdentityProviderKey("fake".into()), &changed_claims)
        );
    }
}

mod organization_login;
pub use organization_login::{
    CreateOrganizationLoginConnection, OrganizationLoginConfiguration, OrganizationLoginConnection,
    OrganizationLoginOption, UpdateOrganizationLoginConnection,
};
