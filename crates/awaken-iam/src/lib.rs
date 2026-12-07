//! Convenience facade for Awaken IAM library users.

pub use awaken_iam_client::{
    AuthzTransport, DrainReport, IamClient, IamClientMode, IamDecisionError, InMemoryOutbox,
    OutboxError, OutboxRecord, OutboxRelay, OutboxStatus, OutboxStore, ProvisionTransport,
    RemoteError, RemoteIamClient, ScopedProfileConsumer, ScopedProfilePublisher,
};
#[cfg(feature = "http")]
pub use awaken_iam_client::{
    DEFAULT_MAX_RETRIES, DEFAULT_TIMEOUT, HttpAuthzTransport, HttpTransportConfig,
};
pub use awaken_iam_contract::{
    Account, AccountId, AccountStatus, ActionKey, AuthorizationDecision, AuthorizationOutcome,
    AuthorizationRequest, BatchAuthorizationRequest, BatchAuthorizationResponse,
    CreateDirectoryNode, DirectoryChildrenQuery, DirectoryMutationAck, DirectoryNodeId,
    DirectoryNodeView, EntitlementCheckResponse, EntitlementDecision, EntitlementRequest,
    ExternalIdentity, ExternalIdentityClaims, ExternalIdentityId, ExternalIdentityKey,
    ExternalSubject, GrantEffect, GrantSnapshot, GrantSubjectRef, IdentityProviderConfig,
    IdentityProviderConfigId, IdentityProviderKey, IdentityProviderKind, MoveDirectoryNode,
    NamespaceId, NamespaceOwner, OAuthLoginState, OAuthLoginStateId, OrgId, PolicySnapshot,
    PrincipalRef, ProductSpaceLifecycleResult, ProductSpacePlacement, ProductSpacePlacementStatus,
    ProductSpaceRef, ProjectId, RefreshToken, RefreshTokenChainId, RefreshTokenId,
    RefreshTokenView, ResourceId, ResourceModelRegistered, ResourceModelRegistration,
    ResourceParentEdge, ResourceProvision, ResourceType, ResourceTypeRegistration,
    RetireProductSpacePlacement, RoleBindingSnapshot, ScopeGraphSnapshot, ScopePath,
    ScopePathError, ScopePattern, ScopeRef, Session, SessionId, SessionView, SignerKey,
    SignerKeyAlgorithm, SignerKeyFingerprint, SignerKeyId, SignerKeyStatus, Timestamp,
    UpdateDirectoryNode, WorkspaceId,
};
pub use awaken_iam_core::{
    ActionPattern, AuditEvent, AuditLedger, AuditSink, AuthorizedGrant, BeginLogin,
    BoundaryViolation, ConsumerNamespaces, DecisionTrace, DirectoryInvariant, DirectoryNode,
    DirectoryRepository, DomainEvent, Effect, EntitlementCatalog, EntitlementEngine,
    EntitlementMode, EntitlementOutcome, EntitlementProvider, EntitlementReason,
    EntitlementResolver, EntropySource, EstablishSession, GenericOAuthProvider,
    GenericOAuthSecrets, Grant, GrantId, GrantSubject, IamCore, IamError, IdentityDirectory,
    IssueScopedGrant, IssuedAuthorizationCode, IssuedLogin, IssuedSession, LicenseEntitlements,
    LoginAttempt, LoginBinding, LoginSecrets, NamespaceGrant, NamespaceTrustDirectory,
    OAuthAuthorizationRequest, OAuthAuthorizationServer, OAuthChallengeService,
    OAuthClientRegistry, OAuthProviderError, OsEntropy, PermissionBoundary, PkceChallenge,
    PkceMethod, Plan, PlanId, PlanTier, PolicySet, Quota, RateLimit, RateWindow, RegisteredClient,
    RepositoryError, RepositoryResult, ResourceEdge, ResourceModel, ResourceTypeDef, RoleBinding,
    RoleDef, RoleId, ScopedDecision, ScopedDecisionReason, ScopedDenyRule, ScopedGrant,
    ScopedGrantError, SessionDirectory, SessionMinter, ShadowAuthorizer, ShadowOutcome,
    ShadowReport, TokenRedemption, TrustError, action_namespace, apply_resource_provision,
    evaluate_scoped_access, hash_session_token, issue_scoped_grant, seed_roles,
};
pub use awaken_iam_preset::{
    ANTHROPIC_ROLE_IDS, AWAKEN_RUNTIME_NAMESPACES, AWAKEN_RUNTIME_ROLE_IDS,
    MANAGED_AGENTS_NAMESPACES, OVERSIGHT_NAMESPACES, ROLE_NAMESPACES, awaken_runtime,
    managed_agents, named_role_catalog, oversight, runtime_role_catalog, seed_named_roles,
    seed_runtime_roles,
};
pub use awaken_iam_server::{
    AccessTokenAuthority, AccessTokenError, ApprovalDischargeService, AttenuateCapability, AuthApi,
    AuthApiError, AuthAuditEvent, AuthFailureReason, AuthzApi, BeginLocalSetup, BundleScope,
    CallbackOutcome, CallbackRequest, CapabilityCheck, CapabilityClaims, CapabilityError,
    DEFAULT_LOGIN_COOKIE_NAME, DEFAULT_LOGIN_PROOF_COOKIE_NAME, DEFAULT_SESSION_COOKIE_NAME,
    Deployment, Dialect, DirectoryApi, DischargeError, DischargeOutcome, DischargeRequest,
    EstablishedSession, ExchangeLocalSetup, HttpMethod, IAM_TABLE_PREFIX, IamAssembly, IamDaemon,
    IamServer, IamStore, IssueTokenGrant, IssuedLocalSetup, LeaseEpoch, LinkIdentity,
    LocalSeedSigner, LocalSetupError, LocalSetupGateway, LocalSetupId, LogoutOutcome,
    MigrateReport, Migration, MigrationBundle, MigrationExecutor, MintCapability, PlannedMigration,
    PolicyAdminApi, PolicyStore, PostgresBackend, PrincipalResolutionFailure, ProviderRegistration,
    ProviderSummary, RefreshGrant, ReturnToDecision, ReturnToPolicy, RevokeOutcome, RevokeToken,
    RevokeTokenHint, RouteSpec, SameSite, SessionCookieConfig, SessionGateway, Signer, SignerError,
    SqliteBackend, StartLogin, StartLoginOutcome, TOKEN_EXCHANGE_GRANT_TYPE, TokenExchangeError,
    TokenExchangeRequest, TokenExchangeResponse, TokenGrant, TrustedIssuer, TrustedIssuerRegistry,
    UnlinkIdentity, WorkloadBinding, attenuate, bundles, mint_capability, postgres_migrated_store,
    sqlite_in_memory_store, sqlite_migrated_store, verify_capability,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facade_reexports_server_and_contract() {
        let server = IamServer::new();
        let decision = server.authorize(AuthorizationRequest {
            principal: PrincipalRef::Service {
                service_id: "svc".into(),
            },
            on_behalf_of: Vec::new(),
            action: ActionKey("pack.publish".into()),
            scope: ScopeRef::Global,
        });
        assert_eq!(decision, AuthorizationDecision::Deny);
    }

    #[test]
    fn facade_reexports_scope_boundary_and_scoped_grant_primitives() {
        let scope = ScopePath::parse("region:/320500/320506/G01").unwrap();
        let boundary = PermissionBoundary {
            boundary_id: "bnd_facade".into(),
            allowed_actions: vec!["field.*".into()],
            allowed_scopes: vec![ScopePattern::parse("region:/320500/320506/*").unwrap()],
        };
        let grant = issue_scoped_grant(
            Some(&boundary),
            IssueScopedGrant {
                grant_id: "sg_facade".into(),
                tenant_id: "tenant_1".into(),
                issuer_id: "admin_1".into(),
                grantee_id: "user_1".into(),
                actions: vec!["field.read".into()],
                scopes: vec![ScopePattern::parse("region:/320500/320506/G01").unwrap()],
                issued_at_epoch_secs: 100,
                expires_at_epoch_secs: 200,
                reason: "temporary audit".into(),
            },
        )
        .unwrap();
        let decision = evaluate_scoped_access(
            "field.read",
            &scope,
            150,
            &[],
            false,
            Some(&boundary),
            std::slice::from_ref(&grant),
        );
        assert!(decision.is_allowed());
        assert_eq!(decision.reason, ScopedDecisionReason::AllowedByScopedGrant);
    }
}
