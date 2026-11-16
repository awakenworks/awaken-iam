# ADR-0030 - Owner consent view and exact Group membership reads

- **Status:** Proposed
- **Implementation:** planned
- **Date:** 2026-11-16
- **Related:** ADR-0018, ADR-0019, ADR-0023, ADR-0024

## Context

A composing product (Awaken Flow, its ADR-0172 personal agent rules) lets a
person, the consent owner, confirm a rule under which a product agent decides
a task for them. The rule names one of the owner's durable personal consents
(ADR-0019) and may name IAM Groups the owner belongs to. The product needs two
answers from IAM and must not copy either into its own store:

1. At confirm the owner is present with their own direct Account token for the
   product. The product must check that the named consent is that owner's
   consent for this product and covers the action, scope and validity of the
   rule. A non-covering consent must be refused then, not at first use.
2. At every decision the product asks whether one principal (the requester of
   the task) is currently a member of one Group; at preview and confirm it asks
   the same about the owner.

What exists already:

| Existing surface | Why it does not answer |
|---|---|
| `GET /v1/personal-delegations/{id}` (ADR-0019, ADR-0023) | Requires the consent-management bearer (audience `iam-personal-delegations`, scope `iam.personal-delegation.manage`). That bearer can also create and revoke consent, so a product must never hold it. The token the owner presents to the product cannot use it. |
| `POST /v1/personal-delegations/inspect` | Authorized by the recipient client's secret alone. It shows the recipient a grant without the owner being present, so it cannot prove at confirm that the presenter is the owner. It stays as the recipient's read. |
| `GET /v1/authz/snapshot` group rosters | A full policy copy. Using it would copy every roster into the product. |
| `POST /v1/scoped-authz/.../source-groups` (ADR-0021) | Returns roster digests for policy review, never membership of a principal. |
| `POST /v1/admin/principal-access/team-replacements` (ADR-0018) | Writes a principal's managed memberships. There is no read of one membership; ADR-0018 notes there is no roster read. |
| `PersonalDelegationRepository::personal_delegation`, `GroupRepository::get`, `Group::contains` | The stores and domain checks needed. Both reads reuse them unchanged (SQLite and PostgreSQL through the shared SQL adapter, and the in-memory store). No migration or new query is added. |

## Decision

### D1. The owner reads one of their own consents with the token they gave the recipient

`GET /v1/personal-delegations/{id}/owner-view` on the existing
`personal_delegation_router`.

**Authority.** `Authorization: Bearer <access token>` where the token is an
IAM access token (`typ` access token, this issuer, signature, `iat <= now <
exp`, `jti` not revoked) with an Account subject and no `act` claim, its `sub`
is the consent's owner, its `aud` equals the consent's recorded `audience`, and
the owner Account is currently active. No scope is required: the token cannot
change anything here, and the audience shows it was presented at the consent's
own recipient. The recipient therefore forwards the owner's token unchanged; it
never sends its own credential to this route.

Refused, all with the same `403 {"error":"personal_delegation_denied"}`:
another Account's token, a token for any other audience (including the
consent-management audience), a Service-subject token, an RFC 8693 delegated
token (`act` present, an agent chain), a personal-delegation credential
(`iam-personal-delegation+jwt`), a capability or API token, an expired or
revoked token, a disabled owner, and an unknown id. An unknown id and a foreign
id are indistinguishable. A store failure is
`503 {"error":"personal_delegation_unavailable"}`.

**Response.** `200`, `Cache-Control: no-store`:

```json
{
  "id": "pd_...",
  "owner": "account-id",
  "recipient_client_id": "flow-client",
  "audience": "flow",
  "actions": ["awaken.flow::workflow.decide"],
  "scopes": [{"kind": "project", "workspace_id": "w", "project_id": "p"}],
  "valid_from": 1763251200,
  "valid_until": 1765843200,
  "revoked_at": null,
  "status": "active",
  "observed_at": 1763290000
}
```

`status` is evaluated at the server clock `observed_at`, in this order:
`revoked` when `revoked_at` is set, `not_yet_effective` when `observed_at <
valid_from`, `expired` when `observed_at >= valid_until`, otherwise `active`.
Revoked, expired and not-yet-effective consents are returned with their status;
they are not hidden. The view omits the owner's `request_key`, the recipient's
`service_id`, `created_at` and the storage `version`. A consent has no purpose
and no target: those are bound per minted credential (ADR-0019), so the view
does not invent them. Actions and scopes are exact; a scope covers only itself,
never a child.

The view is an observation, not authority. It mints, widens and extends
nothing, and every use still goes through `POST
/v1/authorize/personal-delegation`, which checks the consent, account, client
and current policy again.

### D2. A service reads one principal's membership of one Group of its Workspace's Org

`POST /v1/admin/principal-access/group-membership` on the existing
`principal_access_router`, with
`GroupMembershipQuery {workspace_id, group_id, principal}` (unknown fields
refused with `422`).

**Authority.** ADR-0018 P4 unchanged, with a new exact action: the
administrator credential, or a live owned service-account API token whose
Service principal is allowed `iam.group_membership.read` at the Workspace by
ordinary grants. A product Directory credential, an unowned token, a token of a
non-Service principal and a Service without the action are refused (`401`
missing or not a live token, `403` otherwise). An Account's own access token is
not accepted: the read is for the product's service, not for people.

**Fence.** The Workspace must be bound to a live Org (`403 unbound_workspace`
or `403 inactive_organization` otherwise). The Group must exist and belong to
that Org. A missing Group and a Group of another Org both answer
`404 {"error":"group_not_found"}`, so no other Org's Group ids can be probed.
A store failure is `503 {"error":"group_membership_unavailable"}`.

**Response.** `200`, `Cache-Control: no-store`:

```json
{
  "workspace_id": "w",
  "group_id": "awaken.flow:team-a",
  "principal": {"kind": "account", "account_id": "bob"},
  "member": true
}
```

`member` is read from the Group's current roster on every call. It is a roster
fact only: it is not a grant, a policy decision or a check of the principal's
Account status or Workspace suspension. One principal and one Group per call;
there is no roster listing, so the route cannot enumerate members.

### D3. No cache, no audit row, no new state

Both responses carry `Cache-Control: no-store`; the SDK does not cache them
and consumers must not reuse an answer for a later decision (ADR-0024). Both
are reads, so like the existing consent, inspect and membership-query reads
they append no audit event; the composing product records which consent and
Groups its own decision used. Neither read adds a table, migration, credential
or product field to IAM.

### D4. Client contract

Two capability traits in `awaken-iam-client`, implemented by
`HttpAuthzTransport`, so transports that do not implement them cannot claim
either answer:

| Method | Result |
|---|---|
| `PersonalConsentViewTransport::personal_delegation_owner_view(grant_id, owner_access_token)` | `Ok(Some(view))`; `Ok(None)` only for `403 personal_delegation_denied`; any other status, a missing route, malformed JSON or an id echo mismatch is `Err` |
| `GroupMembershipTransport::group_membership(query)` | `Ok(Some(membership))`; `Ok(None)` only for `404 group_not_found`; any other status, a missing route, malformed JSON or an echo mismatch is `Err` |

The owner view is sent once with only the owner's bearer, never the service
credential; the caller decides whether to ask again. The membership read uses
the configured service credential and the transport's normal bounded retry of
transient failures. `IamGate` exposes both in remote mode; open and local
gates return `Unavailable`.

### D5. How the product uses them

- At confirm, Flow calls D1 with the owner's own token. `None` means the named
  consent is not this owner's consent for Flow: refuse the rule. A view whose
  status is not `active` or `not_yet_effective`, whose `actions` lack the state
  action, whose `scopes` lack the exact scope, or whose window does not contain
  `effective_from` is `rule_consent_not_covering`. `Err` is unknown, never
  covering: confirm is retried, and a rule is accepted as `consent_unverified`
  only where Flow's ADR says so. Every later decision still uses the compound
  personal-delegation authorization.
- For `requester_in_holder_group`, Flow calls D2 per Group with its own service
  token holding `iam.group_membership.read` at the Workspace. `member: true`
  is true and `member: false` is false. `None` (unknown Group) and `Err` are
  unknown, so the rule does not apply. At preview and confirm, the owner must
  be `member: true` of every named Group.

## Consequences

- A consumer can verify an owner's consent at the moment the owner is present,
  without holding the management bearer and without copying consent.
- A consumer can ask about membership without receiving rosters. The cost is
  one IAM read per Group per decision.
- Granting `iam.group_membership.read` at a Workspace lets that service learn
  membership of its Org's Groups one principal at a time; administrators grant
  it only to services that need it.
- New wire types are additive: `PersonalDelegationOwnerView`,
  `PersonalDelegationStatus`, `GroupMembershipQuery` and `GroupMembership`.
  Existing routes and types are unchanged.

## Validation

| # | Cause | Effect | Level |
|---|---|---|---|
| V1 | Owner's direct token for the consent audience reads own active consent | `200`, `status: active`, exact actions/scopes/window, no `request_key`/`service_id`, `Cache-Control: no-store` | Server HTTP E2E (SQLite) |
| V2 | Another Account's token for the same audience | `403 personal_delegation_denied` | Server HTTP E2E |
| V3 | Service-subject token, `act` delegated token, personal-delegation credential | `403` | Server HTTP E2E |
| V4 | Owner token for another audience, or the management audience | `403` | Server HTTP E2E |
| V5 | Expired token, disabled owner, unknown id, no bearer | `403` | Server HTTP E2E |
| V6 | Revoked, expired and not-yet-effective consents | `200` with `revoked` / `expired` / `not_yet_effective` | Core unit (status order and edges) and server HTTP E2E |
| V7 | The same owner view over PostgreSQL | Same outcomes through the shared SQL adapter | Server HTTP E2E, only with `IAM_TEST_POSTGRES_URL` |
| V8 | Membership: member, non-member, missing Group, other Org's Group | `member: true`, `member: false`, `404`, `404` | Admin API unit (in-memory store) and server HTTP E2E (SQLite) |
| V9 | Membership credential table: administrator, owned granted service, unowned token, account token, ungranted service, product credential, missing, unknown | `200`, `200`, `403`, `403`, `403`, `403`, `401`, `401` | Server HTTP E2E |
| V10 | Workspace without an Org; unknown body field | `403 unbound_workspace`; `422` | Server HTTP E2E |
| V11 | Membership removed through a team replacement, then read again | `member: false` on the next read; nothing cached | Server HTTP E2E |
| V12 | Client: success, refusal, other statuses, missing route, malformed body, echo mismatch | `Some`, `None`, `Err`, `Err`, `Err`, `Err`; owner view sends only the owner bearer | Client transport unit tests |
| V13 | Gate in open or local mode | `Unavailable` | Host gate unit test |

Unit, server E2E and pre-push results are separate claims. No deployed product
acceptance is claimed by this ADR.
