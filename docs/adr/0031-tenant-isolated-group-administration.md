# ADR-0031 - Tenant-isolated Group administration

- **Status:** Proposed
- **Implementation:** done
- **Date:** 2026-11-20
- **Related:** ADR-0003, ADR-0008, ADR-0016, ADR-0018, ADR-0030

## Context

A Group is a roster of principals owned by one Org. Grants and profile
bindings name it, so whoever can change its roster or owner changes access in
that Org. Before this decision:

| Path | Flaw |
|---|---|
| `PUT /v1/admin/groups/{id}` | Took the id from the path and `org` and members from the body. `PolicyAdminApi::update_group` only checked that the id existed; the SQL store then ran `INSERT ... ON CONFLICT (id) DO UPDATE SET org_id = excluded.org_id, ...`. One call could replace another Org's roster and move the Group into the caller's Org. |
| `DELETE /v1/admin/groups/{id}` | Removed by id with no Org or revision condition. |
| `POST /v1/admin/groups` | Checked for the id outside the store transaction, then upserted, so two creators could overwrite each other. |
| `GroupRepository::upsert` | Any in-process caller could move a Group to another Org. |
| `POST /v1/admin/principal-access/team-replacements` (ADR-0018) | A service admitted at one Workspace could add or remove its principal in an existing managed Group of another Org: the planner never compared the Group's Org with the Workspace's Org. |
| Reads and history | There was no Group read with its revision (ADR-0018 notes it). Audit rows said `group <id>` with no Org and no actor. |

Credentials, as found on main at 712a31d: every `/v1/admin/groups*` route goes
through `authorize_admin`, which admits only the administrator credential of
`AdminAuthPolicy` and refuses a product Directory credential
(`with_product_token`) with `403 forbidden`. So a product credential could not
reach these routes; the cross-Org exposure was any administrator caller (for
example a product's publisher holding the administrator key) naming the wrong
Org, and any scoped service through team replacement. IAM has no association
from a product to the Orgs it may administer: product credentials are scoped to
their own product spaces in the Directory, and Org-scoped delegation is
expressed only through ordinary grants to service accounts (ADR-0018 P4).

## Decision

### D1. A Group's Org is fixed at creation

Every write path keeps the stored Org:

- The administration commands apply one conditional statement inside the
  shared policy transaction (the fence row lock that serializes every policy
  write, HA rule 3): `UPDATE ... WHERE id = ? AND org_id = ? [AND revision = ?]
  RETURNING revision` and `DELETE ... WHERE id = ? [AND org_id = ?] [AND revision
  = ?] RETURNING org_id, revision`. Create is `INSERT ... ON CONFLICT (id) DO
  NOTHING`. Only when the statement matches no row does the same transaction
  read the row to say why. There is no read-then-write decision.
- `GroupRepository::upsert` (the raw repository used in process) replaces the
  roster only `WHERE org_id = excluded.org_id` and otherwise fails with
  `org_mismatch`.
- Team replacement refuses the whole command, before any write, when a managed
  Group that already exists belongs to an Org other than the Workspace's Org,
  or when the Workspace has no Org. Its upsert repeats the Org condition.
- `created_at` is kept from the stored row on every replace.

The in-memory store applies the same rules under its participant locks.

### D2. Per-Group revision and optimistic concurrency

Authz migration 15 adds `revision BIGINT NOT NULL DEFAULT 1` to the groups
table: existing Groups start at 1. Create sets 1; every roster or metadata
change (administration update, raw upsert, team replacement) adds 1.

`expected_revision` is **optional** on update and delete. This follows IAM's
existing replace-style commands: `ActivateAuthorizationProfile` takes an
optional `expected_active_revision`, while a new command such as rollback or
retire requires it. These Group routes already exist with callers that send no
revision (embedded Flow through `PolicyAdminApi::update_group`, the desk's
publisher), and while `0.y` a breaking change must wait for a `0.MINOR` bump
(ADR-0007). Without it a write is still conditioned on id and Org (D1); with it
a write at any other revision is refused and changes nothing. A caller that
reads, changes and writes a roster must send the revision it read. Making it
required is a later `0.MINOR` decision.

### D3. Routes and statuses

| Route | Body / query | Success |
|---|---|---|
| `POST /v1/admin/groups` | `GroupView` | `200 {"version", "revision": 1}` |
| `GET /v1/admin/groups/{id}` | | `200 GroupRecord` = `GroupView` fields plus `revision`, `Cache-Control: no-store` |
| `PUT /v1/admin/groups/{id}` | `UpdateGroup` = `GroupView` fields plus optional `expected_revision`; the id comes from the path | `200 {"version", "revision"}` |
| `DELETE /v1/admin/groups/{id}` | optional `?org_id=&expected_revision=` (`GroupDeleteCondition`, unknown keys refused) | `200 {"version"}` |

| Cause | Status and `error` |
|---|---|
| No credential | `401 missing_admin_credential` |
| Unknown credential or product Directory credential | `403 forbidden` |
| Group absent (read, update, delete) | `404 group_not_found` |
| Update body `org`, or delete `org_id`, differs from the stored Org | `409 org_mismatch` |
| `expected_revision` differs from the stored revision | `409 stale_group_revision` |
| Create of an existing id | `409 already_exists` |
| Team replacement naming an existing Group of another Org | `409 org_mismatch` |

The success bodies are supersets of `AdminMutationAck`; the new wire types
(`GroupRecord`, `UpdateGroup`, `GroupDeleteCondition`, `GroupMutationAck`) are
additive. A refused command writes no row, no audit event and no version.

### D4. Credential scope

Group routes stay administrator-only. The administrator credential is the
platform authority and keeps every Org. A product Directory credential is
refused on create, read, update and delete, because IAM has no product-to-Org
administration association and this decision does not add one: inventing one
would widen what a product key can do.

If an Org-scoped Group administrator is needed later, it uses the existing
ADR-0018 P4 admission and nothing new: an owned service-account token whose
Service principal holds a named Group action at `Org` scope through ordinary
grants, checked at both the Group's stored Org and the command's Org (equal
under D1), with an Org not in scope answering `404 group_not_found` for every
route so it cannot probe other Orgs' ids. No such action is defined now.

### D5. Audit

Each committed create, update and delete appends one audit event in the same
transaction as the change and the policy version:

| Action | Detail | Actor |
|---|---|---|
| `group.create` / `group.update` / `group.delete` | `group <id> org <org> revision <n>` | over HTTP the Service principal `iam-admin:<hex of the first 12 bytes of SHA-256 of the credential>`, as Directory commands record; in process, whatever the caller passes to the `*_as` methods (none for the unchanged methods) |

`DomainEvent::GroupCreated`, `GroupUpdated` and `GroupDeleted` carry `id`,
`org` and `revision`. Because the Org is fixed, `org` is the Group's Org both
before and after the write. A delete records the revision it removed. As in
ADR-0030 D3, reads append no audit event.

### D6. Historical audit (read only)

Rows written before this change cannot say whether a Group moved: the old
audit detail was `group <id>` with no Org and the table kept only the current
Org. The queries below (default table prefix `iam`) list Groups whose current
state is inconsistent with a move, for an operator to review against their own
records (for example a publisher's logged request bodies). They change nothing;
any repair is a separate, explicit decision.

Grants that name a Group but sit in another Org (SQLite; on PostgreSQL write
`gr.subject->>'group_id'`, `gr.scope->>'org_id'` and so on):

```sql
SELECT g.id AS group_id, g.org_id AS group_org, gr.id AS grant_id,
       COALESCE(json_extract(gr.scope, '$.org_id'), w.org_id) AS grant_org
FROM iam_grants gr
JOIN iam_groups g ON g.id = json_extract(gr.subject, '$.group_id')
LEFT JOIN iam_workspace_org_edges w
  ON w.workspace_id = json_extract(gr.scope, '$.workspace_id')
WHERE json_extract(gr.subject, '$.kind') = 'group'
  AND COALESCE(json_extract(gr.scope, '$.org_id'), w.org_id) <> g.org_id;
```

Groups whose Org is missing or erased:

```sql
SELECT g.id, g.org_id FROM iam_groups g
LEFT JOIN iam_orgs o ON o.id = g.org_id
WHERE o.id IS NULL OR o.erasure_version IS NOT NULL;
```

Groups replaced through the old route, to compare with the caller's records:

```sql
SELECT detail, COUNT(*) AS updates, MIN(at) AS first_at, MAX(at) AS last_at
FROM iam_audit_events
WHERE action = 'group.update' AND detail NOT LIKE '% org %'
GROUP BY detail;
```

Team replacement never changed a stored Org (its upsert set only members and
`updated_at`), so only administrator `PUT` and in-process `upsert` calls are
candidates.

## Consequences

- No write path can move a Group to another Org or edit another Org's roster
  through team replacement.
- Lost updates are detectable: a publisher reads `GET /v1/admin/groups/{id}`,
  checks `org`, and writes with `expected_revision`; a concurrent writer makes
  exactly one of two such writes succeed.
- Behaviour changes for existing callers: an update whose body names another
  Org is `409` instead of moving the Group; absent Groups answer
  `group_not_found`; `created_at` is no longer replaced; a team replacement that
  names a foreign or unbound existing Group is refused.
- Breaking Rust API: `DomainEvent::GroupCreated`, `GroupUpdated` and
  `GroupDeleted` become struct variants; `PolicyStore` requires the new
  `GroupAdministrationStore` (implemented by the SQL and in-memory stores).
  `PolicyAdminApi::create_group`, `update_group`, `delete_group` and
  `get_group` keep their signatures.
- Group writes through the administration routes advance the policy version
  in the same transaction as the change, as team replacement already did.

## Validation

| # | Cause | Effect | Level |
|---|---|---|---|
| V1 | G1-G6 decision table; audit detail and actor; refusals write nothing | as D1-D5 | Admin API unit (in-memory store) |
| V2 | Raw `upsert` naming another Org; same-Org replace | `org_mismatch`; revision +1 | Admin API unit (in-memory) and SQL conformance (SQLite; PostgreSQL with `IAM_TEST_POSTGRES_URL`) |
| V3 | Create, read, update with and without revision, org change, stale revision, foreign and stale delete, absent Group | D3 statuses; stored row unchanged after each refusal | Server HTTP E2E with the administrator credential (SQLite; PostgreSQL with `IAM_TEST_POSTGRES_URL`) |
| V4 | Product Directory credential on create, read, update, delete | `403 forbidden`, nothing changes | Server HTTP E2E |
| V5 | Two daemons over one store write with the same `expected_revision` concurrently | exactly one `200`, one `409 stale_group_revision`; revision +1 | Server HTTP E2E (SQLite; PostgreSQL with `IAM_TEST_POSTGRES_URL`) |
| V6 | Team replacement with a managed Group of another Org, or no Workspace Org | refused before any write; `409 org_mismatch` over HTTP | Admin API unit (planner) and server HTTP E2E |
| V7 | Migration 15 on an existing ledger | applies once; existing Groups at revision 1 | Migration ledger tests |

Unit, server E2E and pre-push results are separate claims. No deployed product
acceptance is claimed by this ADR.
