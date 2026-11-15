# Step-up authentication test design

## Authority and oracle

[ADR 0029](../adr/0029-step-up-authentication-evidence-and-max-age.md) makes
`Session.created_at` the only source of `auth_time`. Tests use the existing
issuance, refresh, exchange and PDP owners; no test fabricates evidence for a
credential whose lineage has none. Freshness is judged only by the PDP with a
server evaluation time. Every negative case must fail closed: missing, foreign,
future or unparseable evidence never satisfies `max_age`.

## Behavior matrix

| Case | Expected result | Owning evidence |
| --- | --- | --- |
| Canonical session timestamp, with and without fraction | Exact Unix seconds | Core timestamp unit test |
| Malformed, offset or out-of-range timestamp | No evidence | Core timestamp unit test |
| Access token minted without evidence | Payload has no `auth_time`/`amr`; byte-identical to `mint` | Server access-token unit test |
| Access token with evidence | Round-trips `auth_time` and `amr`; plain verifier still accepts | Server access-token unit test |
| ID token with evidence | Carries `auth_time` and `amr`; absent evidence omits both | Server ID-token unit test |
| Code issued from a federated session and redeemed | Access and ID token carry the session's `auth_time` and `amr: ["fed"]` | AuthApi OP test |
| Refresh rotation, repeated, at later wall-clock times | Every rotated access token keeps the original `auth_time`; `iat` advances | AuthApi OP test |
| RFC 8693 exchange of a session-derived token | Delegated token keeps the subject's `auth_time`/`amr` | Access-token exchange E2E |
| Exchange of a token without evidence | Delegated token has none | Access-token exchange E2E |
| Direct mint, workload federation, WeChat grant | No `auth_time` | AuthApi tests and WeChat route test |
| Authorization code persisted and reloaded | Evidence round-trips through the SQL store (SQLite; PostgreSQL when configured); NULL decodes to none | SQL store E2E |
| Personal-delegation token or chain | Closed claim family without `auth_time`; its service-for-owner chain is denied `direct_account_required` | Contract shape and Core PDP test |
| `max_age` absent | Decision unchanged (no evidence needed) | Core PDP test |
| Fresh evidence for the same direct Account | Original Allow / RequireApproval | Core PDP test |
| Evidence absent, older than `max_age`, foreign Account, future `auth_time` | `reauthentication_required` | Core PDP test |
| Policy Deny or default deny with stale evidence | The original Deny, not a reauthentication prompt | Core PDP test |
| Service principal or delegation chain with `max_age` | Deny `direct_account_required` | Core PDP test |
| Missing server evaluation time | Deny `required_facts_unavailable` | Core PDP test |
| Open-mode gate with `max_age` | Deny, never an unverified Allow | Host gate test |
| `max_age` through `/v1/authorize/resource` | Server clock decides; stale yields `reauthentication_required` on the wire | Server HTTP test |
| Scoped batch with mixed fresh/stale items | Per-item outcomes in order | Server scoped HTTP E2E |
| Local snapshot evaluator | Same outcomes as remote | Client snapshot test |
| Wire shape | `reauthentication_required` decision string; context fields optional and closed | Contract tests |
| Guard enforcement and audit projection | Reauthentication never enforces as Allow | Guard and events unit tests |
| Host bearer evidence | Direct Account token with `auth_time` yields evidence; `act`, service or missing `auth_time` yields none | Host integration test |
| Host session-cookie evidence | Live cookie yields the session's evidence; invalid cookie refuses | Host gate test |
| Embedded gate decision | Fresh direct token Allow; stale or lineage-free `reauthentication_required`; delegated or service Deny | Host gate test |
| `/v1/oauth/authorize?prompt=login` with a live session | Redirect to provider login; resume URL carries `auth_after`, no `prompt` | OP HTTP test |
| `max_age` satisfied by the current session | Code issued directly | OP HTTP test |
| `max_age` older than the session | Re-login; the resumed request issues a code whose tokens carry the new `auth_time` | OP HTTP test |
| Resume with a session older than `auth_after` | Re-login again, never a code | OP HTTP test |
| Unsupported `prompt` value or malformed `max_age` | `invalid_request` | OP HTTP test |

## Existing test owners

- [Contract](../../crates/awaken-iam-contract/src/lib.rs): closed context wire
  shape, decision serialization and the personal-delegation claim family.
- [Core PDP](../../crates/awaken-iam-core/src/authorization/step_up.rs):
  the `max_age` matrix over the native lattice.
- [Access tokens](../../crates/awaken-iam-server/src/access_token.rs) and
  [ID tokens](../../crates/awaken-iam-server/src/op_id_token.rs): claim shape.
- [AuthApi OP](../../crates/awaken-iam-server/src/auth_api_tests.rs): code,
  refresh and lineage preservation.
- [OP HTTP](../../crates/awaken-iam-server/src/op_http/step_up_tests.rs):
  `prompt=login` and `max_age` re-entry through real routes.
- [Authorize HTTP](../../crates/awaken-iam-server/src/http.rs): server clock on
  the wire.
- [Exchange E2E](../../crates/awaken-iam-server/tests/access_token_exchange_e2e.rs):
  exchange preservation.
- [SQL store](../../crates/awaken-iam-server/tests/sql_store_e2e.rs): persisted
  code evidence.
- [Host gate](../../crates/awaken-iam-host/src/gate/step_up_tests.rs): verified
  bearer and session evidence for composing products.
- [Scoped HTTP](../../crates/awaken-iam-server/tests/scoped_profile_http_e2e/resource_reads.rs):
  per-item batch outcomes equal scalar outcomes.
- [Snapshot client](../../crates/awaken-iam-client/src/snapshot.rs) and
  [guard](../../crates/awaken-iam-guard/src/enforcement.rs).
