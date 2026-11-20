//! Group administration routes (ADR-0031).
//!
//! | rule | credential / request                                   | outcome |
//! |------|--------------------------------------------------------|---------|
//! | H1   | missing credential                                     | `401 missing_admin_credential` |
//! | H2   | unknown credential, product Directory credential       | `403 forbidden` |
//! | H3   | administrator, absent Group                            | `404 group_not_found` |
//! | H4   | administrator, update or delete naming another org     | `409 org_mismatch` |
//! | H5   | administrator, stale `expected_revision`               | `409 stale_group_revision` |
//! | H6   | administrator, create of an existing id                | `409 already_exists` |
//! | H7   | administrator, otherwise                               | `200`; every write audited with the credential's fingerprint, org and revision |
//!
//! The administrator credential is IAM's platform authority. No product
//! credential administers Groups: IAM associates no Org with a product, so a
//! product credential has no Org in which it could.

use awaken_iam_contract::{
    GroupDeleteCondition, GroupMutationAck, GroupRecord, GroupView, UpdateGroup,
};
use axum::http::header::CACHE_CONTROL;

use super::*;
use crate::{GROUP_ORG_MISMATCH, GroupCommit, GroupCondition, STALE_GROUP_REVISION};

pub(super) async fn create_group(
    State(state): State<SharedDaemonState<impl PolicyStore>>,
    headers: HeaderMap,
    Json(dto): Json<GroupView>,
) -> Response {
    let group = group_from_dto(dto);
    let delta = PolicyDelta::SetGroupRoster(group.id.clone(), group.members.clone());
    group_write(&state, &headers, Some(delta), move |admin, actor, at| {
        admin.create_group_as(group, Some(actor), at)
    })
}

pub(super) async fn get_group(
    State(state): State<SharedDaemonState<impl PolicyStore>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let guard = lock(&state);
    if let Some(rejection) = authorize_admin(&guard.auth, &headers) {
        return rejection;
    }
    match guard.admin.group_record(&GroupId(id)) {
        Ok(Some(stored)) => (
            StatusCode::OK,
            [(CACHE_CONTROL, "no-store")],
            Json(GroupRecord {
                group: group_to_dto(stored.group),
                revision: stored.revision,
            }),
        )
            .into_response(),
        Ok(None) => group_not_found(),
        Err(error) => group_error_response(&error),
    }
}

pub(super) async fn update_group(
    State(state): State<SharedDaemonState<impl PolicyStore>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut command): Json<UpdateGroup>,
) -> Response {
    command.group.id = id;
    let expected = command.expected_revision;
    let group = group_from_dto(command.group);
    let delta = PolicyDelta::SetGroupRoster(group.id.clone(), group.members.clone());
    group_write(&state, &headers, Some(delta), move |admin, actor, at| {
        admin.update_group_as(group, expected, Some(actor), at)
    })
}

pub(super) async fn delete_group(
    State(state): State<SharedDaemonState<impl PolicyStore>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<GroupDeleteCondition>,
) -> Response {
    let condition = GroupCondition {
        org: query.org_id,
        revision: query.expected_revision,
    };
    group_write(&state, &headers, None, move |admin, actor, at| {
        admin.delete_group_as(&GroupId(id), &condition, Some(actor), at)
    })
}

/// One guarded, audited Group write, then the same refresh as every PAP
/// mutation.
fn group_write<S, F>(
    state: &SharedDaemonState<S>,
    headers: &HeaderMap,
    delta: Option<PolicyDelta>,
    op: F,
) -> Response
where
    S: PolicyStore,
    F: FnOnce(
        &mut PolicyAdminApi<S>,
        awaken_iam_contract::PrincipalRef,
        Timestamp,
    ) -> Result<GroupCommit, AdminError>,
{
    let mut guard = lock(state);
    if let Some(rejection) = authorize_admin(&guard.auth, headers) {
        return rejection;
    }
    match op(&mut guard.admin, admin_actor(headers), now_timestamp()) {
        Ok(commit) => match guard.refresh_after_commit(commit.version, delta) {
            Ok(()) => (
                StatusCode::OK,
                Json(GroupMutationAck {
                    version: commit.version,
                    revision: commit.revision,
                }),
            )
                .into_response(),
            Err(error) => admin_error_response(&error),
        },
        Err(error) => {
            guard.forget_composed_policy();
            group_error_response(&error)
        }
    }
}

fn group_not_found() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "group_not_found",
        "the group does not exist",
    )
}

/// Map a Group refusal onto its stable code; anything else keeps the shared
/// admin mapping.
pub(super) fn group_error_response(error: &AdminError) -> Response {
    match error {
        AdminError::NotFound(_) => group_not_found(),
        AdminError::AlreadyExists(message) => {
            for code in [GROUP_ORG_MISMATCH, STALE_GROUP_REVISION] {
                if message.starts_with(code) {
                    return error_response(StatusCode::CONFLICT, code, message);
                }
            }
            admin_error_response(error)
        }
        _ => admin_error_response(error),
    }
}

fn group_to_dto(group: Group) -> GroupView {
    GroupView {
        id: group.id.0,
        org: group.org,
        display_name: group.display_name,
        members: group.members,
        created_at: group.created_at,
        updated_at: group.updated_at,
    }
}
