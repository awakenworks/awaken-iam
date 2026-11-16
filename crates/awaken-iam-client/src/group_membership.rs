//! One principal's membership of one exact Group (ADR-0030). A separate
//! capability, so a transport that lacks it cannot claim an answer.
use crate::{RemoteError, RemoteIamClient};
use awaken_iam_contract::{GroupMembership, GroupMembershipQuery};

pub trait GroupMembershipTransport {
    /// `Ok(None)` only for IAM's explicit unknown-Group answer; every other
    /// failure is an error, never `member: false`.
    fn group_membership(
        &self,
        query: &GroupMembershipQuery,
    ) -> Result<Option<GroupMembership>, RemoteError>;
}

impl<T: GroupMembershipTransport> RemoteIamClient<T> {
    /// No cache: every call is a new observation (ADR-0024).
    pub fn group_membership(
        &self,
        query: &GroupMembershipQuery,
    ) -> Result<Option<GroupMembership>, RemoteError> {
        let membership = self.transport().group_membership(query)?;
        if membership.as_ref().is_some_and(|answer| {
            answer.workspace_id != query.workspace_id
                || answer.group_id != query.group_id
                || answer.principal != query.principal
        }) {
            return Err(RemoteError::new(
                "group membership answers another question".into(),
            ));
        }
        Ok(membership)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awaken_iam_contract::{AccountId, PrincipalRef, WorkspaceId};

    struct Fixed(Option<GroupMembership>);
    impl GroupMembershipTransport for Fixed {
        fn group_membership(
            &self,
            _query: &GroupMembershipQuery,
        ) -> Result<Option<GroupMembership>, RemoteError> {
            Ok(self.0.clone())
        }
    }

    fn query() -> GroupMembershipQuery {
        GroupMembershipQuery {
            workspace_id: WorkspaceId("w".into()),
            group_id: "team".into(),
            principal: PrincipalRef::Account {
                account_id: AccountId("bob".into()),
            },
        }
    }

    #[test]
    fn an_answer_about_another_question_is_an_error() {
        let answer = |change: fn(&mut GroupMembership)| {
            let q = query();
            let mut membership = GroupMembership {
                workspace_id: q.workspace_id,
                group_id: q.group_id,
                principal: q.principal,
                member: true,
            };
            change(&mut membership);
            RemoteIamClient::new(Fixed(Some(membership))).group_membership(&query())
        };
        assert!(answer(|_| {}).unwrap().unwrap().member);
        assert!(answer(|m| m.workspace_id = WorkspaceId("x".into())).is_err());
        assert!(answer(|m| m.group_id = "other".into()).is_err());
        assert!(
            answer(|m| m.principal = PrincipalRef::Account {
                account_id: AccountId("eve".into())
            })
            .is_err()
        );
        assert_eq!(
            RemoteIamClient::new(Fixed(None))
                .group_membership(&query())
                .unwrap(),
            None
        );
    }
}
