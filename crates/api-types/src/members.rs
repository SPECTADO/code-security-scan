//! Project membership (admin writes; members may read the list).

use serde::{Deserialize, Serialize};

use crate::{MemberLevel, Timestamp, UserRef};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectMember {
    pub user: UserRef,
    pub level: MemberLevel,
    pub added_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `PUT /projects/{id}/members/{user_id}` — add or change a member (idempotent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutMemberRequest {
    pub level: MemberLevel,
}

/// `projects.members.list` (WebSocket).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIdParams {
    pub project_id: uuid::Uuid,
}

/// `projects.members.put` (WebSocket).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutMemberParams {
    pub project_id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    pub level: MemberLevel,
}

/// `projects.members.remove` (WebSocket).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRefParams {
    pub project_id: uuid::Uuid,
    pub user_id: uuid::Uuid,
}
