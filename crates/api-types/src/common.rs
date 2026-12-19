//! Small types shared by several endpoints.

use serde::{Deserialize, Serialize};

/// Global role of a user. Admins can do everything; users only see projects they are members of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalRole {
    Admin,
    User,
}

/// Per-project access level granted by an admin.
///
/// Ordering matters: `Reader < Resolver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberLevel {
    Reader,
    Resolver,
}

/// The caller's effective access to a project (admins have implicit full access).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectAccess {
    Reader,
    Resolver,
    Admin,
}

/// UI language. New languages are added here and in the frontend message catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Locale {
    #[default]
    En,
    Cs,
}

impl Locale {
    pub const ALL: [Locale; 2] = [Locale::En, Locale::Cs];

    pub const fn as_str(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Cs => "cs",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.as_str() == s)
    }
}

/// Language of LLM-generated output for a project (findings, reports, PR comments).
///
/// A BCP 47 primary tag with optional region (`en`, `cs`, `de`, `pt-BR`). Validated server-side
/// against `^[a-z]{2}(-[A-Z]{2})?$`.
pub type OutputLanguage = String;

/// Offset pagination query (`?page=1&per_page=50`). `page` is 1-based; `per_page` max 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageQuery {
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_per_page")]
    pub per_page: u32,
}

impl Default for PageQuery {
    fn default() -> Self {
        Self {
            page: default_page(),
            per_page: default_per_page(),
        }
    }
}

fn default_page() -> u32 {
    1
}
fn default_per_page() -> u32 {
    50
}

/// A page of results with offset pagination.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub page: u32,
    pub per_page: u32,
    pub total: u64,
}

/// Reference to a user embedded in other resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRef {
    pub id: uuid::Uuid,
    pub username: String,
    pub display_name: String,
}

/// Generic `{"ok": true}` response for actions without a meaningful body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResponse {
    pub ok: bool,
}

impl OkResponse {
    pub const OK: OkResponse = OkResponse { ok: true };
}

/// `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// `"ok"` when the process is up; `"degraded"` when the database is unreachable.
    pub status: String,
    pub version: String,
    pub database: bool,
}

/// Params of WebSocket methods that address one resource by id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdParams {
    pub id: uuid::Uuid,
}

/// Params of WebSocket methods without parameters (`{}` or absent; unknown fields ignored).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoParams {}
