//! Extension point for external SSO (OpenID Connect), planned for stage 4.
//!
//! Nothing implements this trait yet. The intended flow, so stage 1 code does not block it:
//! - `users.auth_source = 'oidc'` with `users.external_subject = "<issuer>|<sub>"`; such users
//!   have no `password_credentials` row.
//! - `GET /api/v1/auth/oidc/{provider}/start` -> redirect to [`IdentityProvider::authorization_url`];
//!   `GET /api/v1/auth/oidc/{provider}/callback` -> [`IdentityProvider::exchange`] -> find or
//!   provision the user -> `session::create(.., SessionState::Full, &[AuthMethod::Oidc], ..)`.
//! - The bootstrap admin is always local and can never be switched to OIDC (DB CHECK).

use app_core::AppResult;

/// What we learn about a user from an external identity provider.
#[derive(Debug, Clone)]
pub struct ExternalIdentity {
    pub issuer: String,
    pub subject: String,
    pub username_hint: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    /// Group/role claims for optional role mapping.
    pub groups: Vec<String>,
}

/// State the API must keep between `start` and `callback` (stored server-side, keyed by `state`).
#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    pub url: url::Url,
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

#[async_trait::async_trait]
pub trait IdentityProvider: Send + Sync {
    /// Stable provider id used in URLs and audit entries.
    fn id(&self) -> &str;

    /// Builds the authorization redirect (with PKCE, state and nonce).
    async fn authorization_url(&self, redirect_uri: &url::Url) -> AppResult<AuthorizationRequest>;

    /// Exchanges the authorization code and validates the ID token (issuer, audience, nonce,
    /// expiry, signature).
    async fn exchange(
        &self,
        request: &AuthorizationRequest,
        code: &str,
        redirect_uri: &url::Url,
    ) -> AppResult<ExternalIdentity>;
}
