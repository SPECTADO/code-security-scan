//! Passkey ceremony helpers: start on the server, run the browser ceremony, finish on the server.
//!
//! ```ignore
//! // Register a passkey (account security page), wrapped in the step-up helper:
//! let result = with_reauth(ctx, move || register_passkey(ctx, name.clone())).await;
//! ```

use api_types::auth::{PasskeyChallengeResponse, PasskeyFinishRequest};
use api_types::passkeys::{Passkey, PasskeyRegisterFinishRequest, PasskeyRegisterStartRequest};

use crate::api::{ApiError, endpoints};
use crate::app::AppCtx;
use crate::web::webauthn::{self, PasskeyError};

/// Either side of a passkey ceremony failed.
#[derive(Clone, Debug, PartialEq)]
pub enum CeremonyError {
    Api(ApiError),
    Browser(PasskeyError),
}

impl CeremonyError {
    /// Translated message.
    pub fn message(&self) -> String {
        match self {
            CeremonyError::Api(e) => e.message(),
            CeremonyError::Browser(e) => e.message(),
        }
    }

    pub fn api(&self) -> Option<&ApiError> {
        match self {
            CeremonyError::Api(e) => Some(e),
            CeremonyError::Browser(_) => None,
        }
    }
}

impl From<ApiError> for CeremonyError {
    fn from(e: ApiError) -> Self {
        CeremonyError::Api(e)
    }
}

/// Runs `navigator.credentials.get` for a challenge and builds the finish request.
pub async fn assert_passkey(
    challenge: PasskeyChallengeResponse,
) -> Result<PasskeyFinishRequest, CeremonyError> {
    let credential = webauthn::get_assertion(&challenge.options)
        .await
        .map_err(CeremonyError::Browser)?;
    Ok(PasskeyFinishRequest {
        challenge_id: challenge.challenge_id,
        credential,
    })
}

/// `POST /me/passkeys/register/start` (needs a recent re-auth) -> `navigator.credentials.create`
/// -> `POST /me/passkeys/register/finish`.
pub async fn register_passkey(ctx: AppCtx, name: String) -> Result<Passkey, CeremonyError> {
    let challenge =
        endpoints::passkey_register_start(ctx, &PasskeyRegisterStartRequest { name }).await?;
    let credential = webauthn::create_credential(&challenge.options)
        .await
        .map_err(CeremonyError::Browser)?;
    Ok(endpoints::passkey_register_finish(
        ctx,
        &PasskeyRegisterFinishRequest {
            challenge_id: challenge.challenge_id,
            credential,
        },
    )
    .await?)
}

/// Whether the browser can do passkeys.
pub fn supported() -> bool {
    webauthn::supported()
}
