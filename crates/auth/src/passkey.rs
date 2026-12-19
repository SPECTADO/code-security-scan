//! WebAuthn passkeys via `webauthn-rs`.
//!
//! Ceremonies:
//! - **register** (full session): `start_registration` / `finish_registration`;
//! - **second factor** after the password step: `start_authentication` /
//!   `finish_authentication` with the user's passkeys;
//! - **passwordless** (no session): `start_discoverable` / `identify_discoverable` /
//!   `finish_discoverable`. Requires a discoverable (resident) credential, which platform
//!   passkeys (iCloud Keychain, Google Password Manager, Windows Hello) always are.
//!
//! Ceremony state (`PasskeyRegistration`, `PasskeyAuthentication`, `DiscoverableAuthentication`)
//! is serialised into `webauthn_challenges.state` (feature `danger-allow-state-serialisation`:
//! the danger is sending state to the client, which we never do). Challenges expire after
//! [`CHALLENGE_TTL`] and are deleted on use (single use).
//!
//! User verification is required in every ceremony, so for a **user** a passwordless passkey
//! login counts as two factors (possession + PIN/biometric). For an **admin** it only replaces
//! the password: TOTP (or a recovery code) is still required, and a passkey is never an admin's
//! second factor (ADR 0012, `crate::flow`). A fourth ceremony, step-up re-authentication, reuses
//! `start_authentication` / `finish_authentication` with a challenge bound to the session.

use std::time::Duration;

use app_core::{AppError, AppResult};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, CredentialID, DiscoverableAuthentication,
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn, WebauthnBuilder,
};
use webauthn_rs_proto::ResidentKeyRequirement;

pub const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);

fn webauthn_err(e: impl std::fmt::Display) -> AppError {
    tracing::debug!(error = %e, "webauthn ceremony failed");
    AppError::client(
        api_types::ErrorCode::PasskeyFailed,
        "passkey verification failed",
    )
}

/// Configured relying party.
pub struct PasskeyService {
    webauthn: Webauthn,
}

impl PasskeyService {
    /// `rp_id` is the registrable domain (host of `PUBLIC_ORIGIN` by default); `origin` the
    /// exact public origin.
    pub fn new(rp_id: &str, rp_name: &str, origin: &Url) -> AppResult<Self> {
        let webauthn = WebauthnBuilder::new(rp_id, origin)
            .and_then(|b| b.rp_name(rp_name).timeout(CHALLENGE_TTL).build())
            .map_err(|e| AppError::Config(format!("invalid WebAuthn configuration: {e}")))?;
        Ok(Self { webauthn })
    }

    /// `user_handle` is `users.id`; `exclude` holds the user's existing credential ids.
    ///
    /// `start_passkey_registration` sends `residentKey: "discouraged"`, so authenticators that
    /// can choose (security keys, Chrome's virtual authenticator, some password managers) create
    /// a non-discoverable credential that passwordless login can never find. We ask for
    /// `"preferred"` instead: the authenticator creates a discoverable credential when it can and
    /// still registers when it cannot. webauthn-rs does not check this option in
    /// `finish_passkey_registration`, so changing the outgoing options is safe.
    pub fn start_registration(
        &self,
        user_handle: Uuid,
        username: &str,
        display_name: &str,
        exclude: Vec<CredentialID>,
    ) -> AppResult<(CreationChallengeResponse, PasskeyRegistration)> {
        let exclude = if exclude.is_empty() {
            None
        } else {
            Some(exclude)
        };
        let (mut ccr, state) = self
            .webauthn
            .start_passkey_registration(user_handle, username, display_name, exclude)
            .map_err(webauthn_err)?;
        if let Some(selection) = ccr.public_key.authenticator_selection.as_mut() {
            selection.resident_key = Some(ResidentKeyRequirement::Preferred);
            selection.require_resident_key = false;
        }
        Ok((ccr, state))
    }

    pub fn finish_registration(
        &self,
        credential: &RegisterPublicKeyCredential,
        state: &PasskeyRegistration,
    ) -> AppResult<Passkey> {
        self.webauthn
            .finish_passkey_registration(credential, state)
            .map_err(webauthn_err)
    }

    /// Second-factor challenge limited to the user's passkeys.
    pub fn start_authentication(
        &self,
        passkeys: &[Passkey],
    ) -> AppResult<(RequestChallengeResponse, PasskeyAuthentication)> {
        if passkeys.is_empty() {
            return Err(webauthn_err("user has no passkeys"));
        }
        self.webauthn
            .start_passkey_authentication(passkeys)
            .map_err(webauthn_err)
    }

    /// On success, update the stored passkey with `Passkey::update_credential(&result)` and
    /// persist it (counter / backup state changes).
    pub fn finish_authentication(
        &self,
        credential: &PublicKeyCredential,
        state: &PasskeyAuthentication,
    ) -> AppResult<AuthenticationResult> {
        self.webauthn
            .finish_passkey_authentication(credential, state)
            .map_err(webauthn_err)
    }

    /// Passwordless: challenge without a user (browser offers discoverable credentials).
    pub fn start_discoverable(
        &self,
    ) -> AppResult<(RequestChallengeResponse, DiscoverableAuthentication)> {
        self.webauthn
            .start_discoverable_authentication()
            .map_err(webauthn_err)
    }

    /// Extracts `(user_handle, credential_id)` so the caller can load that user's passkeys.
    pub fn identify_discoverable(
        &self,
        credential: &PublicKeyCredential,
    ) -> AppResult<(Uuid, Vec<u8>)> {
        self.webauthn
            .identify_discoverable_authentication(credential)
            .map(|(uuid, cred_id)| (uuid, cred_id.to_vec()))
            .map_err(webauthn_err)
    }

    /// `passkey` is the stored credential whose id was returned by [`Self::identify_discoverable`]
    /// and which belongs to the returned user handle.
    pub fn finish_discoverable(
        &self,
        credential: &PublicKeyCredential,
        state: DiscoverableAuthentication,
        passkey: &Passkey,
    ) -> AppResult<AuthenticationResult> {
        self.webauthn
            .finish_discoverable_authentication_v2(credential, state, passkey)
            .map_err(webauthn_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_asks_for_a_discoverable_credential() {
        let origin = Url::parse("https://scanner.example.com").unwrap();
        let svc = PasskeyService::new("scanner.example.com", "Test", &origin).unwrap();
        let (ccr, _) = svc
            .start_registration(Uuid::new_v4(), "alice", "Alice", Vec::new())
            .unwrap();
        let json = serde_json::to_value(&ccr).unwrap();
        let selection = &json["publicKey"]["authenticatorSelection"];
        assert_eq!(selection["residentKey"], "preferred");
        assert_eq!(selection["requireResidentKey"], false);
        assert_eq!(selection["userVerification"], "required");
    }
}
