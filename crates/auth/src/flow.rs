//! The login state machine as pure functions (`docs/api/stage1.md` § Login, ADR 0012).
//!
//! After the first factor the pending steps always come in this order, each skipped when its
//! condition is false: second factor (2F) -> password change (PC) -> TOTP enrolment (TE) ->
//! `full`.
//!
//! - **2F** is required for an admin with confirmed TOTP (after a password *and* after a
//!   passwordless passkey; methods `totp` and `recovery_code`, never `passkey`), and for a user
//!   who logged in with a password and has confirmed TOTP or at least one passkey. A user's
//!   passwordless passkey counts as two factors.
//! - **PC** is required when `password_change_required` is set.
//! - **TE** is required when TOTP is not confirmed and the account is an admin, or a user while
//!   `MFA_REQUIRED_FOR_USERS` is on (a passkey does not satisfy it).

use api_types::auth::{SecondFactorMethod, SessionState};

/// What the state machine needs to know about an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountFacts {
    pub is_admin: bool,
    /// A *confirmed* TOTP credential exists.
    pub totp_confirmed: bool,
    pub passkey_count: u32,
    pub recovery_codes_remaining: u32,
    pub password_change_required: bool,
    /// `MFA_REQUIRED_FOR_USERS`.
    pub mfa_required_for_users: bool,
}

/// The step that was just completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// First factor: password (also the setup token + password of `POST /setup`).
    Password,
    /// First factor: passwordless passkey with user verification.
    Passkey,
    /// Second factor: TOTP, recovery code or (users only) passkey.
    SecondFactor,
    /// `POST /me/password` from `pending_password_change`.
    PasswordChange,
    /// `POST /me/totp/verify` from `pending_totp_enrolment`.
    TotpEnrolment,
}

/// The first factor a pending session was opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstFactor {
    Password,
    Passkey,
}

/// Methods that complete the 2F step for this account after `first`; empty when no second
/// factor is required.
pub fn second_factor_methods(facts: &AccountFacts, first: FirstFactor) -> Vec<SecondFactorMethod> {
    let mut methods = Vec::new();
    let totp_methods = |methods: &mut Vec<SecondFactorMethod>| {
        if facts.totp_confirmed {
            methods.push(SecondFactorMethod::Totp);
            if facts.recovery_codes_remaining > 0 {
                methods.push(SecondFactorMethod::RecoveryCode);
            }
        }
    };
    if facts.is_admin {
        totp_methods(&mut methods);
    } else if first == FirstFactor::Password {
        totp_methods(&mut methods);
        if facts.passkey_count > 0 {
            methods.push(SecondFactorMethod::Passkey);
        }
    }
    methods
}

/// `true` when the account must enrol TOTP before reaching `full`.
pub fn totp_enrolment_required(facts: &AccountFacts) -> bool {
    !facts.totp_confirmed && (facts.is_admin || facts.mfa_required_for_users)
}

/// The next session state after `completed`, with the second-factor methods to offer when that
/// state is `pending_second_factor`.
pub fn next_state(
    facts: &AccountFacts,
    completed: Step,
) -> (SessionState, Vec<SecondFactorMethod>) {
    let first = match completed {
        Step::Password => Some(FirstFactor::Password),
        Step::Passkey => Some(FirstFactor::Passkey),
        _ => None,
    };
    if let Some(first) = first {
        let methods = second_factor_methods(facts, first);
        if !methods.is_empty() {
            return (SessionState::PendingSecondFactor, methods);
        }
    }
    let password_change_pending = matches!(
        completed,
        Step::Password | Step::Passkey | Step::SecondFactor
    ) && facts.password_change_required;
    if password_change_pending {
        return (SessionState::PendingPasswordChange, Vec::new());
    }
    if completed != Step::TotpEnrolment && totp_enrolment_required(facts) {
        return (SessionState::PendingTotpEnrolment, Vec::new());
    }
    (SessionState::Full, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use SecondFactorMethod as M;
    use SessionState as S;

    fn user() -> AccountFacts {
        AccountFacts {
            is_admin: false,
            totp_confirmed: false,
            passkey_count: 0,
            recovery_codes_remaining: 0,
            password_change_required: false,
            mfa_required_for_users: false,
        }
    }

    fn admin() -> AccountFacts {
        AccountFacts {
            is_admin: true,
            ..user()
        }
    }

    fn with_totp(f: AccountFacts) -> AccountFacts {
        AccountFacts {
            totp_confirmed: true,
            recovery_codes_remaining: 10,
            ..f
        }
    }

    #[test]
    fn row1_user_without_factors_is_full() {
        assert_eq!(next_state(&user(), Step::Password), (S::Full, vec![]));
    }

    #[test]
    fn row2_mfa_required_enrols() {
        let f = AccountFacts {
            mfa_required_for_users: true,
            ..user()
        };
        assert_eq!(next_state(&f, Step::Password).0, S::PendingTotpEnrolment);
        assert_eq!(next_state(&f, Step::TotpEnrolment).0, S::Full);
    }

    #[test]
    fn row3_user_with_totp_and_passkey() {
        let f = AccountFacts {
            passkey_count: 1,
            ..with_totp(user())
        };
        assert_eq!(
            next_state(&f, Step::Password),
            (
                S::PendingSecondFactor,
                vec![M::Totp, M::RecoveryCode, M::Passkey]
            )
        );
        assert_eq!(next_state(&f, Step::SecondFactor).0, S::Full);
        // No recovery code offered once all are used.
        let none_left = AccountFacts {
            recovery_codes_remaining: 0,
            ..f
        };
        assert_eq!(
            second_factor_methods(&none_left, FirstFactor::Password),
            vec![M::Totp, M::Passkey]
        );
    }

    #[test]
    fn row4_user_with_passkey_only() {
        let f = AccountFacts {
            passkey_count: 2,
            ..user()
        };
        assert_eq!(
            next_state(&f, Step::Password),
            (S::PendingSecondFactor, vec![M::Passkey])
        );
        assert_eq!(next_state(&f, Step::SecondFactor).0, S::Full);
        let mfa = AccountFacts {
            mfa_required_for_users: true,
            ..f
        };
        assert_eq!(
            next_state(&mfa, Step::SecondFactor).0,
            S::PendingTotpEnrolment
        );
    }

    #[test]
    fn row5_user_passwordless_is_full_or_enrols() {
        let f = AccountFacts {
            passkey_count: 1,
            ..with_totp(user())
        };
        assert_eq!(next_state(&f, Step::Passkey), (S::Full, vec![]));
        let mfa = AccountFacts {
            passkey_count: 1,
            mfa_required_for_users: true,
            ..user()
        };
        assert_eq!(next_state(&mfa, Step::Passkey).0, S::PendingTotpEnrolment);
    }

    #[test]
    fn rows6_7_admin_always_passes_totp() {
        let f = AccountFacts {
            passkey_count: 3,
            ..with_totp(admin())
        };
        for first in [Step::Password, Step::Passkey] {
            assert_eq!(
                next_state(&f, first),
                (S::PendingSecondFactor, vec![M::Totp, M::RecoveryCode])
            );
        }
        assert!(!second_factor_methods(&f, FirstFactor::Password).contains(&M::Passkey));
    }

    #[test]
    fn rows8_9_11_admin_without_totp_enrols() {
        let f = AccountFacts {
            passkey_count: 1,
            ..admin()
        };
        assert_eq!(
            next_state(&f, Step::Password),
            (S::PendingTotpEnrolment, vec![])
        );
        assert_eq!(
            next_state(&f, Step::Passkey),
            (S::PendingTotpEnrolment, vec![])
        );
        assert_eq!(next_state(&f, Step::TotpEnrolment).0, S::Full);
    }

    #[test]
    fn row10_password_change_after_second_factor_before_enrolment() {
        let admin_new = AccountFacts {
            password_change_required: true,
            ..admin()
        };
        assert_eq!(
            next_state(&admin_new, Step::Password).0,
            S::PendingPasswordChange
        );
        assert_eq!(
            next_state(&admin_new, Step::PasswordChange).0,
            S::PendingTotpEnrolment
        );
        let user_totp = AccountFacts {
            password_change_required: true,
            ..with_totp(user())
        };
        assert_eq!(
            next_state(&user_totp, Step::Password).0,
            S::PendingSecondFactor
        );
        assert_eq!(
            next_state(&user_totp, Step::SecondFactor).0,
            S::PendingPasswordChange
        );
        assert_eq!(next_state(&user_totp, Step::PasswordChange).0, S::Full);
        let passwordless = AccountFacts {
            password_change_required: true,
            passkey_count: 1,
            ..user()
        };
        assert_eq!(
            next_state(&passwordless, Step::Passkey).0,
            S::PendingPasswordChange
        );
    }
}
