//! DB integration tests of the `AuthService` flows (needs `TEST_DATABASE_URL`): each flow's happy
//! path plus the attacks listed in the brief (wrong factor, replayed TOTP, reused recovery code,
//! skipped pending state, pending session on a full action, expired/revoked session, lockout,
//! admin finishing with a passkey, stale step-up, expired WebAuthn challenge).

mod support;

use std::time::Instant;

use api_types::ErrorCode;
use api_types::auth::{AuthMethod, ReauthRequest, SecondFactorMethod, SessionState};
use auth::service::{NewAdmin, bootstrap};
use support::*;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

fn op() -> bootstrap::CliOperator {
    bootstrap::CliOperator::named("test-operator")
}

fn new_admin(username: &str) -> NewAdmin {
    NewAdmin {
        username: username.into(),
        display_name: "Main Admin".into(),
        email: None,
        password: PASSWORD.into(),
        locale: api_types::Locale::En,
    }
}

// --- password login ------------------------------------------------------------------------

#[tokio::test]
async fn password_login_without_factors_is_full_and_audited() {
    let Some(env) = Env::new().await else { return };
    let id = env.user("alice", false, false).await;
    let out = env
        .svc
        .login_password("ALICE", PASSWORD, &ctx())
        .await
        .unwrap();
    let s = &out.issued.session;
    assert_eq!(s.state, SessionState::Full);
    assert_eq!(s.auth_methods, vec![AuthMethod::Password]);
    assert!(
        s.reauthenticated_at.is_some(),
        "reaching full sets the step-up time"
    );
    assert!(out.second_factor_methods.is_empty());
    let resolved = env
        .svc
        .resolve_session(&out.issued.token.value)
        .await
        .unwrap()
        .expect("cookie resolves");
    assert_eq!(resolved.id, s.id);
    assert_eq!(
        env.scalar_i64(
            "SELECT count(*) FROM users WHERE id = $1 AND last_login_at IS NOT NULL",
            id
        )
        .await,
        1
    );
    assert_eq!(env.audit_count("auth.login.password", "success").await, 1);
    env.finish().await;
}

#[tokio::test]
async fn unknown_disabled_deleted_and_wrong_password_are_indistinguishable() {
    let Some(env) = Env::new().await else { return };
    let bob = env.user("bob", false, false).await;
    env.user("carol", false, false).await;
    let dave = env.user("dave", false, false).await;
    sqlx::query("UPDATE users SET disabled_at = now() WHERE id = $1")
        .bind(bob)
        .execute(&env.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET deleted_at = now() WHERE id = $1")
        .bind(dave)
        .execute(&env.pool)
        .await
        .unwrap();

    let attempt = |user: &'static str, pw: &'static str| {
        let svc = env.svc.clone();
        async move {
            let t = Instant::now();
            let err = svc.login_password(user, pw, &ctx()).await.unwrap_err();
            (err.code(), err.public_message(), t.elapsed())
        }
    };
    let (c_unknown, m_unknown, t_unknown) = attempt("nobody", PASSWORD).await;
    let (c_disabled, m_disabled, _) = attempt("bob", PASSWORD).await;
    let (c_deleted, m_deleted, _) = attempt("dave", PASSWORD).await;
    let (c_wrong, m_wrong, t_wrong) = attempt("carol", "wrong password!!").await;
    for (c, m) in [
        (c_unknown, &m_unknown),
        (c_disabled, &m_disabled),
        (c_deleted, &m_deleted),
    ] {
        assert_eq!(c, ErrorCode::InvalidCredentials);
        assert_eq!(m, &m_wrong);
    }
    assert_eq!(c_wrong, ErrorCode::InvalidCredentials);
    // Unknown users pay for a full argon2 verification too (loose bound against CI noise).
    assert!(
        t_unknown.as_secs_f64() > t_wrong.as_secs_f64() * 0.3,
        "unknown {t_unknown:?} vs wrong password {t_wrong:?}"
    );
    // Unknown and disabled accounts are not counted against any account; the wrong password is.
    assert_eq!(
        env.scalar_i64(
            "SELECT failed_login_count::bigint FROM users WHERE id = $1",
            bob
        )
        .await,
        0
    );
    assert_eq!(env.audit_count("auth.login.password", "failure").await, 4);
    env.finish().await;
}

#[tokio::test]
async fn lockout_after_failures_then_unlock() {
    let Some(env) = Env::new().await else { return };
    env.user("erin", false, false).await;
    for _ in 0..3 {
        assert_eq!(
            code(
                env.svc
                    .login_password("erin", "wrong password!!", &ctx())
                    .await
            ),
            ErrorCode::InvalidCredentials
        );
    }
    let err = env
        .svc
        .login_password("erin", PASSWORD, &ctx())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AccountLocked);
    assert!(matches!(
        err,
        app_core::AppError::Client { retry_after_seconds: Some(s), .. } if s > 0 && s <= 60
    ));
    assert_eq!(env.audit_count("auth.lockout", "success").await, 1);
    bootstrap::unlock(&env.pool, "erin", &op()).await.unwrap();
    assert_eq!(env.full("erin").await.state, SessionState::Full);
    assert_eq!(env.audit_count("user.unlocked", "success").await, 1);
    env.finish().await;
}

#[tokio::test]
async fn per_ip_throttle_answers_429() {
    let Some(env) = Env::with(Options {
        ip_max_failures: 3,
        max_failures: 100,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    env.user("frank", false, false).await;
    for _ in 0..3 {
        assert_eq!(
            code(env.svc.login_password("ghost", "x", &ctx()).await),
            ErrorCode::InvalidCredentials
        );
    }
    assert_eq!(
        code(env.svc.login_password("frank", PASSWORD, &ctx()).await),
        ErrorCode::TooManyRequests
    );
    // Another client address is not affected.
    let other = app_core::RequestContext {
        ip: Some("10.9.9.9".parse().unwrap()),
        ..ctx()
    };
    assert!(
        env.svc
            .login_password("frank", PASSWORD, &other)
            .await
            .is_ok()
    );
    env.finish().await;
}

// --- TOTP ----------------------------------------------------------------------------------

#[tokio::test]
async fn mandatory_enrolment_then_totp_login_with_replay_protection() {
    let Some(env) = Env::with(Options {
        mfa_required_for_users: true,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let id = env.user("gina", false, false).await;
    let te = env.login("gina").await.issued.session;
    assert_eq!(te.state, SessionState::PendingTotpEnrolment);
    assert!(te.reauthenticated_at.is_none());

    // Wrong code during enrolment, then a restart deletes the previous secret.
    let first = env.svc.totp_enrol_start(&te).await.unwrap();
    let first_secret: uuid::Uuid =
        sqlx::query_scalar("SELECT secret_id FROM totp_credentials WHERE user_id = $1")
            .bind(id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(
        code(env.svc.totp_enrol_verify(&te, "000000", &ctx()).await),
        ErrorCode::InvalidTotp
    );
    assert_eq!(env.audit_count("auth.totp.enrolled", "failure").await, 1);
    let _second = env.svc.totp_enrol_start(&te).await.unwrap();
    assert_ne!(first.secret_base32, _second.secret_base32);
    assert_eq!(
        env.scalar_i64("SELECT count(*) FROM secrets WHERE id = $1", first_secret)
            .await,
        0,
        "restart deletes the old secret row"
    );

    let (codes, out) = env.enrol_totp(&te).await;
    assert_eq!(codes.len(), 10);
    assert_eq!(out.issued.session.state, SessionState::Full);
    assert_eq!(
        out.issued.session.auth_methods,
        vec![AuthMethod::Password, AuthMethod::Totp]
    );
    assert_eq!(env.audit_count("auth.totp.enrolled", "success").await, 1);
    assert_eq!(
        code(env.svc.totp_enrol_start(&out.issued.session).await),
        ErrorCode::Conflict,
        "already enrolled"
    );

    // Next login: 2F with totp + recovery code; the code used at enrolment is a replay.
    let pending = env.login("gina").await;
    assert_eq!(
        pending.issued.session.state,
        SessionState::PendingSecondFactor
    );
    assert_eq!(
        pending.second_factor_methods,
        vec![SecondFactorMethod::Totp, SecondFactorMethod::RecoveryCode]
    );
    let s = pending.issued.session;
    let replay = env.used_totp_code(id).await;
    assert_eq!(
        code(env.svc.login_totp(&s, &replay, &ctx()).await),
        ErrorCode::InvalidTotp
    );
    let next = env.totp_code(id, 1).await;
    let full = env.svc.login_totp(&s, &next, &ctx()).await.unwrap();
    assert_eq!(full.issued.session.state, SessionState::Full);
    assert!(full.issued.session.reauthenticated_at.is_some());
    // The old pending cookie was rotated out.
    assert!(
        env.svc
            .resolve_session(&pending.issued.token.value)
            .await
            .unwrap()
            .is_none()
    );
    // The same code again in a new login is a replay too.
    let again = env.login("gina").await.issued.session;
    assert_eq!(
        code(env.svc.login_totp(&again, &next, &ctx()).await),
        ErrorCode::InvalidTotp
    );
    env.finish().await;
}

#[tokio::test]
async fn second_factor_failures_lock_the_account() {
    let Some(env) = Env::new().await else { return };
    let id = env.user("hank", false, false).await;
    let s = env.full("hank").await;
    env.enrol_totp(&s).await;
    env.forget_totp_step(id).await;
    let pending = env.login("hank").await.issued.session;
    for _ in 0..3 {
        assert_eq!(
            code(env.svc.login_totp(&pending, "123456", &ctx()).await),
            ErrorCode::InvalidTotp
        );
    }
    let good = env.totp_code(id, 0).await;
    assert_eq!(
        code(env.svc.login_totp(&pending, &good, &ctx()).await),
        ErrorCode::AccountLocked
    );
    assert_eq!(
        code(env.svc.login_password("hank", PASSWORD, &ctx()).await),
        ErrorCode::AccountLocked
    );
    env.finish().await;
}

#[tokio::test]
async fn recovery_code_is_single_use() {
    let Some(env) = Env::new().await else { return };
    let id = env.user("ivy", false, false).await;
    let s = env.full("ivy").await;
    let (codes, _) = env.enrol_totp(&s).await;

    let p1 = env.login("ivy").await.issued.session;
    assert_eq!(
        code(
            env.svc
                .login_recovery_code(&p1, "AAAA-BBBB-CCCC-DDDD", &ctx())
                .await
        ),
        ErrorCode::InvalidRecoveryCode
    );
    let full = env
        .svc
        .login_recovery_code(&p1, &codes[0].to_lowercase(), &ctx())
        .await
        .unwrap();
    assert_eq!(full.issued.session.state, SessionState::Full);
    assert_eq!(
        full.issued.session.auth_methods,
        vec![AuthMethod::Password, AuthMethod::RecoveryCode]
    );
    assert_eq!(
        env.svc.recovery_codes_status(id).await.unwrap().remaining,
        9
    );

    let p2 = env.login("ivy").await.issued.session;
    assert_eq!(
        code(env.svc.login_recovery_code(&p2, &codes[0], &ctx()).await),
        ErrorCode::InvalidRecoveryCode,
        "a used code is rejected"
    );
    assert_eq!(
        env.audit_count("auth.login.recovery_code", "failure").await,
        2
    );
    env.finish().await;
}

// --- state machine enforcement ---------------------------------------------------------------

#[tokio::test]
async fn pending_states_cannot_be_skipped() {
    let Some(env) = Env::new().await else { return };
    // 2F pending (user with TOTP) and password-change pending.
    env.user("jack", false, true).await;
    let s = env.login("jack").await.issued.session;
    assert_eq!(s.state, SessionState::PendingPasswordChange);
    let out = env
        .svc
        .change_password(&s, PASSWORD, "a brand new passphrase", &ctx())
        .await
        .unwrap();
    let full = out.issued.session;
    env.enrol_totp(&full).await;
    sqlx::query("UPDATE users SET password_change_required = true WHERE username = 'jack'")
        .execute(&env.pool)
        .await
        .unwrap();

    let p = env
        .svc
        .login_password("jack", "a brand new passphrase", &ctx())
        .await
        .unwrap()
        .issued
        .session;
    assert_eq!(
        p.state,
        SessionState::PendingSecondFactor,
        "2F comes before PC"
    );
    assert_eq!(
        code(
            env.svc
                .change_password(
                    &p,
                    "a brand new passphrase",
                    "another new passphrase",
                    &ctx()
                )
                .await
        ),
        ErrorCode::SecondFactorRequired
    );
    assert_eq!(
        code(env.svc.totp_enrol_start(&p).await),
        ErrorCode::SecondFactorRequired
    );

    // A PC session cannot enrol or answer a second factor again.
    let jack_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'jack'")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    env.forget_totp_step(jack_id).await;
    let totp = env.totp_code(jack_id, 0).await;
    let pc = env
        .svc
        .login_totp(&p, &totp, &ctx())
        .await
        .unwrap()
        .issued
        .session;
    assert_eq!(pc.state, SessionState::PendingPasswordChange);
    assert_eq!(
        code(env.svc.totp_enrol_start(&pc).await),
        ErrorCode::PasswordChangeRequired
    );
    assert_eq!(
        code(env.svc.login_totp(&pc, &totp, &ctx()).await),
        ErrorCode::PasswordChangeRequired
    );

    // A TE session (admin without TOTP) cannot submit a second factor.
    env.user("kate", true, false).await;
    let te = env.login("kate").await.issued.session;
    assert_eq!(te.state, SessionState::PendingTotpEnrolment);
    assert_eq!(
        code(env.svc.login_totp(&te, "123456", &ctx()).await),
        ErrorCode::TotpEnrolmentRequired
    );
    assert_eq!(
        code(env.svc.login_recovery_code(&te, "x", &ctx()).await),
        ErrorCode::TotpEnrolmentRequired
    );
    env.finish().await;
}

#[tokio::test]
async fn pending_session_cannot_perform_full_session_actions() {
    let Some(env) = Env::new().await else { return };
    env.user("liam", false, false).await;
    let s = env.full("liam").await;
    env.enrol_totp(&s).await;
    let p = env.login("liam").await.issued.session;
    assert_eq!(p.state, SessionState::PendingSecondFactor);
    let c = ctx();
    assert_eq!(
        code(env.svc.totp_disable(&p, &c).await),
        ErrorCode::SecondFactorRequired
    );
    assert_eq!(
        code(env.svc.regenerate_recovery_codes(&p, &c).await),
        ErrorCode::SecondFactorRequired
    );
    assert_eq!(
        code(env.svc.passkey_register_start(&p, "key").await),
        ErrorCode::SecondFactorRequired
    );
    assert_eq!(
        code(env.svc.revoke_own_session(&p, s.id, &c).await),
        ErrorCode::SecondFactorRequired
    );
    let reauth = ReauthRequest::Password {
        password: PASSWORD.into(),
    };
    assert_eq!(
        code(env.svc.reauth(&p, &reauth, &c).await),
        ErrorCode::SecondFactorRequired
    );
    assert_eq!(
        code(env.svc.reauth_passkey_start(&p, &c).await),
        ErrorCode::SecondFactorRequired
    );
    env.finish().await;
}

#[tokio::test]
async fn expired_revoked_and_disabled_sessions_are_rejected() {
    let Some(env) = Env::new().await else { return };
    let id = env.user("mia", false, false).await;
    let s = env.full("mia").await;
    env.enrol_totp(&s).await;
    env.forget_totp_step(id).await;

    // Revoked by logout.
    let p = env.login("mia").await;
    env.svc.logout(&p.issued.session, &ctx()).await.unwrap();
    assert!(
        env.svc
            .resolve_session(&p.issued.token.value)
            .await
            .unwrap()
            .is_none()
    );
    let code_now = env.totp_code(id, 0).await;
    assert_eq!(
        code(
            env.svc
                .login_totp(&p.issued.session, &code_now, &ctx())
                .await
        ),
        ErrorCode::Unauthenticated
    );
    assert_eq!(env.audit_count("auth.logout", "success").await, 1);

    // Expired pending session.
    let p2 = env.login("mia").await;
    sqlx::query("UPDATE sessions SET expires_at = created_at + interval '1 second' WHERE id = $1")
        .bind(p2.issued.session.id)
        .execute(&env.pool)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        env.svc
            .resolve_session(&p2.issued.token.value)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        code(
            env.svc
                .login_totp(&p2.issued.session, &code_now, &ctx())
                .await
        ),
        ErrorCode::Unauthenticated
    );

    // Disabled user: the live session dies and pending steps fail.
    let p3 = env.login("mia").await;
    sqlx::query("UPDATE users SET disabled_at = now() WHERE id = $1")
        .bind(id)
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(
        env.svc
            .resolve_session(&p3.issued.token.value)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        code(
            env.svc
                .login_totp(&p3.issued.session, &code_now, &ctx())
                .await
        ),
        ErrorCode::Unauthenticated
    );
    env.finish().await;
}

#[tokio::test]
async fn forced_password_change_flow_and_admin_enrolment_order() {
    let Some(env) = Env::new().await else { return };
    // Row 10 for a user without factors: PC -> full.
    env.user("noah", false, true).await;
    let other = env.login("noah").await.issued;
    let pc = env.login("noah").await.issued.session;
    assert_eq!(pc.state, SessionState::PendingPasswordChange);
    assert_eq!(
        code(
            env.svc
                .change_password(&pc, "wrong password!!", "x", &ctx())
                .await
        ),
        ErrorCode::InvalidCredentials
    );
    assert_eq!(
        code(
            env.svc
                .change_password(&pc, PASSWORD, "short", &ctx())
                .await
        ),
        ErrorCode::PasswordPolicy
    );
    let out = env
        .svc
        .change_password(&pc, PASSWORD, "a much better passphrase", &ctx())
        .await
        .unwrap();
    assert_eq!(out.issued.session.state, SessionState::Full);
    assert!(out.issued.session.reauthenticated_at.is_some());
    assert!(
        env.svc
            .resolve_session(&other.token.value)
            .await
            .unwrap()
            .is_none(),
        "other sessions are revoked"
    );
    assert!(
        env.svc
            .login_password("noah", PASSWORD, &ctx())
            .await
            .is_err()
    );
    assert_eq!(env.audit_count("auth.password.changed", "success").await, 1);

    // Rows 8 + 10 for a new admin: PC -> TE -> full.
    env.user("olga", true, true).await;
    let a = env.login("olga").await.issued.session;
    assert_eq!(a.state, SessionState::PendingPasswordChange);
    let te = env
        .svc
        .change_password(&a, PASSWORD, "admin passphrase 2026", &ctx())
        .await
        .unwrap()
        .issued
        .session;
    assert_eq!(te.state, SessionState::PendingTotpEnrolment);
    let (_, full) = env.enrol_totp(&te).await;
    assert_eq!(full.issued.session.state, SessionState::Full);
    env.finish().await;
}

// --- step-up re-authentication -------------------------------------------------------------

#[tokio::test]
async fn stale_step_up_is_refused_until_reauthentication() {
    let Some(env) = Env::new().await else { return };
    let id = env.user("paul", false, false).await;
    let s = env.full("paul").await;
    env.enrol_totp(&s).await;
    env.make_reauth_stale(&s).await;
    let c = ctx();
    assert!(!env.svc.is_reauth_recent(&s).await.unwrap());
    assert_eq!(
        code(env.svc.regenerate_recovery_codes(&s, &c).await),
        ErrorCode::ReauthenticationRequired
    );
    assert_eq!(
        code(env.svc.totp_disable(&s, &c).await),
        ErrorCode::ReauthenticationRequired
    );
    assert_eq!(
        code(env.svc.passkey_register_start(&s, "key").await),
        ErrorCode::ReauthenticationRequired
    );

    // Wrong password, replayed TOTP, then a valid password.
    assert_eq!(
        code(
            env.svc
                .reauth(
                    &s,
                    &ReauthRequest::Password {
                        password: "nope nope nope".into()
                    },
                    &c
                )
                .await
        ),
        ErrorCode::InvalidCredentials
    );
    let used = env.used_totp_code(id).await;
    assert_eq!(
        code(
            env.svc
                .reauth(&s, &ReauthRequest::Totp { code: used }, &c)
                .await
        ),
        ErrorCode::InvalidTotp,
        "the enrolment code cannot be replayed"
    );
    assert_eq!(
        env.scalar_i64(
            "SELECT factor_failed_count::bigint FROM users WHERE id = $1",
            id
        )
        .await,
        2,
        "re-auth failures count toward the (factor) lockout"
    );
    let out = env
        .svc
        .reauth(
            &s,
            &ReauthRequest::Password {
                password: PASSWORD.into(),
            },
            &c,
        )
        .await
        .unwrap();
    assert_eq!(out.issued.session.id, s.id);
    assert!(out.reauthenticated_until > time::OffsetDateTime::now_utc());
    assert_eq!(env.audit_count("auth.reauth", "success").await, 1);
    assert_eq!(env.audit_count("auth.reauth", "failure").await, 2);
    let failed_methods: Vec<String> = sqlx::query_scalar(
        "SELECT summary->>'method' FROM audit_log \
         WHERE action = 'auth.reauth' AND outcome = 'failure' ORDER BY id",
    )
    .fetch_all(&env.pool)
    .await
    .unwrap();
    assert_eq!(
        failed_methods,
        ["password", "totp"],
        "failed re-auth entries carry the method (contract summary {{\"method\"}})"
    );
    let codes = env.svc.regenerate_recovery_codes(&s, &c).await.unwrap();
    assert_eq!(codes.len(), 10);

    // TOTP re-auth with a fresh step.
    env.make_reauth_stale(&s).await;
    let fresh = env.totp_code(id, 1).await;
    env.svc
        .reauth(&s, &ReauthRequest::Totp { code: fresh }, &c)
        .await
        .unwrap();
    assert!(env.svc.is_reauth_recent(&s).await.unwrap());

    // TOTP is not offered to a user without it.
    env.user("quinn", false, false).await;
    let q = env.full("quinn").await;
    assert_eq!(
        code(
            env.svc
                .reauth(
                    &q,
                    &ReauthRequest::Totp {
                        code: "123456".into()
                    },
                    &c
                )
                .await
        ),
        ErrorCode::ValidationFailed
    );
    assert_eq!(
        code(env.svc.reauth_passkey_start(&q, &c).await),
        ErrorCode::ValidationFailed
    );
    env.finish().await;
}

#[tokio::test]
async fn totp_disable_rules_and_secret_cleanup() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    let id = env.user("rita", false, false).await;
    let s = env.full("rita").await;
    assert_eq!(
        code(env.svc.totp_disable(&s, &c).await),
        ErrorCode::Conflict
    );
    env.enrol_totp(&s).await;
    let secret: uuid::Uuid =
        sqlx::query_scalar("SELECT secret_id FROM totp_credentials WHERE user_id = $1")
            .bind(id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    env.svc.totp_disable(&s, &c).await.unwrap();
    assert_eq!(
        env.scalar_i64("SELECT count(*) FROM secrets WHERE id = $1", secret)
            .await,
        0
    );
    assert_eq!(
        env.scalar_i64("SELECT count(*) FROM recovery_codes WHERE user_id = $1", id)
            .await,
        0
    );
    assert_eq!(env.audit_count("auth.totp.disabled", "success").await, 1);

    // Admins can never disable TOTP.
    env.user("sam", true, false).await;
    let te = env.login("sam").await.issued.session;
    let (_, full) = env.enrol_totp(&te).await;
    assert_eq!(
        code(env.svc.totp_disable(&full.issued.session, &c).await),
        ErrorCode::Forbidden
    );
    env.finish().await;

    // Nor users while MFA is required.
    let Some(env) = Env::with(Options {
        mfa_required_for_users: true,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    env.user("tina", false, false).await;
    let te = env.login("tina").await.issued.session;
    let (_, full) = env.enrol_totp(&te).await;
    assert_eq!(
        code(env.svc.totp_disable(&full.issued.session, &ctx()).await),
        ErrorCode::Forbidden
    );
    env.finish().await;
}

// --- passkeys ------------------------------------------------------------------------------

#[tokio::test]
async fn passkey_registration_second_factor_reauth_and_management() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    let id = env.user("uma", false, false).await;
    let s = env.full("uma").await;
    let mut key = SoftPasskey::new(true);
    let pk = env.register_passkey(&s, &mut key).await;
    let list = env.svc.list_passkeys(id).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Test key");
    assert_eq!(
        env.audit_count("auth.passkey.registered", "success").await,
        1
    );

    // Registering the same authenticator again is excluded / a conflict.
    let again = env.svc.passkey_register_start(&s, "dup").await.unwrap();
    let excluded = again.options["publicKey"]["excludeCredentials"]
        .as_array()
        .map(Vec::len);
    assert_eq!(excluded, Some(1));

    // Row 4: password -> 2F [passkey] -> full.
    let p = env.login("uma").await;
    assert_eq!(p.second_factor_methods, vec![SecondFactorMethod::Passkey]);
    let p = p.issued.session;
    assert_eq!(
        code(env.svc.login_totp(&p, "123456", &c).await),
        ErrorCode::InvalidTotp,
        "a factor that is not offered is a wrong factor"
    );
    let ch = env.svc.passkey_second_factor_start(&p).await.unwrap();
    let assertion = assert_with(&mut key, ch.options.clone());
    // An assertion for one challenge does not satisfy another session's challenge.
    let p_other = env.login("uma").await.issued.session;
    assert_eq!(
        code(
            env.svc
                .passkey_second_factor_finish(&p_other, ch.challenge_id, assertion.clone(), &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );
    let full = env
        .svc
        .passkey_second_factor_finish(&p, ch.challenge_id, assertion.clone(), &c)
        .await;
    // The challenge was consumed by the failed attempt above only if it matched that session;
    // it did not, so it is still valid here.
    let full = full.unwrap();
    assert_eq!(full.issued.session.state, SessionState::Full);
    assert_eq!(
        full.issued.session.auth_methods,
        vec![AuthMethod::Password, AuthMethod::Passkey]
    );
    // Replaying the same assertion: the challenge is single use.
    assert_eq!(
        code(
            env.svc
                .passkey_second_factor_finish(&p_other, ch.challenge_id, assertion, &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );

    // Passkey step-up.
    let fs = full.issued.session;
    env.make_reauth_stale(&fs).await;
    assert_eq!(
        code(env.svc.rename_passkey(&fs, pk, "Renamed", &c).await),
        ErrorCode::ReauthenticationRequired
    );
    let rch = env.svc.reauth_passkey_start(&fs, &c).await.unwrap();
    let ra = assert_with(&mut key, rch.options);
    let out = env
        .svc
        .reauth_passkey_finish(&fs, rch.challenge_id, ra, &c)
        .await
        .unwrap();
    assert_eq!(out.issued.session.id, fs.id);
    let renamed = env
        .svc
        .rename_passkey(&fs, pk, "  Renamed  ", &c)
        .await
        .unwrap();
    assert_eq!(renamed.name, "Renamed");
    assert_eq!(
        code(env.svc.rename_passkey(&fs, pk, "", &c).await),
        ErrorCode::ValidationFailed
    );

    // Another user cannot touch it.
    env.user("vic", false, false).await;
    let v = env.full("vic").await;
    assert_eq!(
        code(env.svc.delete_passkey(&v, pk, &c).await),
        ErrorCode::NotFound
    );
    assert_eq!(
        code(env.svc.rename_passkey(&v, pk, "mine", &c).await),
        ErrorCode::NotFound
    );
    env.svc.delete_passkey(&fs, pk, &c).await.unwrap();
    assert!(env.svc.list_passkeys(id).await.unwrap().is_empty());
    assert_eq!(env.audit_count("auth.passkey.deleted", "success").await, 1);
    env.finish().await;
}

#[tokio::test]
async fn passwordless_user_is_full_and_disabled_user_fails() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    let id = env.user("wade", false, false).await;
    let s = env.full("wade").await;
    let mut key = SoftPasskey::new(true);
    let pk = env.register_passkey(&s, &mut key).await;
    let cred_id = credential_id(&env.pool, pk).await;

    let ch = env.svc.passwordless_start(&c).await.unwrap();
    let assertion = discoverable_assertion(&mut key, ch.options, &cred_id, id);
    let out = env
        .svc
        .passwordless_finish(ch.challenge_id, assertion.clone(), &c)
        .await
        .unwrap();
    assert_eq!(out.issued.session.state, SessionState::Full, "row 5");
    assert_eq!(out.issued.session.auth_methods, vec![AuthMethod::Passkey]);
    assert_eq!(
        env.audit_count("auth.login.passwordless", "success").await,
        1
    );
    // Replay of a consumed challenge.
    assert_eq!(
        code(
            env.svc
                .passwordless_finish(ch.challenge_id, assertion, &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );
    // A user handle that does not own the credential.
    let ch = env.svc.passwordless_start(&c).await.unwrap();
    let forged = discoverable_assertion(&mut key, ch.options, &cred_id, uuid::Uuid::new_v4());
    assert_eq!(
        code(
            env.svc
                .passwordless_finish(ch.challenge_id, forged, &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );

    sqlx::query("UPDATE users SET disabled_at = now() WHERE id = $1")
        .bind(id)
        .execute(&env.pool)
        .await
        .unwrap();
    let ch = env.svc.passwordless_start(&c).await.unwrap();
    let assertion = discoverable_assertion(&mut key, ch.options, &cred_id, id);
    assert_eq!(
        code(
            env.svc
                .passwordless_finish(ch.challenge_id, assertion, &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );
    env.finish().await;
}

#[tokio::test]
async fn expired_or_foreign_webauthn_challenges_are_rejected() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    env.user("xena", false, false).await;
    let s = env.full("xena").await;
    let mut key = SoftPasskey::new(true);
    env.register_passkey(&s, &mut key).await;

    let expire = |id: uuid::Uuid| {
        let pool = env.pool.clone();
        async move {
            sqlx::query(
                "UPDATE webauthn_challenges SET expires_at = now() - interval '1 second'
                 WHERE id = $1",
            )
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // Second factor.
    let p = env.login("xena").await.issued.session;
    let ch = env.svc.passkey_second_factor_start(&p).await.unwrap();
    let a = assert_with(&mut key, ch.options);
    expire(ch.challenge_id).await;
    assert_eq!(
        code(
            env.svc
                .passkey_second_factor_finish(&p, ch.challenge_id, a, &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );

    // Registration: expired, and issued to another session.
    let reg = env.svc.passkey_register_start(&s, "second").await.unwrap();
    let mut key2 = SoftPasskey::new(true);
    let cred = {
        use webauthn_authenticator_rs::WebauthnAuthenticator;
        key2.do_registration(
            ORIGIN.parse().unwrap(),
            serde_json::from_value(reg.options).unwrap(),
        )
        .unwrap()
    };
    env.user("yuri", false, false).await;
    let other = env.full("yuri").await;
    assert_eq!(
        code(
            env.svc
                .passkey_register_finish(
                    &other,
                    reg.challenge_id,
                    serde_json::to_value(&cred).unwrap(),
                    &c
                )
                .await
        ),
        ErrorCode::PasskeyFailed,
        "a challenge from another session"
    );
    let reg = env.svc.passkey_register_start(&s, "third").await.unwrap();
    expire(reg.challenge_id).await;
    assert_eq!(
        code(
            env.svc
                .passkey_register_finish(
                    &s,
                    reg.challenge_id,
                    serde_json::to_value(&cred).unwrap(),
                    &c
                )
                .await
        ),
        ErrorCode::PasskeyFailed
    );

    // Re-authentication and passwordless.
    let r = env.svc.reauth_passkey_start(&s, &c).await.unwrap();
    let a = assert_with(&mut key, r.options);
    expire(r.challenge_id).await;
    assert_eq!(
        code(
            env.svc
                .reauth_passkey_finish(&s, r.challenge_id, a, &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );
    let pl = env.svc.passwordless_start(&c).await.unwrap();
    expire(pl.challenge_id).await;
    assert_eq!(
        code(
            env.svc
                .passwordless_finish(pl.challenge_id, serde_json::json!({}), &c)
                .await
        ),
        ErrorCode::PasskeyFailed
    );
    env.finish().await;
}

// --- admins --------------------------------------------------------------------------------

#[tokio::test]
async fn admin_always_passes_totp_and_never_uses_a_passkey_as_second_factor() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    let admin_id = bootstrap::create_bootstrap_admin(&env.pool, new_admin("root"), &op())
        .await
        .unwrap();
    // Row 8: TE first.
    let te = env.login("root").await.issued.session;
    assert_eq!(te.state, SessionState::PendingTotpEnrolment);
    let (_, full) = env.enrol_totp(&te).await;
    let full = full.issued.session;
    let mut key = SoftPasskey::new(true);
    let pk = env.register_passkey(&full, &mut key).await;
    let cred_id = credential_id(&env.pool, pk).await;

    // Row 6: password -> 2F [totp, recovery_code]; passkey never offered or accepted.
    let p = env.login("root").await;
    assert_eq!(
        p.second_factor_methods,
        vec![SecondFactorMethod::Totp, SecondFactorMethod::RecoveryCode]
    );
    let p = p.issued.session;
    assert_eq!(
        code(env.svc.passkey_second_factor_start(&p).await),
        ErrorCode::Forbidden
    );
    // Finishing with a passkey is forbidden whatever is submitted.
    assert_eq!(
        code(
            env.svc
                .passkey_second_factor_finish(&p, uuid::Uuid::new_v4(), serde_json::json!({}), &c)
                .await
        ),
        ErrorCode::Forbidden
    );

    // Row 7: passwordless passkey -> 2F (never full) -> TOTP -> full.
    let ch = env.svc.passwordless_start(&c).await.unwrap();
    let assertion = discoverable_assertion(&mut key, ch.options, &cred_id, admin_id);
    let out = env
        .svc
        .passwordless_finish(ch.challenge_id, assertion, &c)
        .await
        .unwrap();
    assert_eq!(out.issued.session.state, SessionState::PendingSecondFactor);
    assert_eq!(
        out.second_factor_methods,
        vec![SecondFactorMethod::Totp, SecondFactorMethod::RecoveryCode]
    );
    let pending = out.issued.session;
    assert_eq!(
        code(env.svc.passkey_second_factor_start(&pending).await),
        ErrorCode::Forbidden
    );
    let totp = env.totp_code(admin_id, 1).await;
    let full = env.svc.login_totp(&pending, &totp, &c).await.unwrap();
    assert_eq!(full.issued.session.state, SessionState::Full);
    assert_eq!(
        full.issued.session.auth_methods,
        vec![AuthMethod::Passkey, AuthMethod::Totp]
    );

    // Row 9: admin without TOTP but with a passkey (e.g. a promoted user) -> TE, never full.
    sqlx::query("DELETE FROM totp_credentials WHERE user_id = $1")
        .bind(admin_id)
        .execute(&env.pool)
        .await
        .unwrap();
    let ch = env.svc.passwordless_start(&c).await.unwrap();
    let assertion = discoverable_assertion(&mut key, ch.options, &cred_id, admin_id);
    let out = env
        .svc
        .passwordless_finish(ch.challenge_id, assertion, &c)
        .await
        .unwrap();
    assert_eq!(out.issued.session.state, SessionState::PendingTotpEnrolment);
    // Row 8 after reset-mfa.
    bootstrap::reset_mfa(&env.pool, "root", &op())
        .await
        .unwrap();
    assert_eq!(
        env.login("root").await.issued.session.state,
        SessionState::PendingTotpEnrolment
    );
    env.finish().await;
}

#[tokio::test]
async fn admin_reset_password_reset_mfa_and_guards() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    let root = bootstrap::create_bootstrap_admin(&env.pool, new_admin("root"), &op())
        .await
        .unwrap();
    let te = env.login("root").await.issued.session;
    let (_, a) = env.enrol_totp(&te).await;
    let a = a.issued.session;

    let bob = env.user("bob", false, false).await;
    let b = env.full("bob").await;
    env.enrol_totp(&b).await;

    // Guards: self, non-admin actor, stale step-up, unknown target.
    assert_eq!(
        code(env.svc.admin_reset_mfa(&a, root, &c).await),
        ErrorCode::Forbidden
    );
    assert_eq!(
        code(
            env.svc
                .admin_reset_password(&a, root, "new admin passphrase", &c)
                .await
        ),
        ErrorCode::Forbidden
    );
    assert_eq!(
        code(env.svc.admin_reset_mfa(&b, root, &c).await),
        ErrorCode::Forbidden
    );
    assert_eq!(
        code(env.svc.admin_reset_mfa(&a, uuid::Uuid::new_v4(), &c).await),
        ErrorCode::NotFound
    );
    env.make_reauth_stale(&a).await;
    assert_eq!(
        code(env.svc.admin_reset_mfa(&a, bob, &c).await),
        ErrorCode::ReauthenticationRequired
    );
    assert_eq!(
        code(
            env.svc
                .admin_reset_password(&a, bob, "new user passphrase", &c)
                .await
        ),
        ErrorCode::ReauthenticationRequired
    );
    env.svc
        .reauth(
            &a,
            &ReauthRequest::Password {
                password: PASSWORD.into(),
            },
            &c,
        )
        .await
        .unwrap();

    // reset-mfa: credentials and the secret row gone, sessions revoked.
    let secret: uuid::Uuid =
        sqlx::query_scalar("SELECT secret_id FROM totp_credentials WHERE user_id = $1")
            .bind(bob)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    env.svc.admin_reset_mfa(&a, bob, &c).await.unwrap();
    assert_eq!(
        env.scalar_i64("SELECT count(*) FROM secrets WHERE id = $1", secret)
            .await,
        0
    );
    assert_eq!(
        env.scalar_i64(
            "SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL",
            bob
        )
        .await,
        0
    );
    assert_eq!(env.full("bob").await.state, SessionState::Full);
    assert_eq!(env.audit_count("user.mfa.reset", "success").await, 1);

    // reset-password: forced change at next login.
    env.svc
        .admin_reset_password(&a, bob, "temporary passphrase 1", &c)
        .await
        .unwrap();
    let pc = env
        .svc
        .login_password("bob", "temporary passphrase 1", &c)
        .await
        .unwrap();
    assert_eq!(pc.issued.session.state, SessionState::PendingPasswordChange);
    assert_eq!(env.audit_count("user.password.reset", "success").await, 1);

    // last_admin: a second admin whose TOTP is gone (not active) cannot strip the only active
    // admin's MFA.
    let kim = env.user("kim", true, false).await;
    let kte = env.login("kim").await.issued.session;
    let (_, k) = env.enrol_totp(&kte).await;
    let k = k.issued.session;
    sqlx::query("DELETE FROM totp_credentials WHERE user_id = $1")
        .bind(kim)
        .execute(&env.pool)
        .await
        .unwrap();
    // The bootstrap admin is never reset over HTTP (authz-05), whatever else holds.
    assert_eq!(
        code(env.svc.admin_reset_mfa(&k, root, &c).await),
        ErrorCode::BootstrapAdminProtected
    );
    assert_eq!(
        code(
            env.svc
                .admin_reset_password(&k, root, "attacker known passphrase", &c)
                .await
        ),
        ErrorCode::BootstrapAdminProtected
    );
    // last_admin with a non-bootstrap target: `lee` is the only active admin once the
    // bootstrap admin's TOTP is gone.
    let lee = env.user("lee", true, false).await;
    let lte = env.login("lee").await.issued.session;
    env.enrol_totp(&lte).await;
    sqlx::query("DELETE FROM totp_credentials WHERE user_id = $1")
        .bind(root)
        .execute(&env.pool)
        .await
        .unwrap();
    assert_eq!(
        code(env.svc.admin_reset_mfa(&k, lee, &c).await),
        ErrorCode::LastAdmin
    );

    // unlock needs no step-up.
    sqlx::query("UPDATE users SET failed_login_count = 5, locked_until = now() + interval '1 hour' WHERE id = $1")
        .bind(bob)
        .execute(&env.pool)
        .await
        .unwrap();
    env.make_reauth_stale(&a).await;
    env.svc.admin_unlock(&a, bob, &c).await.unwrap();
    assert_eq!(
        env.scalar_i64(
            "SELECT failed_login_count::bigint FROM users WHERE id = $1",
            bob
        )
        .await,
        0
    );
    env.finish().await;
}

// --- setup and CLI -------------------------------------------------------------------------

#[tokio::test]
async fn setup_with_one_time_token() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    assert!(!env.svc.is_initialized().await.unwrap());
    let tok = bootstrap::issue_setup_token(&env.pool, std::time::Duration::from_secs(3600), &op())
        .await
        .unwrap();
    assert_eq!(
        code(
            env.svc
                .complete_setup("not-the-token", new_admin("root"), &c)
                .await
        ),
        ErrorCode::InvalidSetupToken
    );
    let mut weak = new_admin("root");
    weak.password = "short".into();
    assert_eq!(
        code(env.svc.complete_setup(&tok.value, weak, &c).await),
        ErrorCode::PasswordPolicy
    );
    let out = env
        .svc
        .complete_setup(&tok.value, new_admin("root"), &c)
        .await
        .unwrap();
    assert_eq!(
        out.issued.session.state,
        SessionState::PendingTotpEnrolment,
        "row 11"
    );
    assert_eq!(
        out.issued.session.auth_methods,
        vec![AuthMethod::SetupToken, AuthMethod::Password]
    );
    assert!(env.svc.is_initialized().await.unwrap());
    assert_eq!(
        code(
            env.svc
                .complete_setup(&tok.value, new_admin("root2"), &c)
                .await
        ),
        ErrorCode::SetupAlreadyCompleted
    );
    assert_eq!(
        code(
            bootstrap::issue_setup_token(&env.pool, std::time::Duration::from_secs(60), &op())
                .await
        ),
        ErrorCode::SetupAlreadyCompleted
    );
    assert_eq!(
        code(bootstrap::create_bootstrap_admin(&env.pool, new_admin("root3"), &op()).await),
        ErrorCode::SetupAlreadyCompleted
    );
    assert_eq!(env.audit_count("setup.completed", "success").await, 1);
    assert_eq!(env.audit_count("setup.completed", "failure").await, 1);
    let (_, full) = env.enrol_totp(&out.issued.session).await;
    assert_eq!(full.issued.session.state, SessionState::Full);
    env.finish().await;

    // An expired or used token is refused.
    let Some(env) = Env::new().await else { return };
    let tok = bootstrap::issue_setup_token(&env.pool, std::time::Duration::from_secs(3600), &op())
        .await
        .unwrap();
    sqlx::query("UPDATE setup_tokens SET expires_at = now() - interval '1 second'")
        .execute(&env.pool)
        .await
        .unwrap();
    assert_eq!(
        code(
            env.svc
                .complete_setup(&tok.value, new_admin("root"), &ctx())
                .await
        ),
        ErrorCode::InvalidSetupToken
    );
    assert!(!env.svc.is_initialized().await.unwrap());
    env.finish().await;
}

#[tokio::test]
async fn cli_bootstrap_operations() {
    let Some(env) = Env::new().await else { return };
    let mut bad = new_admin("bad name");
    bad.display_name = " ".into();
    assert_eq!(
        code(bootstrap::create_bootstrap_admin(&env.pool, bad, &op()).await),
        ErrorCode::ValidationFailed
    );
    let root = bootstrap::create_bootstrap_admin(&env.pool, new_admin("root"), &op())
        .await
        .unwrap();
    let te = env.login("root").await.issued.session;
    let (_, full) = env.enrol_totp(&te).await;
    let _second = env.login("root").await;
    assert_eq!(
        bootstrap::revoke_sessions(&env.pool, Some("ROOT"), &op())
            .await
            .unwrap(),
        2
    );
    assert!(
        env.svc
            .resolve_session(&full.issued.token.value)
            .await
            .unwrap()
            .is_none()
    );
    // reset-mfa works for the last admin (documented way back in).
    bootstrap::reset_mfa(&env.pool, "root", &op())
        .await
        .unwrap();
    assert_eq!(
        env.scalar_i64(
            "SELECT count(*) FROM totp_credentials WHERE user_id = $1",
            root
        )
        .await,
        0
    );
    assert_eq!(
        code(bootstrap::unlock(&env.pool, "nobody", &op()).await),
        ErrorCode::NotFound
    );
    env.login("root").await;
    assert_eq!(
        bootstrap::revoke_sessions(&env.pool, None, &op())
            .await
            .unwrap(),
        1
    );
    let cli_entries: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE actor_kind = 'cli'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(cli_entries, 4, "setup, two revocations, reset-mfa");
    env.finish().await;
}

// --- own sessions --------------------------------------------------------------------------

#[tokio::test]
async fn list_and_revoke_own_sessions() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    env.user("yara", false, false).await;
    env.user("zed", false, false).await;
    let s1 = env.full("yara").await;
    let s2 = env.full("yara").await;
    let z = env.full("zed").await;
    let list = env.svc.list_sessions(&s1).await.unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().any(|s| s.id == s1.id && s.current));
    assert!(list.iter().any(|s| s.id == s2.id && !s.current));
    assert_eq!(list[0].ip.as_deref(), Some("10.1.2.3"));
    assert_eq!(
        code(env.svc.revoke_own_session(&s1, z.id, &c).await),
        ErrorCode::NotFound,
        "another user's session"
    );
    env.svc.revoke_own_session(&s1, s2.id, &c).await.unwrap();
    assert_eq!(env.svc.list_sessions(&s1).await.unwrap().len(), 1);
    assert_eq!(
        code(env.svc.revoke_own_session(&s1, s2.id, &c).await),
        ErrorCode::NotFound,
        "already revoked"
    );
    assert_eq!(env.audit_count("auth.session.revoked", "success").await, 1);
    env.finish().await;
}

// --- security review regressions ----------------------------------------------------------

/// authn-1: after `max_failures` wrong passwords an unknown name locks (`423`, same
/// `Retry-After`) exactly like a real account, and both locked answers cost an argon2
/// verification.
#[tokio::test]
async fn locked_and_unknown_accounts_are_indistinguishable() {
    let Some(env) = Env::new().await else { return };
    env.user("ivy", false, false).await;
    let attempt = |user: &'static str, pw: &'static str| {
        let svc = env.svc.clone();
        async move {
            let t = Instant::now();
            let err = svc.login_password(user, pw, &ctx()).await.unwrap_err();
            (err, t.elapsed())
        }
    };
    for name in ["ivy", "no-such-user"] {
        for _ in 0..3 {
            let (e, _) = attempt(name, "wrong password!!").await;
            assert_eq!(e.code(), ErrorCode::InvalidCredentials, "{name}");
        }
    }
    let (_, t_wrong) = attempt("ivy2-unknown", "wrong password!!").await;
    let mut answers = Vec::new();
    for name in ["ivy", "no-such-user"] {
        let (e, t) = attempt(name, PASSWORD).await;
        let retry = match &e {
            app_core::AppError::Client {
                code: ErrorCode::AccountLocked,
                retry_after_seconds: Some(s),
                message,
                ..
            } => (*s, message.clone()),
            other => panic!("{name}: expected 423, got {other:?}"),
        };
        // The locked path verifies a (dummy) hash too: comparable cost (loose bound).
        assert!(
            t.as_secs_f64() > t_wrong.as_secs_f64() * 0.3,
            "{name}: locked {t:?} vs wrong password {t_wrong:?}"
        );
        answers.push(retry);
    }
    assert!(answers[0].0.abs_diff(answers[1].0) <= 2, "{answers:?}");
    assert_eq!(answers[0].1, answers[1].1);
    // The doubling continues the same way: three more failures after expiry lock for twice as
    // long (shadow counter and real counter follow one policy).
    sqlx::query(
        "UPDATE users SET locked_until = now() - interval '1 second' WHERE username = 'ivy'",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE login_shadow_lockouts SET locked_until = now() - interval '1 second'")
        .execute(&env.pool)
        .await
        .unwrap();
    for name in ["ivy", "no-such-user"] {
        for _ in 0..3 {
            attempt(name, "wrong password!!").await;
        }
        match attempt(name, PASSWORD).await.0 {
            app_core::AppError::Client {
                code: ErrorCode::AccountLocked,
                retry_after_seconds: Some(s),
                ..
            } => assert!(s > 60 && s <= 120, "{name}: {s}"),
            other => panic!("{name}: expected 423, got {other:?}"),
        }
    }
    env.finish().await;
}

/// authn-2: a password lock (anyone who knows the username can cause it) does not block a
/// user-verified passwordless passkey, nor a second factor already in progress; wrong
/// passwords while the factor counter is locked still answer `401`.
#[tokio::test]
async fn password_lock_does_not_block_strong_factors() {
    let Some(env) = Env::new().await else { return };
    let c = ctx();
    let id = env.user("paula", false, false).await;
    let s = env.full("paula").await;
    let mut key = SoftPasskey::new(true);
    let pk = env.register_passkey(&s, &mut key).await;
    let cred_id = credential_id(&env.pool, pk).await;
    // A second factor started before the attack (row 4: password -> 2F passkey).
    let pending = env.login("paula").await.issued.session;

    for _ in 0..3 {
        assert_eq!(
            code(
                env.svc
                    .login_password("paula", "wrong password!!", &c)
                    .await
            ),
            ErrorCode::InvalidCredentials
        );
    }
    assert_eq!(
        code(env.svc.login_password("paula", PASSWORD, &c).await),
        ErrorCode::AccountLocked
    );

    // Passwordless still works and clears the lock.
    let ch = env.svc.passwordless_start(&c).await.unwrap();
    let assertion = discoverable_assertion(&mut key, ch.options, &cred_id, id);
    let out = env
        .svc
        .passwordless_finish(ch.challenge_id, assertion, &c)
        .await
        .unwrap();
    assert_eq!(out.issued.session.state, SessionState::Full);
    assert_eq!(
        env.scalar_i64(
            "SELECT failed_login_count::bigint FROM users WHERE id = $1",
            id
        )
        .await,
        0
    );

    // Lock the password counter again: the pending second factor completes anyway.
    for _ in 0..3 {
        env.svc
            .login_password("paula", "wrong password!!", &c)
            .await
            .unwrap_err();
    }
    let ch = env.svc.passkey_second_factor_start(&pending).await.unwrap();
    let assertion = assert_with(&mut key, ch.options);
    let out = env
        .svc
        .passkey_second_factor_finish(&pending, ch.challenge_id, assertion, &c)
        .await
        .unwrap();
    assert_eq!(out.issued.session.state, SessionState::Full);

    // A factor lock blocks passwordless (after the assertion is verified), and a correct
    // password; a wrong password still gets the ordinary 401.
    sqlx::query(
        "UPDATE users SET factor_failed_count = 3, factor_locked_until = now() + interval '1 hour'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&env.pool)
    .await
    .unwrap();
    let ch = env.svc.passwordless_start(&c).await.unwrap();
    let assertion = discoverable_assertion(&mut key, ch.options, &cred_id, id);
    assert_eq!(
        code(
            env.svc
                .passwordless_finish(ch.challenge_id, assertion, &c)
                .await
        ),
        ErrorCode::AccountLocked
    );
    assert_eq!(
        code(
            env.svc
                .login_password("paula", "wrong password!!", &c)
                .await
        ),
        ErrorCode::InvalidCredentials
    );
    env.finish().await;
}

/// authn-3: a login name that resolves to no account (often a password typed into the wrong
/// field) is never stored: audit and `login_attempts` get a keyed-hash label.
#[tokio::test]
async fn unknown_login_names_are_stored_as_keyed_hashes() {
    let Some(env) = Env::new().await else { return };
    let typed = "My Secret Passw0rd!";
    env.svc
        .login_password(typed, "whatever", &ctx())
        .await
        .unwrap_err();
    env.svc
        .login_password(typed, "again", &ctx())
        .await
        .unwrap_err();
    let labels: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT actor_label FROM audit_log WHERE action = 'auth.login.password'",
    )
    .fetch_all(&env.pool)
    .await
    .unwrap();
    let names: Vec<Option<String>> =
        sqlx::query_scalar("SELECT username_lower FROM login_attempts")
            .fetch_all(&env.pool)
            .await
            .unwrap();
    assert_eq!(labels.len(), 2);
    for v in labels.iter().chain(names.iter()) {
        let v = v.as_deref().unwrap();
        assert!(v.starts_with("unknown:"), "{v}");
        assert!(!v.to_lowercase().contains("secret"), "{v}");
    }
    assert_eq!(labels[0], labels[1], "the same name correlates");
    let raw: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM login_shadow_lockouts WHERE name_key ILIKE '%secret%'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(raw, 0);
    env.finish().await;
}

/// authn-4: passwordless challenges are capped per IP even though starting one never fails.
#[tokio::test]
async fn passwordless_starts_are_capped_per_ip() {
    let Some(env) = Env::with(Options {
        ip_max_passkey_starts: 3,
        ..Options::default()
    })
    .await
    else {
        return;
    };
    for _ in 0..3 {
        env.svc.passwordless_start(&ctx()).await.unwrap();
    }
    let err = env.svc.passwordless_start(&ctx()).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::TooManyRequests);
    assert!(matches!(
        err,
        app_core::AppError::Client { retry_after_seconds: Some(s), .. } if s > 0
    ));
    // Another IP is not affected.
    let other = app_core::RequestContext {
        ip: Some("10.9.9.9".parse().unwrap()),
        ..ctx()
    };
    env.svc.passwordless_start(&other).await.unwrap();
    env.finish().await;
}

/// authz-02 (defence in depth below the HTTP layer): a NUL in the login name is an ordinary
/// failed login, not a database error.
#[tokio::test]
async fn nul_in_login_name_is_invalid_credentials() {
    let Some(env) = Env::new().await else { return };
    env.user("admin", false, false).await;
    assert_eq!(
        code(env.svc.login_password("adm\0in", PASSWORD, &ctx()).await),
        ErrorCode::InvalidCredentials
    );
    env.finish().await;
}

/// WebSocket transport: a socket's session is resolved by id. `resolve_session_by_id` applies
/// the cookie rules (live, `full`, not idle, own user enabled) and refreshes `last_seen_at`;
/// `check_session_by_id` checks without refreshing, so only real requests keep a session alive.
#[tokio::test]
async fn session_by_id_checks_and_refreshes_like_the_cookie_lookup() {
    let Some(env) = Env::new().await else { return };
    let id = env.user("wes", false, false).await;
    let other = env.user("wanda", false, false).await;
    let s = env.full("wes").await;
    let idle = |secs: i64| {
        let pool = env.pool.clone();
        let sid = s.id;
        async move {
            sqlx::query(
                "UPDATE sessions SET last_seen_at = now() - make_interval(secs => $2) WHERE id = $1",
            )
            .bind(sid)
            .bind(secs as f64)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let last_seen = || {
        let pool = env.pool.clone();
        let sid = s.id;
        async move {
            sqlx::query_scalar::<_, time::OffsetDateTime>(
                "SELECT last_seen_at FROM sessions WHERE id = $1",
            )
            .bind(sid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // Live: both answer; only resolve refreshes last_seen_at.
    idle(600).await;
    let before = last_seen().await;
    assert!(
        env.svc
            .check_session_by_id(s.id, id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(last_seen().await, before, "a check is not activity");
    assert!(
        env.svc
            .resolve_session_by_id(s.id, id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(last_seen().await > before, "a request is activity");
    // Bound to its user.
    assert!(
        env.svc
            .resolve_session_by_id(s.id, other)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(env.svc.session_end_reason(s.id).await.unwrap(), None);

    // Idle beyond SESSION_IDLE_TIMEOUT_SECS (30 min in the test config).
    idle(31 * 60).await;
    assert!(
        env.svc
            .check_session_by_id(s.id, id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        env.svc
            .resolve_session_by_id(s.id, id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        env.svc.session_end_reason(s.id).await.unwrap(),
        Some("idle")
    );

    // Disabled user, revoked session.
    idle(0).await;
    sqlx::query("UPDATE users SET disabled_at = now() WHERE id = $1")
        .bind(id)
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(
        env.svc
            .resolve_session_by_id(s.id, id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        env.svc.session_end_reason(s.id).await.unwrap(),
        Some("account_disabled")
    );
    sqlx::query("UPDATE users SET disabled_at = NULL WHERE id = $1")
        .bind(id)
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(
        env.svc
            .resolve_session_by_id(s.id, id)
            .await
            .unwrap()
            .is_some()
    );
    env.svc.logout(&s, &ctx()).await.unwrap();
    assert!(
        env.svc
            .resolve_session_by_id(s.id, id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        env.svc.session_end_reason(s.id).await.unwrap(),
        Some("revoked")
    );

    // Pending sessions never resolve by id (sockets are for full sessions only).
    let pending_user = env.user("wynn", false, true).await;
    let p = env.login("wynn").await;
    assert!(
        env.svc
            .check_session_by_id(p.issued.session.id, pending_user)
            .await
            .unwrap()
            .is_none()
    );
    env.finish().await;
}
