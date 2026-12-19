use api_types::auth::LoginResponse;
use api_types::setup::{SetupRequest, SetupStatusResponse};
use api_types::{ErrorCode, Locale};
use axum::Json;
use axum::extract::State;
use axum_extra::extract::cookie::CookieJar;

use crate::error::{ApiError, ApiResult};
use crate::extract::{ApiJson, ClientContext};
use crate::state::AppState;
use crate::{dto, routes, validate};

/// `GET /api/v1/setup/status` (public).
pub async fn status(State(state): State<AppState>) -> ApiResult<Json<SetupStatusResponse>> {
    Ok(Json(SetupStatusResponse {
        initialized: state.auth.is_initialized().await?,
        supported_locales: Locale::ALL.to_vec(),
    }))
}

/// `POST /api/v1/setup` (public, setup token) — creates the bootstrap admin.
pub async fn complete(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    jar: CookieJar,
    ApiJson(req): ApiJson<SetupRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    if state.auth.is_initialized().await? {
        return Err(ApiError::code(
            ErrorCode::SetupAlreadyCompleted,
            "setup already completed",
        ));
    }
    let mut v = validate::Validator::new();
    v.check(
        validate::username(&req.username),
        "username",
        "invalid_format",
    )
    .check(
        validate::display_name(&req.display_name),
        "display_name",
        "invalid_format",
    )
    .check(
        req.email.as_deref().is_none_or(validate::email),
        "email",
        "invalid_format",
    );
    v.finish()?;
    auth::password::validate_policy(&req.password, &req.username)?;

    let outcome = state
        .auth
        .complete_setup(
            &req.setup_token,
            auth::service::NewAdmin {
                username: req.username,
                display_name: req.display_name.trim().to_owned(),
                email: req.email,
                password: req.password,
                locale: req.locale,
            },
            &ctx,
        )
        .await?;
    let jar = routes::set_session_cookie(jar, &state, &outcome.issued.token.value);
    Ok((
        jar,
        Json(dto::login_response(
            &outcome.issued.session,
            outcome.second_factor_methods,
            None,
        )),
    ))
}
