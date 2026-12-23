//! Wire contract for the hand-written TypeScript types of the web UI (`web/src/api/types.ts`).
//!
//! The test serialises one fully populated example of every DTO the UI uses (REST and
//! WebSocket), plus the params and result type of every WebSocket method, into the committed
//! fixture `web/tests/fixtures/wire-contract.json`. For each type it also records, by trying
//! serde itself, which keys may be omitted on input, which accept `null`, and what the server
//! emits for the emptiest value (`minimal`). The Vitest test `web/tests/wire-contract.test.ts`
//! checks every entry against the UI's runtime description (`web/src/api/schema.ts`): exact key
//! sets, enum values, optional and nullable fields, and the method table.
//!
//! The method table below is bound to the real operations at compile time (`sig`), and its
//! names must equal `api::ws::methods::all()`, so a changed operation signature or a new method
//! fails here first. When the fixture is stale the test fails; regenerate it with
//! `UPDATE_WIRE_CONTRACT=1 cargo test -p api --test wire_contract` and fix the UI side until the
//! web test passes. No database needed.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::PathBuf;

use api::extract::Authenticated;
use api::ops;
use api::state::AppState;
use api_types::audit::*;
use api_types::auth::*;
use api_types::config::PublicConfig;
use api_types::findings::*;
use api_types::github::*;
use api_types::llm::*;
use api_types::llm_activity::*;
use api_types::llm_setup::*;
use api_types::me::*;
use api_types::members::*;
use api_types::passkeys::*;
use api_types::profile::*;
use api_types::projects::*;
use api_types::scans::*;
use api_types::settings::*;
use api_types::setup::*;
use api_types::threat_models::*;
use api_types::users::*;
use api_types::ws::{
    ClientMessage, Event, Hello, Limits, PingParams, PongResult, Request, ServerMessage,
    SubscribeParams, SubscribeResult, UnsubscribeParams,
};
use api_types::*;
use app_core::{AppResult, RequestContext};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;

const FIXTURE: &str = "../../web/tests/fixtures/wire-contract.json";

// --- example values ---------------------------------------------------------------------------

fn id(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}
fn ts() -> OffsetDateTime {
    datetime!(2026-12-18 10:00:00 UTC)
}
fn user_ref() -> UserRef {
    UserRef {
        id: id(1),
        username: "alice".into(),
        display_name: "Alice".into(),
    }
}
fn current_user() -> CurrentUser {
    CurrentUser {
        id: id(1),
        username: "alice".into(),
        display_name: "Alice".into(),
        email: Some("alice@example.test".into()),
        role: GlobalRole::User,
        locale: Locale::En,
        auth_source: AuthSource::Local,
        is_bootstrap_admin: false,
        totp_enabled: true,
        passkey_count: 1,
        recovery_codes_remaining: 10,
        password_change_required: false,
    }
}
fn session_info() -> SessionInfo {
    SessionInfo {
        id: id(2),
        state: SessionState::Full,
        auth_methods: vec![AuthMethod::Password, AuthMethod::Totp],
        created_at: ts(),
        expires_at: ts(),
    }
}
fn me() -> MeResponse {
    MeResponse {
        user: current_user(),
        session: session_info(),
    }
}
fn login() -> LoginResponse {
    LoginResponse {
        status: SessionState::PendingSecondFactor,
        second_factor_methods: vec![SecondFactorMethod::Totp],
        me: Some(me()),
    }
}
fn user() -> User {
    User {
        id: id(1),
        username: "alice".into(),
        display_name: "Alice".into(),
        email: Some("alice@example.test".into()),
        role: GlobalRole::User,
        locale: Locale::Cs,
        auth_source: AuthSource::Local,
        is_bootstrap_admin: false,
        disabled: false,
        locked_until: Some(ts()),
        password_change_required: true,
        totp_enabled: false,
        passkey_count: 0,
        last_login_at: Some(ts()),
        created_at: ts(),
        updated_at: ts(),
    }
}
fn project() -> Project {
    Project {
        id: id(3),
        slug: "web-shop".into(),
        name: "Web shop".into(),
        description: "Storefront".into(),
        repo_url: "https://github.com/example/web-shop".into(),
        default_branch: "main".into(),
        stage_url: Some("https://stage.example.test".into()),
        output_language: "en".into(),
        github_credential: Some(GithubCredentialRef {
            id: id(4),
            name: "ci".into(),
        }),
        repo_visibility: RepoVisibility::Public,
        repo_visibility_checked_at: Some(ts()),
        scan_ready: true,
        repo_access: Some(repo_access()),
        my_access: ProjectAccess::Admin,
        created_at: ts(),
        updated_at: ts(),
    }
}
fn repo_access_admin() -> RepoAccessAdminDetail {
    RepoAccessAdminDetail {
        credential: GithubCredentialRef {
            id: id(4),
            name: "ci".into(),
        },
        http_status: Some(404),
        token_expires_at: Some(ts()),
        expiry_warning: true,
    }
}
fn repo_access() -> RepoAccess {
    RepoAccess {
        state: RepoAccessState::RepoNotVisible,
        reason: Some(RepoAccessReason::MissingPermissionOrApproval),
        checked_at: Some(ts()),
        may_check: true,
        next_manual_check_at: Some(ts()),
        admin: Some(repo_access_admin()),
    }
}
fn credential_project_access() -> CredentialProjectAccess {
    CredentialProjectAccess {
        project_id: id(3),
        project_name: "Web shop".into(),
        state: RepoAccessState::RepoNotVisible,
        reason: Some(RepoAccessReason::SsoRequired),
        checked_at: Some(ts()),
    }
}
fn archived_project() -> ArchivedProject {
    ArchivedProject {
        id: id(3),
        slug: "web-shop".into(),
        name: "Web shop".into(),
        repo_url: "https://github.com/example/web-shop".into(),
        archived_at: ts(),
        scans: 4,
        findings: 7,
        active_scans: 0,
        active_profile_runs: 0,
        created_at: ts(),
    }
}
fn credential() -> GithubCredential {
    GithubCredential {
        id: id(4),
        name: "ci".into(),
        description: "CI token".into(),
        token_hint: "abcd".into(),
        expires_at: Some(ts()),
        reported_expires_at: Some(ts()),
        expiry_warning: true,
        check_status: CredentialCheckStatus::Ok,
        last_checked_at: Some(ts()),
        project_count: 1,
        failing_projects: vec![credential_project_access()],
        created_by: Some(user_ref()),
        created_at: ts(),
        updated_at: ts(),
    }
}
fn member() -> ProjectMember {
    ProjectMember {
        user: user_ref(),
        level: MemberLevel::Resolver,
        added_by: Some(user_ref()),
        created_at: ts(),
        updated_at: ts(),
    }
}
fn audit_entry() -> AuditEntry {
    AuditEntry {
        id: 42,
        occurred_at: ts(),
        actor: AuditActor {
            kind: ActorKind::User,
            user_id: Some(id(1)),
            label: Some("alice".into()),
        },
        action: actions::USER_CREATED.into(),
        target_type: Some("user".into()),
        target_id: Some(id(5).to_string()),
        outcome: AuditOutcome::Success,
        summary: json!({"after": {"username": "bob"}}),
        ip: Some("192.0.2.1".into()),
        user_agent: Some("Mozilla/5.0".into()),
        request_id: Some("req-1".into()),
    }
}
fn api_error() -> ApiErrorBody {
    ApiErrorBody {
        code: ErrorCode::ValidationFailed,
        message: "invalid".into(),
        fields: vec![FieldError {
            field: "username".into(),
            reason: "taken".into(),
        }],
        retry_after_seconds: Some(30),
        request_id: Some("req-1".into()),
    }
}
fn update_user() -> UpdateUserRequest {
    UpdateUserRequest {
        display_name: Some("Bob".into()),
        email: Some(Some("bob@example.test".into())),
        role: Some(GlobalRole::Admin),
        locale: Some(Locale::Cs),
        disabled: Some(true),
    }
}
fn update_project() -> UpdateProjectRequest {
    UpdateProjectRequest {
        name: Some("Shop".into()),
        description: Some("d".into()),
        repo_url: Some("https://github.com/example/shop".into()),
        default_branch: Some("main".into()),
        stage_url: Some(Some("https://stage.example.test".into())),
        output_language: Some("cs".into()),
        github_credential_id: Some(Some(id(4))),
    }
}
fn update_credential() -> UpdateGithubCredentialRequest {
    UpdateGithubCredentialRequest {
        name: Some("ci".into()),
        description: Some("d".into()),
        token: Some("github_pat_example".into()),
        expires_at: Some(Some(ts())),
    }
}

// --- analysis ---------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Dir {
    /// Sent by the UI.
    Request,
    /// Sent by the server.
    Response,
}

/// Records how serde treats each top-level key of `value`'s JSON form.
fn analyse<T: Serialize + DeserializeOwned>(value: &T) -> Value {
    let full = serde_json::to_value(value).expect("serialise");
    let obj = full.as_object().expect("an object").clone();
    let decodes = |m: &Map<String, Value>| serde_json::from_value::<T>(Value::Object(m.clone()));
    decodes(&obj).expect("the full example round-trips");
    let mut omittable = Vec::new();
    let mut nullable = Vec::new();
    let mut emptiest = obj.clone();
    for key in obj.keys() {
        let mut without = obj.clone();
        without.remove(key);
        if decodes(&without).is_ok() {
            omittable.push(key.clone());
        }
        let mut nulled = obj.clone();
        nulled.insert(key.clone(), Value::Null);
        if decodes(&nulled).is_ok() {
            nullable.push(key.clone());
        }
        let mut try_without = emptiest.clone();
        try_without.remove(key);
        if decodes(&try_without).is_ok() {
            emptiest = try_without;
            continue;
        }
        let mut try_null = emptiest.clone();
        try_null.insert(key.clone(), Value::Null);
        if decodes(&try_null).is_ok() {
            emptiest = try_null;
        }
    }
    let minimal = serde_json::to_value(decodes(&emptiest).expect("emptiest decodes")).unwrap();
    json!({ "full": full, "minimal": minimal, "omittable": omittable, "nullable": nullable })
}

struct Contract {
    types: BTreeMap<String, Value>,
}

impl Contract {
    fn add<T: Serialize + DeserializeOwned>(&mut self, name: &str, dir: Dir, example: T) {
        let mut entry = analyse(&example);
        entry["direction"] = json!(match dir {
            Dir::Request => "request",
            Dir::Response => "response",
        });
        let old = self.types.insert(name.to_owned(), entry);
        assert!(old.is_none(), "type {name} registered twice");
    }

    /// A type serialised as several variants (internally tagged enums), keyed by `tag`.
    fn add_union<T: Serialize + DeserializeOwned>(
        &mut self,
        name: &str,
        dir: Dir,
        tag: &str,
        variants: Vec<T>,
    ) {
        let mut out = Map::new();
        for v in &variants {
            let e = analyse(v);
            let tag_value = e["full"][tag].as_str().expect("tag is a string").to_owned();
            out.insert(tag_value, e);
        }
        let entry = json!({
            "direction": match dir { Dir::Request => "request", Dir::Response => "response" },
            "tag": tag,
            "variants": out,
        });
        assert!(self.types.insert(name.to_owned(), entry).is_none());
    }
}

/// Every value of an enum, checked to be exhaustive by a `match` without a wildcard.
macro_rules! enum_values {
    ($($enum:ident { $($v:ident),* $(,)? })*) => {{
        let mut m = BTreeMap::<String, Vec<Value>>::new();
        $(
            #[allow(unreachable_patterns)]
            fn _exhaustive(e: $enum) { match e { $($enum::$v)|* => {} } }
            let _ = _exhaustive;
            m.insert(
                stringify!($enum).to_owned(),
                vec![$(serde_json::to_value($enum::$v).unwrap()),*],
            );
        )*
        m
    }};
}

/// Stage-2 DTO examples and enums (`docs/design/stage2.md` § 21).
#[path = "wire_contract/stage2.rs"]
mod stage2;

/// LLM setup wizard and project profile examples and enums (§ 30, § 31).
#[path = "wire_contract/onboarding.rs"]
mod onboarding;

fn enums() -> BTreeMap<String, Vec<Value>> {
    let mut all = stage2::enums();
    all.extend(onboarding::enums());
    // One block per enum so each `_exhaustive` helper lives in its own scope.
    macro_rules! one {
        ($($t:tt)*) => {{ all.extend(enum_values!($($t)*)); }};
    }
    one!(GlobalRole { Admin, User });
    one!(MemberLevel { Reader, Resolver });
    one!(ProjectAccess {
        Reader,
        Resolver,
        Admin
    });
    one!(Locale { En, Cs });
    one!(RepoVisibility {
        Unknown,
        Public,
        PrivateOrMissing
    });
    one!(RepoAccessState {
        Unchecked,
        Ok,
        TokenInvalid,
        RepoNotVisible,
        RateLimited,
        Unreachable
    });
    one!(RepoAccessReason {
        MissingPermissionOrApproval,
        SsoRequired,
        TokenExpired
    });
    one!(SessionState {
        PendingSecondFactor,
        PendingTotpEnrolment,
        PendingPasswordChange,
        Full
    });
    one!(AuthMethod {
        Password,
        Totp,
        RecoveryCode,
        Passkey,
        SetupToken,
        Oidc
    });
    one!(SecondFactorMethod {
        Totp,
        RecoveryCode,
        Passkey
    });
    one!(AuthSource { Local, Oidc });
    one!(CredentialCheckStatus {
        Unchecked,
        Ok,
        InsufficientPermissions,
        Invalid,
        Expired
    });
    one!(ActorKind {
        User,
        System,
        Cli,
        Anonymous
    });
    one!(AuditOutcome {
        Success,
        Failure,
        Denied
    });
    one!(ErrorCode {
        BadRequest,
        ValidationFailed,
        UnknownMethod,
        PasswordPolicy,
        Unauthenticated,
        InvalidCredentials,
        InvalidTotp,
        InvalidRecoveryCode,
        PasskeyFailed,
        InvalidSetupToken,
        Forbidden,
        SecondFactorRequired,
        TotpEnrolmentRequired,
        PasswordChangeRequired,
        CsrfRejected,
        ReauthenticationRequired,
        TlsRequired,
        NotFound,
        RequestTimeout,
        PayloadTooLarge,
        Conflict,
        SetupAlreadyCompleted,
        LastAdmin,
        BootstrapAdminProtected,
        AccountLocked,
        TooManyRequests,
        Internal,
        NotImplemented,
        ServiceUnavailable,
    });
    all
}

/// Audit action names from `api_types::audit::actions` (the UI has a label for each).
fn audit_actions() -> Vec<String> {
    let src = include_str!("../../api-types/src/audit.rs");
    let section = src.split("pub mod actions").nth(1).expect("actions module");
    section
        .lines()
        .filter(|l| l.trim_start().starts_with("pub const "))
        .map(|l| l.split('"').nth(1).expect("a string constant").to_owned())
        .collect()
}

// --- the method table -------------------------------------------------------------------------

/// Compile-time proof that operation `_op` takes `P` and returns `R`.
fn sig<P, R, F, Fut>(_op: F)
where
    F: FnOnce(&'static AppState, &'static Authenticated, &'static RequestContext, P) -> Fut,
    Fut: Future<Output = AppResult<R>>,
{
}

fn type_name(tokens: &str) -> String {
    let t: String = tokens.chars().filter(|c| !c.is_whitespace()).collect();
    match t.strip_prefix("Vec<").and_then(|r| r.strip_suffix('>')) {
        Some(inner) => format!("{inner}[]"),
        None => t,
    }
}

macro_rules! method_table {
    (
        connection { $($cname:literal: $cp:ty => $cr:ty;)* }
        operations { $($name:literal => $op:path: $p:ty => $r:ty;)* }
    ) => {{
        #[allow(dead_code)]
        fn _signatures() {
            $( sig::<$p, $r, _, _>($op); )*
        }
        vec![
            $( ($cname, type_name(stringify!($cp)), type_name(stringify!($cr))), )*
            $( ($name, type_name(stringify!($p)), type_name(stringify!($r))), )*
        ]
    }};
}

fn methods() -> Vec<(&'static str, String, String)> {
    method_table! {
        connection {
            "system.ping": PingParams => PongResult;
            "events.subscribe": SubscribeParams => SubscribeResult;
            "events.unsubscribe": UnsubscribeParams => OkResponse;
        }
        operations {
            "me.get" => ops::me::get: NoParams => MeResponse;
            "me.update" => ops::me::update: UpdateMeRequest => MeResponse;
            "me.recovery_codes.status" => ops::me::recovery_codes_status: NoParams => RecoveryCodesStatus;
            "me.recovery_codes.regenerate" => ops::me::recovery_codes_regenerate: NoParams => RecoveryCodesResponse;
            "me.totp.disable" => ops::me::totp_disable: NoParams => OkResponse;
            "me.sessions.list" => ops::me::sessions_list: NoParams => Vec<SessionSummary>;
            "me.sessions.revoke" => ops::me::sessions_revoke: IdParams => OkResponse;
            "me.passkeys.list" => ops::passkeys::list: NoParams => Vec<Passkey>;
            "me.passkeys.register_start" => ops::passkeys::register_start: PasskeyRegisterStartRequest => PasskeyChallengeResponse;
            "me.passkeys.register_finish" => ops::passkeys::register_finish: PasskeyRegisterFinishRequest => Passkey;
            "me.passkeys.rename" => ops::passkeys::rename: RenamePasskeyParams => Passkey;
            "me.passkeys.delete" => ops::passkeys::delete: IdParams => OkResponse;
            "users.list" => ops::users::list: UserListQuery => Page<User>;
            "users.get" => ops::users::get: IdParams => User;
            "users.create" => ops::users::create: CreateUserRequest => User;
            "users.update" => ops::users::update: UpdateUserParams => User;
            "users.delete" => ops::users::delete: IdParams => OkResponse;
            "users.reset_password" => ops::users::reset_password: AdminResetPasswordParams => OkResponse;
            "users.reset_mfa" => ops::users::reset_mfa: IdParams => OkResponse;
            "users.unlock" => ops::users::unlock: IdParams => OkResponse;
            "projects.list" => ops::projects::list: ProjectListQuery => Page<Project>;
            "projects.get" => ops::projects::get: IdParams => Project;
            "projects.create" => ops::projects::create: CreateProjectRequest => Project;
            "projects.update" => ops::projects::update: UpdateProjectParams => Project;
            "projects.archive" => ops::projects::archive: IdParams => OkResponse;
            "projects.members.list" => ops::members::list: ProjectIdParams => Vec<ProjectMember>;
            "projects.members.put" => ops::members::put: PutMemberParams => ProjectMember;
            "projects.members.remove" => ops::members::remove: MemberRefParams => OkResponse;
            "github_credentials.list" => ops::github::list: NoParams => Vec<GithubCredential>;
            "github_credentials.get" => ops::github::get: IdParams => GithubCredential;
            "github_credentials.create" => ops::github::create: CreateGithubCredentialRequest => GithubCredential;
            "github_credentials.update" => ops::github::update: UpdateGithubCredentialParams => GithubCredential;
            "github_credentials.delete" => ops::github::delete: IdParams => OkResponse;
            "audit_log.list" => ops::audit::list: AuditListQuery => AuditListResponse;
            // stage 2
            "llm_connectors.list" => ops::llm::connectors_list: NoParams => Vec<LlmConnector>;
            "llm_connectors.get" => ops::llm::connectors_get: IdParams => LlmConnector;
            "llm_connectors.create" => ops::llm::connectors_create: CreateLlmConnectorRequest => LlmConnector;
            "llm_connectors.update" => ops::llm::connectors_update: UpdateLlmConnectorParams => LlmConnector;
            "llm_connectors.delete" => ops::llm::connectors_delete: IdParams => OkResponse;
            "llm_connectors.test" => ops::llm::connectors_test: IdParams => JobAccepted;
            "llm_models.list" => ops::llm::models_list: LlmModelListQuery => Vec<LlmModel>;
            "llm_models.create" => ops::llm::models_create: CreateLlmModelRequest => LlmModel;
            "llm_models.update" => ops::llm::models_update: UpdateLlmModelParams => LlmModel;
            "llm_models.delete" => ops::llm::models_delete: IdParams => OkResponse;
            "llm_models.import_prices" => ops::llm::models_import_prices: ConnectorIdParams => JobAccepted;
            "llm_connectors.list_models" => ops::llm_setup::list_models: IdParams => JobAccepted;
            "llm_connectors.provider_models" => ops::llm_setup::provider_models: ProviderModelsQuery => ProviderModelList;
            "llm_models.import" => ops::llm_setup::import: ImportModelsParams => ImportModelsResult;
            "llm_probe.get" => ops::llm_setup::probe_get: IdParams => ProbeRun;
            "llm_connectors.put_back" => ops::llm_health::connector_put_back: IdParams => ConnectorHealth;
            "llm_connectors.clear_failure" => ops::llm_removals::clear_failure: IdParams => LlmConnector;
            "llm_models.put_back" => ops::llm_health::model_put_back: IdParams => ModelHealth;
            "llm_models.evaluate" => ops::llm_setup::models_evaluate: EvaluateModelsParams => EvaluateModelsResult;
            "llm_models.evaluate_missing" => ops::llm_setup::models_evaluate_missing: NoParams => EvaluateMissingResult;
            "llm_models.evaluation_cancel" => ops::llm_setup::models_evaluation_cancel: EvaluationCancelParams => ModelEvaluation;
            "llm_activity.get" => ops::llm_activity::get: NoParams => LlmActivity;
            "llm_settings.get" => ops::llm_setup::settings_get: NoParams => LlmSettings;
            "llm_settings.update" => ops::llm_setup::settings_update: UpdateLlmSettingsParams => LlmSettings;
            "llm_assignment.propose" => ops::llm_setup::assignment_propose: ProposeAssignmentParams => AssignmentProposal;
            "llm_assignment.get" => ops::llm_setup::assignment_get: AssignmentGetParams => AssignmentGetResult;
            "llm_assignment.apply" => ops::llm_setup::assignment_apply: ApplyAssignmentParams => AgentConfigsResponse;
            "llm_assignment.discard" => ops::llm_setup::assignment_discard: DiscardAssignmentParams => AssignmentProposal;
            "llm_assignment.removals" => ops::llm_removals::removals: NoParams => AssignmentRemovals;
            "llm_decision_model.set" => ops::llm_setup::decision_model_set: SetDecisionModelParams => DecisionModelSummary;
            "projects.profile.get" => ops::profile::get: ProfileGetParams => ProfileResponse;
            "projects.profile.versions" => ops::profile::versions: ProjectIdParams => Vec<ProfileVersionSummary>;
            "projects.profile.refresh" => ops::profile::refresh: RefreshProfileParams => JobAccepted;
            "projects.profile.cancel" => ops::profile::cancel: ProjectIdParams => OkResponse;
            "projects.archived.list" => ops::projects::archived_list: ArchivedProjectListQuery => Page<ArchivedProject>;
            "projects.restore" => ops::projects::restore: IdParams => Project;
            "projects.delete" => ops::projects::delete: DeleteProjectParams => ProjectDeleted;
            "projects.repo_access.check" => ops::repo_access::check: ProjectIdParams => RepoAccessCheckAccepted;
            "agent_configs.get" => ops::agent_configs::get: AgentConfigsQuery => AgentConfigsResponse;
            "agent_configs.put" => ops::agent_configs::put: PutAgentConfigParams => AgentGroupConfig;
            "agent_configs.delete_override" => ops::agent_configs::delete_override: DeleteAgentOverrideParams => OkResponse;
            "scan_settings.get" => ops::scan_settings::get: NoParams => ScanSettings;
            "scan_settings.put" => ops::scan_settings::put: UpdateScanSettingsRequest => ScanSettings;
            "projects.scan_config.get" => ops::scan_settings::project_get: ProjectIdParams => ProjectScanConfig;
            "projects.scan_config.put" => ops::scan_settings::project_put: UpdateProjectScanConfigParams => ProjectScanConfig;
            "projects.registries.list" => ops::registries::list: ProjectIdParams => Vec<ProjectRegistry>;
            "projects.registries.put" => ops::registries::put: PutRegistryParams => ProjectRegistry;
            "projects.registries.delete" => ops::registries::delete: IdParams => OkResponse;
            "projects.schedules.list" => ops::schedules::list: ProjectIdParams => Vec<ScanSchedule>;
            "projects.schedules.put" => ops::schedules::put: PutScheduleParams => ScanSchedule;
            "projects.schedules.delete" => ops::schedules::delete: IdParams => OkResponse;
            "scans.list" => ops::scans::list: ScanListQuery => ScanListResponse;
            "scans.get" => ops::scans::get: IdParams => Scan;
            "scans.start" => ops::scans::start: StartScanParams => Scan;
            "scans.availability" => ops::scans::availability: ScanAvailabilityQuery => ScanAvailability;
            "scans.cancel" => ops::scans::cancel: IdParams => Scan;
            "scans.continue" => ops::scans::continue_scan: ContinueScanParams => Scan;
            "scans.coverage" => ops::scans::coverage: ScanCoverageQuery => ScanCoverageResponse;
            "scans.candidates" => ops::scans::candidates: ScanItemsQuery => Page<Candidate>;
            "scans.analyser_hits" => ops::scans::analyser_hits: AnalyserHitsQuery => Page<AnalyserHitInfo>;
            "scans.usage" => ops::scans::usage: IdParams => ScanUsage;
            "scans.llm_calls" => ops::scans::llm_calls: LlmCallsQuery => LlmCallsResponse;
            "scans.llm_payload.get" => ops::scans::llm_payload_get: LlmPayloadParams => LlmPayload;
            "scans.targeted_preview" => ops::targeted::targeted_preview: TargetedPreviewQuery => TargetedPreview;
            "scans.checks" => ops::targeted::checks: ScanChecksQuery => ScanChecks;
            "findings.list" => ops::findings::list: FindingListQuery => Page<FindingListItem>;
            "findings.counts" => ops::findings::counts: FindingCountsQuery => FindingCounts;
            "findings.get" => ops::findings::get: FindingGetParams => Finding;
            "findings.history" => ops::findings::history: FindingHistoryQuery => FindingHistoryResponse;
            "findings.comments.list" => ops::findings::comments_list: IdParams => Vec<FindingComment>;
            "findings.comments.create" => ops::findings::comments_create: CreateFindingCommentParams => FindingComment;
            "findings.set_state" => ops::findings::set_state: SetFindingStateParams => Finding;
            "findings.assign" => ops::findings::assign: AssignFindingParams => Finding;
            "findings.resolve_review" => ops::findings::resolve_review: ResolveReviewParams => Finding;
            "findings.reverify" => ops::findings::reverify: ReverifyParams => Scan;
            "findings.severity.propose" => ops::findings::severity_propose: ProposeSeverityParams => SeverityOverride;
            "findings.severity.decide" => ops::findings::severity_decide: DecideSeverityParams => SeverityOverride;
            "findings.severity.withdraw" => ops::findings::severity_withdraw: IdParams => SeverityOverride;
            "findings.test.get" => ops::findings::test_get: IdParams => FindingTestResponse;
            "threat_models.get" => ops::threat_models::get: ThreatModelGetParams => ThreatModelVersion;
            "threat_models.versions" => ops::threat_models::versions: ProjectIdParams => Vec<ThreatModelVersionSummary>;
            "threat_models.diff" => ops::threat_models::diff: ThreatModelDiffParams => ThreatModelDiff;
            "threat_models.approve" => ops::threat_models::approve: ApproveThreatModelParams => ThreatModelVersion;
            "threat_models.reject" => ops::threat_models::reject: RejectThreatModelParams => ThreatModelVersion;
            "threat_models.edit" => ops::threat_models::edit: EditThreatModelParams => ThreatModelVersion;
            "threat_models.change_requests.list" => ops::threat_models::change_requests_list: ChangeRequestListQuery => Vec<ThreatModelChangeRequest>;
            "threat_models.change_requests.create" => ops::threat_models::change_requests_create: CreateChangeRequestParams => ThreatModelChangeRequest;
            "threat_models.change_requests.decide" => ops::threat_models::change_requests_decide: DecideChangeRequestParams => ThreatModelChangeRequest;
            "verdict_cache.invalidate" => ops::threat_models::verdict_cache_invalidate: ProjectIdParams => VerdictCacheInvalidated;
        }
    }
}

// --- every type the UI uses -------------------------------------------------------------------

fn types() -> BTreeMap<String, Value> {
    use Dir::{Request as Rq, Response as Rs};
    let mut c = Contract {
        types: BTreeMap::new(),
    };
    // common
    c.add("UserRef", Rs, user_ref());
    c.add("OkResponse", Rs, OkResponse::OK);
    c.add(
        "HealthResponse",
        Rs,
        HealthResponse {
            status: "ok".into(),
            version: "0.1.0".into(),
            database: true,
        },
    );
    c.add("IdParams", Rq, IdParams { id: id(1) });
    c.add("NoParams", Rq, NoParams {});
    // errors
    c.add(
        "FieldError",
        Rs,
        FieldError {
            field: "username".into(),
            reason: "taken".into(),
        },
    );
    c.add("ApiErrorBody", Rs, api_error());
    c.add("ErrorEnvelope", Rs, ErrorEnvelope { error: api_error() });
    // config, setup
    c.add(
        "PublicConfig",
        Rs,
        PublicConfig {
            insecure_transport_allowed: false,
            supported_locales: vec![Locale::En, Locale::Cs],
            ws_path: "/api/v1/ws".into(),
            ws_protocol: "css.v1".into(),
            reauth_window_secs: 600,
            llm_localhost_is_docker_host: false,
        },
    );
    c.add(
        "SetupStatusResponse",
        Rs,
        SetupStatusResponse {
            initialized: true,
            supported_locales: vec![Locale::En],
        },
    );
    c.add(
        "SetupRequest",
        Rq,
        SetupRequest {
            setup_token: "t".into(),
            username: "admin".into(),
            display_name: "Admin".into(),
            email: Some("admin@example.test".into()),
            password: "p".into(),
            locale: Locale::Cs,
        },
    );
    // auth
    c.add("LoginResponse", Rs, login());
    c.add(
        "PasswordLoginRequest",
        Rq,
        PasswordLoginRequest {
            username: "alice".into(),
            password: "p".into(),
        },
    );
    c.add(
        "TotpLoginRequest",
        Rq,
        TotpLoginRequest {
            code: "123456".into(),
        },
    );
    c.add(
        "RecoveryCodeLoginRequest",
        Rq,
        RecoveryCodeLoginRequest { code: "c".into() },
    );
    c.add(
        "PasskeyChallengeResponse",
        Rs,
        PasskeyChallengeResponse {
            challenge_id: id(6),
            options: json!({"publicKey": {}}),
        },
    );
    c.add(
        "PasskeyFinishRequest",
        Rq,
        PasskeyFinishRequest {
            challenge_id: id(6),
            credential: json!({}),
        },
    );
    c.add_union(
        "ReauthRequest",
        Rq,
        "method",
        vec![
            ReauthRequest::Password {
                password: "p".into(),
            },
            ReauthRequest::Totp {
                code: "123456".into(),
            },
        ],
    );
    c.add(
        "ReauthResponse",
        Rs,
        ReauthResponse {
            reauthenticated_until: ts(),
        },
    );
    // me
    c.add("CurrentUser", Rs, current_user());
    c.add("SessionInfo", Rs, session_info());
    c.add("MeResponse", Rs, me());
    c.add(
        "UpdateMeRequest",
        Rq,
        UpdateMeRequest {
            display_name: Some("Alice".into()),
            locale: Some(Locale::Cs),
        },
    );
    c.add(
        "ChangePasswordRequest",
        Rq,
        ChangePasswordRequest {
            current_password: "a".into(),
            new_password: "b".into(),
        },
    );
    c.add(
        "TotpEnrolStartResponse",
        Rs,
        TotpEnrolStartResponse {
            secret_base32: "JBSWY3DPEHPK3PXP".into(),
            otpauth_uri: "otpauth://totp/x".into(),
            issuer: "Code Security Scan".into(),
            account_name: "alice".into(),
            digits: 6,
            period_seconds: 30,
            algorithm: "SHA1".into(),
        },
    );
    c.add(
        "TotpVerifyRequest",
        Rq,
        TotpVerifyRequest {
            code: "123456".into(),
        },
    );
    c.add(
        "TotpVerifyResponse",
        Rs,
        TotpVerifyResponse {
            recovery_codes: vec!["aaaa-bbbb".into()],
            login: login(),
        },
    );
    c.add(
        "RecoveryCodesStatus",
        Rs,
        RecoveryCodesStatus {
            remaining: 10,
            generated_at: Some(ts()),
        },
    );
    c.add(
        "RecoveryCodesResponse",
        Rs,
        RecoveryCodesResponse {
            codes: vec!["aaaa-bbbb".into()],
        },
    );
    c.add(
        "SessionSummary",
        Rs,
        SessionSummary {
            id: id(2),
            current: true,
            state: SessionState::Full,
            auth_methods: vec![AuthMethod::Passkey],
            created_at: ts(),
            last_seen_at: ts(),
            expires_at: ts(),
            ip: Some("192.0.2.1".into()),
            user_agent: Some("Mozilla/5.0".into()),
        },
    );
    // passkeys
    c.add(
        "Passkey",
        Rs,
        Passkey {
            id: id(7),
            name: "Laptop".into(),
            backed_up: true,
            created_at: ts(),
            last_used_at: Some(ts()),
        },
    );
    c.add(
        "PasskeyRegisterStartRequest",
        Rq,
        PasskeyRegisterStartRequest {
            name: "Laptop".into(),
        },
    );
    c.add(
        "PasskeyRegisterFinishRequest",
        Rq,
        PasskeyRegisterFinishRequest {
            challenge_id: id(6),
            credential: json!({}),
        },
    );
    c.add(
        "RenamePasskeyParams",
        Rq,
        RenamePasskeyParams {
            id: id(7),
            name: "Phone".into(),
        },
    );
    // users
    c.add("User", Rs, user());
    c.add(
        "Page<User>",
        Rs,
        Page {
            items: vec![user()],
            page: 1,
            per_page: 50,
            total: 1,
        },
    );
    c.add(
        "UserListQuery",
        Rq,
        UserListQuery {
            q: Some("al".into()),
            role: Some(GlobalRole::User),
            include_disabled: true,
            page: Some(1),
            per_page: Some(50),
        },
    );
    c.add(
        "CreateUserRequest",
        Rq,
        CreateUserRequest {
            username: "bob".into(),
            display_name: "Bob".into(),
            email: Some("bob@example.test".into()),
            role: GlobalRole::User,
            locale: Locale::En,
            initial_password: "p".into(),
        },
    );
    c.add("UpdateUserRequest", Rq, update_user());
    c.add(
        "UpdateUserParams",
        Rq,
        UpdateUserParams {
            id: id(5),
            patch: update_user(),
        },
    );
    c.add(
        "AdminResetPasswordParams",
        Rq,
        AdminResetPasswordParams {
            id: id(5),
            new_password: "p".into(),
        },
    );
    // projects, members
    c.add(
        "GithubCredentialRef",
        Rs,
        GithubCredentialRef {
            id: id(4),
            name: "ci".into(),
        },
    );
    c.add("Project", Rs, project());
    c.add("RepoAccess", Rs, repo_access());
    c.add("RepoAccessAdminDetail", Rs, repo_access_admin());
    c.add("ArchivedProject", Rs, archived_project());
    c.add(
        "Page<ArchivedProject>",
        Rs,
        Page {
            items: vec![archived_project()],
            page: 1,
            per_page: 50,
            total: 1,
        },
    );
    c.add(
        "ArchivedProjectListQuery",
        Rq,
        ArchivedProjectListQuery {
            q: Some("shop".into()),
            page: Some(1),
            per_page: Some(50),
        },
    );
    c.add(
        "DeleteProjectParams",
        Rq,
        DeleteProjectParams {
            id: id(3),
            confirm_name: "Web shop".into(),
        },
    );
    c.add(
        "ProjectDeleted",
        Rs,
        ProjectDeleted {
            project_id: id(3),
            scans: 4,
            findings: 7,
        },
    );
    c.add(
        "RepoAccessCheckAccepted",
        Rs,
        RepoAccessCheckAccepted {
            project_id: id(3),
            job_id: Some(id(9)),
            next_manual_check_at: ts(),
        },
    );
    c.add(
        "Page<Project>",
        Rs,
        Page {
            items: vec![project()],
            page: 1,
            per_page: 50,
            total: 1,
        },
    );
    c.add(
        "ProjectListQuery",
        Rq,
        ProjectListQuery {
            q: Some("shop".into()),
            page: Some(1),
            per_page: Some(50),
        },
    );
    c.add(
        "CreateProjectRequest",
        Rq,
        CreateProjectRequest {
            name: "Shop".into(),
            slug: Some("shop".into()),
            description: Some("d".into()),
            repo_url: "https://github.com/example/shop".into(),
            default_branch: Some("main".into()),
            stage_url: Some("https://stage.example.test".into()),
            output_language: Some("en".into()),
            github_credential_id: Some(id(4)),
        },
    );
    c.add("UpdateProjectRequest", Rq, update_project());
    c.add(
        "UpdateProjectParams",
        Rq,
        UpdateProjectParams {
            id: id(3),
            patch: update_project(),
        },
    );
    c.add("ProjectMember", Rs, member());
    c.add("ProjectIdParams", Rq, ProjectIdParams { project_id: id(3) });
    c.add(
        "PutMemberParams",
        Rq,
        PutMemberParams {
            project_id: id(3),
            user_id: id(1),
            level: MemberLevel::Reader,
        },
    );
    c.add(
        "MemberRefParams",
        Rq,
        MemberRefParams {
            project_id: id(3),
            user_id: id(1),
        },
    );
    // github credentials
    c.add("GithubCredential", Rs, credential());
    c.add("CredentialProjectAccess", Rs, credential_project_access());
    c.add(
        "CreateGithubCredentialRequest",
        Rq,
        CreateGithubCredentialRequest {
            name: "ci".into(),
            description: Some("d".into()),
            token: "github_pat_example".into(),
            expires_at: Some(ts()),
        },
    );
    c.add("UpdateGithubCredentialRequest", Rq, update_credential());
    c.add(
        "UpdateGithubCredentialParams",
        Rq,
        UpdateGithubCredentialParams {
            id: id(4),
            patch: update_credential(),
        },
    );
    // audit
    c.add(
        "AuditActor",
        Rs,
        AuditActor {
            kind: ActorKind::Cli,
            user_id: Some(id(1)),
            label: Some("alice".into()),
        },
    );
    c.add("AuditEntry", Rs, audit_entry());
    c.add(
        "AuditListQuery",
        Rq,
        AuditListQuery {
            actor_id: Some(id(1)),
            action: Some("auth.".into()),
            target_type: Some("user".into()),
            target_id: Some(id(5).to_string()),
            from: Some(ts()),
            to: Some(ts()),
            before_id: Some(100),
            limit: Some(50),
        },
    );
    c.add(
        "AuditListResponse",
        Rs,
        AuditListResponse {
            items: vec![audit_entry()],
            next_before_id: Some(41),
        },
    );
    // WebSocket connection methods and envelopes
    c.add(
        "PingParams",
        Rq,
        PingParams {
            nonce: Some("n".into()),
        },
    );
    c.add(
        "PongResult",
        Rs,
        PongResult {
            nonce: Some("n".into()),
            server_time: ts(),
        },
    );
    c.add(
        "SubscribeParams",
        Rq,
        SubscribeParams {
            topic: "projects".into(),
        },
    );
    c.add(
        "SubscribeResult",
        Rs,
        SubscribeResult {
            subscription_id: "s1".into(),
            topic: "projects".into(),
        },
    );
    c.add(
        "UnsubscribeParams",
        Rq,
        UnsubscribeParams {
            subscription_id: "s1".into(),
        },
    );
    c.add(
        "HelloMessage",
        Rs,
        ServerMessage::Hello(Hello {
            protocol: "css.v1".into(),
            user_id: id(1),
            session_id: id(2),
            server_time: ts(),
            reauthenticated_until: Some(ts()),
            heartbeat_secs: 25,
            limits: Limits {
                max_message_bytes: 65536,
                max_in_flight: 32,
                max_subscriptions: 64,
            },
        }),
    );
    c.add(
        "EventMessage",
        Rs,
        ServerMessage::Event(Event {
            event: "project.updated".into(),
            topic: Some("projects".into()),
            subscription_id: Some("s1".into()),
            data: json!({"project_id": id(3)}),
            occurred_at: ts(),
        }),
    );
    c.add(
        "ProtocolErrorMessage",
        Rs,
        ServerMessage::Error { error: api_error() },
    );
    c.add(
        "RequestMessage",
        Rq,
        ClientMessage::Request(Request {
            id: "r-1".into(),
            method: "projects.get".into(),
            params: Some(json!({"id": id(3)})),
        }),
    );
    stage2::add_types(&mut c);
    onboarding::add_types(&mut c);
    c.types
}

fn contract() -> Value {
    let types = types();
    let methods = methods();
    // Every method's params and result type has an example.
    let mut table = Map::new();
    for (name, p, r) in &methods {
        for t in [p, r] {
            let base = t.strip_suffix("[]").unwrap_or(t);
            assert!(types.contains_key(base), "{name}: no example for {t}");
        }
        table.insert((*name).to_owned(), json!({ "params": p, "result": r }));
    }
    json!({
        "_comment": "Generated by crates/api/tests/wire_contract.rs; do not edit. Regenerate with UPDATE_WIRE_CONTRACT=1 cargo test -p api --test wire_contract",
        "enums": enums(),
        "audit_actions": audit_actions(),
        "stage2_events": api_types::ws::stage2_events::ALL,
        "types": types,
        "methods": table,
    })
}

#[test]
fn method_table_matches_the_dispatcher() {
    let ours: BTreeSet<&str> = methods().iter().map(|m| m.0).collect();
    assert_eq!(ours.len(), methods().len(), "duplicate method in the table");
    let real: BTreeSet<&str> = api::ws::methods::all().map(|m| m.name).collect();
    assert_eq!(
        ours, real,
        "wire_contract.rs method table differs from ws::methods"
    );
}

#[test]
fn audit_actions_are_parsed() {
    let a = audit_actions();
    assert!(a.contains(&actions::USER_CREATED.to_owned()));
    assert!(a.contains(&actions::SECRETS_REENCRYPTED.to_owned()));
    assert_eq!(a.iter().collect::<BTreeSet<_>>().len(), a.len());
}

#[test]
fn committed_fixture_is_current() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    let mut want = serde_json::to_string_pretty(&contract()).unwrap();
    want.push('\n');
    if std::env::var_os("UPDATE_WIRE_CONTRACT").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &want).unwrap();
        return;
    }
    let have = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        have == want,
        "{} is stale. Regenerate it with `UPDATE_WIRE_CONTRACT=1 cargo test -p api --test \
         wire_contract`, then run `pnpm test` in web/ and fix the UI types it reports.",
        path.display()
    );
}
