// Runtime description of the wire types in `types.ts`, `methods.ts` and `ws/protocol.ts`.
//
// The TypeScript types are a hand-written mirror of `crates/api-types` and can drift from it.
// This file describes each of them once more as data, and two checks keep the three in step:
// - at compile time, `_TypeChecks` and `_MethodChecks` below fail `pnpm typecheck` when a
//   description and its TypeScript type differ (exact equality, optional and `null` included);
// - at test time, `tests/wire-contract.test.ts` compares every description with the examples the
//   backend writes to `tests/fixtures/wire-contract.json` (`crates/api/tests/wire_contract.rs`):
//   exact key sets, enum values, optional and nullable fields, and the WebSocket method table.
//
// Only tests import this module, so none of it reaches the bundle. When the backend changes a
// type: regenerate the fixture, update `types.ts` and the description here until both pass.

import type { MethodName, ParamsOf, ResultOf } from "./methods";
import {
  type OnboardingMirror,
  onboardingBaseSchemas,
  onboardingSchemas,
} from "./schema.onboarding";
import { type Stage2Mirror, stage2Schemas } from "./schema.stage2";
import {
  type AnySchema,
  arrayOf,
  bool,
  enumOf,
  json,
  lit,
  noParams,
  nul,
  num,
  obj,
  opt,
  optNul,
  page,
  req,
  type Schema,
  str,
  union,
} from "./schema-dsl";
import type * as T from "./types";
import type {
  EventMessage,
  HelloMessage,
  ProtocolErrorMessage,
  RequestMessage,
} from "./ws/protocol";

export type {
  AnyField,
  AnySchema,
  Field,
  Infer,
  Schema,
  SchemaKind,
} from "./schema-dsl";
export { schemaName } from "./schema-dsl";

import type { Infer } from "./schema-dsl";

// --- enums ------------------------------------------------------------------------------------

const GlobalRole = enumOf("GlobalRole", ["admin", "user"]);
const MemberLevel = enumOf("MemberLevel", ["reader", "resolver"]);
const ProjectAccess = enumOf("ProjectAccess", ["reader", "resolver", "admin"]);
const Locale = enumOf("Locale", ["en", "cs"]);
const RepoVisibility = enumOf("RepoVisibility", ["unknown", "public", "private_or_missing"]);
const RepoAccessState = enumOf("RepoAccessState", [
  "unchecked",
  "ok",
  "token_invalid",
  "repo_not_visible",
  "rate_limited",
  "unreachable",
]);
const RepoAccessReason = enumOf("RepoAccessReason", [
  "missing_permission_or_approval",
  "sso_required",
  "token_expired",
]);
const ErrorCode = enumOf("ErrorCode", [
  "bad_request",
  "validation_failed",
  "unknown_method",
  "password_policy",
  "unauthenticated",
  "invalid_credentials",
  "invalid_totp",
  "invalid_recovery_code",
  "passkey_failed",
  "invalid_setup_token",
  "forbidden",
  "second_factor_required",
  "totp_enrolment_required",
  "password_change_required",
  "csrf_rejected",
  "reauthentication_required",
  "tls_required",
  "not_found",
  "request_timeout",
  "payload_too_large",
  "conflict",
  "setup_already_completed",
  "last_admin",
  "bootstrap_admin_protected",
  "account_locked",
  "too_many_requests",
  "internal",
  "not_implemented",
  "service_unavailable",
]);
const SessionState = enumOf("SessionState", [
  "pending_second_factor",
  "pending_totp_enrolment",
  "pending_password_change",
  "full",
]);
const AuthMethod = enumOf("AuthMethod", [
  "password",
  "totp",
  "recovery_code",
  "passkey",
  "setup_token",
  "oidc",
]);
const SecondFactorMethod = enumOf("SecondFactorMethod", ["totp", "recovery_code", "passkey"]);
const AuthSource = enumOf("AuthSource", ["local", "oidc"]);
const CredentialCheckStatus = enumOf("CredentialCheckStatus", [
  "unchecked",
  "ok",
  "insufficient_permissions",
  "invalid",
  "expired",
]);
const ActorKind = enumOf("ActorKind", ["user", "system", "cli", "anonymous"]);
const AuditOutcome = enumOf("AuditOutcome", ["success", "failure", "denied"]);

const STAGE1_ENUMS: readonly AnySchema[] = [
  GlobalRole,
  MemberLevel,
  ProjectAccess,
  Locale,
  RepoVisibility,
  RepoAccessState,
  RepoAccessReason,
  ErrorCode,
  SessionState,
  AuthMethod,
  SecondFactorMethod,
  AuthSource,
  CredentialCheckStatus,
  ActorKind,
  AuditOutcome,
];

// --- objects ----------------------------------------------------------------------------------

const UserRef = obj("UserRef", { id: req(str), username: req(str), display_name: req(str) });
const OkResponse = obj("OkResponse", { ok: req(bool) });
// `status` is a plain string in Rust; the UI narrows it to the two documented values.
const HealthResponse = obj("HealthResponse", {
  status: req(enumOf("", ["ok", "degraded"])),
  version: req(str),
  database: req(bool),
});
const IdParams = obj("IdParams", { id: req(str) });
const FieldError = obj("FieldError", { field: req(str), reason: req(str) });
const ApiErrorBody = obj("ApiErrorBody", {
  code: req(ErrorCode),
  message: req(str),
  fields: opt(arrayOf(FieldError)),
  retry_after_seconds: opt(num),
  request_id: opt(str),
});
const ErrorEnvelope = obj("ErrorEnvelope", { error: req(ApiErrorBody) });
const PublicConfig = obj("PublicConfig", {
  insecure_transport_allowed: req(bool),
  supported_locales: req(arrayOf(Locale)),
  ws_path: req(str),
  ws_protocol: req(str),
  reauth_window_secs: req(num),
  llm_localhost_is_docker_host: req(bool),
});
const SetupStatusResponse = obj("SetupStatusResponse", {
  initialized: req(bool),
  supported_locales: req(arrayOf(Locale)),
});
const SetupRequest = obj("SetupRequest", {
  setup_token: req(str),
  username: req(str),
  display_name: req(str),
  email: optNul(str),
  password: req(str),
  locale: opt(Locale),
});
const CurrentUser = obj("CurrentUser", {
  id: req(str),
  username: req(str),
  display_name: req(str),
  email: nul(str),
  role: req(GlobalRole),
  locale: req(Locale),
  auth_source: req(AuthSource),
  is_bootstrap_admin: req(bool),
  totp_enabled: req(bool),
  passkey_count: req(num),
  recovery_codes_remaining: req(num),
  password_change_required: req(bool),
});
const SessionInfo = obj("SessionInfo", {
  id: req(str),
  state: req(SessionState),
  auth_methods: req(arrayOf(AuthMethod)),
  created_at: req(str),
  expires_at: req(str),
});
const MeResponse = obj("MeResponse", { user: req(CurrentUser), session: req(SessionInfo) });
const LoginResponse = obj("LoginResponse", {
  status: req(SessionState),
  second_factor_methods: opt(arrayOf(SecondFactorMethod)),
  me: opt(MeResponse),
});
const PasswordLoginRequest = obj("PasswordLoginRequest", {
  username: req(str),
  password: req(str),
});
const TotpLoginRequest = obj("TotpLoginRequest", { code: req(str) });
const RecoveryCodeLoginRequest = obj("RecoveryCodeLoginRequest", { code: req(str) });
const PasskeyChallengeResponse = obj("PasskeyChallengeResponse", {
  challenge_id: req(str),
  options: req(json),
});
const PasskeyFinishRequest = obj("PasskeyFinishRequest", {
  challenge_id: req(str),
  credential: req(json),
});
const ReauthRequest = union("ReauthRequest", "method", {
  password: obj("ReauthRequest", { method: req(lit("password")), password: req(str) }),
  totp: obj("ReauthRequest", { method: req(lit("totp")), code: req(str) }),
});
const ReauthResponse = obj("ReauthResponse", { reauthenticated_until: req(str) });
const UpdateMeRequest = obj("UpdateMeRequest", {
  display_name: opt(str),
  locale: opt(Locale),
});
const ChangePasswordRequest = obj("ChangePasswordRequest", {
  current_password: req(str),
  new_password: req(str),
});
const TotpEnrolStartResponse = obj("TotpEnrolStartResponse", {
  secret_base32: req(str),
  otpauth_uri: req(str),
  issuer: req(str),
  account_name: req(str),
  digits: req(num),
  period_seconds: req(num),
  algorithm: req(str),
});
const TotpVerifyRequest = obj("TotpVerifyRequest", { code: req(str) });
const TotpVerifyResponse = obj("TotpVerifyResponse", {
  recovery_codes: req(arrayOf(str)),
  login: req(LoginResponse),
});
const RecoveryCodesStatus = obj("RecoveryCodesStatus", {
  remaining: req(num),
  generated_at: nul(str),
});
const RecoveryCodesResponse = obj("RecoveryCodesResponse", { codes: req(arrayOf(str)) });
const SessionSummary = obj("SessionSummary", {
  id: req(str),
  current: req(bool),
  state: req(SessionState),
  auth_methods: req(arrayOf(AuthMethod)),
  created_at: req(str),
  last_seen_at: req(str),
  expires_at: req(str),
  ip: nul(str),
  user_agent: nul(str),
});
const Passkey = obj("Passkey", {
  id: req(str),
  name: req(str),
  backed_up: req(bool),
  created_at: req(str),
  last_used_at: nul(str),
});
const PasskeyRegisterStartRequest = obj("PasskeyRegisterStartRequest", { name: req(str) });
const PasskeyRegisterFinishRequest = obj("PasskeyRegisterFinishRequest", {
  challenge_id: req(str),
  credential: req(json),
});
const RenamePasskeyParams = obj("RenamePasskeyParams", { id: req(str), name: req(str) });
const User = obj("User", {
  id: req(str),
  username: req(str),
  display_name: req(str),
  email: nul(str),
  role: req(GlobalRole),
  locale: req(Locale),
  auth_source: req(AuthSource),
  is_bootstrap_admin: req(bool),
  disabled: req(bool),
  locked_until: nul(str),
  password_change_required: req(bool),
  totp_enabled: req(bool),
  passkey_count: req(num),
  last_login_at: nul(str),
  created_at: req(str),
  updated_at: req(str),
});
const UserListQuery = obj("UserListQuery", {
  q: optNul(str),
  role: optNul(GlobalRole),
  include_disabled: opt(bool),
  page: optNul(num),
  per_page: optNul(num),
});
const CreateUserRequest = obj("CreateUserRequest", {
  username: req(str),
  display_name: req(str),
  email: optNul(str),
  role: req(GlobalRole),
  locale: opt(Locale),
  initial_password: req(str),
});
const UpdateUserRequest = obj("UpdateUserRequest", {
  display_name: opt(str),
  email: optNul(str),
  role: opt(GlobalRole),
  locale: opt(Locale),
  disabled: opt(bool),
});
const UpdateUserParams = obj("UpdateUserParams", { id: req(str), patch: req(UpdateUserRequest) });
const AdminResetPasswordParams = obj("AdminResetPasswordParams", {
  id: req(str),
  new_password: req(str),
});
const GithubCredentialRef = obj("GithubCredentialRef", { id: req(str), name: req(str) });
const RepoAccessAdminDetail = obj("RepoAccessAdminDetail", {
  credential: req(GithubCredentialRef),
  http_status: nul(num),
  token_expires_at: nul(str),
  expiry_warning: req(bool),
});
const RepoAccess = obj("RepoAccess", {
  state: req(RepoAccessState),
  reason: nul(RepoAccessReason),
  checked_at: nul(str),
  may_check: req(bool),
  next_manual_check_at: nul(str),
  admin: nul(RepoAccessAdminDetail),
});
const Project = obj("Project", {
  id: req(str),
  slug: req(str),
  name: req(str),
  description: req(str),
  repo_url: req(str),
  default_branch: req(str),
  stage_url: nul(str),
  output_language: req(str),
  github_credential: nul(GithubCredentialRef),
  repo_visibility: req(RepoVisibility),
  repo_visibility_checked_at: nul(str),
  scan_ready: req(bool),
  repo_access: nul(RepoAccess),
  my_access: req(ProjectAccess),
  created_at: req(str),
  updated_at: req(str),
});
const ProjectListQuery = obj("ProjectListQuery", {
  q: optNul(str),
  page: optNul(num),
  per_page: optNul(num),
});
const ArchivedProjectListQuery = obj("ArchivedProjectListQuery", {
  q: optNul(str),
  page: optNul(num),
  per_page: optNul(num),
});
const ArchivedProject = obj("ArchivedProject", {
  id: req(str),
  slug: req(str),
  name: req(str),
  repo_url: req(str),
  archived_at: req(str),
  scans: req(num),
  findings: req(num),
  active_scans: req(num),
  active_profile_runs: req(num),
  created_at: req(str),
});
const DeleteProjectParams = obj("DeleteProjectParams", {
  id: req(str),
  confirm_name: req(str),
});
const ProjectDeleted = obj("ProjectDeleted", {
  project_id: req(str),
  scans: req(num),
  findings: req(num),
});
const RepoAccessCheckAccepted = obj("RepoAccessCheckAccepted", {
  project_id: req(str),
  job_id: nul(str),
  next_manual_check_at: req(str),
});
const CreateProjectRequest = obj("CreateProjectRequest", {
  name: req(str),
  slug: optNul(str),
  description: optNul(str),
  repo_url: req(str),
  default_branch: optNul(str),
  stage_url: optNul(str),
  output_language: optNul(str),
  github_credential_id: optNul(str),
});
const UpdateProjectRequest = obj("UpdateProjectRequest", {
  name: opt(str),
  description: opt(str),
  repo_url: opt(str),
  default_branch: opt(str),
  stage_url: optNul(str),
  output_language: opt(str),
  github_credential_id: optNul(str),
});
const UpdateProjectParams = obj("UpdateProjectParams", {
  id: req(str),
  patch: req(UpdateProjectRequest),
});
const ProjectMember = obj("ProjectMember", {
  user: req(UserRef),
  level: req(MemberLevel),
  added_by: nul(UserRef),
  created_at: req(str),
  updated_at: req(str),
});
const ProjectIdParams = obj("ProjectIdParams", { project_id: req(str) });
const PutMemberParams = obj("PutMemberParams", {
  project_id: req(str),
  user_id: req(str),
  level: req(MemberLevel),
});
const MemberRefParams = obj("MemberRefParams", { project_id: req(str), user_id: req(str) });
const CredentialProjectAccess = obj("CredentialProjectAccess", {
  project_id: req(str),
  project_name: req(str),
  state: req(RepoAccessState),
  reason: nul(RepoAccessReason),
  checked_at: nul(str),
});
const GithubCredential = obj("GithubCredential", {
  id: req(str),
  name: req(str),
  description: req(str),
  token_hint: req(str),
  expires_at: nul(str),
  reported_expires_at: nul(str),
  expiry_warning: req(bool),
  check_status: req(CredentialCheckStatus),
  last_checked_at: nul(str),
  project_count: req(num),
  failing_projects: req(arrayOf(CredentialProjectAccess)),
  created_by: nul(UserRef),
  created_at: req(str),
  updated_at: req(str),
});
const CreateGithubCredentialRequest = obj("CreateGithubCredentialRequest", {
  name: req(str),
  description: optNul(str),
  token: req(str),
  expires_at: optNul(str),
});
const UpdateGithubCredentialRequest = obj("UpdateGithubCredentialRequest", {
  name: opt(str),
  description: opt(str),
  token: opt(str),
  expires_at: optNul(str),
});
const UpdateGithubCredentialParams = obj("UpdateGithubCredentialParams", {
  id: req(str),
  patch: req(UpdateGithubCredentialRequest),
});
const AuditActor = obj("AuditActor", {
  kind: req(ActorKind),
  user_id: nul(str),
  label: nul(str),
});
const AuditEntry = obj("AuditEntry", {
  id: req(num),
  occurred_at: req(str),
  actor: req(AuditActor),
  action: req(str),
  target_type: nul(str),
  target_id: nul(str),
  outcome: req(AuditOutcome),
  summary: req(json),
  ip: nul(str),
  user_agent: nul(str),
  request_id: nul(str),
});
const AuditListQuery = obj("AuditListQuery", {
  actor_id: optNul(str),
  action: optNul(str),
  target_type: optNul(str),
  target_id: optNul(str),
  from: optNul(str),
  to: optNul(str),
  before_id: optNul(num),
  limit: optNul(num),
});
const AuditListResponse = obj("AuditListResponse", {
  items: req(arrayOf(AuditEntry)),
  next_before_id: nul(num),
});
const PingParams = obj("PingParams", { nonce: opt(str) });
const PongResult = obj("PongResult", { nonce: nul(str), server_time: req(str) });
const SubscribeParams = obj("SubscribeParams", { topic: req(str) });
const SubscribeResult = obj("SubscribeResult", { subscription_id: req(str), topic: req(str) });
const UnsubscribeParams = obj("UnsubscribeParams", { subscription_id: req(str) });
const UserPage = page(User);
const ProjectPage = page(Project);
const ArchivedProjectPage = page(ArchivedProject);

// WebSocket envelopes (ws/protocol.ts).
const HelloMessageSchema = obj("HelloMessage", {
  type: req(lit("hello")),
  protocol: req(str),
  user_id: req(str),
  session_id: req(str),
  server_time: req(str),
  reauthenticated_until: nul(str),
  heartbeat_secs: req(num),
  limits: req(
    obj("Limits", {
      max_message_bytes: req(num),
      max_in_flight: req(num),
      max_subscriptions: req(num),
    }),
  ),
});
const EventMessageSchema = obj("EventMessage", {
  type: req(lit("event")),
  event: req(str),
  topic: opt(str),
  subscription_id: opt(str),
  data: req(json),
  occurred_at: req(str),
});
const ProtocolErrorMessageSchema = obj("ProtocolErrorMessage", {
  type: req(lit("error")),
  error: req(ApiErrorBody),
});
const RequestMessageSchema = obj("RequestMessage", {
  type: req(lit("request")),
  id: req(str),
  method: req(str),
  params: opt(json),
});

const COMMON = {
  UserRef,
  OkResponse,
  IdParams,
  NoParams: noParams,
  ProjectIdParams,
};
const ONBOARDING_BASE = onboardingBaseSchemas();
const STAGE2 = stage2Schemas(COMMON, ONBOARDING_BASE);
const ONBOARDING = onboardingSchemas({ ...COMMON, ...STAGE2.refs }, ONBOARDING_BASE);

export const ENUMS: readonly AnySchema[] = [...STAGE1_ENUMS, ...STAGE2.enums, ...ONBOARDING.enums];

/** Every described type, by Rust name (the keys of the fixture's `types`). */
export const TYPES = {
  ...STAGE2.types,
  ...ONBOARDING.types,
  UserRef,
  OkResponse,
  HealthResponse,
  IdParams,
  NoParams: noParams,
  FieldError,
  ApiErrorBody,
  ErrorEnvelope,
  PublicConfig,
  SetupStatusResponse,
  SetupRequest,
  LoginResponse,
  PasswordLoginRequest,
  TotpLoginRequest,
  RecoveryCodeLoginRequest,
  PasskeyChallengeResponse,
  PasskeyFinishRequest,
  ReauthRequest,
  ReauthResponse,
  CurrentUser,
  SessionInfo,
  MeResponse,
  UpdateMeRequest,
  ChangePasswordRequest,
  TotpEnrolStartResponse,
  TotpVerifyRequest,
  TotpVerifyResponse,
  RecoveryCodesStatus,
  RecoveryCodesResponse,
  SessionSummary,
  Passkey,
  PasskeyRegisterStartRequest,
  PasskeyRegisterFinishRequest,
  RenamePasskeyParams,
  User,
  "Page<User>": UserPage,
  UserListQuery,
  CreateUserRequest,
  UpdateUserRequest,
  UpdateUserParams,
  AdminResetPasswordParams,
  GithubCredentialRef,
  Project,
  "Page<Project>": ProjectPage,
  RepoAccess,
  RepoAccessAdminDetail,
  ArchivedProject,
  "Page<ArchivedProject>": ArchivedProjectPage,
  ArchivedProjectListQuery,
  DeleteProjectParams,
  ProjectDeleted,
  RepoAccessCheckAccepted,
  ProjectListQuery,
  CreateProjectRequest,
  UpdateProjectRequest,
  UpdateProjectParams,
  ProjectMember,
  ProjectIdParams,
  PutMemberParams,
  MemberRefParams,
  GithubCredential,
  CredentialProjectAccess,
  CreateGithubCredentialRequest,
  UpdateGithubCredentialRequest,
  UpdateGithubCredentialParams,
  AuditActor,
  AuditEntry,
  AuditListQuery,
  AuditListResponse,
  PingParams,
  PongResult,
  SubscribeParams,
  SubscribeResult,
  UnsubscribeParams,
  HelloMessage: HelloMessageSchema,
  EventMessage: EventMessageSchema,
  ProtocolErrorMessage: ProtocolErrorMessageSchema,
  RequestMessage: RequestMessageSchema,
} as const satisfies Record<string, AnySchema>;

// --- the method table -------------------------------------------------------------------------

const m = <P, R>(params: Schema<P>, result: Schema<R>) => ({ params, result });

export const METHOD_SCHEMAS = {
  ...STAGE2.methods,
  ...ONBOARDING.methods,
  "system.ping": m(PingParams, PongResult),
  "events.subscribe": m(SubscribeParams, SubscribeResult),
  "events.unsubscribe": m(UnsubscribeParams, OkResponse),
  "me.get": m(noParams, MeResponse),
  "me.update": m(UpdateMeRequest, MeResponse),
  "me.recovery_codes.status": m(noParams, RecoveryCodesStatus),
  "me.recovery_codes.regenerate": m(noParams, RecoveryCodesResponse),
  "me.totp.disable": m(noParams, OkResponse),
  "me.sessions.list": m(noParams, arrayOf(SessionSummary)),
  "me.sessions.revoke": m(IdParams, OkResponse),
  "me.passkeys.list": m(noParams, arrayOf(Passkey)),
  "me.passkeys.register_start": m(PasskeyRegisterStartRequest, PasskeyChallengeResponse),
  "me.passkeys.register_finish": m(PasskeyRegisterFinishRequest, Passkey),
  "me.passkeys.rename": m(RenamePasskeyParams, Passkey),
  "me.passkeys.delete": m(IdParams, OkResponse),
  "users.list": m(UserListQuery, UserPage),
  "users.get": m(IdParams, User),
  "users.create": m(CreateUserRequest, User),
  "users.update": m(UpdateUserParams, User),
  "users.delete": m(IdParams, OkResponse),
  "users.reset_password": m(AdminResetPasswordParams, OkResponse),
  "users.reset_mfa": m(IdParams, OkResponse),
  "users.unlock": m(IdParams, OkResponse),
  "projects.list": m(ProjectListQuery, ProjectPage),
  "projects.get": m(IdParams, Project),
  "projects.create": m(CreateProjectRequest, Project),
  "projects.update": m(UpdateProjectParams, Project),
  "projects.archive": m(IdParams, OkResponse),
  "projects.members.list": m(ProjectIdParams, arrayOf(ProjectMember)),
  "projects.members.put": m(PutMemberParams, ProjectMember),
  "projects.members.remove": m(MemberRefParams, OkResponse),
  "github_credentials.list": m(noParams, arrayOf(GithubCredential)),
  "github_credentials.get": m(IdParams, GithubCredential),
  "github_credentials.create": m(CreateGithubCredentialRequest, GithubCredential),
  "github_credentials.update": m(UpdateGithubCredentialParams, GithubCredential),
  "github_credentials.delete": m(IdParams, OkResponse),
  "audit_log.list": m(AuditListQuery, AuditListResponse),
  // § 35.5: archived projects and the repository access check
  "projects.archived.list": m(ArchivedProjectListQuery, ArchivedProjectPage),
  "projects.restore": m(IdParams, Project),
  "projects.delete": m(DeleteProjectParams, ProjectDeleted),
  "projects.repo_access.check": m(ProjectIdParams, RepoAccessCheckAccepted),
} satisfies Record<MethodName, { params: AnySchema; result: AnySchema }>;

// --- compile-time ties to the TypeScript types -------------------------------------------------

type Equals<A, B> =
  (<G>() => G extends A ? 1 : 2) extends <G>() => G extends B ? 1 : 2 ? true : false;
type Same<S, V> = Equals<Infer<S>, V>;
type Ts = typeof TYPES;

/** Each entry must be `true`; a `false` names the type whose description differs. */
export type _TypeChecks = {
  [K in keyof Ts]: K extends keyof Mirror ? Same<Ts[K], Mirror[K]> : "not mirrored";
};
type Mirror = Stage2Mirror &
  OnboardingMirror & {
    UserRef: T.UserRef;
    OkResponse: T.OkResponse;
    HealthResponse: T.HealthResponse;
    IdParams: T.IdParams;
    NoParams: Record<string, never> | undefined;
    FieldError: T.FieldError;
    ApiErrorBody: T.ApiErrorBody;
    ErrorEnvelope: T.ErrorEnvelope;
    PublicConfig: T.PublicConfig;
    SetupStatusResponse: T.SetupStatusResponse;
    SetupRequest: T.SetupRequest;
    LoginResponse: T.LoginResponse;
    PasswordLoginRequest: T.PasswordLoginRequest;
    TotpLoginRequest: T.TotpLoginRequest;
    RecoveryCodeLoginRequest: T.RecoveryCodeLoginRequest;
    PasskeyChallengeResponse: T.PasskeyChallengeResponse;
    PasskeyFinishRequest: T.PasskeyFinishRequest;
    ReauthRequest: T.ReauthRequest;
    ReauthResponse: T.ReauthResponse;
    CurrentUser: T.CurrentUser;
    SessionInfo: T.SessionInfo;
    MeResponse: T.MeResponse;
    UpdateMeRequest: T.UpdateMeRequest;
    ChangePasswordRequest: T.ChangePasswordRequest;
    TotpEnrolStartResponse: T.TotpEnrolStartResponse;
    TotpVerifyRequest: T.TotpVerifyRequest;
    TotpVerifyResponse: T.TotpVerifyResponse;
    RecoveryCodesStatus: T.RecoveryCodesStatus;
    RecoveryCodesResponse: T.RecoveryCodesResponse;
    SessionSummary: T.SessionSummary;
    Passkey: T.Passkey;
    PasskeyRegisterStartRequest: T.PasskeyRegisterStartRequest;
    PasskeyRegisterFinishRequest: T.PasskeyRegisterFinishRequest;
    RenamePasskeyParams: T.RenamePasskeyParams;
    User: T.User;
    "Page<User>": T.Page<T.User>;
    UserListQuery: T.UserListQuery;
    CreateUserRequest: T.CreateUserRequest;
    UpdateUserRequest: T.UpdateUserRequest;
    UpdateUserParams: T.UpdateUserParams;
    AdminResetPasswordParams: T.AdminResetPasswordParams;
    GithubCredentialRef: T.GithubCredentialRef;
    Project: T.Project;
    "Page<Project>": T.Page<T.Project>;
    RepoAccess: T.RepoAccess;
    RepoAccessAdminDetail: T.RepoAccessAdminDetail;
    ArchivedProject: T.ArchivedProject;
    "Page<ArchivedProject>": T.Page<T.ArchivedProject>;
    ArchivedProjectListQuery: T.ArchivedProjectListQuery;
    DeleteProjectParams: T.DeleteProjectParams;
    ProjectDeleted: T.ProjectDeleted;
    RepoAccessCheckAccepted: T.RepoAccessCheckAccepted;
    ProjectListQuery: T.ProjectListQuery;
    CreateProjectRequest: T.CreateProjectRequest;
    UpdateProjectRequest: T.UpdateProjectRequest;
    UpdateProjectParams: T.UpdateProjectParams;
    ProjectMember: T.ProjectMember;
    ProjectIdParams: T.ProjectIdParams;
    PutMemberParams: T.PutMemberParams;
    MemberRefParams: T.MemberRefParams;
    GithubCredential: T.GithubCredential;
    CredentialProjectAccess: T.CredentialProjectAccess;
    CreateGithubCredentialRequest: T.CreateGithubCredentialRequest;
    UpdateGithubCredentialRequest: T.UpdateGithubCredentialRequest;
    UpdateGithubCredentialParams: T.UpdateGithubCredentialParams;
    AuditActor: T.AuditActor;
    AuditEntry: T.AuditEntry;
    AuditListQuery: T.AuditListQuery;
    AuditListResponse: T.AuditListResponse;
    PingParams: T.PingParams;
    PongResult: T.PongResult;
    SubscribeParams: T.SubscribeParams;
    SubscribeResult: T.SubscribeResult;
    UnsubscribeParams: T.UnsubscribeParams;
    HelloMessage: HelloMessage;
    EventMessage: EventMessage;
    ProtocolErrorMessage: ProtocolErrorMessage;
    RequestMessage: RequestMessage;
  };
type Ms = typeof METHOD_SCHEMAS;
export type _MethodChecks = {
  [M in MethodName]: [Same<Ms[M]["params"], ParamsOf<M>>, Same<Ms[M]["result"], ResultOf<M>>];
};

type AllTrue<O> = O[keyof O] extends true | [true, true] ? true : false;
// Fails to compile when any description differs from its TypeScript type. Hover
// `_TypeChecks` / `_MethodChecks` to see which.
const _typesMatch: AllTrue<_TypeChecks> = true;
const _methodsMatch: AllTrue<_MethodChecks> = true;
void _typesMatch;
void _methodsMatch;
