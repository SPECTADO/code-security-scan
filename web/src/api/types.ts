// Wire types of the `/api/v1` REST endpoints and the `css.v1` WebSocket protocol.
//
// HAND-WRITTEN MIRROR of `crates/api-types` (docs/frontend.md § Types). Every change here must
// match the Rust type of the same name; never invent a field. The contract test keeps them in
// step: `src/api/schema.ts` describes each type as data (tied to these types at compile time),
// and `tests/wire-contract.test.ts` checks it against examples the backend writes to
// `tests/fixtures/wire-contract.json` (`crates/api/tests/wire_contract.rs`).
//
// Conventions: UUIDs and RFC 3339 timestamps are `string`; `serde_json::Value` is `unknown`;
// a Rust `Option<T>` that is always serialised is `T | null`; one that is skipped when `None` is
// an optional property; a PATCH field with `double_option` is `T | null` and optional (absent =
// unchanged, `null` = clear).

export type Uuid = string;
export type Timestamp = string;

// --- common ---------------------------------------------------------------------------------

export type GlobalRole = "admin" | "user";
export type MemberLevel = "reader" | "resolver";
export type ProjectAccess = "reader" | "resolver" | "admin";
export type Locale = "en" | "cs";
/** Result of the anonymous GitHub check (ADR 0039). */
export type RepoVisibility = "unknown" | "public" | "private_or_missing";
/** Repository access check with the assigned token (ADR 0052, § 35.1). */
export type RepoAccessState =
  | "unchecked"
  | "ok"
  | "token_invalid"
  | "repo_not_visible"
  | "rate_limited"
  | "unreachable";
/** General reason of a failing access state, shown to every member (§ 35.1). */
export type RepoAccessReason = "missing_permission_or_approval" | "sso_required" | "token_expired";
export const LOCALES: readonly Locale[] = ["en", "cs"] as const;

export interface Page<T> {
  items: T[];
  page: number;
  per_page: number;
  total: number;
}

export interface UserRef {
  id: Uuid;
  username: string;
  display_name: string;
}

export interface OkResponse {
  ok: boolean;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  version: string;
  database: boolean;
}

// --- error ----------------------------------------------------------------------------------

export type ErrorCode =
  | "bad_request"
  | "validation_failed"
  | "password_policy"
  | "unauthenticated"
  | "invalid_credentials"
  | "invalid_totp"
  | "invalid_recovery_code"
  | "passkey_failed"
  | "invalid_setup_token"
  | "forbidden"
  | "second_factor_required"
  | "totp_enrolment_required"
  | "password_change_required"
  | "csrf_rejected"
  | "reauthentication_required"
  | "not_found"
  | "request_timeout"
  | "conflict"
  | "setup_already_completed"
  | "last_admin"
  | "bootstrap_admin_protected"
  | "payload_too_large"
  | "account_locked"
  | "too_many_requests"
  | "internal"
  | "not_implemented"
  | "service_unavailable"
  | "unknown_method"
  | "tls_required";

export interface FieldError {
  field: string;
  reason: string;
}

export interface ApiErrorBody {
  code: ErrorCode;
  message: string;
  fields?: FieldError[];
  retry_after_seconds?: number;
  request_id?: string;
}

export interface ErrorEnvelope {
  error: ApiErrorBody;
}

// --- config (new, ws-protocol.md § 9) ---------------------------------------------------------

export interface PublicConfig {
  insecure_transport_allowed: boolean;
  supported_locales: Locale[];
  ws_path: string;
  ws_protocol: string;
  reauth_window_secs: number;
  /** `LLM_LOCALHOST_IS_DOCKER_HOST=true` (ADR 0056): loopback LLM addresses go to the Docker host. */
  llm_localhost_is_docker_host: boolean;
}

// --- setup ----------------------------------------------------------------------------------

export interface SetupStatusResponse {
  initialized: boolean;
  supported_locales: Locale[];
}

export interface SetupRequest {
  setup_token: string;
  username: string;
  display_name: string;
  email?: string | null;
  password: string;
  locale?: Locale;
}

// --- auth -----------------------------------------------------------------------------------

export type SessionState =
  | "pending_second_factor"
  | "pending_totp_enrolment"
  | "pending_password_change"
  | "full";

export type AuthMethod = "password" | "totp" | "recovery_code" | "passkey" | "setup_token" | "oidc";
export type SecondFactorMethod = "totp" | "recovery_code" | "passkey";

export interface LoginResponse {
  status: SessionState;
  second_factor_methods?: SecondFactorMethod[];
  me?: MeResponse;
}

export interface PasswordLoginRequest {
  username: string;
  password: string;
}

export interface TotpLoginRequest {
  code: string;
}

export interface RecoveryCodeLoginRequest {
  code: string;
}

export interface PasskeyChallengeResponse {
  challenge_id: Uuid;
  options: unknown;
}

export interface PasskeyFinishRequest {
  challenge_id: Uuid;
  credential: unknown;
}

export type ReauthRequest =
  | { method: "password"; password: string }
  | { method: "totp"; code: string };

export interface ReauthResponse {
  reauthenticated_until: Timestamp;
}

export const REAUTH_WINDOW_SECS = 600;

// --- me -------------------------------------------------------------------------------------

export type AuthSource = "local" | "oidc";

export interface CurrentUser {
  id: Uuid;
  username: string;
  display_name: string;
  email: string | null;
  role: GlobalRole;
  locale: Locale;
  auth_source: AuthSource;
  is_bootstrap_admin: boolean;
  totp_enabled: boolean;
  passkey_count: number;
  recovery_codes_remaining: number;
  password_change_required: boolean;
}

export interface SessionInfo {
  id: Uuid;
  state: SessionState;
  auth_methods: AuthMethod[];
  created_at: Timestamp;
  expires_at: Timestamp;
}

export interface MeResponse {
  user: CurrentUser;
  session: SessionInfo;
}

export interface UpdateMeRequest {
  display_name?: string;
  locale?: Locale;
}

export interface ChangePasswordRequest {
  current_password: string;
  new_password: string;
}

export interface TotpEnrolStartResponse {
  secret_base32: string;
  otpauth_uri: string;
  issuer: string;
  account_name: string;
  digits: number;
  period_seconds: number;
  algorithm: string;
}

export interface TotpVerifyRequest {
  code: string;
}

export interface TotpVerifyResponse {
  recovery_codes: string[];
  login: LoginResponse;
}

export interface RecoveryCodesStatus {
  remaining: number;
  generated_at: Timestamp | null;
}

export interface RecoveryCodesResponse {
  codes: string[];
}

export interface SessionSummary {
  id: Uuid;
  current: boolean;
  state: SessionState;
  auth_methods: AuthMethod[];
  created_at: Timestamp;
  last_seen_at: Timestamp;
  expires_at: Timestamp;
  ip: string | null;
  user_agent: string | null;
}

// --- passkeys -------------------------------------------------------------------------------

export interface Passkey {
  id: Uuid;
  name: string;
  backed_up: boolean;
  created_at: Timestamp;
  last_used_at: Timestamp | null;
}

export interface PasskeyRegisterStartRequest {
  name: string;
}

export interface PasskeyRegisterFinishRequest {
  challenge_id: Uuid;
  credential: unknown;
}

// --- users ----------------------------------------------------------------------------------

export interface User {
  id: Uuid;
  username: string;
  display_name: string;
  email: string | null;
  role: GlobalRole;
  locale: Locale;
  auth_source: AuthSource;
  is_bootstrap_admin: boolean;
  disabled: boolean;
  locked_until: Timestamp | null;
  password_change_required: boolean;
  totp_enabled: boolean;
  passkey_count: number;
  last_login_at: Timestamp | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface UserListQuery {
  q?: string | null;
  role?: GlobalRole | null;
  include_disabled?: boolean;
  page?: number | null;
  per_page?: number | null;
}

export interface CreateUserRequest {
  username: string;
  display_name: string;
  email?: string | null;
  role: GlobalRole;
  locale?: Locale;
  initial_password: string;
}

export interface UpdateUserRequest {
  display_name?: string;
  email?: string | null;
  role?: GlobalRole;
  locale?: Locale;
  disabled?: boolean;
}

// --- projects -------------------------------------------------------------------------------

export interface GithubCredentialRef {
  id: Uuid;
  name: string;
}

export interface Project {
  id: Uuid;
  slug: string;
  name: string;
  description: string;
  repo_url: string;
  default_branch: string;
  stage_url: string | null;
  output_language: string;
  github_credential: GithubCredentialRef | null;
  /** Anonymous check by the worker (ADR 0039); `public` needs no credential. */
  repo_visibility: RepoVisibility;
  repo_visibility_checked_at: Timestamp | null;
  /**
   * A scan can start: a credential whose access check does not fail, or no credential and a
   * verified public repository (or a bench project).
   */
  scan_ready: boolean;
  /** Access check with the assigned credential (§ 35.1); `null` without a credential. */
  repo_access: RepoAccess | null;
  my_access: ProjectAccess;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** Admin-only details of the access check (§ 35.1). */
export interface RepoAccessAdminDetail {
  credential: GithubCredentialRef;
  http_status: number | null;
  token_expires_at: Timestamp | null;
  expiry_warning: boolean;
}

/** Result of the access check; `admin` only for instance admins (§ 35.1). */
export interface RepoAccess {
  state: RepoAccessState;
  reason: RepoAccessReason | null;
  checked_at: Timestamp | null;
  may_check: boolean;
  next_manual_check_at: Timestamp | null;
  admin: RepoAccessAdminDetail | null;
}

/** `projects.archived.list` params (admin, § 35.2). */
export interface ArchivedProjectListQuery {
  q?: string | null;
  page?: number | null;
  per_page?: number | null;
}

/** An archived project (admin, § 35.2). */
export interface ArchivedProject {
  id: Uuid;
  slug: string;
  name: string;
  repo_url: string;
  archived_at: Timestamp;
  scans: number;
  findings: number;
  active_scans: number;
  active_profile_runs: number;
  created_at: Timestamp;
}

/** `projects.delete` params (admin + step-up, § 35.2). */
export interface DeleteProjectParams {
  id: Uuid;
  confirm_name: string;
}

export interface ProjectDeleted {
  project_id: Uuid;
  scans: number;
  findings: number;
}

/** `projects.repo_access.check` result (§ 35.1). */
export interface RepoAccessCheckAccepted {
  project_id: Uuid;
  job_id: Uuid | null;
  next_manual_check_at: Timestamp;
}

export interface ProjectListQuery {
  q?: string | null;
  page?: number | null;
  per_page?: number | null;
}

export interface CreateProjectRequest {
  name: string;
  slug?: string | null;
  description?: string | null;
  repo_url: string;
  default_branch?: string | null;
  stage_url?: string | null;
  output_language?: string | null;
  github_credential_id?: Uuid | null;
}

export interface UpdateProjectRequest {
  name?: string;
  description?: string;
  repo_url?: string;
  default_branch?: string;
  /** `null` clears it. */
  stage_url?: string | null;
  output_language?: string;
  /** `null` unassigns the credential. */
  github_credential_id?: Uuid | null;
}

// --- members --------------------------------------------------------------------------------

export interface ProjectMember {
  user: UserRef;
  level: MemberLevel;
  added_by: UserRef | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

// --- github credentials ---------------------------------------------------------------------

export type CredentialCheckStatus =
  | "unchecked"
  | "ok"
  | "insufficient_permissions"
  | "invalid"
  | "expired";

export interface GithubCredential {
  id: Uuid;
  name: string;
  description: string;
  token_hint: string;
  expires_at: Timestamp | null;
  /** Expiry GitHub reported for the token at its last check (§ 35.1). */
  reported_expires_at: Timestamp | null;
  expiry_warning: boolean;
  check_status: CredentialCheckStatus;
  last_checked_at: Timestamp | null;
  project_count: number;
  /** Projects of this credential whose access check fails (§ 35.1). */
  failing_projects: CredentialProjectAccess[];
  created_by: UserRef | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface CredentialProjectAccess {
  project_id: Uuid;
  project_name: string;
  state: RepoAccessState;
  reason: RepoAccessReason | null;
  checked_at: Timestamp | null;
}

export interface CreateGithubCredentialRequest {
  name: string;
  description?: string | null;
  token: string;
  expires_at?: Timestamp | null;
}

export interface UpdateGithubCredentialRequest {
  name?: string;
  description?: string;
  token?: string;
  expires_at?: Timestamp | null;
}

// --- audit ----------------------------------------------------------------------------------

export type AuditActorKind = "user" | "system" | "cli" | "anonymous";
export type AuditOutcome = "success" | "failure" | "denied";

export interface AuditActor {
  kind: AuditActorKind;
  user_id: Uuid | null;
  label: string | null;
}

export interface AuditEntry {
  id: number;
  occurred_at: Timestamp;
  actor: AuditActor;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: AuditOutcome;
  summary: unknown;
  ip: string | null;
  user_agent: string | null;
  request_id: string | null;
}

export interface AuditListQuery {
  actor_id?: Uuid | null;
  action?: string | null;
  target_type?: string | null;
  target_id?: string | null;
  from?: Timestamp | null;
  to?: Timestamp | null;
  before_id?: number | null;
  limit?: number | null;
}

export interface AuditListResponse {
  items: AuditEntry[];
  next_before_id: number | null;
}

// --- WebSocket params wrappers (new, ws-protocol.md § 8) ---------------------------------------

export interface IdParams {
  id: Uuid;
}
export interface PingParams {
  nonce?: string;
}
export interface PongResult {
  nonce: string | null;
  server_time: Timestamp;
}
export interface SubscribeParams {
  topic: string;
}
export interface SubscribeResult {
  subscription_id: string;
  topic: string;
}
export interface UnsubscribeParams {
  subscription_id: string;
}
export interface RenamePasskeyParams {
  id: Uuid;
  name: string;
}
export interface UpdateUserParams {
  id: Uuid;
  patch: UpdateUserRequest;
}
export interface AdminResetPasswordParams {
  id: Uuid;
  new_password: string;
}
export interface UpdateProjectParams {
  id: Uuid;
  patch: UpdateProjectRequest;
}
export interface ProjectIdParams {
  project_id: Uuid;
}
export interface PutMemberParams {
  project_id: Uuid;
  user_id: Uuid;
  level: MemberLevel;
}
export interface MemberRefParams {
  project_id: Uuid;
  user_id: Uuid;
}
export interface UpdateGithubCredentialParams {
  id: Uuid;
  patch: UpdateGithubCredentialRequest;
}

// Stage-2 wire types live in their own file; re-exported so features import from one place.
export * from "./types.onboarding";
export * from "./types.stage2";
