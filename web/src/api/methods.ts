// Typed map of the `css.v1` WebSocket methods: name -> params and result.
//
// Mirrors the method catalogue in docs/api/ws-protocol.md § 8 (hand-written).
// tests/wire-contract.test.ts checks that these names, params and results equal the backend's
// method table (crates/api/src/ws/methods.rs, via the generated fixture).

import { ONBOARDING_METHOD_NAMES, type OnboardingMethods } from "./methods.onboarding";
import { STAGE2_METHOD_NAMES, type Stage2Methods } from "./methods.stage2";
import type * as T from "./types";

type NoParams = Record<string, never> | undefined;

export interface Methods extends Stage2Methods, OnboardingMethods {
  "system.ping": { params: T.PingParams; result: T.PongResult };
  "events.subscribe": { params: T.SubscribeParams; result: T.SubscribeResult };
  "events.unsubscribe": { params: T.UnsubscribeParams; result: T.OkResponse };

  "me.get": { params: NoParams; result: T.MeResponse };
  "me.update": { params: T.UpdateMeRequest; result: T.MeResponse };
  "me.recovery_codes.status": { params: NoParams; result: T.RecoveryCodesStatus };
  "me.recovery_codes.regenerate": { params: NoParams; result: T.RecoveryCodesResponse };
  "me.totp.disable": { params: NoParams; result: T.OkResponse };
  "me.sessions.list": { params: NoParams; result: T.SessionSummary[] };
  "me.sessions.revoke": { params: T.IdParams; result: T.OkResponse };
  "me.passkeys.list": { params: NoParams; result: T.Passkey[] };
  "me.passkeys.register_start": {
    params: T.PasskeyRegisterStartRequest;
    result: T.PasskeyChallengeResponse;
  };
  "me.passkeys.register_finish": { params: T.PasskeyRegisterFinishRequest; result: T.Passkey };
  "me.passkeys.rename": { params: T.RenamePasskeyParams; result: T.Passkey };
  "me.passkeys.delete": { params: T.IdParams; result: T.OkResponse };

  "users.list": { params: T.UserListQuery; result: T.Page<T.User> };
  "users.get": { params: T.IdParams; result: T.User };
  "users.create": { params: T.CreateUserRequest; result: T.User };
  "users.update": { params: T.UpdateUserParams; result: T.User };
  "users.delete": { params: T.IdParams; result: T.OkResponse };
  "users.reset_password": { params: T.AdminResetPasswordParams; result: T.OkResponse };
  "users.reset_mfa": { params: T.IdParams; result: T.OkResponse };
  "users.unlock": { params: T.IdParams; result: T.OkResponse };

  "projects.list": { params: T.ProjectListQuery; result: T.Page<T.Project> };
  "projects.get": { params: T.IdParams; result: T.Project };
  "projects.create": { params: T.CreateProjectRequest; result: T.Project };
  "projects.update": { params: T.UpdateProjectParams; result: T.Project };
  "projects.archive": { params: T.IdParams; result: T.OkResponse };
  "projects.members.list": { params: T.ProjectIdParams; result: T.ProjectMember[] };
  "projects.members.put": { params: T.PutMemberParams; result: T.ProjectMember };
  "projects.members.remove": { params: T.MemberRefParams; result: T.OkResponse };

  "github_credentials.list": { params: NoParams; result: T.GithubCredential[] };
  "github_credentials.get": { params: T.IdParams; result: T.GithubCredential };
  "github_credentials.create": {
    params: T.CreateGithubCredentialRequest;
    result: T.GithubCredential;
  };
  "github_credentials.update": {
    params: T.UpdateGithubCredentialParams;
    result: T.GithubCredential;
  };
  "github_credentials.delete": { params: T.IdParams; result: T.OkResponse };

  "audit_log.list": { params: T.AuditListQuery; result: T.AuditListResponse };
}

export type MethodName = keyof Methods;
export type ParamsOf<M extends MethodName> = Methods[M]["params"];
export type ResultOf<M extends MethodName> = Methods[M]["result"];

/** Runtime list of every method name (kept in sync with `Methods` by the type below). */
export const METHOD_NAMES = [
  "system.ping",
  "events.subscribe",
  "events.unsubscribe",
  "me.get",
  "me.update",
  "me.recovery_codes.status",
  "me.recovery_codes.regenerate",
  "me.totp.disable",
  "me.sessions.list",
  "me.sessions.revoke",
  "me.passkeys.list",
  "me.passkeys.register_start",
  "me.passkeys.register_finish",
  "me.passkeys.rename",
  "me.passkeys.delete",
  "users.list",
  "users.get",
  "users.create",
  "users.update",
  "users.delete",
  "users.reset_password",
  "users.reset_mfa",
  "users.unlock",
  "projects.list",
  "projects.get",
  "projects.create",
  "projects.update",
  "projects.archive",
  "projects.members.list",
  "projects.members.put",
  "projects.members.remove",
  "github_credentials.list",
  "github_credentials.get",
  "github_credentials.create",
  "github_credentials.update",
  "github_credentials.delete",
  "audit_log.list",
  ...STAGE2_METHOD_NAMES,
  ...ONBOARDING_METHOD_NAMES,
] as const satisfies readonly MethodName[];

// Compile-time check that METHOD_NAMES covers every key of Methods.
type Missing = Exclude<MethodName, (typeof METHOD_NAMES)[number]>;
const _exhaustive: Missing extends never ? true : Missing = true;
void _exhaustive;

/**
 * Methods whose outcome is unknown when the connection drops mid-flight. They are never retried
 * automatically; reads may be.
 */
export function isReadMethod(m: MethodName): boolean {
  return /\.(get|list|status)$/.test(m) || m === "system.ping";
}
