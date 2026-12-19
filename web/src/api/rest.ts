// REST client for the endpoints that stay REST (docs/api/ws-protocol.md § 1). Everything else
// goes over the WebSocket (`api/ws/client.ts`).

import { ApiError } from "./errors";
import type * as T from "./types";

export const API_PREFIX = "/api/v1";
export const CLIENT_HEADER_NAME = "x-requested-with";
export const CLIENT_HEADER_VALUE = "code-security-scan";

type Method = "GET" | "POST";

async function request<R>(method: Method, path: string, body?: unknown): Promise<R> {
  const headers: Record<string, string> = { accept: "application/json" };
  if (method !== "GET") headers[CLIENT_HEADER_NAME] = CLIENT_HEADER_VALUE;
  if (body !== undefined) headers["content-type"] = "application/json";
  let res: Response;
  try {
    res = await fetch(API_PREFIX + path, {
      method,
      headers,
      credentials: "same-origin",
      cache: "no-store",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("network_error");
  }
  let json: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  if (res.ok) return json as R;
  const env = json as T.ErrorEnvelope | null;
  if (env && typeof env === "object" && env.error && typeof env.error.code === "string") {
    throw ApiError.fromBody(env.error, res.status);
  }
  throw new ApiError("unexpected_response", { status: res.status });
}

const get = <R>(path: string) => request<R>("GET", path);
const post = <R>(path: string, body?: unknown) => request<R>("POST", path, body);

export const rest = {
  health: () => get<T.HealthResponse>("/health"),
  config: () => get<T.PublicConfig>("/config"),
  setupStatus: () => get<T.SetupStatusResponse>("/setup/status"),
  setup: (body: T.SetupRequest) => post<T.LoginResponse>("/setup", body),

  login: (body: T.PasswordLoginRequest) => post<T.LoginResponse>("/auth/login", body),
  loginTotp: (body: T.TotpLoginRequest) => post<T.LoginResponse>("/auth/login/totp", body),
  loginRecoveryCode: (body: T.RecoveryCodeLoginRequest) =>
    post<T.LoginResponse>("/auth/login/recovery-code", body),
  loginPasskeyStart: () => post<T.PasskeyChallengeResponse>("/auth/login/passkey/start"),
  loginPasskeyFinish: (body: T.PasskeyFinishRequest) =>
    post<T.LoginResponse>("/auth/login/passkey/finish", body),
  passkeyStart: () => post<T.PasskeyChallengeResponse>("/auth/passkey/start"),
  passkeyFinish: (body: T.PasskeyFinishRequest) =>
    post<T.LoginResponse>("/auth/passkey/finish", body),
  logout: () => post<T.OkResponse>("/auth/logout"),

  reauth: (body: T.ReauthRequest) => post<T.ReauthResponse>("/auth/reauth", body),
  reauthPasskeyStart: () => post<T.PasskeyChallengeResponse>("/auth/reauth/passkey/start"),
  reauthPasskeyFinish: (body: T.PasskeyFinishRequest) =>
    post<T.ReauthResponse>("/auth/reauth/passkey/finish", body),

  me: () => get<T.MeResponse>("/me"),
  changePassword: (body: T.ChangePasswordRequest) => post<T.LoginResponse>("/me/password", body),
  totpEnrol: () => post<T.TotpEnrolStartResponse>("/me/totp/enrol"),
  totpVerify: (body: T.TotpVerifyRequest) => post<T.TotpVerifyResponse>("/me/totp/verify", body),
};

export type SessionProbe =
  | { kind: "none" }
  | { kind: "pending"; me: T.MeResponse }
  | { kind: "full"; me: T.MeResponse };

/**
 * Session bootstrap: `GET /me` tells whether there is a session and in which state. Used at start
 * and after every failed or ended WebSocket connection (browsers hide the handshake status).
 */
export async function probeSession(): Promise<SessionProbe> {
  try {
    const me = await rest.me();
    return me.session.state === "full" ? { kind: "full", me } : { kind: "pending", me };
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return { kind: "none" };
    throw e;
  }
}
