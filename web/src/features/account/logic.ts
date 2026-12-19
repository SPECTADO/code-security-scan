// Pure helpers of the account screens (unit-tested in tests/account.test.tsx).

import { wsHooks } from "@/api/connection";
import { isApiError } from "@/api/errors";
import type { AuthMethod, CurrentUser, Locale, SessionSummary, UpdateMeRequest } from "@/api/types";

export interface ProfileForm {
  display_name: string;
  locale: Locale;
}

/** Only the changed fields go into `me.update`; the display name is trimmed. */
export function profilePatch(user: CurrentUser, form: ProfileForm): UpdateMeRequest {
  const patch: UpdateMeRequest = {};
  const name = form.display_name.trim();
  if (name !== user.display_name) patch.display_name = name;
  if (form.locale !== user.locale) patch.locale = form.locale;
  return patch;
}

/**
 * Whether the UI offers "turn off two-step verification". The API refuses it for administrators
 * (and for users while MFA_REQUIRED_FOR_USERS is on, which the UI cannot know in advance; that
 * `forbidden` answer is shown when it comes).
 */
export function canOfferTotpDisable(user: CurrentUser): boolean {
  return user.totp_enabled && user.role !== "admin";
}

export type PasskeySupport = "ok" | "insecure" | "unsupported";

/** Why the browser cannot create passkeys here, if it cannot (ws-protocol.md § 9). */
export function passkeySupport(
  win: { isSecureContext?: boolean; PublicKeyCredential?: unknown } | undefined = typeof window ===
  "undefined"
    ? undefined
    : (window as unknown as { isSecureContext?: boolean; PublicKeyCredential?: unknown }),
): PasskeySupport {
  if (!win) return "unsupported";
  if (!win.isSecureContext) return "insecure";
  if (typeof win.PublicKeyCredential !== "function") return "unsupported";
  return "ok";
}

export interface DeviceInfo {
  browser: string | null;
  os: string | null;
  mobile: boolean;
}

/**
 * A short, human label for a `User-Agent` string ("Chrome", "macOS"). Deliberately small: it only
 * names the common browsers and systems and falls back to `null` (the UI then shows the raw
 * string in a tooltip).
 */
export function describeUserAgent(ua: string | null): DeviceInfo {
  if (!ua) return { browser: null, os: null, mobile: false };
  const s = ua;
  let browser: string | null = null;
  if (/Edg(e|A|iOS)?\//.test(s)) browser = "Edge";
  else if (/OPR\/|Opera/.test(s)) browser = "Opera";
  else if (/Firefox\/|FxiOS\//.test(s)) browser = "Firefox";
  else if (/CriOS\/|Chrome\/|Chromium\//.test(s)) browser = "Chrome";
  else if (/Safari\//.test(s) && /Version\//.test(s)) browser = "Safari";
  else if (/^curl\//i.test(s)) browser = "curl";

  let os: string | null = null;
  if (/iPhone|iPod/.test(s)) os = "iOS";
  else if (/iPad/.test(s)) os = "iPadOS";
  else if (/Android/.test(s)) os = "Android";
  else if (/CrOS/.test(s)) os = "ChromeOS";
  else if (/Mac OS X|Macintosh/.test(s)) os = "macOS";
  else if (/Windows/.test(s)) os = "Windows";
  else if (/Linux/.test(s)) os = "Linux";

  const mobile = /Mobile|iPhone|iPod|Android/.test(s) && !/iPad/.test(s);
  return { browser, os, mobile };
}

/** Current session first, then the most recently active. */
export function sortSessions(list: SessionSummary[]): SessionSummary[] {
  return [...list].sort((a, b) => {
    if (a.current !== b.current) return a.current ? -1 : 1;
    return b.last_seen_at.localeCompare(a.last_seen_at);
  });
}

/** Distinct sign-in methods in their order of use (the server records each step). */
export function distinctMethods(methods: AuthMethod[]): AuthMethod[] {
  return methods.filter((m, i) => methods.indexOf(m) === i);
}

/**
 * Runs a REST call that may need a fresh step-up window (e.g. voluntary TOTP enrolment). On
 * `reauthentication_required` it opens the same ReauthDialog the WebSocket client uses and, when
 * confirmed, retries once; otherwise the original error is thrown.
 */
export async function withReauth<R>(
  call: () => Promise<R>,
  ask: () => Promise<boolean> = () => wsHooks.onReauthRequired(),
): Promise<R> {
  try {
    return await call();
  } catch (e) {
    if (isApiError(e) && e.code === "reauthentication_required" && (await ask())) return call();
    throw e;
  }
}
