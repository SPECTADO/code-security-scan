// Pure helpers of the administration screens (users, GitHub credentials, audit log).
// Kept free of React so they are unit-tested directly (tests/admin.test.tsx).

import type {
  AuditEntry,
  AuditListQuery,
  CredentialCheckStatus,
  GlobalRole,
  Locale,
  Project,
  UpdateUserRequest,
  User,
} from "@/api/types";

// --- passwords ---------------------------------------------------------------------------------

// No look-alike characters (0/O, 1/l/I), so a password read aloud or copied by hand survives.
const PASSWORD_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!@#%+=";

/**
 * A random password from the Web Crypto RNG (rejection sampling, so every character is equally
 * likely). Used for initial and reset passwords that an administrator hands to someone else; the
 * user must choose their own at the next sign-in (`password_change_required`).
 */
export function generatePassword(length = 20, rng: Crypto = globalThis.crypto): string {
  const n = PASSWORD_ALPHABET.length;
  const limit = 256 - (256 % n);
  const out: string[] = [];
  const buf = new Uint8Array(length * 2);
  while (out.length < length) {
    rng.getRandomValues(buf);
    for (const b of buf) {
      if (b < limit) out.push(PASSWORD_ALPHABET.charAt(b % n));
      if (out.length === length) break;
    }
  }
  return out.join("");
}

// --- users -------------------------------------------------------------------------------------

export type UserStatus = "active" | "disabled" | "locked" | "password_pending";

/** The single most important state of an account, for the list badge. */
export function userStatus(u: User, now: number = Date.now()): UserStatus {
  if (u.disabled) return "disabled";
  if (isLocked(u, now)) return "locked";
  if (u.password_change_required) return "password_pending";
  return "active";
}

export function isLocked(u: Pick<User, "locked_until">, now: number = Date.now()): boolean {
  return u.locked_until !== null && new Date(u.locked_until).getTime() > now;
}

export interface UserForm {
  display_name: string;
  email: string;
  role: GlobalRole;
  locale: Locale;
}

export function userForm(u: User): UserForm {
  return { display_name: u.display_name, email: u.email ?? "", role: u.role, locale: u.locale };
}

/** Only changed fields go into the patch; an emptied e-mail is sent as `null` (clear). */
export function buildUserPatch(u: User, f: UserForm): UpdateUserRequest {
  const patch: UpdateUserRequest = {};
  if (f.display_name.trim() !== u.display_name) patch.display_name = f.display_name.trim();
  const email = f.email.trim();
  if (email !== (u.email ?? "")) patch.email = email || null;
  if (f.role !== u.role) patch.role = f.role;
  if (f.locale !== u.locale) patch.locale = f.locale;
  return patch;
}

/** What the UI offers for a target account. The API enforces the same rules and decides. */
export interface UserCapabilities {
  self: boolean;
  /** Bootstrap admin: not deletable, not disablable, not demotable, no password/MFA reset. */
  protectedAdmin: boolean;
  canChangeRole: boolean;
  canDisable: boolean;
  canDelete: boolean;
  canResetPassword: boolean;
  canResetMfa: boolean;
}

export function userCapabilities(u: User, meId: string): UserCapabilities {
  const self = u.id === meId;
  const protectedAdmin = u.is_bootstrap_admin;
  const blocked = self || protectedAdmin;
  return {
    self,
    protectedAdmin,
    canChangeRole: !blocked,
    canDisable: !blocked,
    canDelete: !blocked,
    canResetPassword: !blocked && u.auth_source === "local",
    canResetMfa: !blocked,
  };
}

// --- GitHub credentials ------------------------------------------------------------------------

export type Tone = "ok" | "warn" | "error" | "neutral" | "info";

export const CHECK_TONE: Record<CredentialCheckStatus, Tone> = {
  ok: "ok",
  unchecked: "neutral",
  insufficient_permissions: "warn",
  invalid: "error",
  expired: "error",
};

/** `expired` when the expiry is in the past, `soon` within the warning window, else `ok`/`none`. */
export function expiryState(
  expiresAt: string | null,
  warning: boolean,
  now: number = Date.now(),
): "none" | "ok" | "soon" | "expired" {
  if (!expiresAt) return "none";
  if (new Date(expiresAt).getTime() <= now) return "expired";
  return warning ? "soon" : "ok";
}

/** Projects grouped by the id of their GitHub credential (admins see the credential ref). */
export function projectsByCredential(projects: Project[]): Map<string, Project[]> {
  const out = new Map<string, Project[]>();
  for (const p of projects) {
    const id = p.github_credential?.id;
    if (!id) continue;
    const list = out.get(id) ?? [];
    list.push(p);
    out.set(id, list);
  }
  return out;
}

/** `<input type=date>` value (local calendar day) -> RFC 3339 at 00:00 UTC of that day. */
export function dateInputToRfc3339(v: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return null;
  return `${v}T00:00:00Z`;
}

/** RFC 3339 -> `<input type=date>` value (the UTC calendar day). */
export function rfc3339ToDateInput(v: string | null): string {
  if (!v) return "";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return "";
  return d.toISOString().slice(0, 10);
}

// --- audit log ---------------------------------------------------------------------------------

/** Canonical action names (`api_types::audit::actions`), grouped by their prefix. */
export const AUDIT_ACTIONS = [
  "auth.login.password",
  "auth.login.totp",
  "auth.login.recovery_code",
  "auth.login.passkey",
  "auth.login.passwordless",
  "auth.lockout",
  "auth.logout",
  "auth.reauth",
  "auth.session.revoked",
  "auth.password.changed",
  "auth.totp.enrolled",
  "auth.totp.disabled",
  "auth.recovery_codes.regenerated",
  "auth.passkey.registered",
  "auth.passkey.renamed",
  "auth.passkey.deleted",
  "setup.token.issued",
  "setup.completed",
  "user.created",
  "user.updated",
  "user.role.changed",
  "user.disabled",
  "user.enabled",
  "user.deleted",
  "user.password.reset",
  "user.mfa.reset",
  "user.unlocked",
  "user.preferences.updated",
  "project.created",
  "project.updated",
  "project.archived",
  "project.member.set",
  "project.member.removed",
  "github_credential.created",
  "github_credential.updated",
  "github_credential.token_replaced",
  "github_credential.deleted",
  "secrets.reencrypted",
  // stage 2 (docs/design/stage2.md § 23)
  "llm_connector.create",
  "llm_connector.update",
  "llm_connector.delete",
  "llm_connector.test",
  "llm_model.create",
  "llm_model.update",
  "llm_model.delete",
  "llm_model.import_prices",
  "agent_config.update",
  "agent_config.delete",
  "scan_settings.update",
  "project.scan_config.update",
  "project.registry.create",
  "project.registry.update",
  "project.registry.delete",
  "project.repo_visibility_change",
  "scan_schedule.create",
  "scan_schedule.update",
  "scan_schedule.delete",
  "scan.start",
  "scan.cancel",
  "scan.continue",
  "scan.finish",
  "scan.schedule_skipped",
  "finding.state_change",
  "finding.assign",
  "finding.comment",
  "finding.reverify",
  "finding.resolve_review",
  "finding.severity_propose",
  "finding.severity_decide",
  "finding.severity_withdraw",
  "finding.created",
  "finding.fixed",
  "finding.regression",
  "finding.dismissed",
  "threat_model.propose",
  "threat_model.approve",
  "threat_model.reject",
  "threat_model.edit",
  "threat_model.change_request.create",
  "threat_model.change_request.decide",
  "verdict_cache.invalidate",
  "llm_payload.view",
  "sandbox.create",
  "sandbox.destroy",
  "bench.run",
  "llm_connector.list_models",
  "llm_model.import",
  "llm_probe.finish",
  "llm_model.out",
  "llm_connector.out",
  "llm_model.back",
  "llm_connector.back",
  "llm_model.put_back",
  "llm_connector.put_back",
  "llm_settings.update",
  "llm_model.evaluate",
  "llm_model.evaluate_missing",
  "llm_model.evaluation_cancel",
  "llm_assignment.propose",
  "llm_assignment.apply",
  "llm_assignment.discard",
  "llm_assignment.auto_propose",
  "llm_decision_model.set",
  "llm_assignment.remove",
  "llm_connector.clear_failure",
  "project.profile_refresh",
  "project.profile_cancel",
  "project.profile_model_run",
  "scan.auto_start",
  "scan.auto_skipped",
  // archived projects and the repository access check (docs/design/stage2.md § 35)
  "project.restored",
  "project.deleted",
  "project.repo_access_check",
  "project.repo_access_change",
  "github_credential.check",
] as const;

export type AuditAction = (typeof AUDIT_ACTIONS)[number];

export const AUDIT_GROUPS = [
  "auth",
  "setup",
  "user",
  "project",
  "github_credential",
  "secrets",
  "llm_connector",
  "llm_model",
  "agent_config",
  "scan_settings",
  "scan_schedule",
  "scan",
  "finding",
  "threat_model",
  "verdict_cache",
  "llm_payload",
  "sandbox",
  "bench",
  "llm_probe",
  "llm_setup",
  "llm_settings",
  "llm_assignment",
  "llm_decision_model",
];

export const AUDIT_TARGET_TYPES = [
  "user",
  "project",
  "github_credential",
  "session",
  "passkey",
  "setup_token",
] as const;

export function isKnownAction(a: string): a is AuditAction {
  return (AUDIT_ACTIONS as readonly string[]).includes(a);
}

export interface AuditFilters {
  action: string;
  actor_id: string;
  target_type: string;
  target_id: string;
  from: string;
  to: string;
}

export const EMPTY_AUDIT_FILTERS: AuditFilters = {
  action: "",
  actor_id: "",
  target_type: "",
  target_id: "",
  from: "",
  to: "",
};

const FILTER_KEYS = Object.keys(EMPTY_AUDIT_FILTERS) as (keyof AuditFilters)[];

export function auditFiltersFromParams(p: URLSearchParams): AuditFilters {
  const f = { ...EMPTY_AUDIT_FILTERS };
  for (const k of FILTER_KEYS) f[k] = p.get(k)?.trim() ?? "";
  return f;
}

export function auditFiltersToParams(f: AuditFilters): URLSearchParams {
  const p = new URLSearchParams();
  for (const k of FILTER_KEYS) if (f[k]) p.set(k, f[k]);
  return p;
}

export function activeFilterCount(f: AuditFilters): number {
  return FILTER_KEYS.filter((k) => f[k] !== "").length;
}

/** Converts a local calendar day (`YYYY-MM-DD`) to the start (or the end) of that day, as UTC. */
function localDayBoundary(day: string, end: boolean): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!m) return null;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]) + (end ? 1 : 0));
  if (Number.isNaN(d.getTime())) return null;
  if (end) d.setMilliseconds(-1);
  return d.toISOString();
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** UI filters -> `AuditListQuery` (dates are whole local days, inclusive). */
export function auditQuery(f: AuditFilters, limit: number): AuditListQuery {
  const q: AuditListQuery = { limit };
  if (f.action) q.action = f.action;
  if (f.actor_id && UUID_RE.test(f.actor_id)) q.actor_id = f.actor_id;
  if (f.target_type) q.target_type = f.target_type;
  if (f.target_id) q.target_id = f.target_id;
  const from = f.from ? localDayBoundary(f.from, false) : null;
  const to = f.to ? localDayBoundary(f.to, true) : null;
  if (from) q.from = from;
  if (to) q.to = to;
  return q;
}

export interface SummaryLine {
  path: string;
  value: string;
}

/**
 * Flattens the structured audit summary into `path: value` lines for display as plain text.
 * Never interprets the content as markup: React renders the strings as text nodes.
 */
export function flattenSummary(value: unknown, maxLines = 200): SummaryLine[] {
  const out: SummaryLine[] = [];
  const walk = (v: unknown, path: string, depth: number) => {
    if (out.length >= maxLines) return;
    if (v === null || v === undefined) {
      out.push({ path, value: "null" });
    } else if (Array.isArray(v)) {
      if (v.length === 0) out.push({ path, value: "[]" });
      else if (depth > 6) out.push({ path, value: JSON.stringify(v) });
      else for (let i = 0; i < v.length; i++) walk(v[i], `${path}[${i}]`, depth + 1);
    } else if (typeof v === "object") {
      const entries = Object.entries(v as Record<string, unknown>);
      if (entries.length === 0) out.push({ path, value: "{}" });
      else if (depth > 6) out.push({ path, value: JSON.stringify(v) });
      else for (const [k, x] of entries) walk(x, path ? `${path}.${k}` : k, depth + 1);
    } else {
      out.push({ path, value: String(v) });
    }
  };
  walk(value, "", 0);
  return out.map((l) => ({ path: l.path || "value", value: l.value }));
}

/**
 * A human label of the target from the summary (`name` or `username`, at the top level or in
 * `after` / `before`), if it has one.
 */
export function summaryLabel(summary: unknown): string | null {
  const own = (x: unknown): string | null => {
    if (!x || typeof x !== "object" || Array.isArray(x)) return null;
    const o = x as Record<string, unknown>;
    for (const k of ["name", "username"]) {
      const v = o[k];
      if (typeof v === "string" && v) return v;
    }
    return null;
  };
  if (!summary || typeof summary !== "object" || Array.isArray(summary)) return null;
  // Updates record `{ before, after }` with the changed fields: a rename names the target too.
  const o = summary as Record<string, unknown>;
  return own(o) ?? own(o.after) ?? own(o.before);
}

/** Local `YYYY-MM-DD` of a timestamp. */
export function localDay(iso: string | number | Date): string {
  const d = new Date(iso);
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${d.getFullYear()}-${mm}-${dd}`;
}

export interface DayBucket {
  day: string;
  total: number;
  failed: number;
}

/**
 * Entries per local day over the span the loaded entries cover (at most `maxDays`, ending with the
 * newest entry's day). Counts only what is loaded: no extra API calls.
 */
export function bucketByDay(entries: AuditEntry[], maxDays = 14): DayBucket[] {
  if (entries.length === 0) return [];
  const times = entries.map((e) => new Date(e.occurred_at).getTime());
  const newest = new Date(Math.max(...times));
  const oldest = new Date(Math.min(...times));
  const days: DayBucket[] = [];
  const cursor = new Date(newest.getFullYear(), newest.getMonth(), newest.getDate());
  const stop = new Date(oldest.getFullYear(), oldest.getMonth(), oldest.getDate());
  while (days.length < maxDays && cursor >= stop) {
    days.unshift({ day: localDay(cursor), total: 0, failed: 0 });
    cursor.setDate(cursor.getDate() - 1);
  }
  const index = new Map(days.map((d, i) => [d.day, i]));
  for (const e of entries) {
    const i = index.get(localDay(e.occurred_at));
    if (i === undefined) continue;
    const b = days[i];
    if (!b) continue;
    b.total++;
    if (e.outcome !== "success") b.failed++;
  }
  return days;
}
