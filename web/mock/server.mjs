#!/usr/bin/env node
// Development mock of the backend for the web UI: the remaining REST endpoints and the `css.v1`
// WebSocket protocol (docs/api/ws-protocol.md), in plain Node with built-in modules only.
//
// NOT PART OF THE PRODUCT. It is never imported by `src/` and never included in `dist/`.
// It checks a subset of the real rules (session states, roles, project membership, CSRF header,
// Origin) so the UI can be developed and tested headless; the real backend remains the authority.
//
// Usage:
//   node mock/server.mjs [--port 18788] [--setup-token dev-setup-token] [--seed-admin]
//                        [--insecure] [--static dist] [--tls-cert f --tls-key f] [--latency ms]
//                        [--mfa-required]   (MFA_REQUIRED_FOR_USERS: users cannot turn TOTP off)
//
// Accounts (password / TOTP code `123456` for every account with TOTP):
//   admin / admin-password-1    created by the setup flow, or pre-seeded with --seed-admin
//   alice / alice-password-1    user with a passkey (credential id "alice-passkey-1")
//   bob   / bob-temp-password   user who must change the password
//   carol, dave, erin, frank / <name>-password-1   plain users

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { extname, join, normalize, resolve } from "node:path";
import { createLlmSettingsMock } from "./llm-settings.mjs";
import { createOnboardingMock } from "./onboarding.mjs";
import { createScanMock } from "./scans-findings.mjs";
import { createStage2AdminMock } from "./stage2-admin.mjs";
import { createTargetedMock } from "./targeted.mjs";

// --- options ------------------------------------------------------------------------------------

const args = process.argv.slice(2);
const opt = (name, def) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : def;
};
const flag = (name) => args.includes(`--${name}`);
const PORT = Number(opt("port", "18788"));
const SETUP_TOKEN = opt("setup-token", "dev-setup-token");
const STATIC_DIR = opt("static", null) ? resolve(opt("static")) : null;
const LATENCY = Number(opt("latency", "0"));
const INSECURE = flag("insecure");
const MFA_REQUIRED = flag("mfa-required");
const TLS = opt("tls-cert", null)
  ? { cert: readFileSync(opt("tls-cert")), key: readFileSync(opt("tls-key")) }
  : null;
const COOKIE = TLS ? "__Host-css_session" : "css_session";
const TOTP_CODE = "123456";
const TOTP_SECRET = "JBSWY3DPEHPK3PXP";
const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

// --- data ---------------------------------------------------------------------------------------

const now = () => new Date().toISOString();
const ago = (days) => new Date(Date.now() - days * 86400000).toISOString();

const users = [];
const sessions = new Map(); // token -> session
const projects = [];
const members = new Map(); // project id -> [{user_id, level, added_by, created_at, updated_at}]
const credentials = [];
const challenges = new Map();
const sockets = new Set();

function mkUser(username, display_name, role, password, extra = {}) {
  const u = {
    id: randomUUID(),
    username,
    display_name,
    email: `${username}@example.test`,
    role,
    locale: "en",
    auth_source: "local",
    is_bootstrap_admin: false,
    disabled: false,
    locked_until: null,
    password,
    password_change_required: false,
    totp_enabled: false,
    totp_pending: false,
    passkeys: [],
    recovery_codes: [],
    last_login_at: null,
    created_at: ago(40),
    updated_at: ago(3),
    ...extra,
  };
  users.push(u);
  return u;
}

function seed() {
  const alice = mkUser("alice", "Alice Nováková", "user", "alice-password-1");
  alice.passkeys.push({
    id: randomUUID(),
    name: "MacBook Touch ID",
    credential_id: b64url(Buffer.from("alice-passkey-1")),
    backed_up: true,
    created_at: ago(20),
    last_used_at: ago(1),
  });
  mkUser("bob", "Bob Dvořák", "user", "bob-temp-password", { password_change_required: true });
  const carol = mkUser("carol", "Carol Svobodová", "user", "carol-password-1");
  const dave = mkUser("dave", "Dave Černý", "user", "dave-password-1");
  const erin = mkUser("erin", "Erin Procházková", "user", "erin-password-1");
  mkUser("frank", "Frank Kučera", "user", "frank-password-1");

  const c1 = {
    id: randomUUID(),
    name: "acme-readonly",
    description: "Read-only PAT for the acme organisation",
    token_hint: "x9Qz",
    expires_at: ago(-120),
    expiry_warning: false,
    check_status: "ok",
    last_checked_at: ago(1),
    project_count: 0,
    created_by: null,
    created_at: ago(30),
    updated_at: ago(30),
  };
  const c2 = {
    id: randomUUID(),
    name: "legacy-bot",
    description: "",
    token_hint: "7fA2",
    expires_at: ago(-9),
    expiry_warning: true,
    check_status: "unchecked",
    last_checked_at: null,
    project_count: 0,
    created_by: null,
    created_at: ago(90),
    updated_at: ago(60),
  };
  credentials.push(c1, c2);

  const defs = [
    [
      "payments-api",
      "Payments API",
      "acme/payments-api",
      "Card payments, refunds and payouts for the shop.",
      "main",
      "https://stage.payments.acme.test",
      c1,
      2,
    ],
    [
      "web-shop",
      "Web Shop",
      "acme/web-shop",
      "Customer-facing storefront (Next.js).",
      "main",
      "https://stage.shop.acme.test",
      c1,
      5,
    ],
    [
      "mobile-backend",
      "Mobile Backend",
      "acme/mobile-backend",
      "GraphQL gateway for the iOS and Android apps.",
      "develop",
      null,
      c2,
      9,
    ],
    [
      "identity-service",
      "Identity Service",
      "acme/identity",
      "OAuth 2.0 / OIDC provider and user directory.",
      "main",
      null,
      null,
      14,
    ],
    ["data-pipeline", "Data Pipeline", "acme/data-pipeline", "", "main", null, null, 26],
    [
      "infra-terraform",
      "Infrastructure",
      "acme/infra-terraform",
      "Terraform modules for the production cloud accounts.",
      "trunk",
      null,
      c1,
      33,
    ],
  ];
  for (const [slug, name, repo, description, branch, stage, cred, age] of defs) {
    const p = {
      id: randomUUID(),
      slug,
      name,
      description,
      repo_url: `https://github.com/${repo}`,
      default_branch: branch,
      stage_url: stage,
      output_language: "en",
      credential_id: cred?.id ?? null,
      archived: false,
      created_at: ago(age + 20),
      updated_at: ago(age / 3),
    };
    projects.push(p);
    members.set(p.id, []);
  }
  const accessSeed = {
    "payments-api": { state: "ok", reason: null, http_status: 200 },
    "web-shop": { state: "ok", reason: null, http_status: 200 },
    "mobile-backend": {
      state: "repo_not_visible",
      reason: "missing_permission_or_approval",
      http_status: 404,
    },
    "infra-terraform": { state: "ok", reason: null, http_status: 200 },
  };
  for (const p of projects) {
    const a = accessSeed[p.slug];
    if (a) p.access = { ...a, checked_at: ago(0.02) };
  }
  // Archived projects (administrators only, ADR 0051); the counts are what a delete would remove.
  const archivedDefs = [
    ["legacy-portal", "Legacy Portal", "acme/legacy-portal", 41, 212, 0, 0],
    ["old-mobile-app", "Old Mobile App", "acme/old-mobile-app", 120, 640, 0, 0],
    ["batch-jobs", "Batch Jobs", "acme/batch-jobs", 9, 31, 1, 0],
  ];
  for (const [slug, name, repo, scans, found, active, runs] of archivedDefs) {
    projects.push({
      id: randomUUID(),
      slug,
      name,
      description: "",
      repo_url: `https://github.com/${repo}`,
      default_branch: "main",
      stage_url: null,
      output_language: "en",
      credential_id: null,
      archived: true,
      archived_at: ago(slug === "batch-jobs" ? 1 : 12),
      counts: { scans, findings: found, active_scans: active, active_profile_runs: runs },
      created_at: ago(300),
      updated_at: ago(12),
    });
    members.set(projects.at(-1).id, []);
  }
  const put = (pi, u, level, days) =>
    members
      .get(projects[pi].id)
      .push({ user_id: u.id, level, added_by: null, created_at: ago(days), updated_at: ago(days) });
  put(0, alice, "resolver", 12);
  put(0, carol, "reader", 8);
  put(0, dave, "resolver", 5);
  put(0, erin, "reader", 2);
  put(1, alice, "reader", 20);
  put(1, carol, "resolver", 15);
  put(3, dave, "reader", 4);
  put(5, alice, "resolver", 10);
  put(5, carol, "reader", 6);
}

function seedAdmin() {
  mkUser("admin", "Main Admin", "admin", "admin-password-1", {
    is_bootstrap_admin: true,
    totp_enabled: true,
    recovery_codes: recoveryCodes(),
  });
}

seed();
if (flag("seed-admin")) seedAdmin();
seedAccountSessions();

// Two older sessions of alice on other devices, so the account screens show a realistic list.
function seedAccountSessions() {
  const alice = users.find((u) => u.username === "alice");
  const fake = (ua, ip, seenHoursAgo, createdDaysAgo, methods) => {
    const token = b64url(randomBytes(24));
    sessions.set(token, {
      id: randomUUID(),
      token,
      user_id: alice.id,
      state: "full",
      auth_methods: methods,
      created_at: ago(createdDaysAgo),
      expires_at: new Date(Date.now() + 6 * 3600000).toISOString(),
      reauth_at: 0,
      revoked: false,
      last_seen_at: new Date(Date.now() - seenHoursAgo * 3600000).toISOString(),
      ip,
      user_agent: ua,
    });
  };
  fake(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "192.0.2.44",
    3,
    2,
    ["password", "passkey"],
  );
  fake(
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
    "198.51.100.7",
    30,
    5,
    ["passkey"],
  );
}

// --- helpers ------------------------------------------------------------------------------------

function b64url(buf) {
  const s = Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_");
  let end = s.length;
  while (end > 0 && s[end - 1] === "=") end--;
  return s.slice(0, end);
}
function recoveryCodes() {
  return Array.from(
    { length: 10 },
    (_, i) =>
      `RC${String(i).padStart(2, "0")}-${randomBytes(2).toString("hex").toUpperCase()}-${randomBytes(2).toString("hex").toUpperCase()}`,
  );
}
const initialized = () => users.some((u) => u.role === "admin" && !u.disabled);
const findUser = (id) => users.find((u) => u.id === id);
const userRef = (u) =>
  u ? { id: u.id, username: u.username, display_name: u.display_name } : null;

function currentUser(u) {
  return {
    id: u.id,
    username: u.username,
    display_name: u.display_name,
    email: u.email,
    role: u.role,
    locale: u.locale,
    auth_source: u.auth_source,
    is_bootstrap_admin: u.is_bootstrap_admin,
    totp_enabled: u.totp_enabled,
    passkey_count: u.passkeys.length,
    recovery_codes_remaining: u.recovery_codes.length,
    password_change_required: u.password_change_required,
  };
}
function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    display_name: u.display_name,
    email: u.email,
    role: u.role,
    locale: u.locale,
    auth_source: u.auth_source,
    is_bootstrap_admin: u.is_bootstrap_admin,
    disabled: u.disabled,
    locked_until: u.locked_until,
    password_change_required: u.password_change_required,
    totp_enabled: u.totp_enabled,
    passkey_count: u.passkeys.length,
    last_login_at: u.last_login_at,
    created_at: u.created_at,
    updated_at: u.updated_at,
  };
}
function meResponse(s) {
  const u = findUser(s.user_id);
  return {
    user: currentUser(u),
    session: {
      id: s.id,
      state: s.state,
      auth_methods: s.auth_methods,
      created_at: s.created_at,
      expires_at: s.expires_at,
    },
  };
}
function access(u, p) {
  if (u.role === "admin") return "admin";
  const m = (members.get(p.id) ?? []).find((x) => x.user_id === u.id);
  return m ? m.level : null;
}
function projectView(u, p) {
  const cred = credentials.find((c) => c.id === p.credential_id);
  // The mock treats acme/* repositories as public (ADR 0039: no token needed).
  const isPublic = /^https:\/\/github\.com\/acme\//.test(p.repo_url) && !repoAccessFails(p);
  return {
    id: p.id,
    slug: p.slug,
    name: p.name,
    description: p.description,
    repo_url: p.repo_url,
    default_branch: p.default_branch,
    stage_url: p.stage_url,
    output_language: p.output_language,
    github_credential: u.role === "admin" && cred ? { id: cred.id, name: cred.name } : null,
    repo_visibility: isPublic ? "public" : "unknown",
    repo_visibility_checked_at: isPublic ? p.updated_at : null,
    scan_ready: cred ? !repoAccessFails(p) : isPublic,
    repo_access: cred ? repoAccessView(u, p, cred) : null,
    my_access: access(u, p),
    created_at: p.created_at,
    updated_at: p.updated_at,
  };
}
// Repository access check (ADR 0052, design § 35.1). `p.access` is the stored result; the mock
// never calls GitHub: a manual check re-publishes the stored (or `POST /mock/repo-access`) state.
const MANUAL_PER_MINUTE = 1;
const MANUAL_PER_HOUR = 10;
const FAILING_STATES = ["token_invalid", "repo_not_visible"];
function archivedView(x) {
  const c = x.counts ?? { scans: 0, findings: 0, active_scans: 0, active_profile_runs: 0 };
  return {
    id: x.id,
    slug: x.slug,
    name: x.name,
    repo_url: x.repo_url,
    archived_at: x.archived_at ?? x.updated_at,
    scans: c.scans,
    findings: c.findings,
    active_scans: c.active_scans,
    active_profile_runs: c.active_profile_runs,
    created_at: x.created_at,
  };
}
function repoAccessFails(p) {
  return FAILING_STATES.includes(p.access?.state);
}
function nextManualCheckAt(p) {
  const checks = p.manual_checks ?? [];
  const t = Date.now();
  const lastMinute = checks.filter((x) => t - x < 60000);
  const lastHour = checks.filter((x) => t - x < 3600000);
  let at = 0;
  if (lastMinute.length >= MANUAL_PER_MINUTE) at = Math.max(at, Math.min(...lastMinute) + 60000);
  if (lastHour.length >= MANUAL_PER_HOUR) at = Math.max(at, Math.min(...lastHour) + 3600000);
  return at > t ? new Date(at).toISOString() : null;
}
function repoAccessView(u, p, cred) {
  const a = p.access ?? { state: "unchecked", reason: null, checked_at: null, http_status: null };
  const level = access(u, p);
  const next = nextManualCheckAt(p);
  const expiry = cred.reported_expires_at ?? cred.expires_at ?? null;
  return {
    state: a.state,
    reason: a.reason,
    checked_at: a.checked_at,
    may_check: level === "resolver" || level === "admin",
    next_manual_check_at: next,
    admin:
      u.role === "admin"
        ? {
            credential: { id: cred.id, name: cred.name },
            http_status: a.http_status,
            token_expires_at: expiry,
            expiry_warning: !!expiry && Date.parse(expiry) - Date.now() < 14 * 86400000,
          }
        : null,
  };
}
function credentialView(c) {
  const mine = projects.filter((p) => !p.archived && p.credential_id === c.id);
  return {
    ...c,
    reported_expires_at: c.reported_expires_at ?? null,
    project_count: mine.length,
    failing_projects: mine.filter(repoAccessFails).map((p) => ({
      project_id: p.id,
      project_name: p.name,
      state: p.access.state,
      reason: p.access.reason,
      checked_at: p.access.checked_at,
    })),
  };
}

class ApiErr extends Error {
  constructor(status, code, extra = {}) {
    super(code);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}
const err = (status, code, extra) => new ApiErr(status, code, extra);
const body = (e) => ({
  code: e.code,
  message: e.code.replace(/_/g, " "),
  ...e.extra,
  request_id: randomUUID(),
});

function parseCookies(header = "") {
  return Object.fromEntries(
    header
      .split(";")
      .map((c) => c.trim().split("="))
      .filter((p) => p.length === 2),
  );
}
function sessionOf(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE];
  const s = token ? sessions.get(token) : null;
  if (!s || s.revoked || new Date(s.expires_at) < new Date()) return null;
  const u = findUser(s.user_id);
  if (!u || u.disabled) return null;
  return s;
}
function setCookie(res, token) {
  const secure = TLS ? "; Secure" : "";
  res.setHeader(
    "set-cookie",
    token
      ? `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/${secure}`
      : `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}`,
  );
}
function newSession(res, user, state, methods) {
  const token = b64url(randomBytes(24));
  const s = {
    id: randomUUID(),
    token,
    user_id: user.id,
    state,
    auth_methods: methods,
    created_at: now(),
    expires_at: new Date(Date.now() + 12 * 3600000).toISOString(),
    reauth_at: state === "full" ? Date.now() : 0,
    revoked: false,
    // Client context captured at sign-in (account screens: active sessions).
    last_seen_at: now(),
    ip: res.req?.socket?.remoteAddress?.replace(/^::ffff:/, "") ?? null,
    user_agent: res.req?.headers["user-agent"] ?? null,
  };
  sessions.set(token, s);
  setCookie(res, token);
  return s;
}
function rotate(res, s) {
  sessions.delete(s.token);
  s.token = b64url(randomBytes(24));
  sessions.set(s.token, s);
  setCookie(res, s.token);
}

// Login state machine (stage1.md § Login), simplified.
function secondFactorMethods(u) {
  const m = [];
  if (u.totp_enabled) m.push("totp");
  if (u.totp_enabled && u.recovery_codes.length) m.push("recovery_code");
  if (u.role !== "admin" && u.passkeys.length) m.push("passkey");
  return m;
}
function afterSecondFactor(u) {
  if (u.password_change_required) return "pending_password_change";
  if (!u.totp_enabled && u.role === "admin") return "pending_totp_enrolment";
  return "full";
}
function loginResponse(s) {
  const u = findUser(s.user_id);
  if (s.state === "full") {
    s.reauth_at = Date.now();
    u.last_login_at = now();
  }
  return {
    status: s.state,
    ...(s.state === "pending_second_factor"
      ? { second_factor_methods: secondFactorMethods(u) }
      : {}),
    ...(s.state === "full" ? { me: meResponse(s) } : {}),
  };
}

function passkeyOptions(rpId, allow) {
  const challenge = b64url(randomBytes(32));
  const id = randomUUID();
  return {
    id,
    challenge,
    options: {
      publicKey: {
        challenge,
        rpId,
        timeout: 60000,
        userVerification: "required",
        ...(allow
          ? { allowCredentials: allow.map((p) => ({ type: "public-key", id: p.credential_id })) }
          : {}),
      },
    },
  };
}
function verifyAssertion(challengeId, credential, expectKind) {
  const ch = challenges.get(challengeId);
  challenges.delete(challengeId);
  if (!ch || ch.kind !== expectKind || !credential || typeof credential !== "object")
    throw err(401, "passkey_failed");
  try {
    const client = JSON.parse(
      Buffer.from(credential.response.clientDataJSON, "base64url").toString(),
    );
    if (client.challenge !== ch.challenge || client.type !== "webauthn.get")
      throw new Error("challenge");
  } catch {
    throw err(401, "passkey_failed");
  }
  const owner = users.find(
    (u) => !u.disabled && u.passkeys.some((p) => p.credential_id === credential.id),
  );
  if (!owner) throw err(401, "passkey_failed");
  owner.passkeys.find((p) => p.credential_id === credential.id).last_used_at = now();
  return { owner, ch };
}

// --- REST ---------------------------------------------------------------------------------------

async function readJson(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw err(400, "bad_request");
  }
}

function requireSession(req, states) {
  const s = sessionOf(req);
  if (!s) throw err(401, "unauthenticated");
  if (states && !states.includes(s.state)) {
    const code = {
      pending_second_factor: "second_factor_required",
      pending_password_change: "password_change_required",
      pending_totp_enrolment: "totp_enrolment_required",
      full: "forbidden",
    }[s.state];
    throw err(403, code);
  }
  return s;
}

const REST = {
  "GET /health": () => ({ status: "ok", version: "0.0.0-mock", database: true }),
  "GET /config": () => ({
    insecure_transport_allowed: INSECURE,
    supported_locales: ["en", "cs"],
    ws_path: "/api/v1/ws",
    ws_protocol: "css.v1",
    reauth_window_secs: 600,
    llm_localhost_is_docker_host: false,
  }),
  "GET /setup/status": () => ({ initialized: initialized(), supported_locales: ["en", "cs"] }),
  "POST /setup": (_req, res, b) => {
    if (initialized()) throw err(409, "setup_already_completed");
    if (b.setup_token !== SETUP_TOKEN) throw err(401, "invalid_setup_token");
    const fields = [];
    if (!/^[a-z0-9][a-z0-9._-]{1,62}$/i.test(b.username ?? ""))
      fields.push({ field: "username", reason: b.username ? "invalid_format" : "required" });
    if (!b.display_name) fields.push({ field: "display_name", reason: "required" });
    if (users.some((u) => u.username === b.username))
      fields.push({ field: "username", reason: "taken" });
    if (fields.length) throw err(400, "validation_failed", { fields });
    if ((b.password ?? "").length < 12)
      throw err(400, "password_policy", { fields: [{ field: "password", reason: "too_short" }] });
    const u = mkUser(b.username, b.display_name, "admin", b.password, {
      is_bootstrap_admin: true,
      email: b.email ?? null,
      locale: b.locale === "cs" ? "cs" : "en",
      created_at: now(),
      updated_at: now(),
    });
    return loginResponse(newSession(res, u, "pending_totp_enrolment", ["setup_token", "password"]));
  },
  "POST /auth/login": (_req, res, b) => {
    const u = users.find((x) => x.username === b.username && !x.disabled);
    if (!u || u.password !== b.password) throw err(401, "invalid_credentials");
    const pending2f = u.totp_enabled || (u.role !== "admin" && u.passkeys.length > 0);
    return loginResponse(
      newSession(res, u, pending2f ? "pending_second_factor" : afterSecondFactor(u), ["password"]),
    );
  },
  "POST /auth/login/totp": (req, res, b) => {
    const s = requireSession(req, ["pending_second_factor"]);
    if (String(b.code ?? "").replace(/\s/g, "") !== TOTP_CODE) throw err(401, "invalid_totp");
    s.state = afterSecondFactor(findUser(s.user_id));
    s.auth_methods.push("totp");
    rotate(res, s);
    return loginResponse(s);
  },
  "POST /auth/login/recovery-code": (req, res, b) => {
    const s = requireSession(req, ["pending_second_factor"]);
    const u = findUser(s.user_id);
    const code = String(b.code ?? "")
      .toUpperCase()
      .replace(/[\s-]/g, "");
    const i = u.recovery_codes.findIndex((c) => c.replace(/-/g, "") === code);
    if (i < 0) throw err(401, "invalid_recovery_code");
    u.recovery_codes.splice(i, 1);
    s.state = afterSecondFactor(u);
    s.auth_methods.push("recovery_code");
    rotate(res, s);
    return loginResponse(s);
  },
  "POST /auth/login/passkey/start": (req) => {
    const s = requireSession(req, ["pending_second_factor"]);
    const u = findUser(s.user_id);
    if (u.role === "admin") throw err(403, "forbidden");
    if (!u.passkeys.length) throw err(401, "passkey_failed");
    const c = passkeyOptions(hostOf(req), u.passkeys);
    challenges.set(c.id, { kind: "login2f", challenge: c.challenge, session: s.id });
    return { challenge_id: c.id, options: c.options };
  },
  "POST /auth/login/passkey/finish": (req, res, b) => {
    const s = requireSession(req, ["pending_second_factor"]);
    const { owner } = verifyAssertion(b.challenge_id, b.credential, "login2f");
    if (owner.id !== s.user_id) throw err(401, "passkey_failed");
    s.state = afterSecondFactor(owner);
    s.auth_methods.push("passkey");
    rotate(res, s);
    return loginResponse(s);
  },
  "POST /auth/passkey/start": (req) => {
    const c = passkeyOptions(hostOf(req), null);
    challenges.set(c.id, { kind: "passwordless", challenge: c.challenge });
    return { challenge_id: c.id, options: c.options };
  },
  "POST /auth/passkey/finish": (_req, res, b) => {
    const { owner } = verifyAssertion(b.challenge_id, b.credential, "passwordless");
    const state =
      owner.role === "admin" && owner.totp_enabled
        ? "pending_second_factor"
        : afterSecondFactor(owner);
    return loginResponse(newSession(res, owner, state, ["passkey"]));
  },
  "POST /auth/logout": (req, res) => {
    const s = sessionOf(req);
    if (s) {
      s.revoked = true;
      sessions.delete(s.token);
      endSockets((sock) => sock.sessionId === s.id, "logout");
    }
    setCookie(res, null);
    return { ok: true };
  },
  "POST /auth/reauth": (req, res, b) => {
    const s = requireSession(req, ["full"]);
    const u = findUser(s.user_id);
    if (b.method === "password" && b.password !== u.password) throw err(401, "invalid_credentials");
    if (b.method === "totp" && (!u.totp_enabled || String(b.code).replace(/\s/g, "") !== TOTP_CODE))
      throw err(401, "invalid_totp");
    s.reauth_at = Date.now();
    rotate(res, s);
    const until = new Date(s.reauth_at + 600000).toISOString();
    publish(
      "session.reauthenticated",
      null,
      { session_id: s.id, reauthenticated_until: until },
      (sock) => sock.sessionId === s.id,
    );
    return { reauthenticated_until: until };
  },
  "GET /me": (req) => meResponse(requireSession(req)),
  "POST /me/password": (req, res, b) => {
    const s = requireSession(req, ["pending_password_change", "full"]);
    const u = findUser(s.user_id);
    if (b.current_password !== u.password) throw err(401, "invalid_credentials");
    if ((b.new_password ?? "").length < 12)
      throw err(400, "password_policy", {
        fields: [{ field: "new_password", reason: "too_short" }],
      });
    if (b.new_password === u.username)
      throw err(400, "password_policy", {
        fields: [{ field: "new_password", reason: "same_as_username" }],
      });
    u.password = b.new_password;
    u.password_change_required = false;
    if (s.state === "pending_password_change") s.state = afterSecondFactor(u);
    rotate(res, s);
    // stage1.md: a password change revokes every other session of the user.
    for (const x of [...sessions.values()]) {
      if (x.user_id !== u.id || x.id === s.id || x.revoked) continue;
      revokeSession(x, "revoked");
    }
    return loginResponse(s);
  },
  "POST /me/totp/enrol": (req) => {
    const s = requireSession(req, ["pending_totp_enrolment", "full"]);
    if (s.state === "full") requireReauth(s); // voluntary enrolment: +reauth
    const u = findUser(s.user_id);
    if (u.totp_enabled) throw err(409, "conflict");
    u.totp_pending = true;
    return {
      secret_base32: TOTP_SECRET,
      otpauth_uri: `otpauth://totp/Code%20Security%20Scan:${encodeURIComponent(u.username)}?secret=${TOTP_SECRET}&issuer=Code%20Security%20Scan&digits=6&period=30&algorithm=SHA1`,
      issuer: "Code Security Scan",
      account_name: u.username,
      digits: 6,
      period_seconds: 30,
      algorithm: "SHA1",
    };
  },
  "POST /me/totp/verify": (req, res, b) => {
    const s = requireSession(req, ["pending_totp_enrolment", "full"]);
    if (s.state === "full") requireReauth(s);
    const u = findUser(s.user_id);
    if (!u.totp_pending) throw err(409, "conflict");
    if (String(b.code ?? "").replace(/\s/g, "") !== TOTP_CODE) throw err(401, "invalid_totp");
    u.totp_enabled = true;
    u.totp_pending = false;
    u.recovery_codes = recoveryCodes();
    u.recovery_generated_at = now();
    if (s.state === "pending_totp_enrolment") s.state = "full";
    rotate(res, s);
    return { recovery_codes: [...u.recovery_codes], login: loginResponse(s) };
  },
  // MOCK ONLY (no such endpoint in the product): closes the caller's step-up window, so the
  // headless walk can exercise the re-authentication dialog.
  // MOCK ONLY: sets the stored access state of a project by slug (and reported token expiry of
  // its credential), so a walk can show a failing token turning healthy.
  "POST /mock/repo-access": (req, _res, b) => {
    requireSession(req, ["full"]);
    const x = projects.find((y) => y.slug === b.slug);
    if (!x) throw err(404, "not_found");
    x.access = {
      state: b.state,
      reason: b.reason ?? null,
      http_status: b.http_status ?? null,
      checked_at: now(),
    };
    x.manual_checks = b.reset_limits ? [] : x.manual_checks;
    publishProject("project.repo_access.updated", x, { project_id: x.id });
    return { ok: true };
  },
  // MOCK ONLY: `{ no_models: boolean }` switches the language models off for the targeted-scan e2e.
  "POST /mock/targeted": (req, _res, b) => {
    requireSession(req, ["full"]);
    return TARGETED_MOCK.control(b);
  },
  // MOCK ONLY: a provider or model breaks (the worker's side of § 34.29.4). Body
  // `{ action: "break" | "break_model" | "break_soft", connector_id?, model_id? }`.
  "POST /mock/llm-health": (req, _res, b) => {
    const s = requireSession(req, ["full"]);
    const u = findUser(s.user_id);
    const fn = METHODS[`mock.llm_health.${b.action}`];
    if (!fn) throw err(400, "unknown_method");
    return fn({ s, u, p: b });
  },
  "POST /mock/expire-reauth": (req) => {
    const s = requireSession(req, ["full"]);
    s.reauth_at = 0;
    return { ok: true };
  },
};

function hostOf(req) {
  return String(req.headers.host ?? "localhost").replace(/:\d+$/, "");
}
function originOk(req) {
  const origin = req.headers.origin;
  if (!origin) return false;
  try {
    return new URL(origin).host === req.headers.host;
  } catch {
    return false;
  }
}

function sendJson(res, status, value) {
  const data = JSON.stringify(value);
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(data),
  });
  res.end(data);
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json",
  ".txt": "text/plain",
};

function serveStatic(req, res) {
  const url = new URL(req.url, "http://x");
  let rel = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, "");
  let file = join(STATIC_DIR, rel);
  if (!file.startsWith(STATIC_DIR))
    return sendJson(res, 404, { error: { code: "not_found", message: "not found" } });
  if (!extname(rel) || !existsSync(file) || statSync(file).isDirectory()) {
    if (extname(rel))
      return sendJson(res, 404, { error: { code: "not_found", message: "not found" } });
    file = join(STATIC_DIR, "index.html");
    rel = "/index.html";
  }
  const headers = {
    "content-type": MIME[extname(file)] ?? "application/octet-stream",
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": rel.startsWith("/assets/")
      ? "public, max-age=31536000, immutable"
      : "no-cache",
  };
  res.writeHead(200, headers);
  res.end(readFileSync(file));
}

async function handle(req, res) {
  const url = new URL(req.url, "http://x");
  if (!url.pathname.startsWith("/api/v1/")) {
    if (STATIC_DIR) return serveStatic(req, res);
    return sendJson(res, 404, { error: { code: "not_found", message: "not found" } });
  }
  const route = `${req.method} ${url.pathname.slice("/api/v1".length)}`;
  const fn = REST[route];
  try {
    if (LATENCY) await new Promise((r) => setTimeout(r, LATENCY));
    if (!fn) throw err(404, "not_found");
    let b = {};
    if (req.method !== "GET") {
      if (req.headers["x-requested-with"] !== "code-security-scan" || !originOk(req))
        throw err(403, "csrf_rejected");
      b = await readJson(req);
    }
    sendJson(res, 200, await fn(req, res, b));
  } catch (e) {
    if (e instanceof ApiErr) return sendJson(res, e.status, { error: body(e) });
    console.error("mock: internal error", e?.stack ?? e?.message);
    sendJson(res, 500, { error: { code: "internal", message: "internal" } });
  }
}

// --- WebSocket (RFC 6455, text frames only) ------------------------------------------------------

function wsSend(sock, obj) {
  if (sock.closed) return;
  const data = Buffer.from(JSON.stringify(obj));
  let header;
  if (data.length < 126) header = Buffer.from([0x81, data.length]);
  else if (data.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(data.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(data.length), 2);
  }
  sock.socket.write(Buffer.concat([header, data]));
}

function wsClose(sock, code) {
  if (sock.closed) return;
  sock.closed = true;
  const payload = Buffer.alloc(2);
  payload.writeUInt16BE(code, 0);
  try {
    sock.socket.write(Buffer.concat([Buffer.from([0x88, 2]), payload]));
    sock.socket.end();
  } catch {
    // ignore
  }
  sockets.delete(sock);
}

function endSockets(match, reason) {
  for (const sock of [...sockets]) {
    if (!match(sock)) continue;
    wsSend(sock, { type: "event", event: "session.ended", data: { reason } });
    wsClose(sock, 4001);
  }
}

function publish(event, topic, data, audience) {
  for (const sock of sockets) {
    if (!audience(sock)) continue;
    let subscription_id;
    if (topic) {
      const sub = [...sock.subs.entries()].find(([, t]) => t === topic);
      if (!sub) continue;
      subscription_id = sub[0];
    }
    wsSend(sock, {
      type: "event",
      event,
      ...(topic ? { topic, subscription_id } : {}),
      data,
      occurred_at: now(),
    });
  }
}
function publishProject(event, p, data) {
  const visible = (sock) => {
    const u = findUser(sock.userId);
    return u && access(u, p) !== null;
  };
  publish(event, "projects", data, visible);
  publish(event, `project:${p.id}`, data, visible);
}

function wsUpgrade(req, socket) {
  const fail = (status, code) => {
    const payload = JSON.stringify({ error: { code, message: code } });
    socket.end(
      `HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\ncontent-type: application/json\r\ncontent-length: ${payload.length}\r\n\r\n${payload}`,
    );
  };
  if (new URL(req.url, "http://x").pathname !== "/api/v1/ws") return fail(404, "not_found");
  if (!originOk(req)) return fail(403, "csrf_rejected");
  const s = sessionOf(req);
  if (!s) return fail(401, "unauthenticated");
  if (s.state !== "full") return fail(403, "second_factor_required");
  const protos = String(req.headers["sec-websocket-protocol"] ?? "")
    .split(",")
    .map((x) => x.trim());
  if (!protos.includes("css.v1")) return fail(400, "bad_request");
  const accept = createHash("sha1")
    .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    .digest("base64");
  socket.write(
    `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: css.v1\r\n\r\n`,
  );
  const sock = {
    socket,
    sessionId: s.id,
    userId: s.user_id,
    subs: new Map(),
    buf: Buffer.alloc(0),
    frag: [],
    closed: false,
    subSeq: 0,
    rpId: hostOf(req),
  };
  sockets.add(sock);
  socket.on("data", (chunk) => onData(sock, chunk));
  socket.on("close", () => sockets.delete(sock));
  socket.on("error", () => sockets.delete(sock));
  wsSend(sock, {
    type: "hello",
    protocol: "css.v1",
    user_id: s.user_id,
    session_id: s.id,
    server_time: now(),
    reauthenticated_until:
      Date.now() - s.reauth_at < 600000 ? new Date(s.reauth_at + 600000).toISOString() : null,
    heartbeat_secs: 25,
    limits: { max_message_bytes: 65536, max_in_flight: 16, max_subscriptions: 64 },
  });
}

function onData(sock, chunk) {
  sock.buf = Buffer.concat([sock.buf, chunk]);
  for (;;) {
    const b = sock.buf;
    if (b.length < 2) return;
    const fin = (b[0] & 0x80) !== 0;
    const opcode = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let off = 2;
    if (len === 126) {
      if (b.length < 4) return;
      len = b.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (b.length < 10) return;
      len = Number(b.readBigUInt64BE(2));
      off = 10;
    }
    if (len > 65536) return wsClose(sock, 1009);
    const maskOff = off;
    if (masked) off += 4;
    if (b.length < off + len) return;
    const payload = Buffer.from(b.subarray(off, off + len));
    if (masked) for (let i = 0; i < payload.length; i++) payload[i] ^= b[maskOff + (i % 4)];
    sock.buf = b.subarray(off + len);
    if (opcode === 0x8) return wsClose(sock, 1000);
    if (opcode === 0x9) {
      sock.socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload]));
      continue;
    }
    if (opcode === 0xa) continue;
    if (opcode === 0x2) return wsClose(sock, 1008);
    if (opcode === 0x1 || opcode === 0x0) {
      sock.frag.push(payload);
      if (!fin) continue;
      const text = Buffer.concat(sock.frag).toString("utf8");
      sock.frag = [];
      void onMessage(sock, text);
    }
  }
}

async function onMessage(sock, text) {
  let msg;
  try {
    msg = JSON.parse(text);
  } catch {
    return wsSend(sock, {
      type: "error",
      error: { code: "bad_request", message: "invalid message" },
    });
  }
  if (msg?.type !== "request" || typeof msg.id !== "string") {
    return wsSend(sock, {
      type: "error",
      error: { code: "bad_request", message: "invalid message" },
    });
  }
  // Per-message authorisation: the session is re-checked on every request.
  const s = [...sessions.values()].find((x) => x.id === sock.sessionId);
  const u = s && findUser(s.user_id);
  if (!s || s.revoked || s.state !== "full" || !u || u.disabled) {
    wsSend(sock, {
      type: "response",
      id: msg.id,
      ok: false,
      error: body(err(401, "unauthenticated")),
    });
    return wsClose(sock, 4001);
  }
  // Requests count as activity; heartbeats and subscription management do not (§ 4).
  if (!/^(system\.ping|events\.)/.test(String(msg.method))) s.last_seen_at = now();
  try {
    if (LATENCY) await new Promise((r) => setTimeout(r, LATENCY));
    const fn = METHODS[msg.method];
    if (!fn) throw err(400, "unknown_method");
    const result = await fn({ sock, s, u, p: msg.params ?? {} });
    wsSend(sock, { type: "response", id: msg.id, ok: true, result });
  } catch (e) {
    const ae = e instanceof ApiErr ? e : err(500, "internal");
    if (!(e instanceof ApiErr)) console.error("mock: internal error", e?.stack ?? e?.message);
    wsSend(sock, { type: "response", id: msg.id, ok: false, error: body(ae) });
  }
}

const requireAdmin = (u) => {
  if (u.role !== "admin") throw err(403, "forbidden");
};
const requireReauth = (s) => {
  if (Date.now() - s.reauth_at > 600000) throw err(403, "reauthentication_required");
};
function projectFor(u, id, need = "read") {
  const p = projects.find((x) => x.id === id && !x.archived);
  if (!p || access(u, p) === null) throw err(404, "not_found");
  if (need === "admin" && u.role !== "admin") throw err(403, "forbidden");
  return p;
}
function page(items, p) {
  const per = Math.min(200, Math.max(1, Number(p.per_page ?? 50)));
  const pg = Math.max(1, Number(p.page ?? 1));
  return {
    items: items.slice((pg - 1) * per, pg * per),
    page: pg,
    per_page: per,
    total: items.length,
  };
}
function memberView(m) {
  return {
    user: userRef(findUser(m.user_id)),
    level: m.level,
    added_by: userRef(findUser(m.added_by)),
    created_at: m.created_at,
    updated_at: m.updated_at,
  };
}

// --- own account (account screens) ---
function revokeSession(x, reason) {
  x.revoked = true;
  sessions.delete(x.token);
  publish("session.revoked", null, { session_id: x.id }, (sock) => sock.userId === x.user_id);
  endSockets((sock) => sock.sessionId === x.id, reason);
}
function passkeyView({ id, name, backed_up, created_at, last_used_at }) {
  return { id, name, backed_up, created_at, last_used_at };
}
function passkeyName(name) {
  const n = String(name ?? "").trim();
  if (!n || [...n].length > 64 || /\p{Cc}/u.test(n))
    throw err(400, "validation_failed", { fields: [{ field: "name", reason: "invalid_format" }] });
  return n;
}
function ownPasskey(u, id) {
  const pk = u.passkeys.find((x) => x.id === id);
  if (!pk) throw err(404, "not_found");
  return pk;
}

// --- administration (users, GitHub credentials, audit log) ---------------------------------------
// Rules as in stage1.md § Users / § GitHub credentials / § Audit log, checked in the documented
// order: role -> step-up -> guards (bootstrap admin, self, last admin) -> validation -> write.

const auditLog = []; // newest last; ids increase
let auditSeq = 0;

function recordAudit(actorUser, action, target, summary, outcome = "success", extra = {}) {
  auditLog.push({
    id: ++auditSeq,
    occurred_at: extra.at ?? now(),
    actor: actorUser
      ? { kind: "user", user_id: actorUser.id, label: actorUser.username }
      : (extra.actor ?? { kind: "system", user_id: null, label: null }),
    action,
    target_type: target?.[0] ?? null,
    target_id: target?.[1] ?? null,
    outcome,
    summary: summary ?? null,
    ip: extra.ip ?? "127.0.0.1",
    user_agent: extra.ua ?? "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) mock",
    request_id: randomUUID(),
  });
}

function publishAdmin(event, data) {
  publish(event, "admin", data, (sock) => findUser(sock.userId)?.role === "admin");
}

function revokeUserSessions(userId, reason) {
  for (const x of [...sessions.values()]) {
    if (x.user_id !== userId || x.revoked) continue;
    x.revoked = true;
    sessions.delete(x.token);
  }
  endSockets((sock) => sock.userId === userId, reason);
}

const isActiveAdmin = (x) => x.role === "admin" && !x.disabled && !x.deleted && x.totp_enabled;
function requireNotLastAdmin(target) {
  if (isActiveAdmin(target) && users.filter(isActiveAdmin).length <= 1)
    throw err(409, "last_admin");
}
function adminTarget(id) {
  const x = findUser(id);
  if (!x || x.deleted) throw err(404, "not_found");
  return x;
}
function passwordPolicy(password, username, field) {
  const pw = String(password ?? "");
  const reason =
    pw.length < 12
      ? "too_short"
      : pw.length > 1024
        ? "too_long"
        : pw.toLowerCase() === String(username).toLowerCase()
          ? "same_as_username"
          : null;
  if (reason) throw err(400, "password_policy", { fields: [{ field, reason }] });
}
function withExpiryWarning(c) {
  c.expiry_warning =
    !!c.expires_at && new Date(c.expires_at).getTime() - Date.now() < 14 * 86400000;
  return c;
}
const TOKEN_RE = /^(github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})$/;

function seedAdminScreens() {
  const by = (name) => users.find((x) => x.username === name);
  const frank = by("frank");
  if (frank) frank.locked_until = new Date(Date.now() + 25 * 60000).toISOString();
  mkUser("gina", "Gina Veselá", "user", "gina-password-1", { disabled: true, updated_at: ago(6) });
  for (const name of ["alice", "carol", "dave"]) {
    const x = by(name);
    if (x) x.last_login_at = ago(name === "alice" ? 0.1 : name === "carol" ? 1.4 : 6);
  }

  // Two weeks of plausible history (oldest first, so ids grow with time).
  const anon = (label) => ({ kind: "anonymous", user_id: null, label });
  const cli = { kind: "cli", user_id: null, label: "ops" };
  const plan = [];
  for (let d = 13; d >= 0; d--) {
    const n = [3, 1, 4, 2, 5, 0, 1, 6, 3, 2, 7, 4, 3, 5][13 - d];
    for (let i = 0; i < n; i++) {
      const who = ["alice", "carol", "dave", "erin"][(d + i) % 4];
      plan.push({ d: d + (i * 2.3 + 1) / 30, who, kind: (d * 7 + i) % 9 });
    }
  }
  plan.sort((a, b) => b.d - a.d);
  const p0 = projects[0];
  const c1 = credentials[0];
  for (const { d, who, kind } of plan) {
    const u = by(who);
    const at = ago(d);
    if (kind <= 3)
      recordAudit(u, "auth.login.password", ["user", u.id], { method: "password" }, "success", {
        at,
      });
    else if (kind === 4)
      recordAudit(null, "auth.login.password", null, { reason: "invalid_credentials" }, "failure", {
        at,
        actor: anon(`unknown:${randomBytes(6).toString("hex")}`),
        ip: "203.0.113.9",
      });
    else if (kind === 5)
      recordAudit(u, "auth.login.totp", ["user", u.id], { method: "totp" }, "success", { at });
    else if (kind === 6)
      recordAudit(
        u,
        "project.updated",
        ["project", p0.id],
        {
          name: p0.name,
          before: { stage_url: null },
          after: { stage_url: p0.stage_url },
        },
        "denied",
        { at },
      );
    else if (kind === 7)
      recordAudit(u, "auth.reauth", ["user", u.id], { method: "password" }, "success", { at });
    else recordAudit(u, "auth.logout", ["session", randomUUID()], null, "success", { at });
  }
  recordAudit(
    null,
    "github_credential.created",
    ["github_credential", c1.id],
    {
      name: c1.name,
      token_hint: c1.token_hint,
      expires_at: c1.expires_at,
      check_status: c1.check_status,
    },
    "success",
    { at: ago(12.5), actor: cli, ua: "scanctl/0.1.0 host=scanner reason=initial import" },
  );
  recordAudit(
    null,
    "secrets.reencrypted",
    null,
    { count: 4, from_key_ids: ["k1"], key_id: "k2" },
    "success",
    {
      at: ago(3.2),
      actor: cli,
      ua: "scanctl/0.1.0 host=scanner reason=key rotation",
    },
  );
  if (frank)
    recordAudit(
      null,
      "auth.lockout",
      ["user", frank.id],
      { username: frank.username, failures: 10 },
      "failure",
      {
        at: new Date(Date.now() - 5 * 60000).toISOString(),
        actor: anon(frank.username),
        ip: "203.0.113.24",
      },
    );
  // Ids follow time, as in the real table.
  auditLog.sort((a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at));
  auditLog.forEach((e, i) => {
    e.id = i + 1;
  });
  auditSeq = auditLog.length;
}
seedAdminScreens();

const ADMIN_METHODS = {
  "users.create": ({ s, u, p }) => {
    requireAdmin(u);
    const role = p.role === "admin" ? "admin" : "user";
    if (role === "admin") requireReauth(s);
    const username = String(p.username ?? "").trim();
    const fields = [];
    if (!/^[a-z0-9][a-z0-9._-]{1,62}$/i.test(username))
      fields.push({ field: "username", reason: username ? "invalid_format" : "required" });
    else if (users.some((x) => !x.deleted && x.username.toLowerCase() === username.toLowerCase()))
      fields.push({ field: "username", reason: "taken" });
    if (!String(p.display_name ?? "").trim())
      fields.push({ field: "display_name", reason: "required" });
    if (p.email && !/^[^\s@]+@[^\s@]+$/.test(p.email))
      fields.push({ field: "email", reason: "invalid_format" });
    else if (p.email && users.some((x) => !x.deleted && x.email === p.email))
      fields.push({ field: "email", reason: "taken" });
    if (fields.length) throw err(400, "validation_failed", { fields });
    passwordPolicy(p.initial_password, username, "initial_password");
    const x = mkUser(username, String(p.display_name).trim(), role, String(p.initial_password), {
      email: p.email || null,
      locale: p.locale === "cs" ? "cs" : "en",
      password_change_required: true,
      created_at: now(),
      updated_at: now(),
    });
    recordAudit(u, "user.created", ["user", x.id], { username, role });
    publishAdmin("user.created", { user_id: x.id });
    return publicUser(x);
  },
  "users.update": ({ s, u, p }) => {
    requireAdmin(u);
    const x = adminTarget(p.id);
    const patch = p.patch ?? {};
    const roleChange = patch.role !== undefined && patch.role !== x.role;
    const disabling = patch.disabled === true && !x.disabled;
    if (roleChange || (patch.disabled === true && x.role === "admin")) requireReauth(s);
    if (x.is_bootstrap_admin && ((roleChange && patch.role !== "admin") || disabling))
      throw err(409, "bootstrap_admin_protected");
    if (x.id === u.id && ((roleChange && patch.role !== "admin") || disabling))
      throw err(403, "forbidden");
    if ((roleChange && patch.role !== "admin") || disabling) requireNotLastAdmin(x);
    const fields = [];
    if (patch.display_name !== undefined && !String(patch.display_name).trim())
      fields.push({ field: "display_name", reason: "required" });
    if (patch.email && !/^[^\s@]+@[^\s@]+$/.test(patch.email))
      fields.push({ field: "email", reason: "invalid_format" });
    if (patch.role !== undefined && !["admin", "user"].includes(patch.role))
      fields.push({ field: "role", reason: "invalid_format" });
    if (fields.length) throw err(400, "validation_failed", { fields });
    const before = { display_name: x.display_name, email: x.email, locale: x.locale };
    if (patch.display_name !== undefined) x.display_name = String(patch.display_name).trim();
    if (patch.email !== undefined) x.email = patch.email || null;
    if (patch.locale === "en" || patch.locale === "cs") x.locale = patch.locale;
    if (roleChange) {
      recordAudit(u, "user.role.changed", ["user", x.id], {
        username: x.username,
        before: x.role,
        after: patch.role,
      });
      x.role = patch.role;
      if (x.role === "admin")
        for (const [pid, list] of members) {
          const i = list.findIndex((m) => m.user_id === x.id);
          if (i >= 0) {
            list.splice(i, 1);
            recordAudit(u, "project.member.removed", ["project", pid], {
              user_id: x.id,
              reason: "promoted_to_admin",
            });
          }
        }
    }
    if (patch.disabled !== undefined && patch.disabled !== x.disabled) {
      x.disabled = !!patch.disabled;
      recordAudit(u, x.disabled ? "user.disabled" : "user.enabled", ["user", x.id], {
        username: x.username,
      });
    }
    const after = { display_name: x.display_name, email: x.email, locale: x.locale };
    if (JSON.stringify(before) !== JSON.stringify(after))
      recordAudit(u, "user.updated", ["user", x.id], { username: x.username, before, after });
    x.updated_at = now();
    publishAdmin("user.updated", { user_id: x.id });
    if (disabling) revokeUserSessions(x.id, "account_disabled");
    else if (roleChange) revokeUserSessions(x.id, "revoked");
    return publicUser(x);
  },
  "users.delete": ({ s, u, p }) => {
    requireAdmin(u);
    const x = adminTarget(p.id);
    if (x.role === "admin") requireReauth(s);
    if (x.is_bootstrap_admin) throw err(409, "bootstrap_admin_protected");
    if (x.id === u.id) throw err(403, "forbidden");
    requireNotLastAdmin(x);
    recordAudit(u, "user.deleted", ["user", x.id], { username: x.username });
    x.deleted = true;
    x.disabled = true;
    x.username = `~deleted-${x.id}`;
    x.email = null;
    x.password = null;
    x.passkeys = [];
    x.recovery_codes = [];
    for (const list of members.values()) {
      const i = list.findIndex((m) => m.user_id === x.id);
      if (i >= 0) list.splice(i, 1);
    }
    publishAdmin("user.deleted", { user_id: x.id });
    revokeUserSessions(x.id, "account_disabled");
    return { ok: true };
  },
  "users.reset_password": ({ s, u, p }) => {
    requireAdmin(u);
    requireReauth(s);
    const x = adminTarget(p.id);
    if (x.id === u.id) throw err(403, "forbidden");
    if (x.is_bootstrap_admin) throw err(409, "bootstrap_admin_protected");
    passwordPolicy(p.new_password, x.username, "new_password");
    x.password = String(p.new_password);
    x.password_change_required = true;
    x.updated_at = now();
    recordAudit(u, "user.password.reset", ["user", x.id], { username: x.username });
    revokeUserSessions(x.id, "revoked");
    return { ok: true };
  },
  "users.reset_mfa": ({ s, u, p }) => {
    requireAdmin(u);
    requireReauth(s);
    const x = adminTarget(p.id);
    if (x.id === u.id) throw err(403, "forbidden");
    if (x.is_bootstrap_admin) throw err(409, "bootstrap_admin_protected");
    requireNotLastAdmin(x);
    x.totp_enabled = false;
    x.recovery_codes = [];
    x.passkeys = [];
    x.updated_at = now();
    recordAudit(u, "user.mfa.reset", ["user", x.id], { username: x.username });
    revokeUserSessions(x.id, "revoked");
    return { ok: true };
  },
  "users.unlock": ({ u, p }) => {
    requireAdmin(u);
    const x = adminTarget(p.id);
    x.locked_until = null;
    recordAudit(u, "user.unlocked", ["user", x.id], { username: x.username });
    return { ok: true };
  },
  "github_credentials.create": ({ s, u, p }) => {
    requireAdmin(u);
    requireReauth(s);
    const name = String(p.name ?? "").trim();
    const token = String(p.token ?? "").trim();
    const fields = [];
    if (!name) fields.push({ field: "name", reason: "required" });
    else if (credentials.some((c) => c.name === name))
      fields.push({ field: "name", reason: "taken" });
    if (!TOKEN_RE.test(token))
      fields.push({ field: "token", reason: token ? "invalid_format" : "required" });
    if (p.expires_at && Number.isNaN(Date.parse(p.expires_at)))
      fields.push({ field: "expires_at", reason: "invalid_format" });
    if (fields.length) throw err(400, "validation_failed", { fields });
    const c = withExpiryWarning({
      id: randomUUID(),
      name,
      description: String(p.description ?? ""),
      token_hint: token.slice(-4),
      expires_at: p.expires_at ?? null,
      expiry_warning: false,
      check_status: "unchecked",
      last_checked_at: null,
      project_count: 0,
      created_by: userRef(u),
      created_at: now(),
      updated_at: now(),
    });
    credentials.push(c);
    recordAudit(u, "github_credential.created", ["github_credential", c.id], {
      name,
      token_hint: c.token_hint,
      expires_at: c.expires_at,
      check_status: c.check_status,
    });
    publishAdmin("github_credential.created", { github_credential_id: c.id });
    return credentialView(c);
  },
  "github_credentials.update": ({ s, u, p }) => {
    requireAdmin(u);
    const c = credentials.find((x) => x.id === p.id);
    if (!c) throw err(404, "not_found");
    const patch = p.patch ?? {};
    if (patch.token !== undefined) requireReauth(s);
    const fields = [];
    if (patch.name !== undefined) {
      const name = String(patch.name).trim();
      if (!name) fields.push({ field: "name", reason: "required" });
      else if (credentials.some((x) => x !== c && x.name === name))
        fields.push({ field: "name", reason: "taken" });
    }
    if (patch.token !== undefined && !TOKEN_RE.test(String(patch.token).trim()))
      fields.push({ field: "token", reason: "invalid_format" });
    if (patch.expires_at && Number.isNaN(Date.parse(patch.expires_at)))
      fields.push({ field: "expires_at", reason: "invalid_format" });
    if (fields.length) throw err(400, "validation_failed", { fields });
    const before = { name: c.name, description: c.description, expires_at: c.expires_at };
    if (patch.name !== undefined) c.name = String(patch.name).trim();
    if (patch.description !== undefined) c.description = String(patch.description);
    if (patch.expires_at !== undefined) c.expires_at = patch.expires_at;
    const after = { name: c.name, description: c.description, expires_at: c.expires_at };
    if (JSON.stringify(before) !== JSON.stringify(after))
      recordAudit(u, "github_credential.updated", ["github_credential", c.id], { before, after });
    if (patch.token !== undefined) {
      const hint = String(patch.token).trim().slice(-4);
      recordAudit(u, "github_credential.token_replaced", ["github_credential", c.id], {
        name: c.name,
        before: { token_hint: c.token_hint },
        after: { token_hint: hint },
        check_status: "unchecked",
      });
      c.token_hint = hint;
      c.check_status = "unchecked";
      c.last_checked_at = null;
    }
    withExpiryWarning(c);
    c.updated_at = now();
    publishAdmin("github_credential.updated", { github_credential_id: c.id });
    return credentialView(c);
  },
  "github_credentials.delete": ({ s, u, p }) => {
    requireAdmin(u);
    requireReauth(s);
    const i = credentials.findIndex((x) => x.id === p.id);
    if (i < 0) throw err(404, "not_found");
    const c = credentials[i];
    if (projects.some((x) => !x.archived && x.credential_id === c.id)) throw err(409, "conflict");
    credentials.splice(i, 1);
    recordAudit(u, "github_credential.deleted", ["github_credential", c.id], {
      name: c.name,
      token_hint: c.token_hint,
    });
    publishAdmin("github_credential.deleted", { github_credential_id: c.id });
    return { ok: true };
  },
  "audit_log.list": ({ u, p }) => {
    requireAdmin(u);
    const limit = Math.min(200, Math.max(1, Number(p.limit ?? 50) || 50));
    const from = p.from ? Date.parse(p.from) : null;
    const to = p.to ? Date.parse(p.to) : null;
    if ((p.from && Number.isNaN(from)) || (p.to && Number.isNaN(to))) throw err(400, "bad_request");
    const action = p.action ? String(p.action) : null;
    const items = auditLog
      .filter((e) => (p.before_id ? e.id < Number(p.before_id) : true))
      .filter((e) => !p.actor_id || e.actor.user_id === p.actor_id)
      .filter(
        (e) =>
          !action || (action.endsWith(".") ? e.action.startsWith(action) : e.action === action),
      )
      .filter((e) => !p.target_type || e.target_type === p.target_type)
      .filter((e) => !p.target_id || e.target_id === p.target_id)
      .filter((e) => from === null || Date.parse(e.occurred_at) >= from)
      .filter((e) => to === null || Date.parse(e.occurred_at) <= to)
      .sort((a, b) => b.id - a.id);
    const pageItems = items.slice(0, limit);
    return {
      items: pageItems,
      next_before_id: items.length > limit ? (pageItems[pageItems.length - 1]?.id ?? null) : null,
    };
  },
};
// --- end administration ---------------------------------------------------------------------------

// --- WP10: scans and findings (docs/design/stage2.md § 21); handlers in mock/scans-findings.mjs ----
const SCAN_MOCK = createScanMock({
  err,
  modelState: (projectId, groups) => STAGE2_ADMIN_MOCK.modelState(projectId, groups),
  projects,
  members,
  users: () => users,
  findUser,
  access,
  projectFor,
  projectView,
  publishProject,
  page,
  randomUUID,
  now,
  ago,
});
// --- targeted scan: preview and checks (docs/design/stage2.md section 36); mock/targeted.mjs
const TARGETED_MOCK = createTargetedMock(
  {
    err,
    projects,
    members,
    projectFor,
    access,
    ago,
    randomUUID,
    users: () => users,
    modelState: (projectId, groups) => STAGE2_ADMIN_MOCK.modelState(projectId, groups),
  },
  SCAN_MOCK.kit,
  SCAN_MOCK.methods,
);
// --- end WP10 -------------------------------------------------------------------------------------

// --- WP9: LLM, scan settings, registries, schedules, threat models; handlers in mock/stage2-admin.mjs
const STAGE2_ADMIN_MOCK = createStage2AdminMock({
  err,
  requireAdmin,
  requireReauth,
  projectFor,
  publishAdmin,
  publishProject,
  projects,
  findUser,
  userRef,
  access,
  recordAudit,
  now,
  ago,
  randomUUID,
});
// --- B3: provider model lists and project profile (sample screens); handlers in mock/onboarding.mjs --
const ONBOARDING_MOCK = createOnboardingMock({
  err,
  requireAdmin,
  projectFor,
  publishAdmin,
  publishProject,
  projects,
  userRef,
  recordAudit,
  now,
  ago,
  randomUUID,
  internals: () => STAGE2_ADMIN_MOCK.internals,
});
// --- LLM settings (§ 34): health, self-running evaluation, assignment; mock/llm-settings.mjs ---
const LLM_SETTINGS_MOCK = createLlmSettingsMock({
  projects,
  err,
  requireAdmin,
  publishAdmin,
  userRef,
  recordAudit,
  now,
  ago,
  randomUUID,
  internals: () => STAGE2_ADMIN_MOCK.internals,
});
// --- end B3 ---
// --- end WP9 --------------------------------------------------------------------------------------

const METHODS = {
  "system.ping": ({ p }) => ({ nonce: p.nonce ?? null, server_time: now() }),
  "events.subscribe": ({ sock, u, p }) => {
    const topic = String(p.topic ?? "");
    if (topic === "admin") requireAdmin(u);
    else if (topic.startsWith("project:")) projectFor(u, topic.slice(8));
    else if (topic !== "projects") throw err(404, "not_found");
    const id = `s-${++sock.subSeq}`;
    sock.subs.set(id, topic);
    return { subscription_id: id, topic };
  },
  "events.unsubscribe": ({ sock, p }) => {
    sock.subs.delete(p.subscription_id);
    return { ok: true };
  },
  "me.get": ({ s }) => meResponse(s),
  "me.update": ({ s, u, p }) => {
    const changed = [];
    if (p.display_name !== undefined) {
      const name = String(p.display_name).trim();
      if (!name || [...name].length > 128 || /\p{Cc}/u.test(name))
        throw err(400, "validation_failed", {
          fields: [{ field: "display_name", reason: "invalid_format" }],
        });
      if (name !== u.display_name) changed.push("display_name");
      u.display_name = name;
    }
    if (p.locale !== undefined) {
      if (p.locale !== "en" && p.locale !== "cs") throw err(400, "bad_request");
      if (p.locale !== u.locale) changed.push("locale");
      u.locale = p.locale;
    }
    if (changed.length) {
      u.updated_at = now();
      publish("me.updated", null, { changed }, (sock) => sock.userId === u.id);
    }
    return meResponse(s);
  },
  "me.recovery_codes.status": ({ u }) => ({
    remaining: u.recovery_codes.length,
    generated_at: u.recovery_codes.length ? (u.recovery_generated_at ?? u.created_at) : null,
  }),
  "me.recovery_codes.regenerate": ({ s, u }) => {
    requireReauth(s);
    if (!u.totp_enabled) throw err(409, "conflict");
    u.recovery_codes = recoveryCodes();
    u.recovery_generated_at = now();
    return { codes: [...u.recovery_codes] };
  },
  "me.totp.disable": ({ s, u }) => {
    requireReauth(s);
    if (u.role === "admin" || MFA_REQUIRED) throw err(403, "forbidden");
    if (!u.totp_enabled) throw err(409, "conflict");
    u.totp_enabled = false;
    u.recovery_codes = [];
    u.recovery_generated_at = null;
    return { ok: true };
  },
  "me.sessions.list": ({ s, u }) =>
    [...sessions.values()]
      .filter((x) => x.user_id === u.id && !x.revoked && new Date(x.expires_at) > new Date())
      .map((x) => ({
        id: x.id,
        current: x.id === s.id,
        state: x.state,
        auth_methods: x.auth_methods,
        created_at: x.created_at,
        last_seen_at: x.last_seen_at ?? x.created_at,
        expires_at: x.expires_at,
        ip: x.ip ?? null,
        user_agent: x.user_agent ?? null,
      })),
  "me.sessions.revoke": ({ s, u, p }) => {
    const x = [...sessions.values()].find((y) => y.id === p.id && y.user_id === u.id && !y.revoked);
    if (!x) throw err(404, "not_found");
    // The current session's socket closes with 4001 only after this response is sent.
    if (x.id === s.id) setTimeout(() => revokeSession(x, "revoked"), 50);
    else revokeSession(x, "revoked");
    return { ok: true };
  },
  "me.passkeys.list": ({ u }) => u.passkeys.map(passkeyView),
  "me.passkeys.register_start": ({ sock, s, u, p }) => {
    requireReauth(s);
    const name = passkeyName(p.name);
    const challenge = b64url(randomBytes(32));
    const id = randomUUID();
    challenges.set(id, { kind: "register", challenge, session: s.id, name });
    return {
      challenge_id: id,
      options: {
        publicKey: {
          challenge,
          rp: { id: sock.rpId, name: "Code Security Scan" },
          user: { id: b64url(Buffer.from(u.id)), name: u.username, displayName: u.display_name },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 },
          ],
          timeout: 60000,
          authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
          excludeCredentials: u.passkeys.map((x) => ({ type: "public-key", id: x.credential_id })),
        },
      },
    };
  },
  "me.passkeys.register_finish": ({ s, u, p }) => {
    const ch = challenges.get(p.challenge_id);
    challenges.delete(p.challenge_id);
    const cred = p.credential;
    if (ch?.kind !== "register" || ch.session !== s.id || !cred || typeof cred !== "object")
      throw err(401, "passkey_failed");
    try {
      const client = JSON.parse(Buffer.from(cred.response.clientDataJSON, "base64url").toString());
      if (client.challenge !== ch.challenge || client.type !== "webauthn.create")
        throw new Error("challenge");
    } catch {
      throw err(401, "passkey_failed");
    }
    if (users.some((x) => x.passkeys.some((k) => k.credential_id === cred.id)))
      throw err(409, "conflict");
    const pk = {
      id: randomUUID(),
      name: ch.name,
      credential_id: cred.id,
      backed_up: false,
      created_at: now(),
      last_used_at: null,
    };
    u.passkeys.push(pk);
    return passkeyView(pk);
  },
  "me.passkeys.rename": ({ s, u, p }) => {
    requireReauth(s);
    const pk = ownPasskey(u, p.id);
    pk.name = passkeyName(p.name);
    return passkeyView(pk);
  },
  "me.passkeys.delete": ({ s, u, p }) => {
    requireReauth(s);
    const pk = ownPasskey(u, p.id);
    u.passkeys = u.passkeys.filter((x) => x !== pk);
    return { ok: true };
  },
  "users.list": ({ u, p }) => {
    requireAdmin(u);
    const q = String(p.q ?? "").toLowerCase();
    const list = users
      .filter((x) => !x.deleted)
      .filter((x) => (p.include_disabled || !x.disabled) && (!p.role || x.role === p.role))
      .filter(
        (x) =>
          !q ||
          x.username.includes(q) ||
          x.display_name.toLowerCase().includes(q) ||
          (x.email ?? "").includes(q),
      )
      .map(publicUser);
    return page(list, p);
  },
  "users.get": ({ u, p }) => {
    requireAdmin(u);
    const x = findUser(p.id);
    if (!x || x.deleted) throw err(404, "not_found");
    return publicUser(x);
  },
  "projects.list": ({ u, p }) => {
    const q = String(p.q ?? "").toLowerCase();
    const list = projects
      .filter((x) => !x.archived && access(u, x) !== null)
      .filter((x) => !q || x.name.toLowerCase().includes(q) || x.slug.includes(q))
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((x) => projectView(u, x));
    return page(list, p);
  },
  "projects.get": ({ u, p }) => projectView(u, projectFor(u, p.id)),
  "projects.create": ({ u, p }) => {
    requireAdmin(u);
    const fields = [];
    if (!p.name) fields.push({ field: "name", reason: "required" });
    const rawRepo = String(p.repo_url ?? "");
    let repoEnd = rawRepo.length;
    while (repoEnd > 0 && rawRepo[repoEnd - 1] === "/") repoEnd--; // linear, unlike /\/+$/
    const repo = rawRepo.slice(0, repoEnd).replace(/\.git$/, "");
    if (!/^https:\/\/github\.com\/[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/.test(repo))
      fields.push({ field: "repo_url", reason: "invalid_format" });
    const slug = (
      p.slug ||
      String(p.name ?? "")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "")
    ).slice(0, 63);
    if (projects.some((x) => x.slug === slug)) fields.push({ field: "slug", reason: "taken" });
    if (fields.length) throw err(400, "validation_failed", { fields });
    const x = {
      id: randomUUID(),
      slug,
      name: p.name,
      description: p.description ?? "",
      repo_url: repo,
      default_branch: p.default_branch || "main",
      stage_url: p.stage_url ?? null,
      output_language: p.output_language || "en",
      credential_id: p.github_credential_id ?? null,
      archived: false,
      created_at: now(),
      updated_at: now(),
    };
    projects.push(x);
    members.set(x.id, []);
    publishProject("project.created", x, { project_id: x.id });
    return projectView(u, x);
  },
  "projects.update": ({ u, p }) => {
    const x = projectFor(u, p.id, "admin");
    const patch = p.patch ?? {};
    const fields = [];
    if (
      patch.repo_url !== undefined &&
      !/^https:\/\/github\.com\/[^/]+\/[^/]+$/.test(patch.repo_url)
    )
      fields.push({ field: "repo_url", reason: "invalid_format" });
    if (patch.stage_url && !/^https?:\/\/[^\s/]+/.test(patch.stage_url))
      fields.push({ field: "stage_url", reason: "invalid_format" });
    if (
      patch.output_language !== undefined &&
      !/^[a-z]{2}(-[A-Z]{2})?$/.test(patch.output_language)
    )
      fields.push({ field: "output_language", reason: "invalid_format" });
    if (fields.length) throw err(400, "validation_failed", { fields });
    const changed = [];
    for (const k of [
      "name",
      "description",
      "repo_url",
      "default_branch",
      "stage_url",
      "output_language",
    ]) {
      if (patch[k] !== undefined) {
        x[k] = patch[k];
        changed.push(k);
      }
    }
    if (patch.github_credential_id !== undefined) {
      x.credential_id = patch.github_credential_id;
      changed.push("github_credential_id");
    }
    x.updated_at = now();
    publishProject("project.updated", x, { project_id: x.id, changed });
    return projectView(u, x);
  },
  "projects.archive": ({ u, p }) => {
    const x = projectFor(u, p.id, "admin");
    publishProject("project.archived", x, { project_id: x.id });
    x.archived = true;
    x.archived_at = now();
    x.counts = { scans: 0, findings: 0, active_scans: 0, active_profile_runs: 0 };
    return { ok: true };
  },
  "projects.archived.list": ({ u, p }) => {
    requireAdmin(u);
    const q = String(p.q ?? "").toLowerCase();
    const list = projects
      .filter((x) => x.archived)
      .filter(
        (x) =>
          !q ||
          x.name.toLowerCase().includes(q) ||
          x.slug.includes(q) ||
          x.repo_url.toLowerCase().includes(q),
      )
      .sort((a, b) => b.archived_at.localeCompare(a.archived_at))
      .map((x) => archivedView(x));
    return page(list, p);
  },
  "projects.restore": ({ u, p }) => {
    requireAdmin(u);
    const x = projects.find((y) => y.id === p.id && y.archived);
    if (!x) throw err(404, "not_found");
    x.archived = false;
    x.archived_at = null;
    x.updated_at = now();
    x.access = undefined; // visibility and access are checked again after a restore
    publishProject("project.restored", x, { project_id: x.id });
    return projectView(u, x);
  },
  "projects.delete": ({ s, u, p }) => {
    requireAdmin(u);
    requireReauth(s);
    const i = projects.findIndex((y) => y.id === p.id && y.archived);
    if (i < 0) throw err(404, "not_found");
    const x = projects[i];
    const c = x.counts ?? { scans: 0, findings: 0, active_scans: 0, active_profile_runs: 0 };
    if (c.active_scans > 0)
      throw err(400, "validation_failed", {
        fields: [{ field: "project", reason: "scan_active" }],
      });
    if (c.active_profile_runs > 0)
      throw err(400, "validation_failed", {
        fields: [{ field: "project", reason: "profile_run_active" }],
      });
    if (String(p.confirm_name ?? "").trim() !== x.name)
      throw err(400, "validation_failed", {
        fields: [{ field: "confirm_name", reason: "mismatch" }],
      });
    projects.splice(i, 1);
    members.delete(x.id);
    publishAdmin("project.deleted", { project_id: x.id });
    return { project_id: x.id, scans: c.scans, findings: c.findings };
  },
  "projects.repo_access.check": ({ u, p }) => {
    const x = projectFor(u, p.project_id);
    const level = access(u, x);
    if (level === "reader") throw err(403, "forbidden");
    if (!x.credential_id)
      throw err(400, "validation_failed", {
        fields: [{ field: "github_credential", reason: "required" }],
      });
    const next = nextManualCheckAt(x);
    if (next) {
      const secs = Math.max(1, Math.ceil((Date.parse(next) - Date.now()) / 1000));
      throw err(429, "too_many_requests", { retry_after_seconds: secs });
    }
    x.manual_checks = [...(x.manual_checks ?? []), Date.now()];
    // The worker answers a little later; the mock keeps the stored result (or the one a test set).
    setTimeout(() => {
      x.access = { ...(x.access ?? { state: "unchecked", reason: null, http_status: null }) };
      x.access.checked_at = now();
      if (x.access.state === "unchecked") x.access.state = "ok";
      publishProject("project.repo_access.updated", x, { project_id: x.id });
    }, 700);
    return {
      project_id: x.id,
      job_id: randomUUID(),
      next_manual_check_at: new Date(Date.now() + 60000).toISOString(),
    };
  },
  "projects.members.list": ({ u, p }) =>
    (members.get(projectFor(u, p.project_id).id) ?? []).map(memberView),
  "projects.members.put": ({ u, p }) => {
    const x = projectFor(u, p.project_id, "admin");
    const target = findUser(p.user_id);
    if (!target || target.disabled) throw err(404, "not_found");
    if (target.role === "admin")
      throw err(400, "validation_failed", {
        fields: [{ field: "user_id", reason: "admin_has_access" }],
      });
    if (!["reader", "resolver"].includes(p.level)) throw err(400, "bad_request");
    const list = members.get(x.id);
    let m = list.find((y) => y.user_id === target.id);
    if (m) {
      m.level = p.level;
      m.updated_at = now();
    } else {
      m = {
        user_id: target.id,
        level: p.level,
        added_by: u.id,
        created_at: now(),
        updated_at: now(),
      };
      list.push(m);
    }
    publishProject("project.member.set", x, { project_id: x.id, user_id: target.id });
    return memberView(m);
  },
  "projects.members.remove": ({ u, p }) => {
    const x = projectFor(u, p.project_id, "admin");
    const list = members.get(x.id);
    const i = list.findIndex((y) => y.user_id === p.user_id);
    if (i < 0) throw err(404, "not_found");
    list.splice(i, 1);
    publishProject("project.member.removed", x, { project_id: x.id, user_id: p.user_id });
    return { ok: true };
  },
  "github_credentials.list": ({ u }) => {
    requireAdmin(u);
    return credentials.map(credentialView);
  },
  "github_credentials.get": ({ u, p }) => {
    requireAdmin(u);
    const c = credentials.find((x) => x.id === p.id);
    if (!c) throw err(404, "not_found");
    return credentialView(c);
  },
  // Users (writes), GitHub credentials (writes) and the audit log: see the administration block.
  ...SCAN_MOCK.fallbackMethods,
  ...ADMIN_METHODS,
  ...SCAN_MOCK.methods,
  ...TARGETED_MOCK.methods,
  ...STAGE2_ADMIN_MOCK,
  ...ONBOARDING_MOCK,
  ...LLM_SETTINGS_MOCK,
};

// --- server -------------------------------------------------------------------------------------

const server = TLS ? https.createServer(TLS, handle) : http.createServer(handle);
server.on("upgrade", wsUpgrade);
server.listen(PORT, () => {
  console.log(
    `mock backend on ${TLS ? "https" : "http"}://localhost:${PORT} (setup token: ${SETUP_TOKEN}${flag("seed-admin") ? ", admin seeded" : ""}${STATIC_DIR ? `, serving ${STATIC_DIR}` : ""})`,
  );
});
