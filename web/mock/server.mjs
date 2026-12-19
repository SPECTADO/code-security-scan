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

// --- helpers ------------------------------------------------------------------------------------

function b64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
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
    my_access: access(u, p),
    created_at: p.created_at,
    updated_at: p.updated_at,
  };
}
function credentialView(c) {
  return {
    ...c,
    project_count: projects.filter((p) => !p.archived && p.credential_id === c.id).length,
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
    return loginResponse(s);
  },
  "POST /me/totp/enrol": (req) => {
    const s = requireSession(req, ["pending_totp_enrolment", "full"]);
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
    const u = findUser(s.user_id);
    if (!u.totp_pending) throw err(409, "conflict");
    if (String(b.code ?? "").replace(/\s/g, "") !== TOTP_CODE) throw err(401, "invalid_totp");
    u.totp_enabled = true;
    u.totp_pending = false;
    u.recovery_codes = recoveryCodes();
    if (s.state === "pending_totp_enrolment") s.state = "full";
    rotate(res, s);
    return { recovery_codes: [...u.recovery_codes], login: loginResponse(s) };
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
    console.error("mock: internal error", e?.message);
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
  try {
    if (LATENCY) await new Promise((r) => setTimeout(r, LATENCY));
    const fn = METHODS[msg.method];
    if (!fn) throw err(400, "unknown_method");
    const result = await fn({ sock, s, u, p: msg.params ?? {} });
    wsSend(sock, { type: "response", id: msg.id, ok: true, result });
  } catch (e) {
    const ae = e instanceof ApiErr ? e : err(500, "internal");
    if (!(e instanceof ApiErr)) console.error("mock: internal error", e?.message);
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

const NOT_IMPLEMENTED = () => {
  throw err(501, "not_implemented");
};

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
    if (p.display_name !== undefined) u.display_name = String(p.display_name);
    if (p.locale === "en" || p.locale === "cs") u.locale = p.locale;
    u.updated_at = now();
    return meResponse(s);
  },
  "me.recovery_codes.status": ({ u }) => ({
    remaining: u.recovery_codes.length,
    generated_at: u.totp_enabled ? u.updated_at : null,
  }),
  "me.recovery_codes.regenerate": ({ s, u }) => {
    requireReauth(s);
    u.recovery_codes = recoveryCodes();
    return { codes: [...u.recovery_codes] };
  },
  "me.totp.disable": NOT_IMPLEMENTED,
  "me.sessions.list": ({ s, u }) =>
    [...sessions.values()]
      .filter((x) => x.user_id === u.id && !x.revoked)
      .map((x) => ({
        id: x.id,
        current: x.id === s.id,
        state: x.state,
        auth_methods: x.auth_methods,
        created_at: x.created_at,
        last_seen_at: now(),
        expires_at: x.expires_at,
        ip: "127.0.0.1",
        user_agent: "mock",
      })),
  "me.sessions.revoke": NOT_IMPLEMENTED,
  "me.passkeys.list": ({ u }) =>
    u.passkeys.map(({ id, name, backed_up, created_at, last_used_at }) => ({
      id,
      name,
      backed_up,
      created_at,
      last_used_at,
    })),
  "me.passkeys.register_start": NOT_IMPLEMENTED,
  "me.passkeys.register_finish": NOT_IMPLEMENTED,
  "me.passkeys.rename": NOT_IMPLEMENTED,
  "me.passkeys.delete": NOT_IMPLEMENTED,
  "users.list": ({ u, p }) => {
    requireAdmin(u);
    const q = String(p.q ?? "").toLowerCase();
    const list = users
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
    if (!x) throw err(404, "not_found");
    return publicUser(x);
  },
  "users.create": NOT_IMPLEMENTED,
  "users.update": NOT_IMPLEMENTED,
  "users.delete": NOT_IMPLEMENTED,
  "users.reset_password": NOT_IMPLEMENTED,
  "users.reset_mfa": NOT_IMPLEMENTED,
  "users.unlock": NOT_IMPLEMENTED,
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
    const repo = String(p.repo_url ?? "")
      .replace(/\/+$/, "")
      .replace(/\.git$/, "");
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
    return { ok: true };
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
  "github_credentials.create": NOT_IMPLEMENTED,
  "github_credentials.update": NOT_IMPLEMENTED,
  "github_credentials.delete": NOT_IMPLEMENTED,
  "audit_log.list": ({ u }) => {
    requireAdmin(u);
    return { items: [], next_before_id: null };
  },
};

// --- server -------------------------------------------------------------------------------------

const server = TLS ? https.createServer(TLS, handle) : http.createServer(handle);
server.on("upgrade", wsUpgrade);
server.listen(PORT, () => {
  console.log(
    `mock backend on ${TLS ? "https" : "http"}://localhost:${PORT} (setup token: ${SETUP_TOKEN}${flag("seed-admin") ? ", admin seeded" : ""}${STATIC_DIR ? `, serving ${STATIC_DIR}` : ""})`,
  );
});
