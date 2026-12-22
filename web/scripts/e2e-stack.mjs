// End-to-end check of a REAL deployment (proxy -> frontend + api -> PostgreSQL), in an installed
// Google Chrome driven over the DevTools protocol, with Node's built-in WebSocket and fetch (no npm
// packages). Unlike scripts/e2e-cdp.mjs (which runs against the dev mock), TOTP codes are computed
// here (RFC 6238) from the secret the UI shows, passkeys use Chrome's virtual authenticator (CDP
// WebAuthn domain), and everything goes through the real API: REST only for the session flows,
// the css.v1 WebSocket for the rest.
//
// The walk:
//   - first-run setup -> TOTP enrolment -> recovery codes; projects and a second user (erin)
//     created over the WebSocket API; sign out, sign in with password + TOTP; project list/detail;
//   - project Members tab (add, change level, remove) and Settings tab (edit, archive);
//   - administration: create a user (frank), reset his password (re-auth prompt), the reset
//     password works and frank enrols TOTP from Node, reset his second factors, lock him out with
//     failed sign-ins and unlock, disable, delete; GitHub credential add (write-only token),
//     rename, replace token, delete refused while a project uses it, delete; the audit log lists
//     all of these, expands an entry and filters by area; Czech texts;
//   - erin from Node: non-member gets not_found, admin methods answer forbidden, revoking a
//     session closes its socket (session.ended + 4001), logout;
//   - erin in the browser: not-found on the admin URLs, forbidden over the page's WebSocket,
//     change own password, enable TOTP (re-auth prompt, real code), regenerate recovery codes,
//     register / rename / delete a passkey, sign out one other session and all others;
//   - GET /config reports the transport mode (--mode tls|insecure) and the insecure-transport
//     bar is shown exactly in insecure mode; removed REST endpoints answer 404; in tls mode plain
//     HTTP is redirected and ws:// on the HTTP port is not usable;
//   - no console errors, exceptions or Content-Security-Policy violations.
// Screenshots (desktop 1440x900 and phone 390x844, light and dark) of every screen go to --shots.
//
// Usage:
//   SETUP_TOKEN=<scanctl setup-token> [NODE_EXTRA_CA_CERTS=<Caddy root.crt>] \
//     node scripts/e2e-stack.mjs --base https://localhost:8443 --mode tls \
//       [--http-base http://localhost:8080] [--shots <dir>] [--prefix <name>] [--chrome <path>] \
//       [--db-container <project>-postgres-1] [--lockout-failures <LOGIN_MAX_FAILURES>]
// Needs a FRESH, uninitialised, THROWAWAY deployment whose PUBLIC_ORIGIN equals --base (use
// "localhost", not an IP: WebAuthn needs a domain as RP id), with GITHUB_TOKEN_CHECK=false (the
// tokens are fake). --db-container lets the walk end the 10-minute re-authentication window early
// (an UPDATE on the sessions table) to show the re-auth prompt; never point it at a real
// deployment. Node verifies the TLS certificate: point NODE_EXTRA_CA_CERTS at the proxy's
// internal root CA (docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt ./root.crt).
// Chrome runs in a throwaway profile with --ignore-certificate-errors.

import { spawn, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
};
const BASE = arg("base", "https://localhost:8443");
const MODE = arg("mode", "tls");
const HTTP_BASE = arg("http-base", null);
const SHOTS = arg("shots", null);
const PREFIX = arg("prefix", MODE);
const CHROME = arg("chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const CDP_PORT = Number(arg("cdp-port", "19333"));
// The deployment's PostgreSQL container (e.g. css-e2e-postgres-1). Used only to end the step-up
// re-authentication window early (it lasts 10 minutes), so the walk can show the re-auth prompt
// without waiting. Without it those steps rely on the window being closed already.
const DB_CONTAINER = arg("db-container", null);
const SETUP_TOKEN = process.env.SETUP_TOKEN;
if (!SETUP_TOKEN) {
  console.error("SETUP_TOKEN is required (docker compose exec -T api scanctl setup-token)");
  process.exit(2);
}
if (!["tls", "insecure"].includes(MODE)) {
  console.error("--mode must be tls or insecure");
  process.exit(2);
}
const API = `${BASE}/api/v1`;
const WS_URL = `${BASE.replace(/^http/, "ws")}/api/v1/ws`;
const ADMIN = { username: "admin", name: "Main Admin", password: "E2e-Admin-Password-2026" };
const FRANK = { username: "frank", name: "Frank Admin-Made", password: "E2e-Frank-Own-Password-1" };
// Must equal LOGIN_MAX_FAILURES of the deployment (default 5).
const LOCKOUT_FAILURES = Number(arg("lockout-failures", "5"));
const ERIN = {
  username: "erin",
  name: "Erin Outsider",
  temp: "E2e-Erin-Temporary-42",
  password: "E2e-Erin-Permanent-2026",
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const problems = [];

// --- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) -----------------------------------------------------

function base32Decode(s) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/[\s=]/g, "").toUpperCase()) {
    const v = alphabet.indexOf(c);
    if (v < 0) throw new Error("bad base32 character");
    bits += v.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8)
    bytes.push(Number.parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function totpAt(secret, counter) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac("sha1", base32Decode(secret)).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

/** TOTP state of one account: its secret and the last time step used (the API refuses replays). */
const adminTotp = { secret: "", last: -1 };
const erinTotp = { secret: "", last: -1 };
const frankTotp = { secret: "", last: -1 };
/** A code from a time step not used before for this account. */
async function freshTotp(who = adminTotp) {
  let stepNow = Math.floor(Date.now() / 30000);
  while (stepNow <= who.last) {
    await sleep(1000);
    stepNow = Math.floor(Date.now() / 30000);
  }
  who.last = stepNow;
  return totpAt(who.secret, stepNow);
}

// --- harness ------------------------------------------------------------------------------------

async function step(name, fn) {
  try {
    await fn();
    results.push(["PASS", name]);
    console.log("PASS", name);
  } catch (e) {
    results.push(["FAIL", name, e.message]);
    console.log("FAIL", name, "-", e.message);
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

// --- REST and WebSocket from Node (a second user, outside the browser) ---------------------------

const CSRF = {
  origin: BASE,
  "x-requested-with": "code-security-scan",
  "content-type": "application/json",
};

/** Minimal cookie jar for one user agent. */
class Agent {
  constructor() {
    this.cookie = "";
  }
  async rest(method, path, body) {
    const headers = method === "GET" ? {} : { ...CSRF };
    if (this.cookie) headers.cookie = this.cookie;
    const res = await fetch(`${API}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
      redirect: "manual",
    });
    for (const c of res.headers.getSetCookie()) {
      const pair = c.split(";")[0];
      if (/css_session=/.test(pair)) this.cookie = pair.endsWith("=") ? "" : pair;
    }
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      // not JSON
    }
    return { status: res.status, json };
  }
  /** Opens the css.v1 socket with this agent's cookie; resolves after `hello`. */
  async socket() {
    const ws = new WebSocket(WS_URL, {
      protocols: ["css.v1"],
      headers: { cookie: this.cookie, origin: BASE },
    });
    const s = { ws, events: [], waiting: new Map(), closed: null, hello: null, n: 0 };
    s.done = new Promise((resolve) => {
      ws.addEventListener("close", (e) => {
        s.closed = { code: e.code, reason: e.reason };
        resolve(s.closed);
      });
    });
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(e.data);
      if (m.type === "hello") s.hello = m;
      else if (m.type === "response" && s.waiting.has(m.id)) {
        s.waiting.get(m.id)(m);
        s.waiting.delete(m.id);
      } else s.events.push(m);
    });
    s.call = (method, params = {}) =>
      new Promise((resolve) => {
        const id = `n-${++s.n}`;
        s.waiting.set(id, resolve);
        ws.send(JSON.stringify({ type: "request", id, method, params }));
      });
    const start = Date.now();
    while (!s.hello) {
      if (s.closed) throw new Error(`socket closed during handshake: ${s.closed.code}`);
      if (Date.now() - start > 10000) throw new Error("no hello");
      await sleep(50);
    }
    return s;
  }
}

// --- Chrome over CDP ----------------------------------------------------------------------------

const profile = mkdtempSync(join(tmpdir(), "css-e2e-stack-"));
const chrome = spawn(
  CHROME,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--ignore-certificate-errors",
    "--hide-scrollbars",
    "--force-color-profile=srgb",
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${CDP_PORT}`,
    "--window-size=1440,900",
    "about:blank",
  ],
  { stdio: "ignore" },
);
let cdp;
let nextId = 1;
const pending = new Map();

function send(method, params = {}) {
  const id = nextId++;
  cdp.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}

async function evaluate(expression) {
  const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails).slice(0, 400));
  return r.result.value;
}

const bodyText = () => evaluate("document.body?.innerText ?? ''");
const pathname = () => evaluate("location.pathname");

async function waitFor(desc, fn, timeout = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try {
      const v = await fn();
      if (v) return v;
    } catch {
      // retry
    }
    await sleep(120);
  }
  const text = (await bodyText()).slice(0, 400);
  throw new Error(
    `timeout waiting for ${desc}; path=${await pathname()} text=${JSON.stringify(text)}`,
  );
}
const hasText = (t) => async () => (await bodyText()).includes(t);
const atPath = (p) => async () => (await pathname()) === p;

async function clickAt(x, y) {
  await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  await send("Input.dispatchMouseEvent", {
    type: "mousePressed",
    x,
    y,
    button: "left",
    clickCount: 1,
  });
  await send("Input.dispatchMouseEvent", {
    type: "mouseReleased",
    x,
    y,
    button: "left",
    clickCount: 1,
  });
}

async function rectOf(selectorExpr) {
  return evaluate(
    `(() => { const el = ${selectorExpr}; if (!el) return null; el.scrollIntoView({block: 'center'}); const r = el.getBoundingClientRect(); return r.width > 0 ? { x: r.x + r.width / 2, y: r.y + r.height / 2 } : null; })()`,
  );
}

async function clickStable(desc, expr) {
  let prev = null;
  const rect = await waitFor(desc, async () => {
    const r = await rectOf(expr);
    const stable = r && prev && r.x === prev.x && r.y === prev.y;
    prev = r;
    return stable ? r : null;
  });
  await clickAt(rect.x, rect.y);
  await sleep(150);
}

/** Clicks the innermost visible element whose own text is exactly `text` (last match wins). */
const clickText = (text) =>
  clickStable(
    `element "${text}"`,
    `[...document.querySelectorAll('body *')].filter(e => e.innerText && e.innerText.trim() === ${JSON.stringify(text)} && e.getBoundingClientRect().width > 0).pop()`,
  );
const clickSelector = (sel) =>
  clickStable(`selector ${sel}`, `document.querySelector(${JSON.stringify(sel)})`);

async function typeInto(sel, value) {
  await clickSelector(sel);
  await evaluate(
    `(() => { const el = document.querySelector(${JSON.stringify(sel)}); el.focus(); el.select && el.select(); })()`,
  );
  await send("Input.insertText", { text: value });
  await sleep(60);
}

async function navigate(url, waitText) {
  await send("Page.navigate", { url });
  if (waitText) await waitFor(waitText, hasText(waitText), 20000);
}

const VIEWPORTS = {
  desktop: { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false },
  phone: { width: 390, height: 844, deviceScaleFactor: 2, mobile: true },
};

async function setViewport(name) {
  await send("Emulation.setDeviceMetricsOverride", VIEWPORTS[name]);
  await send("Emulation.setTouchEmulationEnabled", { enabled: name === "phone" });
  await sleep(250);
}

async function setTheme(theme) {
  await send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-color-scheme", value: theme }],
  });
  await sleep(200);
}

/** Four screenshots of the current screen: desktop/phone x light/dark. */
async function shots(name) {
  if (!SHOTS) return;
  for (const vp of ["desktop", "phone"]) {
    await setViewport(vp);
    for (const theme of ["light", "dark"]) {
      await setTheme(theme);
      await sleep(300);
      const { data } = await send("Page.captureScreenshot", { format: "png" });
      writeFileSync(
        join(SHOTS, `${PREFIX}-${name}-${vp}-${theme}.png`),
        Buffer.from(data, "base64"),
      );
    }
  }
  await setViewport("desktop");
  await setTheme("light");
}

/** css.v1 requests from the signed-in page (the browser sends its own cookie and Origin). */
function pageRpc(calls) {
  return evaluate(`(async () => {
    const ws = new WebSocket(location.origin.replace(/^http/, 'ws') + '/api/v1/ws', 'css.v1');
    let onMsg = () => {};
    ws.onmessage = (e) => onMsg(JSON.parse(e.data));
    await new Promise((res, rej) => {
      onMsg = (m) => { if (m.type === 'hello') res(); };
      ws.onclose = (e) => rej(new Error('closed ' + e.code));
    });
    const out = [];
    const calls = ${JSON.stringify(calls)};
    for (let i = 0; i < calls.length; i++) {
      const [method, params] = calls[i];
      const m = await new Promise((res) => {
        onMsg = (m) => { if (m.type === 'response' && m.id === 'p-' + i) res(m); };
        ws.send(JSON.stringify({ type: 'request', id: 'p-' + i, method, params }));
      });
      out.push(m);
    }
    ws.close(1000);
    return out;
  })()`);
}

/** Ends the re-authentication window of every session of `username` (see DB_CONTAINER). */
function expireReauth(username) {
  if (!DB_CONTAINER) return false;
  const sql = `UPDATE sessions SET reauthenticated_at = now() - interval '1 hour' WHERE user_id = (SELECT id FROM users WHERE username = '${username}')`;
  const r = spawnSync(
    "docker",
    ["exec", DB_CONTAINER, "psql", "-q", "-U", "postgres", "-d", "scanner", "-c", sql],
    { encoding: "utf8" },
  );
  if (r.status !== 0) throw new Error(`psql: ${r.stderr}`);
  return true;
}

const dialogOpen = () => evaluate("!!document.querySelector('[role=dialog]')");
const dialogClosed = async () => !(await dialogOpen());
const reauthShown = () => evaluate("!!document.querySelector('#reauth-form')");

/** Answers the re-auth dialog with a password. */
async function confirmReauth(password) {
  await waitFor("re-auth dialog", reauthShown);
  await typeInto("#reauth-password", password);
  await clickSelector("#reauth-form button[type=submit]");
  await waitFor("re-auth dialog closed", async () => !(await reauthShown()), 15000);
}

/** Clicks the destructive / primary button of the open dialog. */
const confirmDestructive = () => clickSelector("[role=dialog] button.bg-destructive");
const confirmPrimary = () => clickSelector("[role=dialog] button.bg-primary");

/** Sets a <select> through React's change event. */
function selectValue(sel, value) {
  return evaluate(`(() => {
    const el = document.querySelector(${JSON.stringify(sel)});
    const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
    set.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
}

async function signOut() {
  await clickSelector("button[aria-label='User menu']");
  await clickText("Sign out");
  await waitFor("sign-in", atPath("/sign-in"));
  await waitFor("form", () => evaluate("!!document.querySelector('#sign-in-form')"));
}

/** Screenshots after scrolling the main area to the bottom (phone only, light and dark). */
async function phoneBottomShots(name) {
  if (!SHOTS) return;
  await setViewport("phone");
  await evaluate("document.querySelector('main')?.scrollTo(0, 99999)");
  for (const theme of ["light", "dark"]) {
    await setTheme(theme);
    await sleep(300);
    const { data } = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(SHOTS, `${PREFIX}-${name}-phone-${theme}.png`), Buffer.from(data, "base64"));
  }
  await evaluate("document.querySelector('main')?.scrollTo(0, 0)");
  await setViewport("desktop");
  await setTheme("light");
}

const insecureBar = () =>
  evaluate("!!document.querySelector('[data-testid=insecure-transport-bar]')");

// --- run ----------------------------------------------------------------------------------------

try {
  if (SHOTS) mkdirSync(SHOTS, { recursive: true });

  // --- REST surface, before anything exists ---
  await step("GET /health is ok and GET /config reports the transport mode", async () => {
    const health = await (await fetch(`${API}/health`)).json();
    assert(health.status === "ok", JSON.stringify(health));
    const config = await (await fetch(`${API}/config`)).json();
    assert(config.insecure_transport_allowed === (MODE === "insecure"), JSON.stringify(config));
  });

  await step("removed REST endpoints answer 404", async () => {
    const anon = new Agent();
    const probes = [
      ["GET", "/projects"],
      ["POST", "/projects"],
      ["GET", "/projects/00000000-0000-0000-0000-000000000000"],
      ["GET", "/projects/00000000-0000-0000-0000-000000000000/members"],
      ["GET", "/users"],
      ["POST", "/users"],
      ["GET", "/audit-log"],
      ["GET", "/github-credentials"],
      ["PATCH", "/me"],
      ["GET", "/me/sessions"],
      ["GET", "/me/passkeys"],
      ["GET", "/me/recovery-codes"],
    ];
    const wrong = [];
    for (const [method, path] of probes) {
      const r = await anon.rest(method, path, method === "GET" ? undefined : {});
      if (r.status !== 404) wrong.push(`${method} ${path} -> ${r.status}`);
    }
    assert(wrong.length === 0, wrong.join(", "));
  });

  if (MODE === "tls" && HTTP_BASE) {
    await step("tls: plain HTTP is redirected to HTTPS", async () => {
      const res = await fetch(`${HTTP_BASE}/projects`, { redirect: "manual" });
      assert([301, 302, 307, 308].includes(res.status), `status ${res.status}`);
      assert(
        res.headers.get("location") === `${BASE}/projects`,
        `location ${res.headers.get("location")}`,
      );
      const api = await fetch(`${HTTP_BASE}/api/v1/config`, { redirect: "manual" });
      assert([301, 302, 307, 308].includes(api.status), `api over http: ${api.status}`);
    });
    await step("tls: ws:// on the HTTP port is not usable", async () => {
      const ws = new WebSocket(`${HTTP_BASE.replace(/^http/, "ws")}/api/v1/ws`, ["css.v1"]);
      const outcome = await new Promise((resolve) => {
        ws.addEventListener("open", () => resolve("open"));
        ws.addEventListener("error", () => resolve("error"));
        setTimeout(() => resolve("timeout"), 5000);
      });
      assert(outcome === "error", `ws:// outcome ${outcome}`);
    });
    await step("tls: a client-sent X-Forwarded-Proto is replaced by the proxy", async () => {
      // The API trusts X-Forwarded-Proto from the proxy only; a forged "http" over HTTPS must not
      // reach it (it would answer 403 tls_required), so this is a plain 401 for no session.
      const r = await fetch(`${API}/me`, { headers: { "x-forwarded-proto": "http" } });
      assert(r.status === 401, `GET /me over https with a forged header: ${r.status}`);
    });
  }

  // --- browser ---
  let target;
  for (let i = 0; i < 60 && !target; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`)).json();
      target = list.find((t) => t.type === "page");
    } catch {
      await sleep(200);
    }
  }
  if (!target) throw new Error("Chrome did not start");
  cdp = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => cdp.addEventListener("open", r));
  cdp.addEventListener("message", (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(JSON.stringify(msg.error)));
      else p.resolve(msg.result);
    } else if (
      msg.method === "Runtime.consoleAPICalled" &&
      ["error", "warning"].includes(msg.params.type)
    ) {
      problems.push(
        `console.${msg.params.type}: ${msg.params.args
          .map((a) => a.value ?? a.description)
          .join(" ")
          .slice(0, 300)}`,
      );
    } else if (msg.method === "Runtime.exceptionThrown") {
      problems.push(
        `exception: ${(msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text).slice(0, 300)}`,
      );
    } else if (
      msg.method === "Log.entryAdded" &&
      ["error", "warning"].includes(msg.params.entry.level)
    ) {
      const e = msg.params.entry;
      // Expected: 401 from GET /me while signed out; 403 reauthentication_required from the one
      // REST call that needs a recent re-authentication (TOTP enrolment), which opens the dialog.
      const expected =
        /status of 401/.test(e.text) ||
        (/status of 403/.test(e.text) && /\/api\/v1\/me\/totp\/enrol$/.test(e.url ?? ""));
      if (!expected) problems.push(`log.${e.level} [${e.source}]: ${e.text.slice(0, 300)}`);
    }
  });
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Log.enable");
  // Collects CSP violations from the first script on.
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source:
      "window.__csp = []; document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.effectiveDirective + ' ' + (e.blockedURI || 'inline')));",
  });
  const checkCsp = async () => {
    const v = await evaluate("window.__csp || []");
    for (const x of v) problems.push(`csp: ${x}`);
  };
  await setViewport("desktop");
  await setTheme("light");

  let projectId = "";
  let erinId = "";

  await step("a deep link before setup goes to /setup", async () => {
    await navigate(`${BASE}/projects`);
    await waitFor("/setup", atPath("/setup"), 20000);
    await waitFor("setup form", () => evaluate("!!document.querySelector('#setup-form')"));
  });

  await step(
    `insecure-transport bar ${MODE === "insecure" ? "shown" : "absent"} (GET /config)`,
    async () => {
      if (MODE === "insecure") {
        await waitFor("bar", insecureBar);
        await waitFor("ALLOW_UNSECURE_WEB text", hasText("ALLOW_UNSECURE_WEB"));
      } else {
        await sleep(500);
        assert(!(await insecureBar()), "bar shown over TLS");
      }
    },
  );

  await step("setup with the token -> TOTP enrolment", async () => {
    await typeInto("#setup-token", SETUP_TOKEN);
    await typeInto("#username", ADMIN.username);
    await typeInto("#display-name", ADMIN.name);
    await typeInto("#new-password", ADMIN.password);
    await typeInto("#new-password-confirm", ADMIN.password);
    await clickSelector("#setup-form button[type=submit]");
    await waitFor("enrol page", atPath("/sign-in/totp"), 20000);
    await waitFor("secret", () =>
      evaluate("!!document.querySelector('[data-testid=totp-secret]')"),
    );
    adminTotp.secret = await evaluate(
      "document.querySelector('[data-testid=totp-secret]').textContent.replace(/\\s+/g, '')",
    );
    assert(adminTotp.secret.length >= 16, "no TOTP secret on the page");
  });

  await step("TOTP enrolment with a real code -> recovery codes -> /projects", async () => {
    await typeInto("#totp", await freshTotp());
    await clickSelector("#totp-enrol-form button[type=submit]");
    await waitFor(
      "recovery codes",
      () => evaluate("!!document.querySelector('#codes-saved')"),
      15000,
    );
    await clickSelector("#codes-saved");
    await clickText("I have saved the codes");
    await waitFor("/projects", atPath("/projects"), 15000);
  });

  await step("the app's WebSocket is live", async () => {
    await waitFor(
      "live",
      () =>
        evaluate(
          "[...document.querySelectorAll('[role=status]')].some(e => (e.getAttribute('aria-label')||'').includes('Live'))",
        ),
      15000,
    );
  });

  await step("projects and a second user created over the WebSocket API", async () => {
    const out = await pageRpc([
      [
        "projects.create",
        {
          name: "Payments API",
          repo_url: "https://github.com/acme/payments-api",
          default_branch: "main",
          description: "Card payments and refunds.",
          stage_url: "https://stage.payments.acme.test",
          output_language: "en",
        },
      ],
      [
        "projects.create",
        {
          name: "Web Shop",
          repo_url: "https://github.com/acme/web-shop",
          default_branch: "main",
          output_language: "en",
        },
      ],
      [
        "users.create",
        {
          username: ERIN.username,
          display_name: ERIN.name,
          role: "user",
          locale: "en",
          initial_password: ERIN.temp,
        },
      ],
    ]);
    for (const m of out) assert(m.ok, JSON.stringify(m.error ?? m));
    projectId = out[0].result.id;
    erinId = out[2].result.id;
    assert(projectId && erinId, "missing ids");
  });

  await step("the project list shows the new projects (event or reload)", async () => {
    await waitFor("list", hasText("Payments API"), 5000).catch(async () => {
      await navigate(`${BASE}/projects`, "Payments API");
    });
    await waitFor("web shop", hasText("Web Shop"));
  });

  await step("Radix dialog and menu open without CSP problems", async () => {
    await clickText("New project");
    await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
    await send("Input.dispatchKeyEvent", {
      type: "keyDown",
      key: "Escape",
      code: "Escape",
      windowsVirtualKeyCode: 27,
    });
    await sleep(300);
    await clickSelector("button[aria-label='User menu']");
    await waitFor("menu", () => evaluate("!!document.querySelector('[role=menu]')"));
    await send("Input.dispatchKeyEvent", {
      type: "keyDown",
      key: "Escape",
      code: "Escape",
      windowsVirtualKeyCode: 27,
    });
    await sleep(300);
    await checkCsp();
  });

  await step("sign out -> /sign-in", async () => {
    await clickSelector("button[aria-label='User menu']");
    await clickText("Sign out");
    await waitFor("sign-in", atPath("/sign-in"));
    await waitFor("form", () => evaluate("!!document.querySelector('#sign-in-form')"));
  });

  await shots("01-sign-in");

  await step("sign in with password + TOTP -> project list", async () => {
    await typeInto("#username", ADMIN.username);
    await typeInto("#password", ADMIN.password);
    await clickSelector("#sign-in-form button[type=submit]");
    await waitFor("second factor", atPath("/sign-in/second-factor"));
    await typeInto("#totp", await freshTotp());
    await clickSelector("#second-factor-form button[type=submit]");
    await waitFor("projects", atPath("/projects"), 20000);
    await waitFor("list", hasText("Payments API"));
    if (MODE === "insecure") assert(await insecureBar(), "bar missing in the app shell");
  });

  await shots("02-project-list");

  await step("project detail", async () => {
    await clickText("Payments API");
    await waitFor("detail", async () => (await pathname()) === `/projects/${projectId}`, 15000);
    await waitFor("overview", hasText("Card payments and refunds."));
  });

  await shots("03-project-detail");

  await step("no CSP violations in the app", checkCsp);

  // --- project members and settings (admin) ------------------------------------------------
  await step("members: add a member through the dialog", async () => {
    await navigate(`${BASE}/projects/${projectId}/members`, "Add member");
    await clickText("Add member");
    await waitFor("dialog", dialogOpen);
    await clickStable(
      "candidate Erin",
      `[...document.querySelectorAll('[role=dialog] button[aria-pressed]')].find(b => b.innerText.includes(${JSON.stringify(ERIN.name)}))`,
    );
    await clickStable(
      "submit",
      "[...document.querySelectorAll('[role=dialog] button[type=submit]')].pop()",
    );
    await waitFor("added", hasText(`${ERIN.name} was added to the project.`), 15000);
    await waitFor("closed", dialogClosed);
  });

  await step("members: change the access level", async () => {
    const sel = `select[aria-label='Access level: ${ERIN.name}']`;
    await waitFor("level select", () =>
      evaluate(`!!document.querySelector(${JSON.stringify(sel)})`),
    );
    await selectValue(sel, "resolver");
    await waitFor("level toast", hasText("Access level updated."), 15000);
    const out = await pageRpc([["projects.members.list", { project_id: projectId }]]);
    const m = out[0].result?.find((x) => x.user.id === erinId);
    assert(m && m.level === "resolver", JSON.stringify(out[0]));
  });

  await shots("04-project-members");

  await step("members: remove the member (confirmation)", async () => {
    await clickSelector(`button[aria-label='Remove: ${ERIN.name}']`);
    await waitFor("confirm", hasText(`Remove ${ERIN.name}?`));
    await confirmDestructive();
    await waitFor("removed", hasText(`${ERIN.name} was removed from the project.`), 15000);
    const out = await pageRpc([["projects.members.list", { project_id: projectId }]]);
    assert(out[0].ok && out[0].result.length === 0, JSON.stringify(out[0]));
  });

  await step("settings: edit and save through projects.update", async () => {
    await clickSelector("nav a[href$='/settings']");
    await waitFor("settings", hasText("Archive project"), 15000);
    await typeInto("#s-stage", "https://stage2.payments.acme.test");
    await typeInto("#s-description", "Card payments, refunds and payouts.");
    await clickText("Save changes");
    await waitFor("saved toast", hasText("The project was saved."), 15000);
    const out = await pageRpc([["projects.get", { id: projectId }]]);
    assert(
      out[0].result?.stage_url === "https://stage2.payments.acme.test",
      JSON.stringify(out[0]),
    );
  });

  await shots("05-project-settings");

  let webShopId = "";
  await step("settings: archive a project (confirmation) -> gone from the list", async () => {
    const list = await pageRpc([["projects.list", { q: "Web Shop" }]]);
    webShopId = list[0].result.items[0].id;
    await navigate(`${BASE}/projects/${webShopId}/settings`, "Archive project");
    await clickText("Archive project");
    await waitFor("confirm", hasText("Archive “Web Shop”?"));
    await confirmDestructive();
    await waitFor("archived", hasText("“Web Shop” was archived."), 15000);
    await waitFor("list", atPath("/projects"), 15000);
    const after = await pageRpc([["projects.list", {}]]);
    assert(
      after[0].result.items.every((p) => p.id !== webShopId),
      "archived project still listed",
    );
  });

  // --- administration: users ------------------------------------------------------------
  let frankId = "";
  let frankPassword = "";
  await step("admin users: list with the main admin and the admin navigation", async () => {
    await clickSelector("aside a[href='/admin/users']");
    await waitFor("users", atPath("/admin/users"));
    await waitFor("erin listed", hasText(ERIN.name));
    assert((await bodyText()).includes("Main admin"), "main admin not marked");
  });

  await shots("10-admin-users");

  await step("admin users: create a user (generated password shown once)", async () => {
    await clickText("New user");
    await waitFor("form", () => evaluate("!!document.querySelector('#create-user-form')"));
    await typeInto("#cu-username", FRANK.username);
    await typeInto("#cu-display-name", FRANK.name);
    await typeInto("#cu-email", "frank@example.test");
    await clickText("Generate");
    frankPassword = await evaluate("document.querySelector('#cu-password').value");
    assert(frankPassword.length >= 12, "no generated password");
    await shots("11-admin-create-user");
    await clickSelector("#create-user-form button[type=submit]");
    await waitFor("created", hasText("User created"), 15000);
    assert((await bodyText()).includes(frankPassword), "initial password not shown");
    await shots("12-admin-user-created");
    await clickText("Open user");
    await waitFor("detail", hasText("Sign-in security"));
    frankId = (await pathname()).split("/").pop();
    assert(frankId.length === 36, `user id from the URL: ${frankId}`);
  });

  await shots("13-admin-user-detail");
  await phoneBottomShots("13b-admin-user-detail-bottom");

  await step(
    "admin users: reset password asks for re-auth when the window has expired",
    async () => {
      expireReauth(ADMIN.username);
      await clickText("Reset password");
      await waitFor("form", () => evaluate("!!document.querySelector('#reset-password-form')"));
      await clickText("Generate");
      frankPassword = await evaluate("document.querySelector('#rp-password').value");
      await clickSelector("#reset-password-form button[type=submit]");
      if (DB_CONTAINER) {
        await waitFor("re-auth dialog", reauthShown, 15000);
        await shots("14-reauth-dialog");
        await confirmReauth(ADMIN.password);
      }
      await waitFor("done", hasText("Password reset"), 15000);
      assert((await bodyText()).includes(frankPassword), "new password not shown");
      await shots("15-admin-reset-password-done");
      await evaluate(
        "[...document.querySelectorAll('[role=dialog] button:not([aria-label])')].find(b => b.innerText.trim() === 'Close').click()",
      );
      await waitFor("closed", dialogClosed);
    },
  );

  // frank signs in from Node with the reset password, sets his own and enrols TOTP.
  const frank = new Agent();
  await step(
    "admin users: the reset password works (forced change), frank enrols TOTP",
    async () => {
      let r = await frank.rest("POST", "/auth/login", {
        username: FRANK.username,
        password: frankPassword,
      });
      assert(r.json?.status === "pending_password_change", JSON.stringify(r));
      r = await frank.rest("POST", "/me/password", {
        current_password: frankPassword,
        new_password: FRANK.password,
      });
      assert(r.json?.status === "full", JSON.stringify(r));
      r = await frank.rest("POST", "/me/totp/enrol", {});
      assert(r.status === 200 && r.json?.secret_base32, JSON.stringify(r));
      frankTotp.secret = r.json.secret_base32;
      r = await frank.rest("POST", "/me/totp/verify", { code: await freshTotp(frankTotp) });
      assert(r.status === 200 && r.json?.recovery_codes?.length > 0, JSON.stringify(r));
    },
  );

  await step("admin users: reset second factors (confirmation, re-auth)", async () => {
    await navigate(`${BASE}/admin/users/${frankId}`, "Sign-in security");
    await waitFor("mfa button enabled", () =>
      evaluate(
        "[...document.querySelectorAll('button')].some(b => b.innerText.trim() === 'Reset second factors' && !b.disabled)",
      ),
    );
    expireReauth(ADMIN.username);
    await clickText("Reset second factors");
    await waitFor("confirm", hasText(`Reset the second factors of ${FRANK.name}?`));
    await confirmDestructive();
    if (DB_CONTAINER) await confirmReauth(ADMIN.password);
    await waitFor("toast", hasText(`The second factors of ${FRANK.name} were reset.`), 15000);
    const out = await pageRpc([["users.get", { id: frankId }]]);
    assert(out[0].result?.totp_enabled === false, JSON.stringify(out[0]));
  });

  const stranger = new Agent();
  await step("admin users: unlock an account locked by failed sign-ins", async () => {
    for (let i = 0; i < LOCKOUT_FAILURES; i++) {
      await stranger.rest("POST", "/auth/login", { username: FRANK.username, password: "wrong-1" });
    }
    const locked = await stranger.rest("POST", "/auth/login", {
      username: FRANK.username,
      password: FRANK.password,
    });
    assert(locked.json?.error?.code === "account_locked", JSON.stringify(locked));
    await navigate(`${BASE}/admin/users/${frankId}`, "Sign-in security");
    await waitFor("locked text", hasText("Locked after too many failed attempts"), 15000);
    await shots("16-admin-user-locked");
    await clickText("Unlock");
    await waitFor("toast", hasText(`${FRANK.name} was unlocked.`), 15000);
    const ok = await stranger.rest("POST", "/auth/login", {
      username: FRANK.username,
      password: FRANK.password,
    });
    assert(ok.status === 200, `sign-in after unlock: ${JSON.stringify(ok)}`);
  });

  await step("admin users: disable (confirmation) signs the user out", async () => {
    await clickText("Disable account");
    await waitFor("confirm", hasText(`Disable ${FRANK.name}?`));
    await shots("17-admin-confirm-disable");
    await confirmDestructive();
    await waitFor("toast", hasText(`${FRANK.name} was disabled.`), 15000);
    await waitFor("enable offered", hasText("Enable account"));
    const me = await stranger.rest("GET", "/me");
    assert(me.status === 401, `disabled user's session: GET /me ${me.status}`);
  });

  await step("admin users: delete (confirmation) -> back on the list", async () => {
    await clickText("Delete user");
    await waitFor("confirm", hasText(`Delete ${FRANK.name}?`));
    await confirmDestructive();
    await waitFor("list", atPath("/admin/users"), 15000);
    await waitFor("toast", hasText(`${FRANK.name} was deleted.`));
    const out = await pageRpc([["users.get", { id: frankId }]]);
    assert(!out[0].ok && out[0].error.code === "not_found", JSON.stringify(out[0]));
  });

  // --- administration: GitHub credentials ---------------------------------------------------
  const TOKEN_1 = "github_pat_e2eFAKEtoken000000000000000000000001";
  const TOKEN_2 = "github_pat_e2eFAKEtoken000000000000000000000002";
  let credId = "";
  await step("admin github: empty state", async () => {
    await clickSelector("aside a[href='/admin/github']");
    await waitFor("empty", hasText("No credentials yet"), 15000);
  });

  await shots("20-admin-github-empty");

  await step("admin github: add a credential (write-only token, re-auth required)", async () => {
    expireReauth(ADMIN.username);
    await clickText("Add credential");
    await waitFor("form", () => evaluate("!!document.querySelector('#create-credential-form')"));
    const type = await evaluate("document.querySelector('#gc-token').type");
    assert(type === "password", `token input type ${type}`);
    await typeInto("#gc-name", "ci-readonly");
    await typeInto("#gc-token", TOKEN_1);
    await typeInto("#gc-description", "Read-only token for CI scans.");
    await shots("21-admin-github-create");
    await clickSelector("#create-credential-form button[type=submit]");
    if (DB_CONTAINER) await confirmReauth(ADMIN.password);
    await waitFor("saved", hasText("Credential “ci-readonly” was saved."), 15000);
    await waitFor("hint", hasText("••••0001"));
    assert(!(await bodyText()).includes("e2eFAKE"), "token shown after saving");
    const out = await pageRpc([["github_credentials.list", {}]]);
    credId = out[0].result[0].id;
    assert(!JSON.stringify(out[0]).includes("e2eFAKE"), "token returned by the API");
  });

  await shots("22-admin-github");

  await step("admin github: rename and edit (no token)", async () => {
    await clickSelector("button[aria-label='Actions for ci-readonly']");
    await clickText("Rename or edit");
    await waitFor("form", () => evaluate("!!document.querySelector('#edit-credential-form')"));
    await typeInto("#ge-name", "ci-scans");
    await clickSelector("#edit-credential-form button[type=submit]");
    await waitFor("saved", hasText("Credential “ci-scans” was updated."), 15000);
  });

  await step("admin github: replace the token (re-auth)", async () => {
    expireReauth(ADMIN.username);
    await clickSelector("button[aria-label='Actions for ci-scans']");
    await clickText("Replace token");
    await waitFor("form", () => evaluate("!!document.querySelector('#replace-token-form')"));
    await typeInto("#gr-token", TOKEN_2);
    await shots("23-admin-github-replace");
    await clickSelector("#replace-token-form button[type=submit]");
    if (DB_CONTAINER) await confirmReauth(ADMIN.password);
    await waitFor("replaced", hasText("The token of “ci-scans” was replaced."), 15000);
    await waitFor("new hint", hasText("••••0002"));
  });

  await step("admin github: delete refused while a project uses it, then deleted", async () => {
    let out = await pageRpc([
      ["projects.update", { id: projectId, patch: { github_credential_id: credId } }],
    ]);
    assert(out[0].ok, JSON.stringify(out[0]));
    await navigate(`${BASE}/admin/github`, "ci-scans");
    await clickSelector("button[aria-label='Actions for ci-scans']");
    await clickText("Delete");
    await waitFor("confirm", hasText("Delete “ci-scans”?"));
    await confirmDestructive();
    if (DB_CONTAINER && (await reauthShown())) await confirmReauth(ADMIN.password);
    await waitFor("refusal", hasText("Payments API"), 15000);
    assert(await dialogOpen(), "dialog closed on the refusal");
    await shots("24-admin-github-delete-refused");
    await clickText("Cancel");
    await waitFor("closed", dialogClosed);
    out = await pageRpc([
      ["projects.update", { id: projectId, patch: { github_credential_id: null } }],
    ]);
    assert(out[0].ok, JSON.stringify(out[0]));
    await clickSelector("button[aria-label='Actions for ci-scans']");
    await clickText("Delete");
    await waitFor("confirm", hasText("Delete “ci-scans”?"));
    await confirmDestructive();
    await waitFor("deleted", hasText("Credential “ci-scans” was deleted."), 15000);
  });

  // --- administration: audit log -------------------------------------------------------------
  await step("admin audit: the actions above are recorded and listed", async () => {
    const want = [
      "user.created",
      "user.password.reset",
      "user.mfa.reset",
      "user.unlocked",
      "user.disabled",
      "user.deleted",
      "auth.lockout",
      "auth.reauth",
      "github_credential.created",
      "github_credential.updated",
      "github_credential.token_replaced",
      "github_credential.deleted",
      "project.member.set",
      "project.member.removed",
      "project.updated",
      "project.archived",
    ];
    const out = await pageRpc([["audit_log.list", { limit: 200 }]]);
    const seen = new Set(out[0].result.items.map((e) => e.action));
    const missing = want.filter((a) => !seen.has(a));
    assert(missing.length === 0, `missing audit actions: ${missing.join(", ")}`);
    assert(!JSON.stringify(out[0]).includes("e2eFAKE"), "token in the audit log");
    assert(!JSON.stringify(out[0]).includes(FRANK.password), "password in the audit log");
    await clickSelector("aside a[href='/admin/audit']");
    await waitFor("log", hasText("Entries shown"), 15000);
    await waitFor("credential deleted", hasText("Credential deleted"));
    // The per-day chart needs entries on at least two days: a fresh deployment has one.
  });

  await shots("30-admin-audit");

  await step("admin audit: an entry expands into its details", async () => {
    await clickSelector("ul[aria-label='Audit log'] li button[aria-expanded=false]");
    await waitFor("details", hasText("Details recorded"));
  });

  await shots("31-admin-audit-expanded");

  await step("admin audit: filter by action area", async () => {
    await clickSelector("button[aria-controls=audit-filters]");
    await waitFor("filters", () => evaluate("!!document.querySelector('#af-action')"));
    await selectValue("#af-action", "github_credential.");
    await waitFor("filtered", async () => (await evaluate("location.search")).includes("action="));
    await waitFor("only credential actions", async () => {
      const t = await evaluate(
        "document.querySelector(\"ul[aria-label='Audit log']\")?.innerText ?? ''",
      );
      return t.includes("Credential deleted") && !t.includes("User created");
    });
  });

  await shots("32-admin-audit-filtered");

  await step("admin (cs): Czech texts on the administration screens", async () => {
    await clickSelector("header button[aria-label^='Language']");
    await clickSelector("[role=menuitemradio][lang=cs]");
    await clickSelector("aside a[href='/admin/users']");
    await waitFor("czech", hasText("Nový uživatel"), 15000);
    await shots("33-admin-users-cs");
    await clickSelector("aside a[href='/admin/audit']");
    await waitFor("czech audit", hasText("Auditní"), 15000);
    await shots("34-admin-audit-cs");
    await clickSelector("header button[aria-label^='Jazyk']");
    await clickSelector("[role=menuitemradio][lang=en]");
    await waitFor("english", hasText("Audit log"));
  });

  await step("no CSP violations on the administration screens", checkCsp);

  // --- a second user, from Node: non-member access and session revocation ---
  const erinA = new Agent();
  const erinB = new Agent();
  let sockA;
  let sockB;

  await step(
    "second user signs in over REST (forced password change) and opens a socket",
    async () => {
      let r = await erinA.rest("POST", "/auth/login", {
        username: ERIN.username,
        password: ERIN.temp,
      });
      assert(r.status === 200 && r.json.status === "pending_password_change", JSON.stringify(r));
      r = await erinA.rest("POST", "/me/password", {
        current_password: ERIN.temp,
        new_password: ERIN.password,
      });
      assert(r.status === 200 && r.json.status === "full", JSON.stringify(r));
      r = await erinB.rest("POST", "/auth/login", {
        username: ERIN.username,
        password: ERIN.password,
      });
      assert(r.status === 200 && r.json.status === "full", JSON.stringify(r));
      if (MODE === "tls")
        assert(
          erinA.cookie.startsWith("__Host-css_session="),
          "TLS mode must use the __Host- cookie",
        );
      sockA = await erinA.socket();
      sockB = await erinB.socket();
      assert(sockA.hello.user_id === erinId, "hello for the wrong user");
    },
  );

  await step("a non-member gets not_found over the WebSocket", async () => {
    const get = await sockA.call("projects.get", { id: projectId });
    assert(!get.ok && get.error.code === "not_found", JSON.stringify(get));
    const members = await sockA.call("projects.members.list", { project_id: projectId });
    assert(!members.ok && members.error.code === "not_found", JSON.stringify(members));
    const sub = await sockA.call("events.subscribe", { topic: `project:${projectId}` });
    assert(!sub.ok && sub.error.code === "not_found", JSON.stringify(sub));
    const list = await sockA.call("projects.list", {});
    assert(list.ok && list.result.total === 0, JSON.stringify(list));
    const forbidden = [
      ["users.list", {}],
      ["users.create", { username: "x", display_name: "x", role: "user", initial_password: "x" }],
      ["users.reset_mfa", { id: erinId }],
      ["github_credentials.list", {}],
      ["github_credentials.create", { name: "x", token: "x" }],
      ["audit_log.list", {}],
    ];
    for (const [method, params] of forbidden) {
      const r = await sockA.call(method, params);
      assert(!r.ok && r.error.code === "forbidden", `${method}: ${JSON.stringify(r)}`);
    }
  });

  await step("revoking a session closes its socket (session.ended + 4001)", async () => {
    const r = await sockB.call("me.sessions.revoke", { id: sockA.hello.session_id });
    assert(r.ok, JSON.stringify(r));
    const closed = await Promise.race([sockA.done, sleep(10000).then(() => null)]);
    assert(closed && closed.code === 4001, `close ${JSON.stringify(closed)}`);
    const ended = sockA.events.find((e) => e.event === "session.ended");
    assert(ended && ended.data.reason === "revoked", JSON.stringify(sockA.events));
    const again = await erinA.rest("GET", "/me");
    assert(again.status === 401, `revoked cookie: GET /me ${again.status}`);
    assert(sockB.closed === null, "the other session's socket must stay open");
  });

  await step("logout closes the remaining socket", async () => {
    const r = await erinB.rest("POST", "/auth/logout", {});
    assert(r.status === 200 || r.status === 204, `logout ${r.status}`);
    const closed = await Promise.race([sockB.done, sleep(10000).then(() => null)]);
    assert(closed && closed.code === 4001, `close ${JSON.stringify(closed)}`);
  });

  // --- a plain user in the browser: account and security screens ---------------------------
  // erin's password is ERIN.password (set over REST above); no TOTP yet.
  const ERIN_PW2 = "E2e-Erin-Changed-2026";
  await step("user: signs in with a password -> no administration in the app", async () => {
    await signOut();
    await typeInto("#username", ERIN.username);
    await typeInto("#password", ERIN.password);
    await clickSelector("#sign-in-form button[type=submit]");
    await waitFor("projects", atPath("/projects"), 20000);
    assert(
      !(await evaluate("!!document.querySelector(\"aside a[href='/admin/users']\")")),
      "user sees the administration navigation",
    );
  });

  await step("user: administration URLs show the not-found page", async () => {
    for (const path of [
      "/admin/users",
      "/admin/github",
      "/admin/audit",
      `/admin/users/${erinId}`,
    ]) {
      await navigate(`${BASE}${path}`, "Page not found");
    }
  });

  await shots("40-not-found-user");

  await step("user: admin methods are forbidden over the page's WebSocket", async () => {
    const out = await pageRpc([
      ["users.list", {}],
      ["users.get", { id: erinId }],
      ["github_credentials.list", {}],
      ["audit_log.list", {}],
      ["projects.create", { name: "x", repo_url: "https://github.com/acme/x" }],
    ]);
    const wrong = out.filter((m) => m.ok || m.error.code !== "forbidden");
    assert(wrong.length === 0, JSON.stringify(wrong));
  });

  await step("account: profile and password form from the user menu", async () => {
    await navigate(`${BASE}/projects`);
    await clickSelector("button[aria-label='User menu']");
    await clickText("Account settings");
    await waitFor("account", atPath("/account"));
    await waitFor("profile", hasText("Display name"));
    const u = await evaluate("document.querySelector('#pw-username').value");
    assert(u === ERIN.username, `username field ${u}`);
  });

  await shots("41-account-profile");

  await step("account: change own password", async () => {
    await typeInto("#current-password", ERIN.password);
    await typeInto("#new-password", ERIN_PW2);
    await typeInto("#new-password-confirm", ERIN_PW2);
    await clickText("Change password");
    await waitFor("changed", hasText("Your password was changed."), 15000);
    const check = new Agent();
    const r = await check.rest("POST", "/auth/login", {
      username: ERIN.username,
      password: ERIN_PW2,
    });
    assert(r.json?.status === "full", JSON.stringify(r));
    await check.rest("POST", "/auth/logout", {});
  });

  await step("security: cards and sessions, current session first", async () => {
    await clickSelector("aside a[href='/account/security']");
    await waitFor("security", atPath("/account/security"));
    await waitFor("sessions", hasText("This device"), 15000);
  });

  await shots("42-security");
  await phoneBottomShots("42b-security-bottom");

  await step("security: enable TOTP (re-auth prompt, real code)", async () => {
    expireReauth(ERIN.username);
    await clickText("Set up");
    if (DB_CONTAINER) await confirmReauth(ERIN_PW2);
    await waitFor("qr", () =>
      evaluate("!!document.querySelector('#totp-setup-form svg[role=img] path')"),
    );
    erinTotp.secret = await evaluate(
      "document.querySelector('[role=dialog] [data-testid=totp-secret]').textContent.replace(/\\s+/g, '')",
    );
    assert(erinTotp.secret.length >= 16, "no secret in the dialog");
    await shots("43-totp-setup-dialog");
    await typeInto("#totp-setup-code", await freshTotp(erinTotp));
    await clickText("Confirm code");
    await waitFor("codes", () => evaluate("!!document.querySelector('#codes-saved')"), 15000);
    await shots("44-recovery-codes-dialog");
    await clickSelector("#codes-saved");
    await clickText("I have saved the codes");
    await waitFor("on", hasText("10 left"), 15000);
  });

  await step(
    "security: regenerate recovery codes (re-auth with a TOTP-protected account)",
    async () => {
      expireReauth(ERIN.username);
      await clickText("Generate new codes");
      await waitFor("confirm", hasText("Generate new recovery codes?"));
      await confirmPrimary();
      if (DB_CONTAINER) await confirmReauth(ERIN_PW2);
      await waitFor("codes", () => evaluate("!!document.querySelector('#codes-saved')"), 15000);
      await clickSelector("#codes-saved");
      await clickText("I have saved the codes");
      await waitFor("dialog closed", dialogClosed);
      const out = await pageRpc([["me.recovery_codes.status", {}]]);
      assert(out[0].result?.remaining === 10, JSON.stringify(out[0]));
    },
  );

  let authenticatorId = null;
  await step("security: register a passkey (virtual authenticator)", async () => {
    await send("WebAuthn.enable");
    ({ authenticatorId } = await send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    }));
    await clickText("Add passkey");
    await waitFor("name dialog", () => evaluate("!!document.querySelector('#passkey-name')"));
    await shots("45-add-passkey");
    await typeInto("#passkey-name", "Headless Chrome");
    await clickText("Continue");
    if (await reauthShown()) await confirmReauth(ERIN_PW2);
    await waitFor("added", hasText("Passkey “Headless Chrome” was added."), 20000);
    const { credentials } = await send("WebAuthn.getCredentials", { authenticatorId });
    assert(credentials.length === 1, `credentials in the authenticator: ${credentials.length}`);
  });

  await step("security: rename the passkey (re-auth)", async () => {
    expireReauth(ERIN.username);
    await clickSelector("button[aria-label='Rename: Headless Chrome']");
    await typeInto("#passkey-name", "CI laptop");
    await clickText("Save changes");
    if (DB_CONTAINER) await confirmReauth(ERIN_PW2);
    await waitFor("renamed", hasText("Passkey renamed to “CI laptop”."), 15000);
  });

  await shots("46-security-passkey");

  await step("security: delete the passkey", async () => {
    await clickSelector("button[aria-label='Delete: CI laptop']");
    await waitFor("confirm", hasText("Remove “CI laptop”?"));
    await confirmDestructive();
    if (await reauthShown()) await confirmReauth(ERIN_PW2);
    await waitFor("deleted", hasText("Passkey “CI laptop” was removed."), 15000);
    const out = await pageRpc([["me.passkeys.list", {}]]);
    assert(out[0].ok && out[0].result.length === 0, JSON.stringify(out[0]));
    await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
  });

  // Two more sessions of erin from Node (password + TOTP now).
  const other1 = new Agent();
  const other2 = new Agent();
  await step("security: other sessions are listed; one is signed out individually", async () => {
    for (const a of [other1, other2]) {
      let r = await a.rest("POST", "/auth/login", { username: ERIN.username, password: ERIN_PW2 });
      assert(r.json?.status === "pending_second_factor", JSON.stringify(r));
      r = await a.rest("POST", "/auth/login/totp", { code: await freshTotp(erinTotp) });
      assert(r.json?.status === "full", JSON.stringify(r));
    }
    await navigate(`${BASE}/account/security`, "This device");
    await waitFor("three sessions", async () => {
      const out = await pageRpc([["me.sessions.list", {}]]);
      return out[0].result?.length === 3;
    });
    await waitFor("revoke buttons", () =>
      evaluate("document.querySelectorAll(\"button[aria-label^='Sign out: ']\").length === 2"),
    );
    await clickSelector("button[aria-label^='Sign out: ']");
    await waitFor("revoked", hasText("The session was signed out."), 15000);
    const statuses = [
      (await other1.rest("GET", "/me")).status,
      (await other2.rest("GET", "/me")).status,
    ];
    assert(statuses.filter((s) => s === 401).length === 1, `GET /me: ${statuses}`);
  });

  await step("security: sign out all other sessions (confirmation)", async () => {
    await evaluate("document.querySelector('main').scrollTo(0, 99999)");
    await clickText("Sign out other sessions");
    await waitFor("confirm", hasText("Sign out all other sessions?"));
    await shots("47-revoke-others-dialog");
    await confirmDestructive();
    await waitFor("revoked", hasText("All other sessions were signed out."), 15000);
    await waitFor("only this", hasText("No other active sessions."));
    for (const a of [other1, other2]) {
      const r = await a.rest("GET", "/me");
      assert(r.status === 401, `other session still valid: ${r.status}`);
    }
  });

  await shots("48-security-final");

  await step("account (cs): Czech texts on the security screen", async () => {
    await clickSelector("header button[aria-label^='Language']");
    await clickSelector("[role=menuitemradio][lang=cs]");
    await waitFor("czech", hasText("Dvoufázové ověření"), 15000);
    await shots("49-security-cs");
    await clickSelector("aside a[href='/account']");
    await waitFor("profile cs", atPath("/account"));
    await shots("49b-account-profile-cs");
    await clickSelector("header button[aria-label^='Jazyk']");
    await clickSelector("[role=menuitemradio][lang=en]");
    await waitFor("english", hasText("Display name"));
  });

  await step("no CSP violations on the account screens", checkCsp);
} catch (e) {
  results.push(["FAIL", "harness", e.message]);
  console.log("FAIL harness -", e.message);
} finally {
  console.log("\n--- console / CSP problems ---");
  for (const l of [...new Set(problems)].slice(0, 40)) console.log(l);
  if (problems.length === 0) console.log("(none)");
  cdp?.close();
  chrome.kill("SIGTERM");
  await sleep(500);
  rmSync(profile, { recursive: true, force: true });
  const failed = results.filter((r) => r[0] === "FAIL").length + (problems.length ? 1 : 0);
  console.log(
    `\n${results.length - (failed - (problems.length ? 1 : 0))} passed, ${failed} failed${problems.length ? " (including console/CSP problems)" : ""}`,
  );
  process.exit(failed ? 1 : 0);
}
