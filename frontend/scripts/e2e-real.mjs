// End-to-end check of the whole stage-1 stack (proxy -> frontend + api -> PostgreSQL) in an
// already installed Google Chrome driven over the DevTools protocol with Node's built-in WebSocket
// and fetch (no npm packages). Unlike scripts/e2e-cdp.mjs it runs against the REAL backend, so TOTP
// codes are computed here (RFC 6238) from the secret the enrolment page shows, and passkeys are
// real WebAuthn ceremonies on a CDP virtual authenticator.
//
// Usage: SETUP_TOKEN=<token> E2E_EXPIRE_REAUTH_CMD=<shell command> [CDP_PORT=19444] \
//          node scripts/e2e-real.mjs [base-url] [chrome-path]
// Needs a FRESH, uninitialised deployment whose PUBLIC_ORIGIN equals base-url (use "localhost",
// not an IP: WebAuthn needs a domain as RP id), e.g. the compose stack with
// PUBLIC_ORIGIN=http://localhost:18480, COOKIE_SECURE=false, SITE_ADDRESS=:80, HTTP_PORT=18480:
//   docker compose exec api scanctl setup-token      # prints the one-time token
// E2E_EXPIRE_REAUTH_CMD ends the 10-minute step-up window so the re-auth dialog can be tested:
//   docker compose exec -T postgres psql -U postgres -d scanner -c \
//     "UPDATE sessions SET reauthenticated_at = now() - interval '11 minutes'"

import { execSync, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BASE = process.argv[2] ?? "http://localhost:18480";
const CHROME =
  process.argv[3] ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = Number(process.env.CDP_PORT ?? 19444);
const SETUP_TOKEN = process.env.SETUP_TOKEN;
if (!SETUP_TOKEN) {
  console.error("SETUP_TOKEN is required (scanctl setup-token)");
  process.exit(2);
}
const ADMIN = { username: "admin", name: "Main Admin", password: "Integration-Admin-Pass-2026" };
const ERIN = {
  username: "erin",
  name: "Erin Test",
  temp: "Erin-Temporary-Pass-42",
  password: "Erin-Permanent-Pass-2026",
};
const TOKEN = "github_pat_11INTEGRATIONtest0000000000WXYZ";
// Shell command that ends the step-up window of every session (e.g. an UPDATE through psql).
const EXPIRE_REAUTH_CMD = process.env.E2E_EXPIRE_REAUTH_CMD;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- TOTP (RFC 6238, SHA1, 6 digits, 30 s) ----------------------------------------------------

function base32Decode(s) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/=+$/, "").toUpperCase()) {
    const v = alphabet.indexOf(c);
    if (v < 0) throw new Error(`bad base32 ${c}`);
    bits += v.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function totpAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", base32Decode(secret)).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

let totpSecret = "";
let recoveryCodes = [];
let lastTotpStep = -1;
// The server rejects a code whose time step was already used (replay protection), so every
// proof waits for a time step newer than the last one used.
async function freshTotp() {
  let step = Math.floor(Date.now() / 1000 / 30);
  while (step <= lastTotpStep) {
    await sleep(500);
    step = Math.floor(Date.now() / 1000 / 30);
  }
  // Avoid the last second of a step (the request could arrive in the next one; still accepted
  // by the server's skew, but then the next proof could collide with it).
  if ((Date.now() / 1000) % 30 > 28.5) {
    await sleep(2000);
    step = Math.floor(Date.now() / 1000 / 30);
  }
  lastTotpStep = step;
  return totpAt(totpSecret, step);
}

// --- CDP harness (same as scripts/e2e-cdp.mjs) ------------------------------------------------

const profile = mkdtempSync(join(tmpdir(), "css-e2e-real-"));
const chrome = spawn(
  CHROME,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${PORT}`,
    "--window-size=1400,2600",
    "about:blank",
  ],
  { stdio: "ignore" },
);

let ws;
let nextId = 1;
const pending = new Map();
const consoleLines = [];
const results = [];

function send(method, params = {}) {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}

async function evaluate(expression) {
  const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
  return r.result.value;
}

const bodyText = () => evaluate("document.body?.innerText ?? ''");
const pathname = () => evaluate("location.pathname");
const apiStatus = (path) => evaluate(`fetch('${path}').then(r => r.status)`);
const apiJson = (path) => evaluate(`fetch('${path}').then(r => r.json())`);
// A mutating call from the page itself (the browser adds the Origin and the session cookie).
const apiSend = (method, path, body) =>
  evaluate(`fetch(${JSON.stringify(path)}, { method: ${JSON.stringify(method)},
    headers: { "content-type": "application/json", "x-requested-with": "code-security-scan" },
    body: ${body === undefined ? "undefined" : JSON.stringify(JSON.stringify(body))} })
    .then(async r => ({ status: r.status, body: await r.json().catch(() => null) }))`);

async function waitFor(desc, fn, timeout = 10000) {
  const start = Date.now();
  let last;
  while (Date.now() - start < timeout) {
    try {
      last = await fn();
      if (last) return last;
    } catch (e) {
      last = String(e);
    }
    await sleep(150);
  }
  const text = (await bodyText()).slice(0, 600);
  throw new Error(`timeout waiting for ${desc}; path=${await pathname()} text=${JSON.stringify(text)}`);
}

const hasText = (t) => async () => (await bodyText()).includes(t);
const lacks = (t) => async () => !(await bodyText()).includes(t);
const atPath = (p) => async () => (await pathname()) === p;
const mustHave = async (...parts) => {
  const t = await bodyText();
  for (const p of parts) if (!t.includes(p)) throw new Error(`missing "${p}" in: ${t.slice(0, 500)}`);
};
const mustLack = async (...parts) => {
  const t = await bodyText();
  for (const p of parts) if (t.includes(p)) throw new Error(`unexpected "${p}"`);
};

async function clickAt(x, y) {
  await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  await send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
  await send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
}

async function stableRect(desc, finder) {
  let previous = null;
  return waitFor(desc, async () => {
    const r = await evaluate(finder);
    const stable = r && previous && r.x === previous.x && r.y === previous.y;
    previous = r;
    return stable ? r : null;
  });
}

// Clicks the last visible element whose own text is exactly `text`, once its position is stable.
async function clickText(text) {
  const wanted = JSON.stringify([text].flat());
  const rect = await stableRect(
    `element "${text}"`,
    `(() => {
      const wanted = ${wanted};
      const all = [...document.querySelectorAll('body *')].filter(e =>
        e.innerText && wanted.includes(e.innerText.trim()) && e.getBoundingClientRect().width > 0);
      const el = all[all.length - 1];
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`,
  );
  await clickAt(rect.x, rect.y);
  await sleep(120);
}

// Clicks the FIRST visible element whose text is exactly `text` (clickText takes the last).
async function clickFirst(text) {
  const rect = await stableRect(
    `first element "${text}"`,
    `(() => {
      const el = [...document.querySelectorAll('body *')].find(e =>
        e.innerText && e.innerText.trim() === ${JSON.stringify(text)} && e.getBoundingClientRect().width > 0);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`,
  );
  await clickAt(rect.x, rect.y);
  await sleep(120);
}

// Clicks the button `button` that sits on the same row as the element with text `row`.
async function clickRowButton(row, button) {
  const rect = await stableRect(
    `"${button}" on the row of "${row}"`,
    `(() => {
      const vis = (e) => e.getBoundingClientRect().width > 0;
      const anchor = [...document.querySelectorAll('body *')].find(e => e.innerText && e.innerText.trim() === ${JSON.stringify(row)} && vis(e));
      if (!anchor) return null;
      const ay = anchor.getBoundingClientRect().y + anchor.getBoundingClientRect().height / 2;
      const buttons = [...document.querySelectorAll('body *')].filter(e => e.innerText && e.innerText.trim() === ${JSON.stringify(button)} && vis(e));
      const el = buttons.find(b => Math.abs(b.getBoundingClientRect().y + b.getBoundingClientRect().height / 2 - ay) < 30);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`,
  );
  await clickAt(rect.x, rect.y);
  await sleep(120);
}

async function focusAndType(rect, value) {
  await clickAt(rect.x, rect.y);
  await evaluate("document.activeElement.select && document.activeElement.select()");
  if (value === "")
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
  else await send("Input.insertText", { text: value });
  await sleep(80);
}

// Types into the n-th visible <input>/<textarea>.
async function typeInto(n, value) {
  const rect = await stableRect(
    `input #${n}`,
    `(() => {
      const els = [...document.querySelectorAll('input, textarea')].filter(e => e.getBoundingClientRect().width > 0);
      const el = els[${n}];
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`,
  );
  await focusAndType(rect, value);
}

// Types into the visible <input> whose accessible label is `label` (the last one when several).
async function typeLabel(label, value) {
  const rect = await stableRect(
    `field "${label}"`,
    `(() => {
      const els = [...document.querySelectorAll('input, textarea')].filter(e =>
        e.getBoundingClientRect().width > 0 && e.getAttribute('aria-label') === ${JSON.stringify(label)});
      const el = els[els.length - 1];
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`,
  );
  await focusAndType(rect, value);
}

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

async function navigate(path, waitText) {
  await send("Page.navigate", { url: `${BASE}${path}` });
  if (waitText) await waitFor(waitText, hasText(waitText), 20000);
}

async function signOut(label = "Sign out") {
  const t = await bodyText();
  const menu = t.match(/([^\n]+) ▾/);
  const menuOpen = t.split("\n").includes(label);
  if (menu && !menuOpen) await clickText(menu[0].trim());
  await clickText(label);
  await waitFor("login page", atPath("/login"));
}

async function passwordLogin(username, password) {
  await waitFor("login form", hasText("Sign in"), 20000);
  await typeInto(0, username);
  await typeInto(1, password);
  await clickText("Sign in");
}

async function adminLogin() {
  await passwordLogin(ADMIN.username, ADMIN.password);
  await waitFor("second factor", atPath("/login/second-factor"), 15000);
  await typeInto(0, await freshTotp());
  await clickText("Verify");
  await waitFor("signed in", async () => !(await pathname()).startsWith("/login"), 15000);
}

// Answers the step-up dialog with the admin password if it shows up.
async function reauthIfAsked(password) {
  const asked = await waitFor("re-auth dialog", hasText("Confirm it is you"), 2500).catch(() => false);
  if (!asked) return;
  await typeLabel("Current password", password);
  await clickText("Confirm");
  await waitFor("dialog closed", lacks("Confirm it is you"));
}

try {
  let target;
  for (let i = 0; i < 50 && !target; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      target = list.find((t) => t.type === "page");
    } catch {
      await sleep(200);
    }
  }
  if (!target) throw new Error("Chrome did not start");
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r));
  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? p.reject(new Error(JSON.stringify(msg.error))) : p.resolve(msg.result);
    } else if (msg.method === "Runtime.consoleAPICalled") {
      consoleLines.push(`${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(" ")}`);
    } else if (msg.method === "Runtime.exceptionThrown") {
      consoleLines.push(`exception: ${msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text}`);
    } else if (msg.method === "Network.requestWillBeSent" && process.env.E2E_TRACE) {
      const r = msg.params.request;
      if (r.url.includes("/api/")) console.log(`  > ${r.method} ${r.url} ${r.postData ?? ""}`);
    } else if (msg.method === "Log.entryAdded") {
      consoleLines.push(`log(${msg.params.entry.source}/${msg.params.entry.level}): ${msg.params.entry.text}`);
    }
  });
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Log.enable");
  await send("Network.enable");

  // An empty virtual platform authenticator (resident keys, user verification) for erin's passkey.
  await send("WebAuthn.enable");
  const { authenticatorId } = await send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  let projectId = "";
  let hiddenId = "";
  let erinId = "";

  // --- proxy: headers -----------------------------------------------------------------------

  await step("proxy: security headers, no-cache entry document, no-store and a proxy-made request id on the API", async () => {
    const page = await fetch(`${BASE}/projects/deep/link`);
    const csp = page.headers.get("content-security-policy") ?? "";
    if (page.status !== 200 || !(page.headers.get("content-type") ?? "").includes("text/html"))
      throw new Error(`deep link ${page.status} ${page.headers.get("content-type")}`);
    for (const d of ["script-src 'self' 'wasm-unsafe-eval'", "connect-src 'self'", "frame-ancestors 'none'"])
      if (!csp.includes(d)) throw new Error(`CSP lacks ${d}: ${csp}`);
    if (page.headers.get("x-content-type-options") !== "nosniff") throw new Error("nosniff missing");
    const api = await fetch(`${BASE}/api/v1/health`);
    const body = await api.json();
    if (api.status !== 200 || body.database !== true) throw new Error(JSON.stringify(body));
    if (api.headers.get("cache-control") !== "no-store") throw new Error(`cache-control ${api.headers.get("cache-control")}`);
    if (!api.headers.get("x-request-id")) throw new Error("x-request-id missing");
    // Deep links get the entry document uncached (an old one would point to removed assets).
    if (page.headers.get("cache-control") !== "no-cache") throw new Error(`deep link cache-control ${page.headers.get("cache-control")}`);
    // A client cannot choose the request id that logs and the audit log record.
    const forged = await fetch(`${BASE}/api/v1/health`, { headers: { "x-request-id": "forged-by-client" } });
    if ((forged.headers.get("x-request-id") ?? "forged-by-client") === "forged-by-client")
      throw new Error("the proxy passed a client-chosen x-request-id through");
  });

  // --- first-run setup ------------------------------------------------------------------------

  await step("setup: a deep link while setup is open goes to /setup (WASM runs under the CSP)", async () => {
    await navigate("/projects", "Set up Code Security Scan");
    if ((await pathname()) !== "/setup") throw new Error(`pathname ${await pathname()}`);
  });

  await step("setup: a wrong setup token shows invalid_setup_token", async () => {
    await typeInto(0, "wrong-token");
    await typeInto(1, ADMIN.username);
    await typeInto(2, ADMIN.name);
    await typeInto(4, ADMIN.password);
    await typeInto(5, ADMIN.password);
    await clickText("Create administrator");
    await waitFor("setup token error", hasText("The setup token is wrong, expired or already used."));
  });

  await step("setup: the real token creates the main admin; mandatory TOTP enrolment (secret, URI, QR)", async () => {
    await typeInto(0, SETUP_TOKEN);
    await clickText("Create administrator");
    await waitFor("enrolment page", atPath("/login/enrol-totp"), 15000);
    const text = await waitFor("otpauth URI", async () => {
      const t = await bodyText();
      return t.includes("otpauth://totp/") ? t : null;
    });
    // The secret is shown on its own line; the URI wraps over several lines in innerText.
    const m = text.match(/^([A-Z2-7]{16,})$/m);
    if (!m) throw new Error(`no secret shown: ${text.slice(0, 400)}`);
    totpSecret = m[1];
    if (!text.replace(/\n/g, "").includes(`secret=${totpSecret}`)) throw new Error("URI does not carry the shown secret");
    const qr = await evaluate(
      "[...document.querySelectorAll('img, svg, canvas')].some(e => { const r = e.getBoundingClientRect(); return r.width >= 150 && r.height >= 150; })",
    );
    if (!qr) throw new Error("no QR image of at least 150x150");
    const me = await apiJson("/api/v1/me");
    if (me.session.state !== "pending_totp_enrolment") throw new Error(JSON.stringify(me.session));
    const forbidden = await apiStatus("/api/v1/projects");
    if (forbidden !== 403) throw new Error(`pending session GET /projects: ${forbidden}`);
  });

  await step("enrolment: a wrong code is rejected, a computed code shows 10 recovery codes, then /projects", async () => {
    await typeInto(0, "000000");
    await clickText("Confirm code");
    await waitFor("totp error", hasText("Wrong or already used code."));
    await typeInto(0, await freshTotp());
    await clickText("Confirm code");
    await waitFor("recovery codes", hasText("I have saved the codes"), 15000);
    recoveryCodes = (await bodyText()).match(/\b[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}\b/g) ?? [];
    if (recoveryCodes.length !== 10) throw new Error(`recovery codes shown: ${recoveryCodes.length}`);
    await clickText("I have saved the codes");
    await waitFor("projects", atPath("/projects"), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.session.state !== "full" || me.user.totp_enabled !== true || me.user.is_bootstrap_admin !== true)
      throw new Error(JSON.stringify(me));
    if (me.user.recovery_codes_remaining !== 10) throw new Error(`recovery ${me.user.recovery_codes_remaining}`);
  });

  await step("cookie behind the proxy: css_session, HttpOnly, SameSite=Strict, Path=/, session cookie", async () => {
    const { cookies } = await send("Network.getCookies", { urls: [BASE] });
    const c = cookies.find((k) => k.name === "css_session");
    if (!c) throw new Error(`cookies: ${cookies.map((k) => k.name).join(",")}`);
    if (!c.httpOnly || c.sameSite !== "Strict" || c.path !== "/" || !c.session)
      throw new Error(JSON.stringify({ ...c, value: "…" }));
    const visible = await evaluate("document.cookie");
    if (visible.includes("css_session")) throw new Error("cookie readable from JS");
  });

  await step("WebSocket through the proxy: status indicator and a hello frame with the user id", async () => {
    await waitFor("ws connected", hasText("Live updates: connected"), 15000);
    const me = await apiJson("/api/v1/me");
    const hello = await evaluate(`new Promise((resolve, reject) => {
      const s = new WebSocket(location.origin.replace(/^http/, 'ws') + '/api/v1/ws');
      const t = setTimeout(() => reject(new Error('no message')), 8000);
      s.onmessage = (e) => {
        const m = JSON.parse(e.data);
        if (m.type === 'hello') { s.send(JSON.stringify({ type: 'ping', nonce: 'n1' })); resolve(m); }
      };
      s.onerror = () => reject(new Error('ws error'));
    }).then(m => m)`);
    if (hello.user_id !== me.user.id) throw new Error(JSON.stringify(hello));
  });

  await step("logout, then login with password + computed TOTP code", async () => {
    await signOut();
    const status = await apiStatus("/api/v1/me");
    if (status !== 401) throw new Error(`me after logout ${status}`);
    await typeInto(0, ADMIN.username);
    await typeInto(1, "not-the-password");
    await clickText("Sign in");
    await waitFor("invalid", hasText("Wrong username or password."));
    await passwordLogin(ADMIN.username, ADMIN.password);
    await waitFor("second factor", atPath("/login/second-factor"), 15000);
    await typeInto(0, "000000");
    await clickText("Verify");
    await waitFor("totp error", hasText("Wrong or already used code."));
    await typeInto(0, await freshTotp());
    await clickText("Verify");
    await waitFor("projects", atPath("/projects"), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.session.auth_methods.join(",") !== "password,totp") throw new Error(JSON.stringify(me.session));
  });

  // --- a user and the forced password change --------------------------------------------------

  await step("admin creates a user (password change required)", async () => {
    await navigate("/admin/users", "New user");
    await clickText("New user");
    await waitFor("form", hasText("Create a user"));
    await typeLabel("Username", ERIN.username);
    await typeLabel("Name", ERIN.name);
    await typeLabel("Initial password", ERIN.temp);
    await clickText("Create user");
    await waitFor("created toast", hasText(`User “${ERIN.username}” was created.`), 10000);
    await waitFor("listed", hasText(ERIN.name));
    const list = await apiJson(`/api/v1/users?q=${ERIN.username}`);
    const u = list.items.find((i) => i.username === ERIN.username);
    if (!u || u.password_change_required !== true || u.role !== "user") throw new Error(JSON.stringify(list));
    erinId = u.id;
  });

  await step("user: forced password change after the temporary password, then the app (no projects)", async () => {
    await signOut();
    await passwordLogin(ERIN.username, ERIN.temp);
    await waitFor("change password", atPath("/login/change-password"), 15000);
    const blocked = await apiStatus("/api/v1/projects");
    if (blocked !== 403) throw new Error(`PC session GET /projects: ${blocked}`);
    await typeInto(0, ERIN.temp);
    await typeInto(1, "short");
    await typeInto(2, "short");
    await clickText("Change password");
    await waitFor("policy error", hasText("The new password does not meet the password rules."));
    await typeInto(1, ERIN.password);
    await typeInto(2, ERIN.password);
    await clickText("Change password");
    await waitFor("projects", atPath("/projects"), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.session.state !== "full" || me.user.password_change_required) throw new Error(JSON.stringify(me));
    await signOut();
    await passwordLogin(ERIN.username, ERIN.password);
    await waitFor("projects again", atPath("/projects"), 15000);
    await mustLack("Users", "Audit log");
    await signOut();
  });

  // --- projects and members -------------------------------------------------------------------

  await step("admin creates a project with a repo URL (normalised) and opens it", async () => {
    await adminLogin();
    await navigate("/admin/projects/new", "Create project");
    await typeLabel("Name", "Payments API");
    await typeLabel("GitHub repository URL", "https://github.com/acme/payments-api.git");
    await clickText("Create project");
    await waitFor("project page", async () => /^\/projects\/[0-9a-f-]{36}$/.test(await pathname()), 15000);
    projectId = (await pathname()).split("/")[2];
    await waitFor("overview", hasText("Project details"));
    await mustHave("https://github.com/acme/payments-api", "payments-api");
    await mustLack("payments-api.git");
    const r = await apiSend("POST", "/api/v1/projects", {
      name: "Hidden Project",
      repo_url: "https://github.com/acme/hidden",
    });
    if (r.status !== 200) throw new Error(JSON.stringify(r));
    hiddenId = r.body.id;
  });

  await step("admin sets the stage URL and branch in the settings tab", async () => {
    await clickText("Settings");
    await waitFor("settings tab", atPath(`/projects/${projectId}/settings`));
    await waitFor("form", hasText("Project settings"));
    await typeLabel("Default branch", "develop");
    await typeLabel("Stage URL", "https://stage.acme.test");
    await clickText("Save");
    await waitFor("saved", hasText("The project was saved."));
    const p = await apiJson(`/api/v1/projects/${projectId}`);
    if (p.stage_url !== "https://stage.acme.test" && p.stage_url !== "https://stage.acme.test/")
      throw new Error(JSON.stringify(p));
    if (p.default_branch !== "develop") throw new Error(JSON.stringify(p));
  });

  await step("admin adds the user as reader, then changes the level to resolver", async () => {
    await clickText("Members");
    await waitFor("members tab", atPath(`/projects/${projectId}/members`));
    await waitFor("empty", hasText("This project has no members yet."));
    await waitFor("candidate", hasText(ERIN.name));
    await clickRowButton(ERIN.name, "Add");
    await waitFor("added toast", hasText(`“${ERIN.username}” was added to the project.`));
    await waitFor("reader", hasText("Reader"));
    let m = await apiJson(`/api/v1/projects/${projectId}/members`);
    if (m.length !== 1 || m[0].level !== "reader" || m[0].user.id !== erinId) throw new Error(JSON.stringify(m));
    await clickText("Make Resolver");
    await waitFor("changed", hasText("The access level was changed."));
    await waitFor("resolver", hasText("Make Reader"));
    m = await apiJson(`/api/v1/projects/${projectId}/members`);
    if (m[0].level !== "resolver") throw new Error(JSON.stringify(m));
  });

  // --- GitHub credentials ---------------------------------------------------------------------

  await step("GitHub credential create shows only the token hint (UI and API)", async () => {
    await navigate("/admin/github-credentials", "New credential");
    await clickText("New credential");
    await waitFor("form", hasText("Add a credential"));
    await typeLabel("Name", "acme-readonly");
    await typeLabel("Token (github_pat_…)", TOKEN);
    await typeLabel("Expires on (YYYY-MM-DD, optional)", "2027-06-01");
    await clickText("Add credential");
    await reauthIfAsked(ADMIN.password);
    await waitFor("created", hasText("Credential “acme-readonly” was added."), 10000);
    await waitFor("hint", hasText("…WXYZ"));
    await mustLack(TOKEN, "INTEGRATIONtest");
    const list = await apiJson("/api/v1/github-credentials");
    if (JSON.stringify(list).includes("INTEGRATIONtest")) throw new Error("token leaked in the API answer");
    if (list[0]?.token_hint !== "WXYZ") throw new Error(JSON.stringify(list));
  });

  // --- step-up re-authentication (the 10-minute window is ended through SQL) ------------------

  const expireReauth = () => {
    if (!EXPIRE_REAUTH_CMD) throw new Error("E2E_EXPIRE_REAUTH_CMD not set");
    execSync(EXPIRE_REAUTH_CMD, { stdio: "ignore" });
  };
  const sessionCookie = async () =>
    (await send("Network.getCookies", { urls: [BASE] })).cookies.find((k) => k.name === "css_session")?.value;

  await step("step-up: an ended window makes token replacement ask for the password; cookie rotates", async () => {
    expireReauth();
    const before = await sessionCookie();
    await navigate("/admin/github-credentials", "acme-readonly");
    await clickText("acme-readonly");
    await waitFor("edit panel", hasText("Replace token"));
    await typeLabel("New token (write-only)", "github_pat_11INTEGRATIONtest1111111111ABCD");
    await clickText("Replace token");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    await typeLabel("Current password", "not-the-password");
    await clickText("Confirm");
    await waitFor("wrong password", hasText("Wrong username or password."));
    await typeLabel("Current password", ADMIN.password);
    await clickText("Confirm");
    await waitFor("replaced", hasText("The token was replaced."), 10000);
    await waitFor("hint", hasText("…ABCD"));
    if ((await sessionCookie()) === before) throw new Error("cookie not rotated by re-auth");
  });

  await step("step-up: creating an admin asks again; answered with a TOTP code", async () => {
    expireReauth();
    await navigate("/admin/users", "New user");
    await clickText("New user");
    await waitFor("form", hasText("Create a user"));
    await typeLabel("Username", "frank");
    await typeLabel("Name", "Frank Admin");
    await typeLabel("Initial password", "Frank-Initial-Pass-2026");
    // The form's role choice comes before the list's role filter.
    await clickFirst("○ Administrator");
    await waitFor("admin hint", hasText("Creating one asks you to confirm your identity."));
    await clickText("Create user");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    await clickText("Authenticator code");
    await typeLabel("6-digit code from your authenticator app", await freshTotp());
    await clickText("Confirm");
    await waitFor("created", hasText("User “frank” was created."), 10000);
    const list = await apiJson("/api/v1/users?q=frank");
    if (list.items[0]?.role !== "admin") throw new Error(JSON.stringify(list));
    const log = await apiJson("/api/v1/audit-log?action=auth.reauth&limit=10");
    const outcomes = log.items.map((i) => `${i.outcome}:${i.summary?.method}`).sort().join(",");
    if (outcomes !== "failure:password,success:password,success:totp") throw new Error(outcomes);
  });

  // --- locale, deep links, audit --------------------------------------------------------------

  await step("locale switch to cs is saved and survives a reload", async () => {
    await navigate("/admin/users", "New user");
    await clickText(`${ADMIN.name} ▾`);
    await clickText("CS");
    await waitFor("czech", hasText("Nový uživatel"));
    const me = await apiJson("/api/v1/me");
    if (me.user.locale !== "cs") throw new Error(`locale ${me.user.locale}`);
    await send("Page.reload", { ignoreCache: true });
    await waitFor("czech after reload", hasText("Nový uživatel"), 20000);
    await clickText(`${ADMIN.name} ▾`);
    await clickText("EN");
    await waitFor("english", hasText("New user"));
  });

  await step("deep links and reload through the proxy (/projects/:id/members, /admin/audit-log)", async () => {
    await navigate(`/projects/${projectId}/members`, ERIN.name);
    if ((await pathname()) !== `/projects/${projectId}/members`) throw new Error(await pathname());
    await send("Page.reload", { ignoreCache: true });
    await waitFor("members after reload", hasText("Make Reader"), 20000);
    await navigate("/admin/audit-log", "Load older entries").catch(() => {});
    await waitFor("audit page", hasText("Audit log"), 20000);
    if ((await pathname()) !== "/admin/audit-log") throw new Error(await pathname());
  });

  await step("audit log lists the actions (page and API)", async () => {
    await waitFor("entries", hasText("entries shown"), 15000);
    await mustHave("github_credential.created", "project.member.set");
    const log = await apiJson("/api/v1/audit-log?limit=200");
    const actions = new Set(log.items.map((i) => i.action));
    const want = [
      "setup.completed",
      "auth.totp.enrolled",
      "auth.logout",
      "auth.login.password",
      "auth.login.totp",
      "user.created",
      "auth.password.changed",
      "project.created",
      "project.updated",
      "project.member.set",
      "github_credential.created",
      "user.preferences.updated",
    ];
    const missing = want.filter((a) => !actions.has(a));
    if (missing.length) throw new Error(`missing ${missing.join(", ")}; have ${[...actions].join(", ")}`);
    const failures = log.items.filter((i) => i.action === "auth.login.password" && i.outcome === "failure");
    if (!failures.length) throw new Error("failed login not audited");
    if (JSON.stringify(log).includes("INTEGRATIONtest") || JSON.stringify(log).includes(ADMIN.password))
      throw new Error("secret in the audit log");
    const ip = log.items.find((i) => i.action === "auth.login.password")?.ip;
    if (!ip) throw new Error("no client IP recorded");
  });

  // --- the user's view ------------------------------------------------------------------------

  await step("user sees only the project they are a member of (resolver), no admin navigation", async () => {
    await signOut();
    await passwordLogin(ERIN.username, ERIN.password);
    await waitFor("projects", hasText("Payments API"), 15000);
    await mustLack("Hidden Project", "Audit log", "GitHub credentials");
    const list = await apiJson("/api/v1/projects");
    if (list.total !== 1 || list.items[0].id !== projectId || list.items[0].my_access !== "resolver")
      throw new Error(JSON.stringify(list));
    if (list.items[0].github_credential !== null) throw new Error("credential shown to a user");
  });

  await step("user cannot open admin pages or project settings in the UI", async () => {
    for (const p of ["/admin/users", "/admin/audit-log", "/admin/github-credentials", "/admin/projects/new"]) {
      await navigate(p, "This page is for administrators only.");
    }
    await navigate(`/projects/${projectId}/settings`, "This page is for administrators only.");
    await mustLack("Project settings", "Archive project");
    await navigate(`/projects/${projectId}/members`, ERIN.name);
    await mustLack("Add a member", "Make Reader", "Remove");
    await navigate(`/projects/${hiddenId}`, "Not found.");
  });

  await step("backend refuses the user's direct API calls (403 admin-only, 404 invisible projects)", async () => {
    const checks = [
      ["GET", "/api/v1/users", undefined, 403],
      ["GET", `/api/v1/users/${erinId}`, undefined, 403],
      ["PATCH", `/api/v1/users/${erinId}`, { role: "admin" }, 403],
      ["POST", "/api/v1/users", { username: "x1", display_name: "x", role: "user", locale: "en", initial_password: "Whatever-Pass-12345" }, 403],
      ["GET", "/api/v1/audit-log", undefined, 403],
      ["GET", "/api/v1/github-credentials", undefined, 403],
      ["POST", "/api/v1/projects", { name: "Nope", repo_url: "https://github.com/a/b" }, 403],
      ["PATCH", `/api/v1/projects/${projectId}`, { stage_url: "https://evil.test" }, 403],
      ["PATCH", `/api/v1/projects/${projectId}`, { repo_url: "https://github.com/evil/x" }, 403],
      ["DELETE", `/api/v1/projects/${projectId}`, undefined, 403],
      ["PUT", `/api/v1/projects/${projectId}/members/${erinId}`, { level: "resolver" }, 403],
      ["GET", `/api/v1/projects/${hiddenId}`, undefined, 404],
      ["GET", `/api/v1/projects/${hiddenId}/members`, undefined, 404],
      ["PATCH", `/api/v1/projects/${hiddenId}`, { stage_url: "https://evil.test" }, 404],
      ["GET", `/api/v1/projects/${projectId}`, undefined, 200],
    ];
    const bad = [];
    for (const [method, path, body, want] of checks) {
      const r = method === "GET" ? { status: await apiStatus(path) } : await apiSend(method, path, body);
      if (r.status !== want) bad.push(`${method} ${path} -> ${r.status} (want ${want}) ${JSON.stringify(r.body ?? "")}`);
    }
    // Without the client header a write is a CSRF rejection even with a valid cookie.
    const csrf = await evaluate(`fetch('/api/v1/me', { method: 'PATCH', headers: { 'content-type': 'application/json' },
      body: '{"locale":"cs"}' }).then(async r => ({ status: r.status, body: await r.json() }))`);
    if (csrf.status !== 403 || csrf.body.error.code !== "csrf_rejected") bad.push(`csrf ${JSON.stringify(csrf)}`);
    const p = await apiJson(`/api/v1/projects/${projectId}`);
    if (p.stage_url?.includes("evil")) bad.push("stage_url changed");
    if (bad.length) throw new Error(bad.join("\n"));
  });

  await step("step-up: voluntary TOTP enrolment on a full session demands re-auth (API 403, then the dialog)", async () => {
    expireReauth();
    for (const [path, body] of [
      ["/api/v1/me/totp/enrol", undefined],
      ["/api/v1/me/totp/verify", { code: "000000" }],
    ]) {
      const r = await apiSend("POST", path, body);
      if (r.status !== 403 || r.body?.error?.code !== "reauthentication_required")
        throw new Error(`${path} -> ${JSON.stringify(r)}`);
    }
    await navigate("/account/security", "Set up authenticator app");
    await clickText("Set up authenticator app");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    await typeLabel("Current password", ERIN.password);
    await clickText("Confirm");
    await waitFor("dialog closed", lacks("Confirm it is you"));
    await waitFor("enrolment secret", hasText("otpauth://totp/"), 10000);
    const me = await apiJson("/api/v1/me");
    if (me.user.totp_enabled !== false) throw new Error("TOTP enabled without a confirmed code");
  });

  // --- passkeys for the non-admin user (virtual authenticator) --------------------------------

  await step("user registers a passkey (navigator.credentials.create, real webauthn-rs verification)", async () => {
    await navigate("/account/security", "Name of the new passkey");
    await typeLabel("Name of the new passkey", "E2E key");
    await clickText("Add passkey");
    await reauthIfAsked(ERIN.password);
    await waitFor("added toast", hasText("Passkey “E2E key” was added."), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.user.passkey_count !== 1) throw new Error(`passkey_count ${me.user.passkey_count}`);
    const { credentials } = await send("WebAuthn.getCredentials", { authenticatorId });
    if (credentials.length !== 1 || !credentials[0].isResidentCredential) throw new Error(JSON.stringify(credentials));
  });

  await step("user: passwordless passkey login gives a full session", async () => {
    await signOut();
    await waitFor("login form", hasText("Sign in with a passkey"), 20000);
    await clickText("Sign in with a passkey");
    await waitFor("projects", hasText("Payments API"), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.session.state !== "full" || me.session.auth_methods.join(",") !== "passkey") throw new Error(JSON.stringify(me.session));
  });

  await step("user: password + passkey as second factor", async () => {
    await signOut();
    await passwordLogin(ERIN.username, ERIN.password);
    await waitFor("second factor", atPath("/login/second-factor"), 15000);
    await clickText("Verify");
    await waitFor("projects", hasText("Payments API"), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.session.auth_methods.join(",") !== "password,passkey") throw new Error(JSON.stringify(me.session));
    await signOut();
  });

  await step("admin: login with a recovery code instead of TOTP; the code is consumed", async () => {
    await passwordLogin(ADMIN.username, ADMIN.password);
    await waitFor("second factor", atPath("/login/second-factor"), 15000);
    await clickText("Use a recovery code");
    await typeInto(0, recoveryCodes[0]);
    await clickText("Verify");
    await waitFor("signed in", async () => !(await pathname()).startsWith("/login"), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.session.auth_methods.join(",") !== "password,recovery_code" || me.user.recovery_codes_remaining !== 9)
      throw new Error(JSON.stringify(me));
    await signOut();
    await passwordLogin(ADMIN.username, ADMIN.password);
    await waitFor("second factor", atPath("/login/second-factor"), 15000);
    await clickText("Use a recovery code");
    await typeInto(0, recoveryCodes[0]);
    await clickText("Verify");
    await waitFor("reused code rejected", hasText("Unknown or already used recovery code."), 10000);
    await clickText("Cancel sign-in");
    await waitFor("login", atPath("/login"));
  });
} catch (e) {
  results.push(["FAIL", "harness", e.message]);
  console.log("FAIL harness -", e.message);
} finally {
  console.log("\n--- page console (first 60 lines) ---");
  for (const l of consoleLines.slice(0, 60)) console.log(l);
  ws?.close();
  chrome.kill("SIGTERM");
  await sleep(500);
  rmSync(profile, { recursive: true, force: true });
  const failed = results.filter((r) => r[0] === "FAIL").length;
  console.log(`\n${results.length - failed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
