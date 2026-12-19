// End-to-end check of a REAL deployment (proxy -> frontend + api -> PostgreSQL), in an installed
// Google Chrome driven over the DevTools protocol, with Node's built-in WebSocket and fetch (no npm
// packages). Unlike scripts/e2e-cdp.mjs (which runs against the dev mock), TOTP codes are computed
// here (RFC 6238) from the secret the enrolment page shows, and everything goes through the real
// API: REST only for the session flows, the css.v1 WebSocket for the rest.
//
// It walks first-run setup -> TOTP enrolment -> recovery codes, creates two projects and a second
// user over the WebSocket API (from the signed-in page), signs out, signs in with password + TOTP,
// opens the project list and a project detail, and checks:
//   - GET /config reports the transport mode the run expects (--mode tls|insecure), and the
//     insecure-transport warning bar is shown exactly in insecure mode;
//   - the removed REST endpoints answer 404;
//   - a non-member gets not_found over the WebSocket (projects.get and subscribe);
//   - revoking a session closes its socket with session.ended + 4001;
//   - in tls mode: plain HTTP is redirected to HTTPS and ws:// on the HTTP port is not usable;
//   - no console errors, exceptions or Content-Security-Policy violations.
// Screenshots (desktop 1440x900 and phone 390x844, light and dark) of sign-in, project list and
// project detail go to --shots.
//
// Usage:
//   SETUP_TOKEN=<scanctl setup-token> [NODE_EXTRA_CA_CERTS=<Caddy root.crt>] \
//     node scripts/e2e-stack.mjs --base https://localhost:8443 --mode tls \
//       [--http-base http://localhost:8080] [--shots <dir>] [--prefix <name>] [--chrome <path>]
// Needs a FRESH, uninitialised deployment whose PUBLIC_ORIGIN equals --base (use "localhost", not
// an IP: WebAuthn needs a domain as RP id). Node verifies the TLS certificate: point
// NODE_EXTRA_CA_CERTS at the proxy's internal root CA
// (docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt ./root.crt).
// Chrome runs in a throwaway profile with --ignore-certificate-errors.

import { spawn } from "node:child_process";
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
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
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

let totpSecret = "";
let lastTotpStep = -1;
/** A code from a time step not used before (the API refuses a replayed step). */
async function freshTotp() {
  let stepNow = Math.floor(Date.now() / 30000);
  while (stepNow <= lastTotpStep) {
    await sleep(1000);
    stepNow = Math.floor(Date.now() / 30000);
  }
  lastTotpStep = stepNow;
  return totpAt(totpSecret, stepNow);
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
      // Expected: 401 from GET /me while signed out.
      if (!/status of 401/.test(e.text))
        problems.push(`log.${e.level} [${e.source}]: ${e.text.slice(0, 300)}`);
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
    await waitFor("secret", () => evaluate("!!document.querySelector('details code')"));
    totpSecret = await evaluate(
      "document.querySelector('details code').textContent.replace(/\\s+/g, '')",
    );
    assert(totpSecret.length >= 16, "no TOTP secret on the page");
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
    const admin = await sockA.call("users.list", {});
    assert(!admin.ok && admin.error.code === "forbidden", JSON.stringify(admin));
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
