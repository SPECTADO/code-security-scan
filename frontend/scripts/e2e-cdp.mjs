// End-to-end check of the packaged web app against the mock server, in an already installed
// Google Chrome driven over the DevTools protocol with Node's built-in WebSocket and fetch
// (no npm packages).
//
// Usage: node scripts/e2e-cdp.mjs [base-url] [chrome-path]
// Needs a FRESH mock server (uninitialized, setup token "e2e-setup-token") on base-url, default
// http://localhost:18787 (use "localhost", not an IP: WebAuthn needs a domain as RP id):
//   mock-server/target/debug/css-mock-server .nsh/out/CodeSecurityScan 18787 --setup-token e2e-setup-token

import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BASE = process.argv[2] ?? "http://localhost:18787";
const CHROME =
  process.argv[3] ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = 19222;
const SETUP_TOKEN = "e2e-setup-token";
const ADMIN = { username: "admin", name: "Main Admin", password: "admin-password-1" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const profile = mkdtempSync(join(tmpdir(), "css-e2e-"));
const chrome = spawn(
  CHROME,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${PORT}`,
    "--window-size=1400,1000",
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
const atPath = (p) => async () => (await pathname()) === p;

async function clickAt(x, y) {
  await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  await send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
  await send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
}

// Clicks the innermost visible element whose own text is exactly `text` (the last one in
// document order when several match, i.e. the top-most dialog's), once its position is stable
// (dialogs and menus animate in). `text` may be a list of alternatives (e.g. both languages).
async function clickText(text) {
  let previous = null;
  const rect = await waitFor(`element "${text}"`, async () => {
    const r = await rectOfText(text);
    const stable = r && previous && r.x === previous.x && r.y === previous.y;
    previous = r;
    return stable ? r : null;
  });
  await clickAt(rect.x, rect.y);
  await sleep(120);
}

function rectOfText(text) {
  const wanted = JSON.stringify([text].flat());
  return evaluate(`(() => {
      const wanted = ${wanted};
      const all = [...document.querySelectorAll('body *')].filter(e =>
        e.innerText && wanted.includes(e.innerText.trim()) && e.getBoundingClientRect().width > 0);
      const el = all[all.length - 1];
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
}

// Focuses the n-th visible <input>/<textarea> by clicking it, clears it and types `value`.
async function typeInto(n, value) {
  const rect = await waitFor(`input #${n}`, () =>
    evaluate(`(() => {
      const els = [...document.querySelectorAll('input, textarea')].filter(e => e.getBoundingClientRect().width > 0);
      const el = els[${n}];
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`),
  );
  await clickAt(rect.x, rect.y);
  await evaluate("document.activeElement.select && document.activeElement.select()");
  await send("Input.insertText", { text: value });
  await sleep(80);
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
    }
  });
  await send("Runtime.enable");
  await send("Page.enable");

  // A virtual platform authenticator holding alice's discoverable passkey (credential id
  // "alice-passkey-1", the mock's ALICE_CREDENTIAL_ID). The mock checks challenge, type and
  // credential id, not the signature, so any valid P-256 key works.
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
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  await send("WebAuthn.addCredential", {
    authenticatorId,
    credential: {
      credentialId: Buffer.from("alice-passkey-1").toString("base64"),
      isResidentCredential: true,
      rpId: new URL(BASE).hostname,
      privateKey: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
      userHandle: Buffer.from("alice").toString("base64"),
      signCount: 0,
    },
  });

  let projectPath = "";

  // --- first-run setup ---------------------------------------------------------------------

  await step("guard: a deep link while setup is open goes to /setup", async () => {
    await navigate("/projects", "Set up Code Security Scan");
    if ((await pathname()) !== "/setup") throw new Error(`pathname ${await pathname()}`);
  });

  await step("setup: wrong setup token shows the contract error", async () => {
    await typeInto(0, "wrong-token");
    await typeInto(1, ADMIN.username);
    await typeInto(2, ADMIN.name);
    await typeInto(4, ADMIN.password);
    await typeInto(5, ADMIN.password);
    await clickText("Create administrator");
    await waitFor("setup token error", hasText("The setup token is wrong, expired or already used."));
  });

  await step("setup: valid token creates the admin and requires TOTP enrolment (secret, URI, QR)", async () => {
    await typeInto(0, SETUP_TOKEN);
    await clickText("Create administrator");
    await waitFor("enrolment page", atPath("/login/enrol-totp"), 15000);
    await waitFor("secret", hasText("JBSWY3DPEHPK3PXP"));
    const t = await bodyText();
    if (!t.includes("otpauth://totp/")) throw new Error("otpauth URI not shown");
    const qr = await evaluate(
      "[...document.querySelectorAll('img, svg, canvas')].some(e => { const r = e.getBoundingClientRect(); return r.width >= 150 && r.height >= 150; })",
    );
    if (!qr) throw new Error("no QR image of at least 150x150");
  });

  await step("enrolment: a wrong code is rejected", async () => {
    await typeInto(0, "000000");
    await clickText("Confirm code");
    await waitFor("totp error", hasText("Wrong or already used code."));
  });

  await step("enrolment: the right code shows recovery codes once, then the app at /projects", async () => {
    await typeInto(0, "123456");
    await clickText("Confirm code");
    await waitFor("recovery codes", hasText("RC00-"));
    await clickText("I have saved the codes");
    await waitFor("projects", hasText("Payments API"), 15000);
    if ((await pathname()) !== "/projects") throw new Error(`pathname ${await pathname()}`);
    const me = await apiJson("/api/v1/me");
    if (me.session.state !== "full" || me.user.totp_enabled !== true) throw new Error(JSON.stringify(me));
  });

  // --- shell, DataTable, dialogs -------------------------------------------------------------

  await step("layout: admin navigation and the nsh-base DataTable with all projects", async () => {
    const t = await bodyText();
    for (const s of ["Users", "New project", "GitHub credentials", "Audit log", "Web Shop", "Mobile Backend", "Identity Service", "Main Admin ▾"]) {
      if (!t.includes(s)) throw new Error(`missing ${s}`);
    }
  });

  await step("DataTable row press opens the nsh-base Dialog; 'Open project' navigates", async () => {
    await clickText("Web Shop");
    await waitFor("preview dialog", hasText("Open project"));
    await clickText("Open project");
    await waitFor("detail page", async () => (await pathname()).startsWith("/projects/1000"), 10000);
    projectPath = await pathname();
    await waitFor("detail title", hasText("https://github.com/acme/web-shop"));
  });

  await step("browser back returns to /projects, forward to the project", async () => {
    await evaluate("history.back()");
    await waitFor("list after back", async () => (await pathname()) === "/projects" && (await bodyText()).includes("Identity Service"));
    await evaluate("history.forward()");
    await waitFor("detail after forward", async () => (await pathname()) === projectPath && (await bodyText()).includes("acme/web-shop"));
  });

  await step("archive asks through the nsh-base AlertDialog and removes the row", async () => {
    await clickText("Projects");
    await waitFor("list", hasText("Identity Service"));
    await clickText("Identity Service");
    await waitFor("preview", hasText("Open project"));
    await clickText("Archive");
    await waitFor("alert", hasText("Archive this project?"));
    await clickText("Archive");
    await waitFor("toast", hasText("was archived"));
    await waitFor("row gone", async () => !(await bodyText()).includes("Identity Service"));
  });

  await step("locale switch to cs translates the UI and is saved through PATCH /me", async () => {
    await clickText("Main Admin ▾");
    await clickText("CS");
    await waitFor("czech nav", hasText("Uživatelé"));
    await waitFor("czech title", hasText("Projekty"));
    // The DataTable's column titles follow the locale too, without a reload.
    await waitFor("czech column titles", async () => {
      const t = await bodyText();
      return t.includes("Repozitář") && t.includes("Větev") && !t.includes("Repository") && !t.includes("Branch");
    });
    const me = await apiJson("/api/v1/me");
    if (me.user.locale !== "cs") throw new Error(`locale ${me.user.locale}`);
  });

  await step("reload of a deep link keeps the page and the saved language", async () => {
    await navigate(projectPath, "acme/web-shop");
    await waitFor("czech after reload", hasText("Všechny projekty"));
    if ((await pathname()) !== projectPath) throw new Error(`pathname ${await pathname()}`);
  });

  await step("WebSocket connects (cookie + same origin) and receives events", async () => {
    await waitFor("ws connected", hasText("Živé aktualizace: připojeno"), 10000);
  });

  await step("sign out returns to /login and GET /me is 401", async () => {
    await signOut("Odhlásit se");
    const status = await apiStatus("/api/v1/me");
    if (status !== 401) throw new Error(`me status ${status}`);
  });

  // --- login with TOTP and the guard ---------------------------------------------------------

  await step("guard: deep link to /projects/:id/members without a session goes to /login", async () => {
    await navigate(`${projectPath}/members`);
    await waitFor("login", atPath("/login"), 20000);
  });

  await step("login: wrong password shows invalid_credentials", async () => {
    // The anonymous login page follows the browser/default locale again; switch back to English.
    await clickText("EN");
    await passwordLogin(ADMIN.username, "nope-nope-nope");
    await waitFor("error", hasText("Wrong username or password."));
  });

  await step("login: password then a wrong and a right TOTP code; lands on the deep link", async () => {
    await typeInto(1, ADMIN.password);
    await clickText("Sign in");
    await waitFor("second factor", atPath("/login/second-factor"));
    // The account's saved language (cs) applies as soon as the session knows the user.
    await waitFor("czech second factor page", hasText("Druhý faktor"));
    await typeInto(0, "111111");
    await clickText("Ověřit");
    await waitFor("totp error", hasText("Chybný nebo již použitý kód."));
    await typeInto(0, "123456");
    await clickText("Ověřit");
    await waitFor("deep link", atPath(`${projectPath}/members`), 15000);
    await waitFor("czech members tab", hasText("Členové"));
    // Back to English for the rest of the run (saved through PATCH /me again).
    await clickText("Main Admin ▾");
    await clickText("EN");
    await waitFor("english nav", hasText("Users"));
  });

  await step("guard: a pending session cannot leave its step (TOTP page after password)", async () => {
    await signOut();
    await passwordLogin(ADMIN.username, ADMIN.password);
    await waitFor("second factor", atPath("/login/second-factor"));
    await navigate("/admin/users");
    await waitFor("held on step", atPath("/login/second-factor"), 20000);
    await clickText("Cancel sign-in");
    await waitFor("login", atPath("/login"));
  });

  // --- user role, passkeys, forced password change -----------------------------------------

  await step("user: password + passkey second factor (WebAuthn via web-sys), user navigation only", async () => {
    await passwordLogin("alice", "alice-password-1");
    await waitFor("second factor", atPath("/login/second-factor"));
    await clickText("Verify");
    await waitFor("projects", hasText("Payments API"), 15000);
    const t = await bodyText();
    if (t.includes("Mobile Backend")) throw new Error("user sees a project they are not a member of");
    if (t.includes("Audit log")) throw new Error("user sees admin navigation");
  });

  await step("guard: a user on an admin page sees 'not allowed' (URL kept)", async () => {
    await navigate("/admin/audit-log", "This page is for administrators only.");
    if ((await pathname()) !== "/admin/audit-log") throw new Error(`pathname ${await pathname()}`);
    await signOut();
  });

  await step("passwordless passkey login (discoverable credential) gives a full user session", async () => {
    await waitFor("login form", hasText("Sign in with a passkey"), 20000);
    await clickText("Sign in with a passkey");
    await waitFor("projects", hasText("Payments API"), 15000);
    const me = await apiJson("/api/v1/me");
    if (me.session.state !== "full" || me.session.auth_methods[0] !== "passkey") throw new Error(JSON.stringify(me.session));
    await signOut();
  });

  await step("forced password change: temporary password, then a new one, then the app", async () => {
    await passwordLogin("bob", "bob-temp-password");
    await waitFor("change password", atPath("/login/change-password"));
    await typeInto(0, "bob-temp-password");
    await typeInto(1, "short");
    await typeInto(2, "short");
    await clickText("Change password");
    await waitFor("policy error", hasText("The new password does not meet the password rules."));
    await typeInto(1, "bob-new-password-1");
    await typeInto(2, "bob-new-password-1");
    await clickText("Change password");
    await waitFor("projects", atPath("/projects"), 15000);
    await signOut();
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
