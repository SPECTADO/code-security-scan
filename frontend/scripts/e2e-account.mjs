// End-to-end check of /account and /account/security against the mock server, in installed
// Google Chrome driven over the DevTools protocol with Node's built-in WebSocket and fetch
// (no npm packages). Same approach as scripts/e2e-cdp.mjs, own ports so both can run.
//
// Usage: node scripts/e2e-account.mjs [base-url] [chrome-path]
// Needs a FRESH mock server started with --seed-admin --test-hooks on base-url, default
// http://localhost:18797 (use "localhost", not an IP: WebAuthn needs a domain as RP id):
//   mock-server/target/debug/css-mock-server .nsh/out/CodeSecurityScan 18797 --seed-admin --test-hooks
//
// It uses the mock-only hook POST /api/v1/__mock/expire-reauth (not in the contract; only routed
// with --test-hooks) to end the session's 10-minute re-authentication window, so the step-up
// dialog can be tested.

import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BASE = process.argv[2] ?? "http://localhost:18797";
const CHROME =
  process.argv[3] ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = 19232;
const ALICE = { username: "alice", password: "alice-password-1", newPassword: "alice-password-2" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const profile = mkdtempSync(join(tmpdir(), "css-e2e-account-"));
const chrome = spawn(
  CHROME,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${PORT}`,
    "--window-size=1400,2400",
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
const apiJson = (path) => evaluate(`fetch('${path}').then(r => r.json())`);
// The mock-only hook; a write, so it carries the contract's client header.
const expireReauth = () =>
  evaluate(
    "fetch('/api/v1/__mock/expire-reauth', {method: 'POST', headers: {'x-requested-with': 'code-security-scan'}}).then(r => r.status)",
  );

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
  const all = await bodyText();
  const text = all.length > 1200 ? `${all.slice(0, 600)} … ${all.slice(-600)}` : all;
  throw new Error(`timeout waiting for ${desc}; path=${await pathname()} text=${JSON.stringify(text)}`);
}

const hasText = (t) => async () => (await bodyText()).includes(t);
const lacksText = (t) => async () => !(await bodyText()).includes(t);
const atPath = (p) => async () => (await pathname()) === p;

async function clickAt(x, y) {
  await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  await send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
  await send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
}

// Clicks the innermost visible element whose own text is exactly `text` (the last one in
// document order when several match, i.e. the top-most dialog's), once its position is stable.
// Nothing is scrolled through the DOM: NSH lays out and hit-tests by itself, and a DOM scroll
// moves the elements away from where NSH draws them (a press then lands on a dialog's
// backdrop). The window is tall enough for the whole security page instead.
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

// Focuses the n-th visible <input> (negative n counts from the end), clears it and types `value`.
async function typeInto(n, value) {
  const rect = await waitFor(`input #${n}`, () =>
    evaluate(`(() => {
      const els = [...document.querySelectorAll('input, textarea')].filter(e => e.getBoundingClientRect().width > 0);
      const el = els.at(${n});
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`),
  );
  await clickAt(rect.x, rect.y);
  await evaluate("document.activeElement.select && document.activeElement.select()");
  if (value === "") {
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
  } else {
    await send("Input.insertText", { text: value });
  }
  await sleep(80);
}

// Focuses the last <input> labelled `label` (aria-label) that is not covered by a dialog (the
// element hit-tested at its centre is the input itself), clears it and types `value`.
async function typeIntoLabel(label, value) {
  // Wait until the input stops moving: dialogs animate in, and a press at a stale position
  // lands on the backdrop, which cancels the dialog.
  let previous = null;
  const rect = await waitFor(`input "${label}"`, async () => {
    const r = await evaluate(`(() => {
      const els = [...document.querySelectorAll('input, textarea')].filter(e => {
        if (e.getAttribute('aria-label') !== ${JSON.stringify(label)}) return false;
        const r = e.getBoundingClientRect();
        return r.width > 0 && document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === e;
      });
      const el = els.at(-1);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    const stable = r && previous && r.x === previous.x && r.y === previous.y;
    previous = r;
    return stable ? r : null;
  });
  await clickAt(rect.x, rect.y);
  await evaluate("document.activeElement.select && document.activeElement.select()");
  await send("Input.insertText", { text: value });
  await sleep(80);
}

const visibleInputs = () =>
  evaluate("[...document.querySelectorAll('input, textarea')].filter(e => e.getBoundingClientRect().width > 0).length");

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

async function signOut() {
  const t = await bodyText();
  const menu = t.match(/([^\n]+) ▾/);
  if (menu && !t.split("\n").includes("Sign out")) await clickText(menu[0].trim());
  await clickText("Sign out");
  await waitFor("login page", atPath("/login"));
}

// Opens the user menu (unless it is open already) and presses `label` in it.
async function menuItem(label) {
  const t = await bodyText();
  const menu = t.match(/([^\n]+) ▾/);
  if (menu && !t.split("\n").includes(label)) await clickText(menu[0].trim());
  await clickText(label);
}

async function passwordLogin(username, password) {
  await waitFor("login form", hasText("Sign in"), 20000);
  await typeInto(0, username);
  await typeInto(1, password);
  await clickText("Sign in");
}

// A second login of alice outside the browser (Node fetch): a pending session to revoke.
async function outsideLogin(password) {
  const res = await fetch(`${BASE}/api/v1/auth/login`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: new URL(BASE).origin,
      "x-requested-with": "code-security-scan",
    },
    body: JSON.stringify({ username: ALICE.username, password }),
  });
  const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0];
  return { status: res.status, body: await res.json(), cookie };
}

const meStatusWithCookie = async (cookie) =>
  (await fetch(`${BASE}/api/v1/me`, { headers: { cookie } })).status;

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

  // Virtual platform authenticator with alice's seeded passkey (mock ALICE_CREDENTIAL_ID); it
  // also creates new credentials for navigator.credentials.create.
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

  let otherCookie = "";

  // --- /account -------------------------------------------------------------------------------

  await step("sign in as alice (password + passkey) and open /account from the user menu", async () => {
    await navigate("/login");
    await passwordLogin(ALICE.username, ALICE.password);
    await waitFor("second factor", atPath("/login/second-factor"));
    await clickText("Verify");
    await waitFor("projects", hasText("Payments API"), 15000);
    await clickText("Alice Novak ▾");
    await clickText("Account");
    await waitFor("profile page", atPath("/account"));
    await waitFor("preferences", hasText("Preferences"));
    const t = await bodyText();
    for (const s of ["Profile", "Display name", "alice", "Local account", "Sign-in source", "Started", "Expires"]) {
      if (!t.includes(s)) throw new Error(`missing ${s}`);
    }
  });

  await step("profile: an empty display name is rejected, a new one is saved through PATCH /me", async () => {
    await typeInto(0, "");
    await clickText("Save");
    await waitFor("required error", hasText("This field is required."));
    await typeInto(0, "Alice N.");
    await clickText("Save");
    await waitFor("saved toast", hasText("Your profile was saved."));
    await waitFor("top bar name", hasText("Alice N. ▾"));
    const me = await apiJson("/api/v1/me");
    if (me.user.display_name !== "Alice N.") throw new Error(JSON.stringify(me.user));
  });

  await step("profile: choosing Czech and saving switches the UI and stores locale cs", async () => {
    await clickText("○ Czech");
    await clickText("Save");
    await waitFor("czech page", hasText("Předvolby"));
    await waitFor("czech title", hasText("Zobrazované jméno"));
    const me = await apiJson("/api/v1/me");
    if (me.user.locale !== "cs") throw new Error(`locale ${me.user.locale}`);
    await clickText("○ Angličtina");
    await clickText("Uložit");
    await waitFor("english again", hasText("Preferences"));
    const me2 = await apiJson("/api/v1/me");
    if (me2.user.locale !== "en") throw new Error(`locale ${me2.user.locale}`);
  });

  // --- /account/security --------------------------------------------------------------------

  await step("security: all sections load (TOTP off, recovery hint, seeded passkey, this session)", async () => {
    await clickText("Password, authenticator app, passkeys and sessions");
    await waitFor("security page", atPath("/account/security"));
    await waitFor("passkey list", hasText("Test authenticator"));
    await waitFor("session list", hasText("This session"));
    const t = await bodyText();
    for (const s of [
      "Change password",
      "Authenticator app",
      "Not set up",
      "Recovery codes are available after you set up an authenticator app.",
      "Passkeys",
      "Active sessions",
      "IP address 127.0.0.1",
    ]) {
      if (!t.includes(s)) throw new Error(`missing ${s}`);
    }
  });

  await step("password: mismatch and wrong current password are shown; then the change succeeds", async () => {
    await typeInto(0, ALICE.password);
    await typeInto(1, ALICE.newPassword);
    await typeInto(2, "something-else-1");
    await clickText("Change password");
    await waitFor("mismatch", hasText("The new passwords do not match."));
    await typeInto(0, "wrong-password-0");
    await typeInto(2, ALICE.newPassword);
    await clickText("Change password");
    await waitFor("invalid credentials", hasText("Wrong username or password."));
    await typeInto(0, ALICE.password);
    await clickText("Change password");
    await waitFor("changed toast", hasText("Your password was changed."));
    const login = await outsideLogin(ALICE.password);
    if (login.status !== 401) throw new Error(`old password still works: ${login.status}`);
  });

  await step("TOTP: enrolment shows secret, URI and QR; a wrong code fails; the right one shows recovery codes", async () => {
    // Voluntary enrolment from a full session is a step-up action: outside the re-auth window
    // the page must open the re-auth dialog (password, as alice has no TOTP yet) and retry.
    if ((await expireReauth()) !== 200) throw new Error("expire hook failed");
    await clickText("Set up authenticator app");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    await typeIntoLabel("Current password", ALICE.newPassword);
    await clickText("Confirm");
    await waitFor("dialog closed", lacksText("Confirm it is you"));
    await waitFor("secret", hasText("JBSWY3DPEHPK3PXP"));
    if (!(await bodyText()).includes("otpauth://totp/")) throw new Error("otpauth URI not shown");
    const qr = await evaluate(
      "[...document.querySelectorAll('img, svg, canvas')].some(e => { const r = e.getBoundingClientRect(); return r.width >= 150 && r.height >= 150; })",
    );
    if (!qr) throw new Error("no QR image of at least 150x150");
    // inputs: 3 password fields, the code, the new-passkey name
    if ((await visibleInputs()) !== 5) throw new Error(`inputs ${await visibleInputs()}`);
    await typeInto(3, "000000");
    await clickText("Confirm code");
    await waitFor("totp error", hasText("Wrong or already used code."));
    await typeInto(3, "123456");
    await clickText("Confirm code");
    await waitFor("recovery codes", hasText("RC00-"));
    await waitFor("show once", hasText("They are shown only now."));
    await clickText("I have saved the codes");
    await waitFor("enabled", hasText("Turn off authenticator app"));
    await waitFor("recovery status", hasText("Codes left: 10"));
    const me = await apiJson("/api/v1/me");
    if (me.user.totp_enabled !== true) throw new Error(JSON.stringify(me.user));
  });

  await step("recovery codes: regenerate asks to confirm, then re-auth (wrong, then new password) and shows new codes", async () => {
    if ((await expireReauth()) !== 200) throw new Error("expire hook failed");
    const before = await apiJson("/api/v1/me");
    await clickText("Generate new codes");
    await waitFor("confirm dialog", hasText("Generate new recovery codes?"));
    await clickText("Generate new codes");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    const t = await bodyText();
    for (const s of ["Authenticator code", "Passkey"]) if (!t.includes(s)) throw new Error(`method ${s} missing`);
    await typeIntoLabel("Current password", "nope-nope-nope");
    await clickText("Confirm");
    await waitFor("wrong password", hasText("Wrong username or password."));
    await typeIntoLabel("Current password", ALICE.newPassword);
    await clickText("Confirm");
    await waitFor("new codes", hasText("They are shown only now."));
    await waitFor("dialog closed", lacksText("Confirm it is you"));
    await clickText("I have saved the codes");
    await waitFor("generated time", hasText("Generated "));
    if (before.user.recovery_codes_remaining !== 10) throw new Error("unexpected count before");
  });

  await step("passkeys: rename needs re-auth, done with a passkey assertion (virtual authenticator)", async () => {
    await expireReauth();
    await clickText("Rename");
    await typeIntoLabel("New name", "Laptop key");
    await clickText("Save");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    await clickText("Passkey");
    await waitFor("passkey hint", hasText("Press Confirm and follow your browser's passkey prompt."));
    await clickText("Confirm");
    await waitFor("renamed toast", hasText("The passkey was renamed."));
    await waitFor("new name", hasText("Laptop key"));
    if ((await bodyText()).includes("Test authenticator")) throw new Error("old name still listed");
  });

  await step("passkeys: register a new passkey (navigator.credentials.create via web-sys)", async () => {
    // The options exclude alice's existing credential; an authenticator that holds an excluded
    // credential refuses to register (InvalidStateError), so take it out of the virtual one.
    await send("WebAuthn.removeCredential", {
      authenticatorId,
      credentialId: Buffer.from("alice-passkey-1").toString("base64"),
    });
    await typeIntoLabel("Name of the new passkey", "E2E key");
    await clickText("Add passkey");
    await waitFor("added toast", hasText("Passkey “E2E key” was added."), 15000);
    await waitFor("listed", hasText("E2E key"));
    const me = await apiJson("/api/v1/me");
    if (me.user.passkey_count !== 2) throw new Error(`passkey_count ${me.user.passkey_count}`);
  });

  await step("passkeys: delete asks to confirm and removes the passkey", async () => {
    await clickText("Delete"); // the last row is the new passkey
    await waitFor("confirm", hasText("Delete this passkey?"));
    await waitFor("names it", hasText("“E2E key” can no longer be used to sign in."));
    await clickText("Delete");
    await waitFor("deleted toast", hasText("Passkey “E2E key” was deleted."));
    const me = await apiJson("/api/v1/me");
    if (me.user.passkey_count !== 1) throw new Error(`passkey_count ${me.user.passkey_count}`);
  });

  await step("TOTP: cancelling the re-auth dialog changes nothing and shows no error", async () => {
    await expireReauth();
    await clickText("Turn off authenticator app");
    await waitFor("confirm", hasText("Turn off the authenticator app?"));
    await clickText("Turn off authenticator app");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    await clickText("Cancel");
    await waitFor("dialog closed", lacksText("Confirm it is you"));
    await sleep(400);
    if ((await bodyText()).includes("Please confirm it is you.")) throw new Error("error toast after cancel");
    const me = await apiJson("/api/v1/me");
    if (me.user.totp_enabled !== true) throw new Error("TOTP was disabled");
  });

  await step("TOTP: turning it off with an authenticator code as re-auth; recovery codes go away", async () => {
    await clickText("Turn off authenticator app");
    await waitFor("confirm", hasText("Turn off the authenticator app?"));
    await clickText("Turn off authenticator app");
    await waitFor("re-auth dialog", hasText("Confirm it is you"));
    await clickText("Authenticator code");
    await typeIntoLabel("6-digit code from your authenticator app", "123456");
    await clickText("Confirm");
    await waitFor("disabled toast", hasText("The authenticator app was turned off."));
    await waitFor("recovery hint", hasText("Recovery codes are available after you set up an authenticator app."));
    const me = await apiJson("/api/v1/me");
    if (me.user.totp_enabled !== false || me.user.recovery_codes_remaining !== 0) throw new Error(JSON.stringify(me.user));
  });

  await step("sessions: another session is listed and can be signed out", async () => {
    const login = await outsideLogin(ALICE.newPassword);
    if (login.status !== 200 || !login.cookie) throw new Error(`outside login ${login.status}`);
    otherCookie = login.cookie;
    await navigate("/account/security", "Sign-in not finished");
    await clickText("Sign out");
    await waitFor("confirm", hasText("Sign out this session?"));
    await clickText("Sign out");
    await waitFor("revoked toast", hasText("The session was signed out."));
    await waitFor("row gone", lacksText("Sign-in not finished"));
    const status = await meStatusWithCookie(otherCookie);
    if (status !== 401) throw new Error(`revoked session still answers ${status}`);
    if (!(await bodyText()).includes("This session")) throw new Error("current session missing");
  });

  await step("security page in Czech (user menu language switch)", async () => {
    await menuItem("CS");
    await waitFor("czech", hasText("Autentizační aplikace"));
    const t = await bodyText();
    for (const s of ["Zabezpečení", "Změnit heslo", "Záchranné kódy", "Přístupové klíče", "Aktivní relace", "Tato relace"]) {
      if (!t.includes(s)) throw new Error(`missing ${s}`);
    }
    await menuItem("EN");
    await waitFor("english", hasText("Active sessions"));
    await signOut();
  });

  await step("admin: TOTP cannot be turned off (action hidden), passkey note shown", async () => {
    await passwordLogin("admin", "admin-password-1");
    await waitFor("second factor", atPath("/login/second-factor"));
    await typeInto(0, "123456");
    await clickText("Verify");
    await waitFor("projects", atPath("/projects"), 15000);
    await navigate("/account/security", "Administrators must always keep an authenticator app.");
    await waitFor("recovery status", hasText("Codes left: 1"));
    const t = await bodyText();
    if (t.includes("Turn off authenticator app")) throw new Error("disable action shown to an admin");
    if (!t.includes("For administrators a passkey replaces only the password")) throw new Error("admin passkey note missing");
    if (!t.includes("You are running out of recovery codes.")) throw new Error("low-codes warning missing");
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
