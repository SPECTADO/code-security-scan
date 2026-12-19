// Headless walk through the web UI against the dev mock (mock/server.mjs), in an installed Google
// Chrome driven over the DevTools protocol with Node's built-in WebSocket and fetch (no npm
// packages). Walks setup -> TOTP enrolment -> recovery codes -> project list -> project detail,
// sign-in with password + TOTP, forced password change and a passkey second factor, checks the
// password-manager attributes of every credential form, collects console/CSP errors and saves
// screenshots (desktop 1440x900 and phone 390x844, light and dark).
//
// Usage:
//   node scripts/e2e-cdp.mjs --base https://localhost:18790 --shots <dir>
//        [--insecure-base http://localhost:18791] [--chrome <path>]
// The mock at --base must be FRESH (not initialised) with setup token "e2e-setup-token" and
// serve the production build: node mock/server.mjs --static dist --setup-token e2e-setup-token ...
// Use "localhost", not an IP: WebAuthn needs a domain as RP id.

import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
};
const BASE = arg("base", "https://localhost:18790");
const INSECURE_BASE = arg("insecure-base", null);
const SHOTS = arg("shots", null);
const CHROME = arg("chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const PORT = 19223;
const SETUP_TOKEN = "e2e-setup-token";
const ADMIN = { username: "admin", name: "Main Admin", password: "admin-password-1" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

if (SHOTS) mkdirSync(SHOTS, { recursive: true });
const profile = mkdtempSync(join(tmpdir(), "css-web-e2e-"));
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
    `--remote-debugging-port=${PORT}`,
    "--window-size=1440,900",
    "about:blank",
  ],
  { stdio: "ignore" },
);

let ws;
let nextId = 1;
const pending = new Map();
const problems = [];
const results = [];

function send(method, params = {}) {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}

async function evaluate(expression) {
  const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails).slice(0, 400));
  return r.result.value;
}

const bodyText = () => evaluate("document.body?.innerText ?? ''");
const pathname = () => evaluate("location.pathname");

async function waitFor(desc, fn, timeout = 10000) {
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
  const text = (await bodyText()).slice(0, 500);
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

/** Clicks the innermost visible element whose own text is exactly `text` (last match wins). */
async function clickText(text) {
  const wanted = JSON.stringify([text].flat());
  let prev = null;
  const rect = await waitFor(`element "${text}"`, async () => {
    const r = await rectOf(
      `[...document.querySelectorAll('body *')].filter(e => e.innerText && ${wanted}.includes(e.innerText.trim()) && e.getBoundingClientRect().width > 0).pop()`,
    );
    const stable = r && prev && r.x === prev.x && r.y === prev.y;
    prev = r;
    return stable ? r : null;
  });
  await clickAt(rect.x, rect.y);
  await sleep(150);
}

async function clickSelector(sel) {
  let prev = null;
  const rect = await waitFor(`selector ${sel}`, async () => {
    const r = await rectOf(`document.querySelector(${JSON.stringify(sel)})`);
    const stable = r && prev && r.x === prev.x && r.y === prev.y;
    prev = r;
    return stable ? r : null;
  });
  await clickAt(rect.x, rect.y);
  await sleep(150);
}

async function typeInto(sel, value) {
  await clickSelector(sel);
  await evaluate(
    `(() => { const el = document.querySelector(${JSON.stringify(sel)}); el.focus(); el.select && el.select(); })()`,
  );
  await send("Input.insertText", { text: value });
  await sleep(60);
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

async function navigate(url, waitText) {
  await send("Page.navigate", { url });
  if (waitText) await waitFor(waitText, hasText(waitText), 20000);
}

// --- viewport / theme / screenshots -------------------------------------------------------------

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

async function shot(name) {
  if (!SHOTS) return;
  await sleep(250);
  const { data } = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(SHOTS, `${name}.png`), Buffer.from(data, "base64"));
}

/** Four screenshots of the current screen: desktop/phone x light/dark. */
async function shots(name, { beforePhone } = {}) {
  for (const vp of ["desktop", "phone"]) {
    await setViewport(vp);
    if (vp === "phone" && beforePhone) await beforePhone();
    for (const theme of ["light", "dark"]) {
      await setTheme(theme);
      await shot(`${name}-${vp}-${theme}`);
    }
  }
  await setViewport("desktop");
  await setTheme("light");
}

// --- password-manager attribute check --------------------------------------------------------

async function checkCredentialForm(formSel, expect) {
  const info = await evaluate(`(() => {
    const f = document.querySelector(${JSON.stringify(formSel)});
    if (!f || f.tagName !== 'FORM') return { error: 'no form ${formSel}' };
    const submit = f.querySelector('button[type=submit], input[type=submit]');
    const fields = [...f.querySelectorAll('input')].map(i => ({ id: i.id, name: i.name, type: i.type, ac: i.getAttribute('autocomplete'), label: !!(i.id && document.querySelector('label[for="' + i.id + '"]')) , hidden: i.hidden }));
    return { submit: !!submit, fields };
  })()`);
  if (info.error) throw new Error(info.error);
  if (!info.submit) throw new Error(`${formSel}: no submit button`);
  for (const [id, ac] of Object.entries(expect)) {
    const f = info.fields.find((x) => x.id === id);
    if (!f) throw new Error(`${formSel}: missing #${id}`);
    if (f.ac !== ac) throw new Error(`${formSel}: #${id} autocomplete=${f.ac}, want ${ac}`);
    if (!f.name) throw new Error(`${formSel}: #${id} has no name`);
    if (!f.label && !f.hidden) throw new Error(`${formSel}: #${id} has no <label for>`);
  }
  return info;
}

// Virtual authenticator holding alice's discoverable passkey ("alice-passkey-1" in the mock).
// Added only for the passkey steps: with it present, the sign-in page's passkey autofill
// (conditional mediation) completes on its own.
let authenticatorId = null;
async function addAuthenticator() {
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
}
async function removeAuthenticator() {
  if (authenticatorId) await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
  authenticatorId = null;
}

// --- run ------------------------------------------------------------------------------------------

try {
  let target;
  for (let i = 0; i < 60 && !target; i++) {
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
      // Expected: 401 from GET /me while signed out, 4xx of deliberate wrong inputs.
      if (!/status of 40[13]/.test(e.text))
        problems.push(`log.${e.level} [${e.source}]: ${e.text.slice(0, 300)}`);
    }
  });
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Log.enable");
  await setViewport("desktop");
  await setTheme("light");

  let projectPath = "";

  await step("guard: a deep link before setup goes to /setup", async () => {
    await navigate(`${BASE}/projects`, "Set up Code Security Scan");
    if ((await pathname()) !== "/setup") throw new Error(`pathname ${await pathname()}`);
  });

  await step("no insecure-transport bar over HTTPS with ALLOW_UNSECURE_WEB off", async () => {
    const bar = await evaluate("!!document.querySelector('[data-testid=insecure-transport-bar]')");
    if (bar) throw new Error("bar shown");
  });

  await step("setup form: password-manager attributes", async () => {
    const info = await checkCredentialForm("#setup-form", {
      "setup-token": "off",
      username: "username",
      "new-password": "new-password",
      "new-password-confirm": "new-password",
    });
    const token = info.fields.find((f) => f.id === "setup-token");
    if (token.type !== "text") throw new Error(`setup token type ${token.type}`);
  });

  await shots("01-setup");

  await step("setup: wrong token shows the contract error", async () => {
    await typeInto("#setup-token", "wrong-token");
    await typeInto("#username", ADMIN.username);
    await typeInto("#display-name", ADMIN.name);
    await typeInto("#new-password", ADMIN.password);
    await typeInto("#new-password-confirm", ADMIN.password);
    await clickText("Create administrator");
    await waitFor("token error", hasText("The setup token is wrong, expired or already used."));
  });

  await shots("01b-setup-error");

  await step("setup: the inputs were not replaced (values kept after an error)", async () => {
    const v = await evaluate(
      "document.querySelector('#username').value + '|' + document.querySelector('#new-password').value",
    );
    if (v !== `${ADMIN.username}|${ADMIN.password}`) throw new Error(`values ${v}`);
  });

  await step("setup: valid token -> TOTP enrolment with a local QR code", async () => {
    await typeInto("#setup-token", SETUP_TOKEN);
    await clickText("Create administrator");
    await waitFor("enrol page", atPath("/sign-in/totp"), 15000);
    await waitFor("qr", () =>
      evaluate(
        "!!document.querySelector('svg[role=img] path') && document.querySelector('svg[role=img]').getBoundingClientRect().width >= 150",
      ),
    );
    await checkCredentialForm("#totp-enrol-form", { totp: "one-time-code" });
    const im = await evaluate("document.querySelector('#totp').inputMode");
    if (im !== "numeric") throw new Error(`inputmode ${im}`);
  });

  await shots("02-totp-enrol");

  await step("enrolment: wrong code rejected, right code shows recovery codes", async () => {
    await typeInto("#totp", "000000");
    await clickText("Confirm code");
    await waitFor("totp error", hasText("Wrong or already used code."));
    await typeInto("#totp", "123456");
    await clickText("Confirm code");
    await waitFor("recovery codes", hasText("RC00-"));
  });

  await shots("03-recovery-codes");

  await step("recovery codes confirmed -> project list at /projects", async () => {
    await clickSelector("#codes-saved");
    await clickText("I have saved the codes");
    await waitFor("projects", hasText("Payments API"), 15000);
    if ((await pathname()) !== "/projects") throw new Error(`pathname ${await pathname()}`);
  });

  await step("WebSocket connected (live indicator)", async () => {
    await waitFor(
      "ws open",
      () =>
        evaluate(
          "[...document.querySelectorAll('[role=status]')].some(e => (e.getAttribute('aria-label')||'').includes('Live'))",
        ),
      10000,
    );
  });

  await shots("04-projects", {
    beforePhone: async () => {},
  });

  await step("phone: the sidebar opens as a drawer", async () => {
    await setViewport("phone");
    await clickSelector("button[aria-label='Open menu']");
    await waitFor("drawer", () => evaluate("!!document.querySelector('[role=dialog]')"));
    for (const theme of ["light", "dark"]) {
      await setTheme(theme);
      await shot(`04b-drawer-phone-${theme}`);
    }
    await send("Input.dispatchKeyEvent", {
      type: "keyDown",
      key: "Escape",
      code: "Escape",
      windowsVirtualKeyCode: 27,
    });
    await sleep(300);
    await setViewport("desktop");
    await setTheme("light");
  });

  await step("search filters the list and shows the no-results state", async () => {
    await typeInto("input[name=q]", "zzz-nothing");
    await waitFor("no results", hasText("No matching projects"));
    await shots("04c-projects-no-results");
    await clickText("Clear search");
    await waitFor("list back", hasText("Payments API"));
  });

  await step("project detail: overview", async () => {
    await clickText("Payments API");
    await waitFor(
      "detail",
      async () =>
        (await pathname()).startsWith("/projects/") &&
        (await bodyText()).includes("Scan readiness"),
      10000,
    );
    projectPath = await pathname();
  });

  await shots("05-project-overview", {
    beforePhone: async () => {},
  });

  await step("project detail (phone): scrolled to the bottom", async () => {
    await setViewport("phone");
    await evaluate("document.querySelector('main').scrollTo(0, 99999)");
    for (const theme of ["light", "dark"]) {
      await setTheme(theme);
      await shot(`05b-project-overview-bottom-phone-${theme}`);
    }
    await evaluate("document.querySelector('main').scrollTo(0, 0)");
    await setViewport("desktop");
    await setTheme("light");
  });

  await step("project detail: members tab", async () => {
    await clickSelector("nav a[href$='/members']");
    await waitFor("members", hasText("Carol Svobodová"));
  });

  await shots("06-project-members");

  await step("project detail: settings tab", async () => {
    await clickSelector("nav a[href$='/settings']");
    await waitFor("settings", hasText("Archive project"), 15000);
  });

  await shots("07-project-settings");

  await step("settings: save a change through projects.update", async () => {
    await typeInto("#s-stage", "https://stage2.payments.acme.test");
    await clickText("Save changes");
    await waitFor("saved toast", hasText("The project was saved."));
  });

  await step("browser back/forward between list and detail", async () => {
    await navigate(`${BASE}/projects`, "Web Shop");
    await clickText("Web Shop");
    await waitFor("web shop detail", hasText("acme/web-shop"));
    await evaluate("history.back()");
    await waitFor("list after back", async () => (await pathname()) === "/projects");
    await evaluate("history.forward()");
    await waitFor("detail after forward", hasText("acme/web-shop"));
  });

  await step("language switch to cs is saved through me.update", async () => {
    await clickSelector("header button[aria-label^='Language']");
    await clickSelector("[role=menuitemradio][lang=cs]");
    await waitFor("czech", hasText("Všechny projekty"));
    await shots("08-project-overview-cs");
    await clickSelector("header button[aria-label^='Jazyk']");
    await clickSelector("[role=menuitemradio][lang=en]");
    await waitFor("english", hasText("All projects"));
  });

  await step("sign out returns to /sign-in", async () => {
    await clickSelector("button[aria-label='User menu']");
    await clickText("Sign out");
    await waitFor("sign-in", atPath("/sign-in"));
    await waitFor("form", hasText("Welcome back"));
  });

  await step("sign-in form: password-manager attributes", async () => {
    await checkCredentialForm("#sign-in-form", {
      username: "username webauthn",
      password: "current-password",
    });
  });

  await shots("00-sign-in");

  await step("sign-in: wrong password -> invalid_credentials", async () => {
    await typeInto("#username", ADMIN.username);
    await typeInto("#password", "nope-nope-nope");
    await clickText("Sign in");
    await waitFor("error", hasText("Wrong username or password."));
  });

  await shots("00b-sign-in-error");

  await step("sign-in: deep link kept through password + TOTP", async () => {
    await navigate(`${BASE}${projectPath}/members`, "Welcome back");
    await typeInto("#username", ADMIN.username);
    await typeInto("#password", ADMIN.password);
    await clickText("Sign in");
    await waitFor("second factor", atPath("/sign-in/second-factor"));
    await checkCredentialForm("#second-factor-form", {
      totp: "one-time-code",
      recovery_code: "one-time-code",
    });
  });

  await shots("09-second-factor");

  await step("second factor: TOTP -> lands on the deep link", async () => {
    await typeInto("#totp", "123456");
    await clickText("Verify");
    await waitFor("deep link", atPath(`${projectPath}/members`), 15000);
  });

  await step("forced password change (bob)", async () => {
    await clickSelector("button[aria-label='User menu']");
    await clickText("Sign out");
    await waitFor("sign-in", hasText("Welcome back"));
    await typeInto("#username", "bob");
    await typeInto("#password", "bob-temp-password");
    await clickText("Sign in");
    await waitFor("password page", atPath("/sign-in/password"));
    const info = await checkCredentialForm("#password-change-form", {
      username: "username",
      "current-password": "current-password",
      "new-password": "new-password",
      "new-password-confirm": "new-password",
    });
    const u = await evaluate("document.querySelector('#username').value");
    if (u !== "bob") throw new Error(`username field value ${u}`);
    void info;
  });

  await shots("10-password-change");

  await step("password change completes -> user project list (no admin nav)", async () => {
    await typeInto("#current-password", "bob-temp-password");
    await typeInto("#new-password", "bob-new-password-1");
    await typeInto("#new-password-confirm", "bob-new-password-1");
    await clickText("Change password");
    await waitFor("projects", atPath("/projects"), 15000);
    await waitFor("empty", hasText("You are not a member of any project yet."));
    if ((await bodyText()).includes("Audit log")) throw new Error("user sees admin navigation");
  });

  await shots("11-projects-empty-user");

  await step("alice: password + passkey second factor, sees only her projects", async () => {
    await clickSelector("button[aria-label='User menu']");
    await clickText("Sign out");
    await waitFor("sign-in", hasText("Welcome back"));
    await typeInto("#username", "alice");
    await typeInto("#password", "alice-password-1");
    await clickText("Sign in");
    await waitFor("second factor", atPath("/sign-in/second-factor"));
    await addAuthenticator();
    await clickText("Verify");
    await waitFor("projects", hasText("Payments API"), 15000);
    const t = await bodyText();
    if (t.includes("Mobile Backend"))
      throw new Error("user sees a project they are not a member of");
    if (t.includes("New project")) throw new Error("user sees New project");
    const me = await evaluate("fetch('/api/v1/me').then(r => r.json())");
    if (me.session.auth_methods.join(",") !== "password,passkey")
      throw new Error(JSON.stringify(me.session.auth_methods));
  });

  await shots("12-projects-user");

  await step("alice: project detail has no settings tab and read-only members", async () => {
    await clickText("Payments API");
    await waitFor("detail", hasText("Scan readiness"));
    const t = await bodyText();
    if (t.includes("Settings")) throw new Error("settings tab shown to a resolver");
    if (t.includes("GitHub credential")) throw new Error("credential shown to a user");
  });

  await shots("13-project-overview-user");

  await step("passkey autofill (conditional UI) signs alice in without a password", async () => {
    await clickSelector("button[aria-label='User menu']");
    await clickText("Sign out");
    await waitFor("signed in again by passkey autofill", atPath("/projects"), 15000);
    const me = await evaluate("fetch('/api/v1/me').then(r => r.json())");
    if (me.session.state !== "full" || me.session.auth_methods.join(",") !== "passkey")
      throw new Error(JSON.stringify(me.session));
    await removeAuthenticator();
  });

  if (INSECURE_BASE) {
    await step("insecure mode: the warning bar is shown on sign-in", async () => {
      await navigate(`${INSECURE_BASE}/sign-in`);
      await waitFor(
        "bar",
        () => evaluate("!!document.querySelector('[data-testid=insecure-transport-bar]')"),
        15000,
      );
      await waitFor("ALLOW_UNSECURE_WEB text", hasText("ALLOW_UNSECURE_WEB"));
    });
    await shots("14-insecure-sign-in");
  }
} catch (e) {
  results.push(["FAIL", "harness", e.message]);
  console.log("FAIL harness -", e.message);
} finally {
  console.log("\n--- console / CSP problems ---");
  for (const l of [...new Set(problems)].slice(0, 40)) console.log(l);
  if (problems.length === 0) console.log("(none)");
  ws?.close();
  chrome.kill("SIGTERM");
  await sleep(500);
  rmSync(profile, { recursive: true, force: true });
  const failed = results.filter((r) => r[0] === "FAIL").length;
  console.log(`\n${results.length - failed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
