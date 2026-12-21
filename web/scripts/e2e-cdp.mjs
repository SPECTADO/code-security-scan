// Headless walk through the web UI against the dev mock (mock/server.mjs), in an installed Google
// Chrome driven over the DevTools protocol with Node's built-in WebSocket and fetch (no npm
// packages). Walks setup -> TOTP enrolment -> recovery codes -> project list -> project detail,
// sign-in with password + TOTP, forced password change and a passkey second factor, checks the
// password-manager attributes of every credential form, collects console/CSP errors and saves
// screenshots (desktop 1440x900 and phone 390x844, light and dark).
//
// Usage:
//   node scripts/e2e-cdp.mjs --base https://localhost:18790 --shots <dir>
//        [--insecure-base http://localhost:18791] [--chrome <path>] [--cdp-port 19223]
// The mock at --base must be FRESH (not initialised) with setup token "e2e-setup-token" and
// serve the production build: node mock/server.mjs --static dist --setup-token e2e-setup-token ...
// Use "localhost", not an IP: WebAuthn needs a domain as RP id.

import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runContinueScan } from "./e2e-continue.mjs";
import { runProfile } from "./e2e-onboarding.mjs";
import { runProviderErrors } from "./e2e-provider-errors.mjs";
import { runAdminAndThreatModel } from "./e2e-wp9.mjs";
import { runScansAndFindings } from "./e2e-wp10.mjs";

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
};
const BASE = arg("base", "https://localhost:18790");
const INSECURE_BASE = arg("insecure-base", null);
const SHOTS = arg("shots", null);
// `--only onboarding` skips the long stage-2 walks (they are not needed to iterate on B3).
const ONLY = arg("only", null);
const CHROME = arg("chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const PORT = Number(arg("cdp-port", "19223"));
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
async function shots(name, { beforePhone, beforeEach } = {}) {
  for (const vp of ["desktop", "phone"]) {
    await setViewport(vp);
    if (beforeEach) await beforeEach();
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

  // WP9: LLM connectors, scan settings, project scanning settings, threat model (scripts/e2e-wp9.mjs).
  if (ONLY !== "onboarding")
    await runAdminAndThreatModel(
      {
        BASE,
        step,
        shot,
        shots,
        navigate,
        waitFor,
        clickText,
        clickSelector,
        typeInto,
        evaluate,
        pathname,
        bodyText,
        setViewport,
        sleep,
      },
      projectPath,
    );

  // WP10: scans, scan detail, findings, finding detail and the overview (scripts/e2e-wp10.mjs).
  if (ONLY !== "onboarding")
    await runScansAndFindings(
      {
        BASE,
        step,
        shot,
        shots,
        navigate,
        waitFor,
        clickText,
        clickSelector,
        typeInto,
        evaluate,
        pathname,
        bodyText,
        setViewport,
        sleep,
      },
      projectPath,
    );

  // ADR 0046: continuing an unfinished scan (scripts/e2e-continue.mjs).
  if (ONLY !== "onboarding")
    await runContinueScan({
      BASE,
      step,
      shot,
      shots,
      navigate,
      waitFor,
      clickText,
      clickSelector,
      typeInto,
      evaluate,
      pathname,
      bodyText,
      setViewport,
      sleep,
    });

  // B3: profile tab, system marker (scripts/e2e-onboarding.mjs).
  await runProfile(
    {
      BASE,
      step,
      shot,
      navigate,
      waitFor,
      clickText,
      clickSelector,
      evaluate,
      pathname,
      bodyText,
      setViewport,
      setTheme,
      send,
      sleep,
    },
    projectPath,
  );

  // ADR 0047: provider refusals in the probe, the proposal, the connectors and the scans.
  await runProviderErrors(
    {
      BASE,
      step,
      shot,
      shots,
      navigate,
      waitFor,
      clickText,
      clickSelector,
      typeInto,
      evaluate,
      pathname,
      bodyText,
      setViewport,
      sleep,
    },
    projectPath,
  );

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

  await step(
    "alice: the settings tab leads a resolver to the read-only scan settings only",
    async () => {
      await clickText("Payments API");
      await waitFor("detail", hasText("Scan readiness"));
      const t = await bodyText();
      if (t.includes("GitHub credential")) throw new Error("credential shown to a user");
      // Non-admins get the read-only Scanning page; the general settings stay admin-only.
      const href = await evaluate(
        "[...document.querySelectorAll('nav a')].find(a => a.textContent.trim() === 'Settings')?.getAttribute('href') ?? ''",
      );
      if (!href.endsWith("/settings/scanning")) throw new Error(`settings tab href ${href}`);
    },
  );

  await shots("13-project-overview-user");

  await step("admin screens: a user gets the not-found page on a direct URL", async () => {
    for (const path of ["/admin/users", "/admin/github", "/admin/audit"]) {
      await navigate(`${BASE}${path}`, "Page not found");
      if (await evaluate("!!document.querySelector(\"aside a[href='/admin/users']\")"))
        throw new Error("user sees the administration navigation");
    }
    await navigate(`${BASE}/projects`, "Payments API");
  });

  await step("passkey autofill (conditional UI) signs alice in without a password", async () => {
    await clickSelector("button[aria-label='User menu']");
    await clickText("Sign out");
    await waitFor("signed in again by passkey autofill", atPath("/projects"), 15000);
    const me = await evaluate("fetch('/api/v1/me').then(r => r.json())");
    if (me.session.state !== "full" || me.session.auth_methods.join(",") !== "passkey")
      throw new Error(JSON.stringify(me.session));
    await removeAuthenticator();
  });

  // --- account screens (/account, /account/security) -----------------------------------------
  // alice is signed in by the passkey step above (password alice-password-1, no TOTP yet).
  const expireReauth = () =>
    evaluate(
      "fetch('/api/v1/mock/expire-reauth', { method: 'POST', headers: { 'x-requested-with': 'code-security-scan' } }).then(r => r.status)",
    );
  const confirmReauth = async (password) => {
    await waitFor("reauth dialog", () => evaluate("!!document.querySelector('#reauth-form')"));
    await typeInto("#reauth-password", password);
    await clickSelector("#reauth-form button[type=submit]");
  };

  await step("account: reachable from the user menu, profile and password form", async () => {
    await clickSelector("button[aria-label='User menu']");
    await clickText("Account settings");
    await waitFor("account", atPath("/account"));
    await waitFor("profile", hasText("Display name"));
    const info = await checkCredentialForm("#account-password-form", {
      "pw-username": "username",
      "current-password": "current-password",
      "new-password": "new-password",
      "new-password-confirm": "new-password",
    });
    void info;
    const u = await evaluate("document.querySelector('#pw-username').value");
    if (u !== "alice") throw new Error(`username field value ${u}`);
  });

  await shots("20-account-profile");

  await step("account: display name saved through me.update", async () => {
    await typeInto("#p-display-name", "Alice N.");
    await clickText("Save changes");
    await waitFor("saved", hasText("Your profile was saved."));
    await waitFor("header", hasText("Alice N."));
  });

  await step("account: wrong current password, then a real change", async () => {
    await typeInto("#current-password", "wrong-password-1");
    await typeInto("#new-password", "alice-password-2");
    await typeInto("#new-password-confirm", "alice-password-2");
    await clickText("Change password");
    await waitFor("field error", hasText("The current password is wrong."));
    await shots("20b-account-password-error", {
      beforePhone: async () =>
        evaluate("document.querySelector('#current-password').scrollIntoView({block:'center'})"),
    });
    await typeInto("#current-password", "alice-password-1");
    await clickText("Change password");
    await waitFor("changed", hasText("Your password was changed."));
  });

  await step("security: sidebar entry, cards and sessions (current first)", async () => {
    await clickSelector("aside a[href='/account/security']");
    await waitFor("security", atPath("/account/security"));
    await waitFor("sessions", hasText("This device"));
    await waitFor("passkeys", hasText("MacBook Touch ID"));
    // The password change revoked alice's other (seeded) sessions.
    if ((await bodyText()).includes("192.0.2.44")) throw new Error("old session still listed");
  });

  await shots("21-security", {
    beforePhone: async () => {},
  });

  await step("security (phone): scrolled to the bottom", async () => {
    await setViewport("phone");
    await evaluate("document.querySelector('main').scrollTo(0, 99999)");
    for (const theme of ["light", "dark"]) {
      await setTheme(theme);
      await shot(`21b-security-bottom-phone-${theme}`);
    }
    await evaluate("document.querySelector('main').scrollTo(0, 0)");
    await setViewport("desktop");
    await setTheme("light");
  });

  await step(
    "security: enable TOTP through the re-auth dialog (REST reauth_required)",
    async () => {
      await expireReauth();
      await clickText("Set up");
      await waitFor("reauth dialog", () => evaluate("!!document.querySelector('#reauth-form')"));
      await shots("22-reauth-dialog");
      await confirmReauth("alice-password-2");
      await waitFor("qr", () =>
        evaluate("!!document.querySelector('#totp-setup-form svg[role=img] path')"),
      );
      await checkCredentialForm("#totp-setup-form", {
        "totp-setup-code": "one-time-code",
      });
    },
  );

  await shots("23-totp-setup-dialog");

  await step("security: TOTP code confirmed -> recovery codes in a non-wrapping grid", async () => {
    await typeInto("#totp-setup-code", "123456");
    await clickText("Confirm code");
    await waitFor("codes", hasText("RC00-"));
    const wraps = await evaluate(
      "[...document.querySelectorAll('[role=dialog] ul li')].some(li => li.getBoundingClientRect().height > 30)",
    );
    if (wraps) throw new Error("a recovery code wraps");
  });

  await shots("24-recovery-codes-dialog");

  await step("security: codes confirmed, status on, recovery count shown", async () => {
    await clickSelector("#codes-saved");
    await clickText("I have saved the codes");
    await waitFor("on", hasText("10 left"));
  });

  await step("security: add a passkey (virtual authenticator)", async () => {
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
    await shots("25-add-passkey");
    await typeInto("#passkey-name", "Headless Chrome");
    await clickText("Continue");
    await waitFor("added", hasText("Passkey “Headless Chrome” was added."));
  });

  await step("security: rename a passkey (re-auth over WS)", async () => {
    await expireReauth();
    await clickSelector("button[aria-label='Rename: Headless Chrome']");
    await typeInto("#passkey-name", "CI laptop");
    await clickText("Save changes");
    await confirmReauth("alice-password-2");
    await waitFor("renamed", hasText("Passkey renamed to “CI laptop”."));
  });

  await step("security: delete a passkey", async () => {
    await clickSelector("button[aria-label='Delete: CI laptop']");
    await waitFor("confirm", hasText("Remove “CI laptop”?"));
    await clickSelector("[role=dialog] button.bg-destructive");
    await waitFor("deleted", hasText("Passkey “CI laptop” was removed."));
  });

  await step("security: regenerate recovery codes", async () => {
    await clickText("Generate new codes");
    await waitFor("confirm", hasText("Generate new recovery codes?"));
    await clickSelector("[role=dialog] button.bg-primary");
    await waitFor("codes", hasText("RC00-"));
    await clickSelector("#codes-saved");
    await clickText("I have saved the codes");
  });

  await step("security: revoke another session (live list)", async () => {
    // A second session of alice, signed in through REST from this browser (cookie-less fetch).
    await evaluate(
      "fetch('/api/v1/auth/login', { method: 'POST', credentials: 'omit', headers: { 'content-type': 'application/json', 'x-requested-with': 'code-security-scan' }, body: JSON.stringify({ username: 'alice', password: 'alice-password-2' }) }).then(r => r.status)",
    );
    // No event announces a new sign-in (the list refetches every minute): reload to see it.
    await navigate(`${BASE}/account/security`, "Sign-in not finished");
    await evaluate("document.querySelector('main').scrollTo(0, 99999)");
    await clickText("Sign out other sessions");
    await waitFor("confirm", hasText("Sign out all other sessions?"));
    await shots("26-revoke-others-dialog");
    await clickSelector("[role=dialog] button.bg-destructive");
    await waitFor("revoked", hasText("All other sessions were signed out."));
    await waitFor("only this", hasText("No other active sessions."));
  });

  await step("security: turn TOTP off (user, policy off)", async () => {
    await clickText("Turn off");
    await waitFor("confirm", hasText("Turn off two-step verification?"));
    await clickSelector("[role=dialog] button.bg-destructive");
    await waitFor("off", hasText("Two-step verification is off."));
  });

  await step("not-found page inside the shell", async () => {
    await navigate(`${BASE}/no-such-page`, "Page not found");
  });

  await shots("27-not-found");

  await step("security (admin): TOTP cannot be turned off", async () => {
    await removeAuthenticator();
    await clickSelector("button[aria-label='User menu']");
    await clickText("Sign out");
    await waitFor("sign-in", hasText("Welcome back"));
    await typeInto("#username", ADMIN.username);
    await typeInto("#password", ADMIN.password);
    await clickText("Sign in");
    await waitFor("second factor", atPath("/sign-in/second-factor"));
    await typeInto("#totp", "123456");
    await clickText("Verify");
    await waitFor("projects", atPath("/projects"), 15000);
    await navigate(`${BASE}/account/security`, "Active sessions");
    await waitFor("required", hasText("Required for administrators."));
    if ((await bodyText()).includes("Turn off")) throw new Error("admin is offered Turn off");
  });

  await shots("28-security-admin");

  await step("account (cs): Czech texts", async () => {
    await clickSelector("header button[aria-label^='Language']");
    await clickSelector("[role=menuitemradio][lang=cs]");
    await waitFor("czech", hasText("Dvoufázové ověření"));
    await shots("29-security-admin-cs");
    await clickSelector("header button[aria-label^='Jazyk']");
    await clickSelector("[role=menuitemradio][lang=en]");
    await waitFor("english", hasText("Two-step verification"));
  });

  // --- administration screens (/admin/users, /admin/github, /admin/audit) ---------------------
  // The admin is signed in (password + TOTP) by the "security (admin)" step above.
  const dialogOpen = () => evaluate("!!document.querySelector('[role=dialog]')");
  const dialogClosed = async () => !(await dialogOpen());

  await step("admin: users list with search, filters and the admin navigation", async () => {
    await clickSelector("aside a[href='/admin/users']");
    await waitFor("users", atPath("/admin/users"));
    await waitFor("list", hasText("Carol Svobodová"));
    const t = await bodyText();
    if (!t.includes("Main admin")) throw new Error("bootstrap admin not marked");
    if (!t.includes("Locked")) throw new Error("locked status missing");
    if (t.includes("Gina Veselá")) throw new Error("disabled user shown without the filter");
    await clickText("Show disabled");
    await waitFor("disabled user", hasText("Gina Veselá"));
  });

  await shots("40-admin-users");

  await step("admin: search without results, then cleared", async () => {
    await typeInto("input[name=q]", "zzz-nobody");
    await waitFor("no results", hasText("No matching users"));
    await shots("40b-admin-users-no-results");
    await clickText("Clear filters");
    await waitFor("list back", hasText("Carol Svobodová"));
  });

  await step("admin: create user (form attributes, generated password shown once)", async () => {
    await clickText("New user");
    await waitFor("dialog", () => evaluate("!!document.querySelector('#create-user-form')"));
    await checkCredentialForm("#create-user-form", {
      "cu-username": "off",
      "cu-password": "off",
    });
    await typeInto("#cu-username", "tereza");
    await typeInto("#cu-display-name", "Tereza Malá");
    await typeInto("#cu-email", "tereza@example.com");
    await clickText("Generate");
    const pw = await evaluate("document.querySelector('#cu-password').value");
    if (!pw || pw.length < 12) throw new Error(`generated password length ${pw?.length}`);
    await shots("41-admin-create-user");
    await clickSelector("#create-user-form button[type=submit]");
    await waitFor("created", hasText("User created"));
    if (!(await bodyText()).includes(pw)) throw new Error("initial password not shown");
    const url = await evaluate("location.href");
    if (url.includes(pw)) throw new Error("password in the URL");
  });

  await shots("42-admin-user-created");

  await step("admin: user detail opens from the created dialog", async () => {
    await clickText("Open user");
    await waitFor("detail", hasText("Sign-in security"));
    await waitFor("name", hasText("Tereza Malá"));
    if (!(await pathname()).startsWith("/admin/users/")) throw new Error(await pathname());
  });

  await shots("43-admin-user-detail", {
    beforePhone: async () => evaluate("window.scrollTo(0, 0)"),
  });

  await step("admin: user detail (phone) scrolled to the bottom", async () => {
    await setViewport("phone");
    await evaluate(
      "[...document.querySelectorAll('h2')].find(h => h.innerText === 'Sign-in security').scrollIntoView()",
    );
    for (const theme of ["light", "dark"]) {
      await setTheme(theme);
      await shot(`43b-admin-user-detail-security-phone-${theme}`);
    }
    await evaluate("document.querySelector('main').scrollTo(0, 99999)");
    for (const theme of ["light", "dark"]) {
      await setTheme(theme);
      await shot(`43c-admin-user-detail-bottom-phone-${theme}`);
    }
    await evaluate("document.querySelector('main').scrollTo(0, 0)");
    await setViewport("desktop");
    await setTheme("light");
  });

  await step("admin: disable needs a confirmation naming the user", async () => {
    await clickText("Disable account");
    await waitFor("confirm", hasText("Disable Tereza Malá?"));
    await shots("44-admin-confirm-disable");
    await clickSelector("[role=dialog] button.bg-destructive");
    await waitFor("disabled", hasText("Tereza Malá was disabled."));
    await waitFor("enable offered", hasText("Enable account"));
  });

  await step("admin: reset password goes through re-auth and shows the password once", async () => {
    await expireReauth();
    await clickText("Reset password");
    await waitFor("form", () => evaluate("!!document.querySelector('#reset-password-form')"));
    await checkCredentialForm("#reset-password-form", { "rp-password": "off" });
    await clickText("Generate");
    const pw = await evaluate("document.querySelector('#rp-password').value");
    await clickSelector("#reset-password-form button[type=submit]");
    await confirmReauth(ADMIN.password);
    await waitFor("done", hasText("Password reset"), 15000);
    if (!(await bodyText()).includes(pw)) throw new Error("new password not shown");
    await shots("45-admin-reset-password-done");
    await evaluate(
      "[...document.querySelectorAll('[role=dialog] button:not([aria-label])')].find(b => b.innerText.trim() === 'Close').click()",
    );
    await waitFor("closed", dialogClosed);
  });

  await step("admin: the main administrator cannot be deleted, disabled or reset", async () => {
    await navigate(`${BASE}/admin/users`, "Carol Svobodová");
    await clickText("Main Admin");
    await waitFor("detail", hasText("This is the main administrator."));
    const disabled = await evaluate(
      `[...document.querySelectorAll('button')].filter(b => ['Delete user','Disable account','Reset password','Reset second factors'].includes(b.innerText.trim())).map(b => b.disabled)`,
    );
    if (disabled.length !== 4 || disabled.some((d) => !d))
      throw new Error(`protected actions enabled: ${JSON.stringify(disabled)}`);
  });

  await step("admin: deleting a user (re-auth not needed for a user) leaves the list", async () => {
    // Tereza was disabled above: only listed with "Show disabled".
    await navigate(`${BASE}/admin/users?disabled=1`, "Tereza Malá");
    await clickText("Tereza Malá");
    await waitFor("detail", hasText("Sign-in security"));
    await clickText("Delete user");
    await waitFor("confirm", hasText("Delete Tereza Malá?"));
    await clickSelector("[role=dialog] button.bg-destructive");
    await waitFor("back on list", atPath("/admin/users"));
    await waitFor("toast", hasText("Tereza Malá was deleted."));
  });

  await step("admin: GitHub credentials list with status, expiry and projects", async () => {
    await clickSelector("aside a[href='/admin/github']");
    await waitFor("list", hasText("acme-readonly"));
    const t = await bodyText();
    if (!t.includes("legacy-bot")) throw new Error("second credential missing");
    if (!t.includes("expire within 14 days")) throw new Error("expiry banner missing");
  });

  await shots("46-admin-github");

  await step("admin: add a credential (token write-only, re-auth)", async () => {
    await expireReauth();
    await clickText("Add credential");
    await waitFor("form", () => evaluate("!!document.querySelector('#create-credential-form')"));
    await checkCredentialForm("#create-credential-form", { "gc-token": "off" });
    const type = await evaluate("document.querySelector('#gc-token').type");
    if (type !== "password") throw new Error(`token input type ${type}`);
    await typeInto("#gc-name", "ci-readonly");
    await typeInto("#gc-token", "github_pat_e2eTOKENabcdefghij1234567890");
    await shots("47-admin-github-create");
    await clickSelector("#create-credential-form button[type=submit]");
    await confirmReauth(ADMIN.password);
    await waitFor("saved", hasText("Credential “ci-readonly” was saved."), 15000);
    await waitFor("hint", hasText("••••7890"));
    if ((await bodyText()).includes("e2eTOKEN")) throw new Error("token shown after saving");
  });

  await step("admin: deleting a credential in use is refused with the projects named", async () => {
    await clickSelector("button[aria-label='Actions for acme-readonly']");
    await clickText("Delete");
    await waitFor("confirm", hasText("Delete “acme-readonly”?"));
    await clickSelector("[role=dialog] button.bg-destructive");
    await waitFor("refusal", hasText("still used by projects"), 15000);
    if (!(await dialogOpen())) throw new Error("dialog closed on refusal");
    await shots("48-admin-github-delete-refused");
    await clickText("Cancel");
    await waitFor("closed", dialogClosed);
  });

  await step("admin: audit log, newest first, with the per-day chart", async () => {
    await clickSelector("aside a[href='/admin/audit']");
    await waitFor("log", hasText("Entries shown"));
    await waitFor("own action", hasText("ci-readonly"));
    const svg = await evaluate("!!document.querySelector('svg[role=img]')");
    if (!svg) throw new Error("per-day chart missing");
  });

  await shots("49-admin-audit");

  await step("admin: audit entry expands into the recorded details as text", async () => {
    await clickSelector("ul[aria-label='Audit log'] li button[aria-expanded=false]");
    await waitFor("details", hasText("Details recorded"));
    await shots("50-admin-audit-expanded");
  });

  await step("admin: audit filters (action area) and the filtered empty state", async () => {
    await clickSelector("button[aria-controls=audit-filters]");
    await waitFor("filters", () => evaluate("!!document.querySelector('#af-action')"));
    await evaluate(
      "(() => { const s = document.querySelector('#af-action'); s.value = 'github_credential.'; s.dispatchEvent(new Event('change', { bubbles: true })); })()",
    );
    await waitFor("filtered", async () => (await evaluate("location.search")).includes("action="));
    await waitFor("only credential actions", async () => {
      const t = await bodyText();
      return t.includes("github_credential.created") && !t.includes("auth.login.password");
    });
    await shots("51-admin-audit-filtered");
    await typeInto("#af-target-id", "00000000-0000-4000-8000-000000000000");
    await waitFor("empty", hasText("No matching entries"));
    await clickText("Clear filters");
    await waitFor("cleared", async () => (await evaluate("location.search")) === "");
  });

  await step("admin (cs): Czech texts on the users screen", async () => {
    await clickSelector("aside a[href='/admin/users']");
    await waitFor("users", hasText("Carol Svobodová"));
    await clickSelector("header button[aria-label^='Language']");
    await clickSelector("[role=menuitemradio][lang=cs]");
    await waitFor("czech", hasText("Nový uživatel"));
    await shots("52-admin-users-cs");
    await clickSelector("header button[aria-label^='Jazyk']");
    await clickSelector("[role=menuitemradio][lang=en]");
    await waitFor("english", hasText("New user"));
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
