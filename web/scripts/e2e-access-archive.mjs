// Headless walk through part 35 of the web (docs/design/stage2.md § 35) against the dev mock, in an
// installed Google Chrome driven over the DevTools protocol (Node built-ins only), as the seeded
// administrator:
//   access   the project list warning, the overview card with the last check and the plain reason,
//            "Check again" with its limit and countdown, the scan start dialog, the credentials page
//            (failing projects), and the state turning healthy through an event;
//   archived the Archived view, Restore, and Delete for good (what goes and what stays, the typed
//            name, the step-up re-authentication and the refusal while a scan runs);
//   swap     models swapped inside a row of the assignment by drag and drop and by the move buttons.
//
// Usage (one run per FRESH mock: the walk restores and deletes projects):
//   node mock/server.mjs --port 18796 --seed-admin --static dist
//   node scripts/e2e-access-archive.mjs --base http://localhost:18796 --shots <dir> --run desktop-en
//   (also --run phone-en and --run desktop-cs, each against a freshly started mock)
//        [--chrome <path>] [--cdp-port 19241]
// Screenshots: ab-NN-<what>-<desktop|phone>-<light|dark>-<en|cs>.png.

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
};
const BASE = arg("base", "http://localhost:18796");
const SHOTS = arg("shots", null);
const ONLY = arg("run", "desktop-en");
const CHROME = arg("chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const PORT = Number(arg("cdp-port", "19241"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

if (SHOTS) mkdirSync(SHOTS, { recursive: true });
const profile = mkdtempSync(join(tmpdir(), "css-ab-e2e-"));
const chrome = spawn(
  CHROME,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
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
  const text = (await bodyText()).slice(0, 400);
  throw new Error(
    `timeout waiting for ${desc}; path=${await pathname()} text=${JSON.stringify(text)}`,
  );
}
const hasText = (t) => async () => (await bodyText()).includes(t);

async function clickAt(x, y) {
  await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  for (const type of ["mousePressed", "mouseReleased"])
    await send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
}
async function rectOf(expr) {
  return evaluate(
    `(() => { const el = ${expr}; if (!el) return null; el.scrollIntoView({block: 'center'}); const r = el.getBoundingClientRect(); return r.width > 0 ? { x: r.x + r.width / 2, y: r.y + r.height / 2 } : null; })()`,
  );
}
async function stableRect(desc, expr) {
  let prev = null;
  return waitFor(desc, async () => {
    const r = await rectOf(expr);
    const ok = r && prev && r.x === prev.x && r.y === prev.y;
    prev = r;
    return ok ? r : null;
  });
}
/** Clicks the innermost visible element whose own text is exactly `text` (last match wins). */
async function clickText(text) {
  const r = await stableRect(
    `element "${text}"`,
    `[...document.querySelectorAll('body *')].filter(e => e.innerText && e.innerText.trim() === ${JSON.stringify(text)} && e.getBoundingClientRect().width > 0).pop()`,
  );
  await clickAt(r.x, r.y);
  await sleep(200);
}
async function clickSelector(sel) {
  const r = await stableRect(`selector ${sel}`, `document.querySelector(${JSON.stringify(sel)})`);
  await clickAt(r.x, r.y);
  await sleep(200);
}
async function typeInto(sel, value) {
  await clickSelector(sel);
  await evaluate(
    `(() => { const el = document.querySelector(${JSON.stringify(sel)}); el.focus(); el.select && el.select(); })()`,
  );
  await send("Input.insertText", { text: value });
  await sleep(100);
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

// --- viewport, theme, screenshots ---------------------------------------------------------------

const VIEWPORTS = {
  desktop: { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false },
  phone: { width: 390, height: 844, deviceScaleFactor: 2, mobile: true },
};
let vpName = "desktop";
async function setViewport(name, heightOverride) {
  vpName = name;
  await send("Emulation.setDeviceMetricsOverride", {
    ...VIEWPORTS[name],
    ...(heightOverride ? { height: heightOverride } : {}),
  });
  await send("Emulation.setTouchEmulationEnabled", { enabled: name === "phone" });
  await sleep(250);
}
async function setTheme(theme) {
  await send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-color-scheme", value: theme }],
  });
  await sleep(200);
}
let counter = 0;
let ctx = { vp: "desktop", theme: "light", lang: "en" };
const fileName = (what, n) =>
  `ab-${String(n).padStart(2, "0")}-${what}-${ctx.vp}-${ctx.theme}-${ctx.lang}.png`;
async function save(what, n, params = {}) {
  if (!SHOTS) return;
  await sleep(300);
  const { data } = await send("Page.captureScreenshot", { format: "png", ...params });
  writeFileSync(join(SHOTS, fileName(what, n)), Buffer.from(data, "base64"));
}
/** The visible viewport (dialogs). */
async function shotView(what, n) {
  await save(what, n);
}
/** A whole element, even taller than the window: the window grows, the clip is the element. */
async function shotEl(what, n, selector) {
  const info = await evaluate(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    const main = document.querySelector('main#main');
    return { h: el.getBoundingClientRect().height, chrome: window.innerHeight - main.clientHeight };
  })()`);
  await setViewport(ctx.vp, Math.min(16000, Math.ceil(info.h + info.chrome + 60)));
  await evaluate(
    `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({block: 'start'}); })()`,
  );
  await sleep(150);
  const r = await evaluate(
    `(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; })()`,
  );
  await save(what, n, {
    clip: {
      x: Math.max(0, r.x - 8),
      y: Math.max(0, r.y - 8),
      width: r.w + 16,
      height: r.h + 16,
      scale: 1,
    },
  });
  await setViewport(ctx.vp);
}
/** The whole page: the window grows to the height of the scrolled area. */
async function shotPage(what, n) {
  const info = await evaluate(`(() => {
    const main = document.querySelector('main#main');
    return { h: main.scrollHeight, chrome: window.innerHeight - main.clientHeight };
  })()`);
  await setViewport(ctx.vp, Math.min(16000, Math.ceil(info.h + info.chrome)));
  await evaluate("document.querySelector('main#main').scrollTop = 0");
  await save(what, n);
  await setViewport(ctx.vp);
}

async function overflow(name) {
  const over = await evaluate(
    "document.documentElement.scrollWidth - document.documentElement.clientWidth + Math.max(0, document.querySelector('main#main').scrollWidth - document.querySelector('main#main').clientWidth)",
  );
  if (over > 1) throw new Error(`${name}: ${over}px of horizontal overflow`);
}

/** The language is also stored in the account (`me.update`), so it is switched in the top bar. */
async function setLang(lang) {
  const now = await evaluate("document.documentElement.lang");
  if (now === lang) return;
  const keep = vpName;
  await setViewport("desktop");
  await clickSelector("header button[aria-label^='Language'], header button[aria-label^='Jazyk']");
  await clickSelector(`[role=menuitemradio][lang=${lang}]`);
  await waitFor("language", async () => (await evaluate("document.documentElement.lang")) === lang);
  await setViewport(keep);
}

async function signIn() {
  await navigate(`${BASE}/sign-in`, "Welcome back");
  await typeInto("#username", "admin");
  await typeInto("#password", "admin-password-1");
  await clickText("Sign in");
  await waitFor(
    "second factor",
    async () => (await pathname()) === "/sign-in/second-factor",
    15000,
  );
  await typeInto("#totp", "123456");
  await clickText("Verify");
  await waitFor("signed in", async () => !(await pathname()).startsWith("/sign-in"), 15000);
}

const inner = (testid) =>
  evaluate(`document.querySelector('[data-testid=${testid}]')?.innerText ?? ''`);
const mustHave = (text, words, what) => {
  for (const w of words) if (!text.includes(w)) throw new Error(`${what}: "${w}" is missing`);
};
async function closeDialog() {
  await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });
  await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape" });
  await sleep(250);
}
/** A request to the mock's own control endpoints, from the page (cookie and CSRF header). */
const mockPost = (path, payload) =>
  evaluate(
    `fetch('/api/v1/mock/${path}', { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'code-security-scan' }, body: JSON.stringify(${JSON.stringify(payload)}) }).then(r => r.status)`,
  );
const countOf = (sel) => evaluate(`document.querySelectorAll(${JSON.stringify(sel)}).length`);
const waitToastsGone = () =>
  waitFor(
    "toasts gone",
    () => evaluate("(document.querySelector('[data-testid=toaster]')?.innerText ?? '') === ''"),
    15000,
  );

const TXT = {
  en: {
    projects: "Projects",
    failing: "Repository not accessible",
    expiring: "Token expires soon",
    stateFail: "Repository not visible",
    stateOk: "Repository readable",
    reason: "waiting for approval by the organisation",
    check: "Check again",
    wait: "Check again in",
    queued: "The check was queued",
    startScan: "Start scan",
    blocked: "A scan cannot start until the token can read the repository.",
    failList: "cannot read its repository",
    archivedTab: "Archived",
    activeTab: "Active",
    restore: "Restore",
    del: "Delete for good",
    typeLabel: "Type the project name to confirm",
    goes: "What will be removed",
    stays: "What stays",
    reauth: "Confirm it is you",
    activeRefusal: "still active",
    restored: "was restored",
    deleted: "was deleted",
    credentials: "GitHub credentials",
  },
  cs: {
    projects: "Projekty",
    failing: "Repozitář není dostupný",
    expiring: "Token brzy vyprší",
    stateFail: "Repozitář není vidět",
    stateOk: "Repozitář je čitelný",
    reason: "čeká na schválení organizací",
    check: "Zkontrolovat znovu",
    wait: "Znovu za",
    queued: "Kontrola je zařazena",
    startScan: "Spustit sken",
    blocked: "Sken nelze spustit, dokud token repozitář nepřečte.",
    failList: "nepřečte svůj repozitář",
    archivedTab: "Archivované",
    activeTab: "Aktivní",
    restore: "Obnovit",
    del: "Smazat natrvalo",
    typeLabel: "Pro potvrzení napište název projektu",
    goes: "Co se smaže",
    stays: "Co zůstane",
    reauth: "Potvrďte svou totožnost",
    activeRefusal: "ještě běží",
    restored: "byl obnoven",
    deleted: "byl smazán",
    credentials: "Přístupy ke GitHubu",
  },
};

const rowButton = (slug, label) =>
  `[...document.querySelectorAll('[data-testid=archived-${slug}] button')].find(b => b.innerText.trim() === ${JSON.stringify(label)})`;

async function accessWalk() {
  const T = TXT[ctx.lang];
  const n = () => ++counter;
  await step("project list: warning badges for a failing and an expiring token", async () => {
    await navigate(`${BASE}/projects`, "Mobile Backend");
    await waitFor("badges", async () => (await countOf("[data-testid=access-warnings]")) >= 1);
    const text = await bodyText();
    mustHave(text, [T.failing, T.expiring], "list");
    await shotPage("project-list", n());
    if (ctx.vp === "phone") await overflow("project list");
  });
  await step("overview: state, plain reason and the time of the last check", async () => {
    await clickText("Mobile Backend");
    await waitFor("access card", () =>
      evaluate("!!document.querySelector('[data-testid=repo-access]')"),
    );
    const text = await inner("repo-access");
    mustHave(text, [T.stateFail, T.reason, T.check], "overview");
    await shotPage("overview-access", n());
    if (ctx.vp === "phone") await overflow("overview");
  });
  await step("check again: queued, then disabled with a countdown (the limit)", async () => {
    await clickText(T.check);
    await waitFor("countdown", async () => (await inner("repo-access")).includes(T.wait));
    const disabled = await evaluate(
      "[...document.querySelectorAll('[data-testid=repo-access] button')].every(b => b.disabled)",
    );
    if (!disabled) throw new Error("the button must be disabled during the countdown");
    await shotPage("check-countdown", n());
    await waitToastsGone();
  });
  await step("scan start dialog explains why a scan cannot start", async () => {
    await clickText(T.startScan);
    await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
    await waitFor("blocked", hasText(T.blocked));
    mustHave(await bodyText(), [T.reason], "start dialog");
    await shotView("start-dialog", n());
    await closeDialog();
  });
  await step("credentials page: the projects where the token fails", async () => {
    await navigate(`${BASE}/admin/github`, T.credentials);
    await waitFor("failing", () =>
      evaluate("!!document.querySelector('[data-testid=failing-projects]')"),
    );
    mustHave(await inner("failing-projects"), ["Mobile Backend", T.failList], "credentials");
    await shotPage("credentials", n());
    if (ctx.vp === "phone") await overflow("credentials");
  });
  await step("the state turns healthy by an event; the warning goes away", async () => {
    await navigate(`${BASE}/projects`, "Mobile Backend");
    const code = await mockPost("repo-access", {
      slug: "mobile-backend",
      state: "ok",
      http_status: 200,
      reset_limits: true,
    });
    if (code !== 200) throw new Error(`mock answered ${code}`);
    await waitFor("badge gone", async () => !(await bodyText()).includes(T.failing));
    await shotPage("list-healthy", n());
    await mockPost("repo-access", {
      slug: "mobile-backend",
      state: "repo_not_visible",
      reason: "sso_required",
      http_status: 403,
      reset_limits: true,
    });
    await waitFor("badge back", hasText(T.failing));
  });
}

async function archivedWalk() {
  const T = TXT[ctx.lang];
  const n = () => ++counter;
  await step("archived view lists the archived projects with counts", async () => {
    await navigate(`${BASE}/projects`, "Mobile Backend");
    await clickSelector("[data-testid=view-archived]");
    await waitFor("archived", () =>
      evaluate("!!document.querySelector('[data-testid=archived-view]')"),
    );
    await waitFor("rows", async () => (await countOf("[data-testid^=archived-]")) >= 4);
    mustHave(await bodyText(), ["Legacy Portal", "Old Mobile App", "Batch Jobs"], "archived");
    await shotPage("archived-list", n());
    if (ctx.vp === "phone") await overflow("archived list");
  });
  await step(
    "delete dialog: what goes, what stays, typed name, then the step-up prompt",
    async () => {
      await mockPost("expire-reauth", {}).catch(() => {});
      await evaluate(`${rowButton("old-mobile-app", T.del)}.click()`);
      await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
      mustHave(await bodyText(), [T.goes, T.stays], "delete dialog");
      const disabled = await evaluate(
        "[...document.querySelectorAll('[role=dialog] button[type=submit]')].every(b => b.disabled)",
      );
      if (!disabled) throw new Error("delete must wait for the typed name");
      await shotView("delete-dialog", n());
      await typeInto("#delete-confirm-name", "Old Mobile App");
      await shotView("delete-typed", n());
      await evaluate("document.querySelector('[role=dialog] form').requestSubmit()");
      await waitFor("re-authentication", hasText(T.reauth));
      await shotView("reauth", n());
      await typeInto("input[name=reauth-password]", "admin-password-1");
      await evaluate("document.querySelector('#reauth-form').requestSubmit()");
      await waitFor("toast", hasText(T.deleted), 10000);
      await waitToastsGone();
      await waitFor("deleted", async () => !(await bodyText()).includes("Old Mobile App"), 10000);
    },
  );
  await step("delete is refused while a scan runs, and says so", async () => {
    await evaluate(`${rowButton("batch-jobs", T.del)}.click()`);
    await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
    await typeInto("#delete-confirm-name", "Batch Jobs");
    await evaluate("document.querySelector('[role=dialog] form').requestSubmit()");
    await waitFor("refusal", async () => (await countOf("[role=dialog] [role=alert]")) >= 1);
    mustHave(await inner("archived-view"), ["Batch Jobs"], "still listed");
    await shotView("delete-refused", n());
    await closeDialog();
  });
  await step("restore: confirm, then the project is back in the list", async () => {
    await evaluate(`${rowButton("legacy-portal", T.restore)}.click()`);
    await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
    await shotView("restore-dialog", n());
    await clickSelector("[role=dialog] button:last-of-type");
    await waitFor("restored", hasText(T.restored));
    await shotPage("archived-after", n());
    await clickSelector("[data-testid=view-active]");
    await waitFor("active list", hasText("Legacy Portal"));
    await shotPage("list-after-restore", n());
  });
}

/** The first place of each seat in a row, by text. */
const seatNames = (group) =>
  evaluate(
    `[0, 1, 2].map(i => (document.querySelector('[data-testid=seat-${group}-' + i + '] p.font-mono')?.innerText ?? '').trim())`,
  );
/** Native drag with real mouse events (a press, a few moves, a release). */
async function dragSeat(group, from, to) {
  const a = await stableRect(
    "source",
    `document.querySelector('[data-testid=seat-${group}-${from}]')`,
  );
  const b = await stableRect(
    "target",
    `document.querySelector('[data-testid=seat-${group}-${to}]')`,
  );
  await send("Input.dispatchMouseEvent", { type: "mouseMoved", x: a.x, y: a.y });
  await send("Input.dispatchMouseEvent", {
    type: "mousePressed",
    x: a.x,
    y: a.y,
    button: "left",
    clickCount: 1,
  });
  for (let i = 1; i <= 8; i++) {
    await send("Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: a.x + ((b.x - a.x) * i) / 8,
      y: a.y + ((b.y - a.y) * i) / 8,
      button: "left",
    });
    await sleep(40);
  }
  return {
    release: async () => {
      await send("Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: b.x,
        y: b.y,
        button: "left",
        clickCount: 1,
      });
      await sleep(500);
    },
  };
}

/** A drag that ends in another row. */
async function dragAcross(group, from, otherGroup, to) {
  // Both places must be on screen at once, so measure them without scrolling in between.
  const at = (g, i) =>
    evaluate(
      `(() => { const r = document.querySelector('[data-testid=seat-${g}-${i}]').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`,
    );
  await stableRect("source", `document.querySelector('[data-testid=seat-${group}-${from}]')`);
  const a = await at(group, from);
  const b = await at(otherGroup, to);
  await send("Input.dispatchMouseEvent", { type: "mouseMoved", x: a.x, y: a.y });
  await send("Input.dispatchMouseEvent", {
    type: "mousePressed",
    x: a.x,
    y: a.y,
    button: "left",
    clickCount: 1,
  });
  for (let i = 1; i <= 8; i++) {
    await send("Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: a.x + ((b.x - a.x) * i) / 8,
      y: a.y + ((b.y - a.y) * i) / 8,
      button: "left",
    });
    await sleep(40);
  }
  return {
    release: async () => {
      await send("Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: b.x,
        y: b.y,
        button: "left",
        clickCount: 1,
      });
      await sleep(500);
    },
  };
}

async function swapWalk() {
  const n = () => ++counter;
  await navigate(
    `${BASE}/admin/llm?tab=assignment`,
    ctx.lang === "en" ? "LLM settings" : "Nastavení LLM",
  );
  await waitFor("assignment", async () => (await seatNames("mapping"))[0] !== "");
  await step("assignment: seats show a handle and move buttons", async () => {
    const grips = await countOf("[data-testid^=grip-mapping]");
    const moves = await countOf("[data-testid=group-mapping] [data-testid^=move-]");
    if (grips < 2 || moves < 4) throw new Error(`grips ${grips}, move buttons ${moves}`);
    await shotEl("assignment", n(), "[data-testid=llmx-assignment]");
    if (ctx.vp === "phone") await overflow("assignment");
  });
  // A phone has no mouse drag (HTML drag and drop needs a pointer): the move buttons are its way.
  const pointer = ctx.vp === "desktop";
  await step("drag and drop swaps two models of one row", async () => {
    if (!pointer) return;
    const before = await seatNames("mapping");
    const drag = await dragSeat("mapping", 0, 1);
    const marked = await countOf("[data-testid=group-mapping] [data-drop-target=true]");
    await save("drag-targets", n());
    await drag.release();
    const after = await seatNames("mapping");
    if (marked < 1) throw new Error("no visible drop target during the drag");
    if (after[0] !== before[1] || after[1] !== before[0])
      throw new Error(`not swapped: ${JSON.stringify(before)} -> ${JSON.stringify(after)}`);
    await waitFor("saved", async () => (await seatNames("mapping"))[0] === before[1]);
  });
  await step(
    "a drop on the empty place moves the model last; the primary is never empty",
    async () => {
      if (!pointer) return;
      const before = await seatNames("mapping");
      const drag = await dragSeat("mapping", 0, 2);
      await save("drag-empty", n());
      await drag.release();
      const after = await seatNames("mapping");
      if (after[0] !== before[1] || after[1] !== before[0] || after[2] !== "")
        throw new Error(`unexpected order ${JSON.stringify(after)}`);
    },
  );
  await step("a drop never crosses rows", async () => {
    if (!pointer) return;
    const other = await seatNames("critic");
    const before = await seatNames("mapping");
    const drag = await dragSeat("mapping", 0, 0);
    await drag.release();
    const cross = await dragAcross("mapping", 0, "critic", 1);
    await cross.release();
    if (JSON.stringify(await seatNames("critic")) !== JSON.stringify(other))
      throw new Error(
        `critic changed: ${JSON.stringify(other)} -> ${JSON.stringify(await seatNames("critic"))}`,
      );
    if (JSON.stringify(await seatNames("mapping")) !== JSON.stringify(before))
      throw new Error("mapping changed");
  });
  await step("move buttons: right on the primary, the primary never empty", async () => {
    const before = await seatNames("mapping");
    await clickSelector("[data-testid=seat-mapping-0] [data-testid=move-right]");
    await waitFor("moved", async () => (await seatNames("mapping"))[0] === before[1]);
    const left = await evaluate(
      "document.querySelector('[data-testid=seat-mapping-0] [data-testid=move-left]').disabled",
    );
    if (!left) throw new Error("the primary has no left move");
    await shotEl("assignment-after", n(), "[data-testid=llmx-assignment]");
  });
}

// --- run ----------------------------------------------------------------------------------------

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
    }
  });
  await send("Runtime.enable");
  await send("Page.enable");
  await setViewport("desktop");
  await setTheme("light");

  await step("sign in as the seeded administrator", signIn);

  const runs = {
    "desktop-en": { vp: "desktop", theme: "light", lang: "en" },
    "phone-en": { vp: "phone", theme: "light", lang: "en" },
    "desktop-cs": { vp: "desktop", theme: "light", lang: "cs" },
  };
  ctx = runs[ONLY];
  if (!ctx) throw new Error(`unknown run ${ONLY}`);
  await setViewport(ctx.vp);
  await setTheme(ctx.theme);
  await setLang(ctx.lang);
  await setViewport(ctx.vp);
  counter = 0;
  await accessWalk();
  await archivedWalk();
  await swapWalk();
} catch (e) {
  results.push(["FAIL", "run", e.stack ?? String(e)]);
  console.log("FAIL run -", e.stack ?? e);
} finally {
  try {
    ws?.close();
  } catch {
    // ignore
  }
  chrome.kill();
  await sleep(300);
  try {
    rmSync(profile, { recursive: true, force: true });
  } catch {
    // ignore
  }
}
for (const p of problems) console.log("PROBLEM", p);
const failed = results.filter((r) => r[0] === "FAIL").length;
console.log(
  `\n${results.length - failed} passed, ${failed} failed, ${problems.length} console problems`,
);
process.exit(failed ? 1 : 0);
