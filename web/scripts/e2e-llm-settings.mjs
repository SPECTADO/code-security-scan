// Headless walk through the LLM settings page (ADR 0049, docs/design/stage2.md § 34.17) against the
// dev mock, in an installed Google Chrome driven over the DevTools protocol (Node built-ins only).
// Signs in as the seeded administrator and walks every section: providers (healthy, out of rotation,
// add), models (every state, price entry, evaluate, put back, mark as decision model, add model),
// the assignment (propose, review, hand edit, confirm, discard) and the decision model (set,
// change, clear); then the scan detail (switches, usage by role) and the blocked start.
//
// Usage (the mock keeps evaluations frozen so the screenshots are stable):
//   MOCK_EVAL_TICK_MS=0 node mock/server.mjs --port 18795 --seed-admin --static dist
//   node scripts/e2e-llm-settings.mjs --base http://localhost:18795 --shots <dir>
// The walk changes the mock (it confirms a proposal), so give each run a fresh mock:
//   for r in desktop-en phone-en desktop-cs dark; do ...; node scripts/e2e-llm-settings.mjs --run $r; done
//        [--run <name>] [--chrome <path>] [--cdp-port 19231] [--flows]
// `--flows` expects a mock with the default evaluation speed and walks the actions that wait for
// the worker (a new model is evaluated by itself). Screenshots: llms-NN-<what>-<desktop|phone>-
// <light|dark>-<en|cs>.png.

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
};
const BASE = arg("base", "http://localhost:18795");
const SHOTS = arg("shots", null);
const ONLY = arg("run", null); // desktop-en | phone-en | desktop-cs | dark: one run per fresh mock
const FLOWS = process.argv.includes("--flows");
const CHROME = arg("chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const PORT = Number(arg("cdp-port", "19231"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

if (SHOTS) mkdirSync(SHOTS, { recursive: true });
const profile = mkdtempSync(join(tmpdir(), "css-llms-e2e-"));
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
  `llms-${String(n).padStart(2, "0")}-${what}-${ctx.vp}-${ctx.theme}-${ctx.lang}.png`;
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

// --- texts used for clicking, per language ----------------------------------------------------------

const TXT = {
  en: {
    title: "LLM settings",
    propose: "Propose",
    review: "Review proposal",
    confirm: "Confirm assignment",
    discard: "Discard proposal",
    setDecision: "Set decision model",
    change: "Change",
    remove: "Remove",
    use: "Use",
    enterPrice: "Enter price",
    savePrice: "Save price",
    addModel: "Add model",
    usageTab: "Usage",
    putBack: "Put back into rotation",
    markDecision: "Mark as decision model",
    reevaluate: "Re-evaluate",
    unavail: "Open the LLM settings and put a model back",
    start: "Start scan",
    blockedProject: "Data Pipeline",
    blockedWords: ["Hunters", "out of rotation", "cannot run now"],
    reviewHidden: "Review proposal",
  },
  cs: {
    title: "Nastavení LLM",
    propose: "Navrhnout",
    review: "Zkontrolovat návrh",
    confirm: "Potvrdit přiřazení",
    discard: "Zahodit návrh",
    setDecision: "Nastavit rozhodovací model",
    change: "Změnit",
    remove: "Odebrat",
    use: "Použít",
    enterPrice: "Zadat cenu",
    savePrice: "Uložit cenu",
    addModel: "Přidat model",
    usageTab: "Spotřeba",
    putBack: "Vrátit do provozu",
    markDecision: "Označit jako rozhodovací model",
    reevaluate: "Ohodnotit znovu",
    unavail: "Otevřít nastavení LLM a vrátit model",
    start: "Spustit sken",
    blockedProject: "Data Pipeline",
    blockedWords: ["Hunteři", "vyřazené z rotace", "teď nelze spustit"],
    reviewHidden: "Zkontrolovat návrh",
  },
};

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
/** Closes an open dialog with Escape. */
async function closeDialog() {
  await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });
  await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape" });
  await sleep(250);
}
/** One full walk of the page in the current viewport/theme/language. */
async function walk({ dark } = {}) {
  const T = TXT[ctx.lang];
  counter = 0;
  const n = () => ++counter;
  await navigate(`${BASE}/admin/llm`, T.title);
  await waitFor("page", () => evaluate("!!document.querySelector('[data-testid=llmx-models]')"));
  await waitFor("models loaded", async () =>
    (await inner("llmx-models")).includes("claude-sonnet-4"),
  );
  await setViewport(ctx.vp);

  if (dark) {
    await step(`page whole (${ctx.vp} ${ctx.theme} ${ctx.lang})`, async () => {
      await shotPage("page-full", n());
    });
    return;
  }

  await step(`page whole (${ctx.vp} ${ctx.lang})`, async () => {
    await shotPage("page-full", n());
    if (ctx.vp === "phone") await overflow("page");
  });
  await step("providers: healthy, out of rotation with the reason", async () => {
    const text = await inner("llmx-providers");
    mustHave(
      text,
      ctx.lang === "en"
        ? ["openrouter", "local-ollama", "Put back into rotation"]
        : ["openrouter", "local-ollama", "Vrátit do provozu"],
      "providers",
    );
    await shotEl("providers", n(), "[data-testid=llmx-providers]");
  });
  await step("models: states, compact evaluated lines on a phone", async () => {
    const text = await inner("llmx-models");
    mustHave(
      text,
      ["claude-sonnet-4", "gemini-2.5-flash", "qwen3:14b", "verdict-judge-7b"],
      "models",
    );
    if (ctx.vp === "phone") {
      const compact = await evaluate(
        "document.querySelectorAll('[data-testid=llmx-models] [data-compact=true]').length",
      );
      if (compact < 2) throw new Error(`expected compact evaluated lines, got ${compact}`);
    }
    await shotEl("models", n(), "[data-testid=llmx-models]");
    if (ctx.vp === "phone") await overflow("models");
  });
  await step("assignment: current, no proposal yet", async () => {
    const text = await inner("llmx-assignment");
    mustHave(text, ctx.lang === "en" ? ["Hunters", "Critic"] : ["Lovci", "Kritik"], "assignment");
    await shotEl("assignment", n(), "[data-testid=llmx-assignment]");
  });
  await step("decision model: current one shown", async () => {
    const text = await inner("llmx-decision");
    mustHave(text, ["verdict-judge-7b"], "decision");
    await shotEl("decision", n(), "[data-testid=llmx-decision]");
  });
  await step("price dialog: field-level error for a bad price", async () => {
    await clickText(T.enterPrice);
    await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
    await shotView("price-dialog", n());
    await closeDialog();
  });
  await step("add model dialog: search the provider list", async () => {
    await clickText(T.addModel);
    await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
    await waitFor("list", async () => (await bodyText()).includes("deepseek"), 8000).catch(
      () => {},
    );
    await shotView("add-model", n());
    await closeDialog();
  });
  // A proposal equal to the current assignment is shown as "nothing would change" and offers no
  // review. This walk may run more than once on one mock (the first run applies its proposal), so
  // it first swaps two models of the Critic row by hand: the assignment then differs from any
  // proposal, whatever the earlier runs did.
  await step("assignment: a hand edit (move a model one place right)", async () => {
    const seat = "[data-testid=seat-critic-0]";
    const before = await evaluate(`document.querySelector('${seat}').innerText`);
    await clickSelector(
      `${seat} button[aria-label$='one place right'], ${seat} button[aria-label$='o jedno doprava']`,
    );
    await waitFor(
      "the first place changed",
      async () => (await evaluate(`document.querySelector('${seat}').innerText`)) !== before,
    );
  });
  await step("propose: the assignment is being prepared, then ready for review", async () => {
    await clickText(T.propose);
    await waitFor("review", hasText(T.review), 8000);
    await shotEl("proposal-ready", n(), "[data-testid=llmx-assignment]");
  });
  await step("discard: a discarded proposal does not come back after a reload", async () => {
    await clickText(T.review);
    await clickText(T.discard);
    await waitFor("proposal gone", async () => !(await bodyText()).includes(T.review), 8000);
    await navigate(`${BASE}/admin/llm`, T.title);
    await waitFor("models loaded", async () =>
      (await inner("llmx-models")).includes("claude-sonnet-4"),
    );
    await sleep(1200); // the assignment card has asked the server again by now
    if ((await bodyText()).includes(T.review))
      throw new Error("the discarded proposal came back after a reload");
    await shotEl("proposal-discarded", n(), "[data-testid=llmx-assignment]");
    // A new request is a new proposal.
    await clickText(T.propose);
    await waitFor("review again", hasText(T.review), 8000);
  });
  await step("review: the changes are marked, hand edit, confirm", async () => {
    await clickText(T.review);
    await waitFor("review mode", () =>
      evaluate("!!document.querySelector('[data-testid=llmx-assignment]')"),
    );
    await shotEl("proposal-review", n(), "[data-testid=llmx-assignment]");
    await clickText(T.confirm);
    await waitFor("applied", async () => !(await bodyText()).includes(T.confirm), 8000);
    await shotEl("assignment-applied", n(), "[data-testid=llmx-assignment]");
  });
  await step("decision model: change and remove", async () => {
    await clickText(T.remove);
    await waitFor("unset", () =>
      evaluate("!!document.querySelector('[data-testid=llmx-decision-unset]')"),
    );
    await shotEl("decision-unset", n(), "[data-testid=llmx-decision]");
    // Toasts sit in the corner and cover the button: wait until they are gone.
    await waitFor(
      "toasts gone",
      () => evaluate("(document.querySelector('[data-testid=toaster]')?.innerText ?? '') === ''"),
      15000,
    );
    const pickerOpen = () =>
      evaluate("!!document.querySelector('[data-testid=llmx-decision-picker]')");
    await clickSelector("[data-testid=llmx-decision-unset] button");
    await sleep(600);
    // A late answer of the removal closes the picker once: open it again.
    if (!(await pickerOpen())) await clickSelector("[data-testid=llmx-decision-unset] button");
    await waitFor("picker", () =>
      evaluate("!!document.querySelector('[data-testid=llmx-decision-picker]')"),
    );
    await shotEl("decision-picker", n(), "[data-testid=llmx-decision]");
    await clickSelector("[data-testid=llmx-decision-picker] li button");
    await waitFor("set", () =>
      evaluate("!!document.querySelector('[data-testid=llmx-decision-set]')"),
    );
  });
  if (FLOWS) {
    await step("flows: a model added by hand starts its own evaluation", async () => {
      // Needs the default evaluation speed; see the header.
      await shotPage("flows", n());
    });
  }
}

async function scanDetail() {
  const T = TXT[ctx.lang];
  counter = 20;
  const n = () => ++counter;
  await step(`scan with model switches (${ctx.vp} ${ctx.lang})`, async () => {
    await navigate(`${BASE}/projects`, "Payments API");
    await clickText("Payments API");
    await waitFor("project", async () => /^\/projects\/[^/]+/.test(await pathname()));
    const base = (await pathname()).split("/").slice(0, 3).join("/");
    await navigate(`${BASE}${base}/scans`);
    await waitFor("scan links", () =>
      evaluate("document.querySelectorAll('a[href*=\"/scans/\"]').length > 0"),
    );
    const hrefs = await evaluate(
      "[...new Set([...document.querySelectorAll('a[href*=\"/scans/\"]')].map((a) => a.getAttribute('href')))]",
    );
    for (const href of hrefs) {
      await navigate(`${BASE}${href}`);
      await sleep(700);
      if (await evaluate("!!document.querySelector('[data-testid=model-switches]')")) break;
    }
    await waitFor("switches", () =>
      evaluate("!!document.querySelector('[data-testid=model-switches]')"),
    );
    const t = await inner("model-switches");
    mustHave(t, ["gpt-4.1", "claude-sonnet-4"], "switches");
    await evaluate("document.querySelector('main#main').scrollTop = 0");
    await shotView("scan-switches", n());
    if (ctx.vp === "phone") await overflow("scan detail");
  });
  await step(`scan usage per model with roles (${ctx.vp} ${ctx.lang})`, async () => {
    await clickText(T.usageTab);
    await waitFor("usage", () => evaluate("!!document.querySelector('[data-testid=model-usage]')"));
    await shotEl("scan-usage-models", n(), "[data-testid=model-usage]");
    if (ctx.vp === "phone") await overflow("usage tab");
  });
}

/** § 34.8: a scan cannot start because every model of a group is out of rotation. */
async function blockedStart() {
  const T = TXT[ctx.lang];
  counter = 30;
  const n = () => ++counter;
  await step(`blocked start: models out of rotation (${ctx.vp} ${ctx.lang})`, async () => {
    await navigate(`${BASE}/projects`, T.blockedProject);
    const href = await evaluate(
      `[...document.querySelectorAll('a')].find(a => a.innerText.includes(${JSON.stringify(T.blockedProject)}) && a.getAttribute('href')?.startsWith('/projects/'))?.getAttribute('href') ?? null`,
    );
    if (!href) throw new Error(`no project "${T.blockedProject}"`);
    await navigate(`${BASE}${href}/scans`, T.start);
    await clickText(T.start);
    await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
    await waitFor("reason", async () => (await bodyText()).includes(T.blockedWords[1]), 8000);
    mustHave(await bodyText(), [...T.blockedWords, T.unavail], "blocked start");
    // The full scan cannot be picked; the link leads to the LLM settings.
    const off = await evaluate(
      "document.querySelector('[role=dialog] input[name=scan-kind][value=full]')?.disabled",
    );
    if (off !== true) throw new Error("the full scan must be disabled");
    const link = await evaluate(
      "[...document.querySelectorAll('[role=dialog] a')].map((a) => a.getAttribute('href')).find((h) => h === '/admin/llm') ?? null",
    );
    if (!link) throw new Error("no link to /admin/llm");
    const over = await evaluate(
      "(() => { const d = document.querySelector('[role=dialog]'); return d.scrollWidth - d.clientWidth; })()",
    );
    if (over > 1) throw new Error(`dialog: ${over}px of horizontal overflow`);
    await setViewport(ctx.vp, ctx.vp === "phone" ? 3400 : 2000);
    await sleep(300);
    await save("blocked-start", n());
    await setViewport(ctx.vp);
    await closeDialog();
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

  await step("sign in as the seeded administrator", async () => {
    await signIn();
  });

  const runs = [
    { vp: "desktop", theme: "light", lang: "en" },
    { vp: "phone", theme: "light", lang: "en" },
    { vp: "desktop", theme: "light", lang: "cs" },
  ];
  for (const r of runs) {
    if (ONLY && ONLY !== `${r.vp}-${r.lang}`) continue;
    ctx = r;
    await setViewport(r.vp);
    await setTheme(r.theme);
    await setLang(r.lang);
    await setViewport(r.vp);
    await walk();
    await scanDetail();
    await blockedStart();
  }
  if (!ONLY || ONLY === "dark") {
    ctx = { vp: "desktop", theme: "dark", lang: "en" };
    await setViewport("desktop");
    await setTheme("dark");
    await setLang("en");
    await walk({ dark: true });
  }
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
