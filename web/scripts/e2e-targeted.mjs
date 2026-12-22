// Headless walk through the targeted scan screens (docs/design/stage2.md section 36) against the
// dev mock, in an installed Google Chrome driven over the DevTools protocol (Node
// built-ins only), as the seeded administrator:
//   start dialog   the four-step ladder with "Targeted" selected (packs, why, cost range), the
//                  step that is off because no pack applies, and because no model is set up;
//   scan detail    the "Checks" tab of a finished targeted scan: packs, states, findings.
//
// Usage (needs `pnpm build` first; the script starts a fresh mock for each run itself):
//   node scripts/e2e-targeted.mjs --shots <dir> [--run desktop-en|desktop-cs|phone-en|all]
//        [--chrome <path>] [--cdp-port 19251] [--mock-port 18797]
// Screenshots: tg-NN-<what>-<desktop|phone>-<light|dark>-<en|cs>.png.

import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const arg = (name, def) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
};
const MOCK_PORT = Number(arg("mock-port", "18797"));
const BASE = arg("base", `http://localhost:${MOCK_PORT}`);
const SHOTS = arg("shots", null);
const ONLY = arg("run", "all");
const CHROME = arg("chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
const PORT = Number(arg("cdp-port", "19251"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

if (SHOTS) mkdirSync(SHOTS, { recursive: true });

// `all`: every run gets its own fresh mock (the seed is changed by starting a scan), in a child
// process of this script.
if (ONLY === "all") {
  let bad = 0;
  for (const run of ["desktop-en", "desktop-cs", "phone-en"]) {
    const mock = spawn(
      process.execPath,
      ["mock/server.mjs", "--port", String(MOCK_PORT), "--seed-admin", "--static", "dist"],
      { stdio: "ignore" },
    );
    try {
      for (let i = 0; i < 50; i++) {
        try {
          if ((await fetch(`http://localhost:${MOCK_PORT}/`)).status) break;
        } catch {
          await sleep(200);
        }
      }
      console.log(`--- ${run}`);
      const r = spawnSync(
        process.execPath,
        [
          fileURLToPath(import.meta.url),
          "--run",
          run,
          "--base",
          BASE,
          "--cdp-port",
          String(PORT),
          ...(SHOTS ? ["--shots", SHOTS] : []),
          ...(arg("chrome", null) ? ["--chrome", CHROME] : []),
        ],
        { stdio: "inherit" },
      );
      if (r.status !== 0) bad += 1;
    } finally {
      mock.kill();
      await sleep(300);
    }
  }
  process.exit(bad ? 1 : 0);
}
const profile = mkdtempSync(join(tmpdir(), "css-tg-e2e-"));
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
  `tg-${String(n).padStart(2, "0")}-${what}-${ctx.vp}-${ctx.theme}-${ctx.lang}.png`;
async function save(what, n, params = {}) {
  if (!SHOTS) return;
  await sleep(300);
  const { data } = await send("Page.captureScreenshot", { format: "png", ...params });
  writeFileSync(join(SHOTS, fileName(what, n)), Buffer.from(data, "base64"));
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
const TXT = {
  en: {
    start: "Start scan",
    targeted: "Targeted scan",
    checks: "Checks",
    orders: "Orders Service",
    docs: "Docs Site",
    noPack: "Detected: Vue.",
    noModel: "language model",
    what: "What this scan will check",
    scans: "Scans",
    notFound: "Not found",
    oneOfOne: "0 of 1 place checked",
    tiny: "< $0.01",
    sample: "Sample screen",
    notScanned: "Not scanned",
    gapsTitle: "Not looked at",
    ownPhases: ["Fetch source", "Classic analysers", "Hunt and verify", "Report"],
    foreignPhases: ["Threat model", "Isolated tests", "Install and build"],
    settings: "Cost ceiling of a targeted scan (USD)",
  },
  cs: {
    start: "Spustit sken",
    targeted: "Cílený sken",
    checks: "Kontroly",
    orders: "Orders Service",
    docs: "Docs Site",
    noPack: "Zjištěno: Vue.",
    noModel: "jazykov",
    what: "Co tento sken zkontroluje",
    scans: "Skeny",
    notFound: "Nenalezeno",
    oneOfOne: "Zkontrolováno 0 z 1 místa",
    tiny: "< ",
    sample: "Ukázková obrazovka",
    notScanned: "Neskenováno",
    gapsTitle: "Nezkontrolováno",
    ownPhases: ["Stažení zdrojů", "Klasické analyzátory", "Hledání a ověření", "Zpráva"],
    foreignPhases: ["Model hrozeb", "Izolované testy", "Instalace a sestavení"],
    settings: "Strop nákladů cíleného skenu (USD)",
  },
};

/** A tall window so that the whole dialog is in the picture, then back. */
async function shotDialog(what, n) {
  const h = ctx.vp === "phone" ? 3400 : 2000;
  await setViewport(ctx.vp, h);
  await sleep(300);
  await save(what, n);
  await setViewport(ctx.vp);
}
const projectHref = (name) =>
  evaluate(
    `[...document.querySelectorAll('a')].find(a => a.innerText.includes(${JSON.stringify(name)}) && a.getAttribute('href')?.startsWith('/projects/'))?.getAttribute('href') ?? null`,
  );
async function openProjectScans(name) {
  await navigate(`${BASE}/projects`, name);
  const href = await waitFor(`link of ${name}`, () => projectHref(name));
  await navigate(`${BASE}${href}/scans`, TXT[ctx.lang].scans);
  return href;
}
async function openStartDialog() {
  const T = TXT[ctx.lang];
  await clickText(T.start);
  await waitFor("dialog", () => evaluate("!!document.querySelector('[role=dialog]')"));
  await waitFor("ladder", () => evaluate("!!document.querySelector('[data-testid=scan-ladder]')"));
}
async function pickTargeted() {
  await clickSelector("input[name=scan-kind][value=targeted]");
  await waitFor("preview", () =>
    evaluate("!!document.querySelector('[data-testid=targeted-preview]')"),
  );
}
const dialogOverflow = () =>
  evaluate(
    "(() => { const d = document.querySelector('[role=dialog]'); return d.scrollWidth - d.clientWidth; })()",
  );

async function targetedWalk() {
  const T = TXT[ctx.lang];
  const n = () => ++counter;
  let ordersHref;
  await step("start dialog: ladder with Targeted selected, packs, why, cost range", async () => {
    ordersHref = await openProjectScans(T.orders);
    await openStartDialog();
    await pickTargeted();
    const text = await bodyText();
    mustHave(text, [T.targeted, T.what, "Express", "Prisma"], "start dialog");
    const radios = await countOf("[data-testid=scan-ladder] input[type=radio]");
    if (radios !== 4) throw new Error(`expected 4 steps, got ${radios}`);
    if ((await dialogOverflow()) > 1) throw new Error("dialog overflows horizontally");
    await shotDialog("start-targeted", n());
    await closeDialog();
  });
  await step("start dialog: Targeted is off because no pack applies", async () => {
    await openProjectScans(T.docs);
    await openStartDialog();
    mustHave(await bodyText(), [T.noPack], "no pack");
    const off = await evaluate(
      "document.querySelector('input[name=scan-kind][value=targeted]').disabled",
    );
    if (!off) throw new Error("targeted must be disabled");
    if ((await dialogOverflow()) > 1) throw new Error("dialog overflows horizontally");
    await shotDialog("start-no-pack", n());
    await closeDialog();
  });
  await step("scan detail: Checks tab with packs, states and findings", async () => {
    await navigate(`${BASE}${ordersHref}/scans`, T.scans);
    await waitFor("row", () =>
      evaluate("!!document.querySelector('ul[aria-label] a[href*=\"/scans/\"]')"),
    );
    const first = await evaluate(
      "[...document.querySelectorAll('a[href*=\"/scans/\"]')].find(a => a.innerText.includes(" +
        JSON.stringify(T.targeted) +
        "))?.getAttribute('href')",
    );
    if (!first) throw new Error("no targeted scan in the list");
    await shotPage("scans-list", n());
    await navigate(`${BASE}${first}`, T.checks);
    await clickText(T.checks);
    await waitFor("checks", () => evaluate("!!document.querySelector('[data-testid=checks-tab]')"));
    await waitFor("pack", () => evaluate("!!document.querySelector('[data-testid=pack-express]')"));
    const states = await evaluate(
      "JSON.stringify([...document.querySelectorAll('li[data-state]')].reduce((a, e) => (a[e.dataset.state] = (a[e.dataset.state] ?? 0) + 1, a), {}))",
    );
    const want = JSON.stringify({ passed: 17, finding: 6, not_applicable: 4, not_run: 4 });
    const got = JSON.parse(states);
    if (
      JSON.stringify({
        passed: got.passed,
        finding: got.finding,
        not_applicable: got.not_applicable,
        not_run: got.not_run,
      }) !== want
    )
      throw new Error(`states ${states}`);
    const text = await bodyText();
    if (text.includes(T.sample)) throw new Error("the sample note is still shown");
    const passedRows = await countOf("li[data-state=passed]");
    const notFound = await evaluate(
      `[...document.querySelectorAll('li[data-state=passed]')].filter(e => e.innerText.includes(${JSON.stringify(T.notFound)})).length`,
    );
    if (notFound !== passedRows || passedRows === 0)
      throw new Error(`"${T.notFound}" under ${notFound} of ${passedRows} passed checks`);
    mustHave(text, [T.oneOfOne, T.tiny], "plurals and small costs");
    if (/\b0[.,]00\d\d\b/.test(text))
      throw new Error("a cost of a fraction of a cent is shown with four decimals");
    if (ctx.vp === "phone") await overflow("checks tab");
    await shotPage("checks", n());
  });
  await step("scan detail: Not scanned tab of a targeted scan", async () => {
    await clickText(T.notScanned);
    await waitFor("gaps card", () =>
      evaluate("!!document.querySelector('[data-testid=targeted-not-covered]')"),
    );
    mustHave(await bodyText(), [T.gapsTitle], "not scanned tab");
    if (ctx.vp === "phone") await overflow("not scanned tab");
    await shotPage("not-scanned", n());
    await clickText(T.checks);
    await waitFor("checks", () => evaluate("!!document.querySelector('[data-testid=checks-tab]')"));
  });
  await step("scan detail: only findings and gaps, a finding opens", async () => {
    await clickText(ctx.lang === "cs" ? "Jen nálezy a mezery" : "Only findings and gaps");
    await sleep(200);
    const rows = await countOf("li[data-state]");
    if (rows !== 10) throw new Error(`expected 10 rows, got ${rows}`);
    await shotPage("checks-gaps", n());
    await clickSelector("[data-testid=pack-express] a[href*='/findings/']");
    await waitFor("finding page", async () => (await pathname()).includes("/findings/"));
  });
  await step("start dialog: Targeted is off because no model is set up", async () => {
    const code = await mockPost("targeted", { no_models: true });
    if (code !== 200) throw new Error(`mock answered ${code}`);
    await openProjectScans(T.orders);
    await openStartDialog();
    await sleep(300);
    const off = await evaluate(
      "document.querySelector('input[name=scan-kind][value=targeted]').disabled",
    );
    if (!off) throw new Error("targeted must be disabled");
    if ((await dialogOverflow()) > 1) throw new Error("dialog overflows horizontally");
    await shotDialog("start-no-model", n());
    await closeDialog();
    await mockPost("targeted", { no_models: false });
  });
  await step("start a targeted scan from the dialog: it opens the new scan", async () => {
    await openProjectScans(T.orders);
    await openStartDialog();
    await pickTargeted();
    await clickSelector("[role=dialog] button[type=submit]");
    await waitFor("scan page", async () => /\/scans\/[0-9a-f-]{36}$/.test(await pathname()), 15000);
    await waitFor("title", hasText(T.targeted));
    await clickText(T.checks);
    await waitFor("checks", () => evaluate("!!document.querySelector('[data-testid=checks-tab]')"));
    await sleep(2500); // the mock lists every phase after a moment
    // The scan runs: the progress lists the phases of a targeted scan only.
    const steps = await evaluate(
      "[...document.querySelectorAll('ol[aria-label] li')].map(e => e.innerText).join(' | ')",
    );
    for (const w of T.ownPhases)
      if (!steps.includes(w)) throw new Error(`phase "${w}" is not in the progress: ${steps}`);
    for (const w of T.foreignPhases)
      if (steps.includes(w)) throw new Error(`phase "${w}" is in the progress of a targeted scan`);
    await shotPage("checks-running", n());
  });
  await step("admin scan settings: the targeted ceiling field", async () => {
    await navigate(`${BASE}/admin/scan-settings`, T.settings);
    await typeInto("#ss-targeted_cost_ceiling", "7.5");
    await waitFor("save enabled", () =>
      evaluate("!document.querySelector('form button[type=submit]').disabled"),
    );
    if (ctx.vp === "phone") await overflow("scan settings");
    await shotPage("settings", n());
  });
  await step("project settings: the targeted ceiling of one project", async () => {
    await navigate(`${BASE}${ordersHref}/settings/scanning`, T.settings);
    // Empty means the global value; the field shows it as its placeholder.
    const before = await evaluate("document.querySelector('#sc-targeted_cost_ceiling')?.value");
    if (before !== "") throw new Error(`expected an empty field, got ${JSON.stringify(before)}`);
    await typeInto("#sc-targeted_cost_ceiling", "3.5");
    await waitFor("save enabled", () =>
      evaluate("!document.querySelector('form button[type=submit]').disabled"),
    );
    if (ctx.vp === "phone") await overflow("project scan settings");
    await shotPage("project-ceiling", n());
    await clickSelector("form button[type=submit]");
    // Saved: the screen reloads the project's configuration and keeps the value.
    await waitFor(
      "saved value",
      async () =>
        (await evaluate("document.querySelector('#sc-targeted_cost_ceiling')?.value")) === "3.5",
    );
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
  await targetedWalk();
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
