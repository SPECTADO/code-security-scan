// End-to-end check of the admin pages (users, user detail, new project, GitHub credentials,
// audit log) and the project detail page (overview, members, settings) against the mock server, in
// an already installed Google Chrome driven over the DevTools protocol with Node's built-in
// WebSocket and fetch (no npm packages). Same harness as scripts/e2e-cdp.mjs.
//
// Usage: [CDP_PORT=19333] node scripts/e2e-admin.mjs [base-url] [chrome-path]
// Needs a FRESH mock server started with --seed-admin (admin / admin-password-1, TOTP 123456)
// and --test-hooks (POST /api/v1/__mock/expire-reauth) on base-url, default http://localhost:18787:
//   mock-server/target/debug/css-mock-server .nsh/out/CodeSecurityScan 18787 --seed-admin --test-hooks

import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BASE = process.argv[2] ?? "http://localhost:18787";
const CHROME =
  process.argv[3] ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = Number(process.env.CDP_PORT ?? 19333);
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


// --- helpers of this suite ---------------------------------------------------------------------

// Types into the visible <input> whose accessible label is `label` (the last one when several).
async function typeLabel(label, value) {
  const wanted = JSON.stringify(label);
  let previous = null;
  // Dialogs animate in: wait until the field stopped moving before clicking it.
  const rect = await waitFor(`field "${label}"`, async () => {
    const r = await evaluate(`(() => {
      const els = [...document.querySelectorAll('input, textarea')].filter(e =>
        e.getBoundingClientRect().width > 0 && e.getAttribute('aria-label') === ${wanted});
      const el = els[els.length - 1];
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
  if (value === "") await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8 });
  else await send("Input.insertText", { text: value });
  await sleep(80);
}

// Clicks the FIRST visible element whose text is exactly `text` (clickText takes the last).
async function clickFirst(text) {
  let previous = null;
  const rect = await waitFor(`first element "${text}"`, async () => {
    const r = await evaluate(`(() => {
      const el = [...document.querySelectorAll('body *')].find(e =>
        e.innerText && e.innerText.trim() === ${JSON.stringify(text)} && e.getBoundingClientRect().width > 0);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    const stable = r && previous && r.x === previous.x && r.y === previous.y;
    previous = r;
    return stable ? r : null;
  });
  await clickAt(rect.x, rect.y);
  await sleep(120);
}

// Clicks the button `button` that sits on the same row as the element with text `row`.
async function clickRowButton(row, button) {
  let previous = null;
  const rect = await waitFor(`"${button}" on the row of "${row}"`, async () => {
    const r = await evaluate(`(() => {
      const vis = (e) => e.getBoundingClientRect().width > 0;
      const anchor = [...document.querySelectorAll('body *')].find(e => e.innerText && e.innerText.trim() === ${JSON.stringify(row)} && vis(e));
      if (!anchor) return null;
      const ay = anchor.getBoundingClientRect().y + anchor.getBoundingClientRect().height / 2;
      const buttons = [...document.querySelectorAll('body *')].filter(e => e.innerText && e.innerText.trim() === ${JSON.stringify(button)} && vis(e));
      const el = buttons.find(b => Math.abs(b.getBoundingClientRect().y + b.getBoundingClientRect().height / 2 - ay) < 30);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
    })()`);
    const stable = r && previous && r.x === previous.x && r.y === previous.y;
    previous = r;
    return stable ? r : null;
  });
  await clickAt(rect.x, rect.y);
  await sleep(120);
}

const lacks = (t) => async () => !(await bodyText()).includes(t);
const mustHave = async (...parts) => {
  const t = await bodyText();
  for (const p of parts) if (!t.includes(p)) throw new Error(`missing "${p}" in: ${t.slice(0, 500)}`);
};
const lineLacks = async (...parts) => {
  const lines = (await bodyText()).split("\n");
  for (const p of parts) if (lines.includes(p)) throw new Error(`unexpected line "${p}"`);
};
const mustLack = async (...parts) => {
  const t = await bodyText();
  for (const p of parts) if (t.includes(p)) throw new Error(`unexpected "${p}"`);
};

// A mutating call from the page itself (the browser adds the Origin and the session cookie).
const apiSend = (method, path, body) =>
  evaluate(`fetch(${JSON.stringify(path)}, { method: ${JSON.stringify(method)},
    headers: { "content-type": "application/json", "x-requested-with": "code-security-scan" },
    body: ${JSON.stringify(JSON.stringify(body ?? {}))} }).then(async r => ({ status: r.status, body: await r.json().catch(() => null) }))`);
const expireReauth = () => apiSend("POST", "/api/v1/__mock/expire-reauth");

async function reauthWithPassword(wrong = false) {
  await waitFor("re-authentication dialog", hasText("Confirm it is you"));
  if (wrong) {
    await typeLabel("Current password", "not-the-password");
    await clickText("Confirm");
    await waitFor("wrong password message", hasText("Wrong username or password."));
  }
  await typeLabel("Current password", ADMIN.password);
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
    }
  });
  await send("Runtime.enable");
  await send("Page.enable");

  let newProjectPath = "";
  let erinPath = "";

  // --- users list ----------------------------------------------------------------------------

  await step("sign in as the admin (password + TOTP) with a deep link to /admin/users", async () => {
    await navigate("/admin/users");
    await passwordLogin(ADMIN.username, ADMIN.password);
    await waitFor("second factor", atPath("/login/second-factor"));
    await typeInto(0, "123456");
    await clickText("Verify");
    await waitFor("users page", atPath("/admin/users"), 15000);
    await waitFor("users listed", hasText("Carol Svoboda"), 15000);
  });

  await step("users: list shows enabled accounts, status and paging; disabled hidden", async () => {
    await mustHave("Main Admin", "Alice Novak", "Bob Dvorak", "Carol Svoboda", "locked", "must change password", "4 total", "Page 1 of 1");
    await mustLack("Dave Horak");
  });

  await step("users: search filters the list", async () => {
    await typeLabel("Search by username, name or e-mail", "alic");
    await clickText("Search");
    await waitFor("only alice", async () => (await bodyText()).includes("1 total") && (await bodyText()).includes("Alice Novak"));
    await mustLack("Carol Svoboda");
    await typeLabel("Search by username, name or e-mail", "nobody-matches-this");
    await clickText("Search");
    await waitFor("empty state", hasText("Nothing here yet."));
    await typeLabel("Search by username, name or e-mail", "");
    await clickText("Search");
    await waitFor("all again", hasText("4 total"));
  });

  await step("users: role and disabled filters", async () => {
    await clickText("○ Administrator");
    await waitFor("admins only", async () => (await bodyText()).includes("1 total") && !(await bodyText()).includes("Alice Novak"));
    await clickText("○ All");
    await waitFor("all roles", hasText("4 total"));
    await clickText("○ Show");
    await waitFor("disabled shown", hasText("Dave Horak"));
    await mustHave("5 total", "disabled");
    await clickText("○ Hide");
    await waitFor("disabled hidden", lacks("Dave Horak"));
  });

  await step("users: create a user; server validation (taken, password policy) is shown under the fields", async () => {
    await clickText("New user");
    await waitFor("form", hasText("Create a user"));
    await typeLabel("Username", "alice");
    await typeLabel("Name", "Erin Test");
    await typeLabel("Initial password", "erin-initial-pw-1");
    await clickText("Create user");
    await waitFor("taken", hasText("This is already taken."));
    await typeLabel("Username", "erin");
    await typeLabel("Initial password", "short");
    await clickText("Create user");
    await waitFor("policy", hasText("The new password does not meet the password rules."));
    await typeLabel("Initial password", "erin-initial-pw-1");
    await clickText("Create user");
    await waitFor("created toast", hasText("User “erin” was created."));
    await waitFor("erin listed", hasText("Erin Test"));
    await waitFor("form closed", lacks("Create a user"));
  });

  await step("users: creating an administrator asks for re-authentication (wrong, then right password)", async () => {
    await expireReauth();
    await clickText("New user");
    await typeLabel("Username", "frank");
    await typeLabel("Name", "Frank Admin");
    await typeLabel("Initial password", "frank-initial-pw-1");
    await clickFirst("○ Administrator");
    await waitFor("admin hint", hasText("Creating one asks you to confirm your identity."));
    await clickText("Create user");
    await reauthWithPassword(true);
    await waitFor("created", hasText("User “frank” was created."));
    await waitFor("frank listed", hasText("Frank Admin"));
    const me = await apiJson("/api/v1/users?q=frank");
    if (me.items[0]?.role !== "admin") throw new Error(JSON.stringify(me));
  });

  // --- user detail ---------------------------------------------------------------------------

  await step("user detail: a row opens /admin/users/:id with the account data", async () => {
    await clickText("Erin Test");
    await waitFor("detail", async () => (await pathname()).startsWith("/admin/users/"), 10000);
    erinPath = await pathname();
    await waitFor("erin detail", hasText("Account"));
    await mustHave("Erin Test", "must change password", "Delete user", "Reset password", "Reset second factor", "Disable account");
  });

  await step("user detail: edit profile (display name, e-mail, language)", async () => {
    await typeLabel("Display name", "Erin Edited");
    await typeLabel("E-mail", "erin@example.test");
    await clickText("○ Czech");
    await clickText("Save");
    await waitFor("saved", hasText("Saved."));
    const u = await apiJson("/api/v1/users?q=erin");
    const erin = u.items.find((i) => i.username === "erin");
    if (erin.display_name !== "Erin Edited" || erin.email !== "erin@example.test" || erin.locale !== "cs") throw new Error(JSON.stringify(erin));
  });

  await step("user detail: change role (AlertDialog, then success)", async () => {
    await clickText("○ Administrator");
    await clickText("Change role");
    await waitFor("confirm dialog", hasText("Change the role?"));
    await clickText("Change role");
    await waitFor("role changed", hasText("The role was changed."));
    await waitFor("shows administrator", async () => (await bodyText()).includes("Administrator"));
    const u = await apiJson("/api/v1/users?q=erin");
    if (u.items.find((i) => i.username === "erin").role !== "admin") throw new Error("role not changed");
  });

  await step("user detail: re-authentication dialog on a sensitive action after the window ended", async () => {
    await expireReauth();
    await clickText("Disable account");
    await waitFor("confirm", hasText("Disable this account?"));
    await clickText("Disable account");
    await reauthWithPassword(false);
    await waitFor("disabled", hasText("The account was disabled."));
    await waitFor("enable offered", hasText("Enable account"));
    await clickText("Enable account");
    await waitFor("enabled", hasText("The account was enabled."));
  });

  await step("user detail: reset password (policy error, then success)", async () => {
    await clickText("Reset password");
    await typeLabel("Temporary password", "short");
    await clickText("Set temporary password");
    await waitFor("policy", hasText("The new password does not meet the password rules."));
    await typeLabel("Temporary password", "erin-temporary-pw-2");
    await clickText("Set temporary password");
    await waitFor("reset", hasText("The password was reset."));
  });

  await step("user detail: reset second factor and unlock (carol)", async () => {
    await clickText("Reset second factor");
    await waitFor("confirm", hasText("Reset the second factor?"));
    await clickText("Reset second factor");
    await waitFor("done", hasText("The second factor was reset."));
    await navigate("/admin/users", "Carol Svoboda");
    await clickText("Carol Svoboda");
    await waitFor("carol detail", hasText("Unlock account"));
    await clickText("Unlock account");
    await waitFor("unlocked", hasText("The account was unlocked."));
    await waitFor("no unlock button", lacks("Unlock account"));
    await mustHave("active");
  });

  await step("user detail: delete a user (frank); list updates; own account has no destructive controls", async () => {
    await navigate("/admin/users", "Frank Admin");
    await clickText("Frank Admin");
    await waitFor("frank detail", hasText("Delete user"));
    await clickText("Delete user");
    await waitFor("confirm", hasText("Delete this user?"));
    await clickText("Delete");
    await waitFor("deleted toast", hasText("User “frank” was deleted."));
    await waitFor("back at list", atPath("/admin/users"));
    await waitFor("frank gone", lacks("Frank Admin"));
    await clickText("Main Admin");
    await waitFor("own detail", hasText("This is your own account."));
    await mustLack("Delete user", "Disable account", "Reset password");
    await mustHave("This is the main administrator.");
  });

  await step("user detail: unknown id shows the API error (404), no crash", async () => {
    await navigate("/admin/users/00000000-0000-0000-0000-00000000dead", "Not found.");
    await navigate("/admin/users/not-a-uuid", "Not found.");
  });

  // --- new project ---------------------------------------------------------------------------

  await step("new project: required fields and server validation (duplicate slug)", async () => {
    await navigate("/admin/projects/new", "Create project");
    await clickText("Create project");
    await waitFor("required", hasText("This field is required."));
    await typeLabel("Name", "Payments API");
    await typeLabel("GitHub repository URL", "https://gitlab.com/acme/x");
    await clickText("Create project");
    await waitFor("format", hasText("The format is not valid."));
    await typeLabel("GitHub repository URL", "https://github.com/acme/payments-api");
    await clickText("Create project");
    await waitFor("slug taken", hasText("This is already taken."));
  });

  await step("new project: create with a normalised URL and open it", async () => {
    await typeLabel("Name", "Test Project");
    await typeLabel("GitHub repository URL", "https://github.com/acme/test-project.git/");
    await typeLabel("Description (optional)", "Created by the e2e test");
    await clickText("Create project");
    await waitFor("project page", async () => (await pathname()).startsWith("/projects/"), 10000);
    newProjectPath = await pathname();
    await waitFor("overview", hasText("Project details"));
    await mustHave("https://github.com/acme/test-project", "test-project", "Created by the e2e test", "Admin");
    await mustLack("test-project.git");
  });

  // --- project detail: members ---------------------------------------------------------------

  await step("members: empty state, then add a reader from the user picker", async () => {
    await clickText("Members");
    await waitFor("members tab", atPath(`${newProjectPath}/members`));
    await waitFor("empty", hasText("This project has no members yet."));
    await waitFor("add panel", hasText("Add a member"));
    await waitFor("candidates", hasText("Bob Dvorak"));
    await lineLacks("Main Admin", "Erin Edited");
    await clickRowButton("Bob Dvorak", "Add");
    await waitFor("added toast", hasText("“bob” was added to the project."));
    await waitFor("bob listed", hasText("Reader"));
    await waitFor("no empty state", lacks("This project has no members yet."));
  });

  await step("members: change the level to resolver and back; remove with confirmation", async () => {
    await clickText("Make Resolver");
    await waitFor("changed", hasText("The access level was changed."));
    await waitFor("resolver", hasText("Make Reader"));
    await clickText("Remove");
    await waitFor("confirm", hasText("Remove this member?"));
    await clickText("Remove");
    await waitFor("removed", hasText("“bob” was removed from the project."));
    await waitFor("empty again", hasText("This project has no members yet."));
  });

  await step("members: an admin target is rejected with its reason", async () => {
    const projects = await apiJson("/api/v1/projects");
    const p = projects.items.find((i) => i.slug === "test-project");
    const adminId = (await apiJson("/api/v1/users?q=admin")).items.find((u) => u.username === "admin").id;
    const r = await apiSend("PUT", `/api/v1/projects/${p.id}/members/${adminId}`, { level: "reader" });
    if (r.status !== 400 || r.body.error.fields[0].reason !== "admin_has_access") throw new Error(JSON.stringify(r));
  });

  // --- project detail: settings --------------------------------------------------------------

  await step("settings: edit branch, stage URL, language and pick a GitHub credential", async () => {
    await clickText("Settings");
    await waitFor("settings tab", atPath(`${newProjectPath}/settings`));
    await waitFor("form", hasText("Project settings"));
    await waitFor("credentials loaded", hasText("○ acme-readonly ⚠"));
    await typeLabel("Default branch", "develop");
    await typeLabel("Stage URL", "https://stage.example.test");
    await typeLabel("Output language", "x");
    await clickText("○ acme-readonly ⚠");
    await clickText("Save");
    await waitFor("format error", hasText("The format is not valid."));
    await typeLabel("Output language", "cs");
    await clickText("Save");
    await waitFor("saved", hasText("The project was saved."));
    await clickText("Overview");
    await waitFor("overview", hasText("Project details"));
    await mustHave("develop", "https://stage.example.test", "cs", "acme-readonly");
  });

  await step("settings: archive asks for confirmation, returns to /projects, project gone", async () => {
    await clickText("Settings");
    await waitFor("form", hasText("Archive project"));
    await clickText("Archive");
    await waitFor("confirm", hasText("Archive this project?"));
    await clickText("Archive");
    await waitFor("list", atPath("/projects"), 10000);
    await waitFor("toast", hasText("was archived"));
    await lineLacks("Test Project");
  });

  await step("project detail: a project that does not exist or is not visible shows the API 404", async () => {
    await navigate("/projects/00000000-0000-0000-0000-00000000dead", "Not found.");
    await navigate(newProjectPath, "Not found.");
  });

  // --- GitHub credentials --------------------------------------------------------------------

  await step("credentials: list shows hint, expiry warning, status and project count", async () => {
    await navigate("/admin/github-credentials", "acme-readonly");
    await mustHave("…x9Qz", "⚠", "not checked");
  });

  await step("credentials: create needs re-authentication; format errors; token never shown again", async () => {
    await expireReauth();
    await clickText("New credential");
    await waitFor("form", hasText("Add a credential"));
    await typeLabel("Name", "acme-readonly");
    await typeLabel("Token (github_pat_…)", "github_pat_abcdef123456WXYZ");
    await clickText("Add credential");
    await reauthWithPassword(false);
    await waitFor("name taken", hasText("This is already taken."));
    await typeLabel("Name", "ci-token");
    await typeLabel("Token (github_pat_…)", "not-a-token");
    await clickText("Add credential");
    await waitFor("format", hasText("The format is not valid."));
    await typeLabel("Name", "ci-token");
    await typeLabel("Token (github_pat_…)", "github_pat_abcdef123456WXYZ");
    await typeLabel("Expires on (YYYY-MM-DD, optional)", "2027-06-01");
    await clickText("Add credential");
    await waitFor("created", hasText("Credential “ci-token” was added."));
    await waitFor("listed", hasText("…WXYZ"));
    await mustHave("2027-06-01");
    await mustLack("github_pat_abcdef123456WXYZ");
    const list = await apiJson("/api/v1/github-credentials");
    if (JSON.stringify(list).includes("abcdef123456")) throw new Error("token leaked in the API answer");
  });

  await step("credentials: replace the token (hint changes), edit details, bad date rejected", async () => {
    await clickText("ci-token");
    await waitFor("edit panel", hasText("Replace token"));
    await typeLabel("New token (write-only)", "github_pat_zzzzzzzzzzzzzzzz1111");
    await clickText("Replace token");
    await waitFor("replaced", hasText("The token was replaced."));
    await waitFor("hint", hasText("…1111"));
    await waitFor("panel refreshed", hasText("Replace token"));
    await typeLabel("Expires on (YYYY-MM-DD, optional)", "June 2027");
    await clickText("Save details");
    await waitFor("bad date", hasText("The format is not valid."));
    await typeLabel("Expires on (YYYY-MM-DD, optional)", "");
    await clickText("Save details");
    await waitFor("saved", hasText("Saved."));
    await waitFor("no expiry", hasText("no expiry"));
  });

  await step("credentials: delete is refused while a project uses it, then works", async () => {
    const projects = await apiJson("/api/v1/projects");
    const shop = projects.items.find((i) => i.slug === "web-shop");
    const creds = await apiJson("/api/v1/github-credentials");
    const acme = creds.find((c) => c.name === "acme-readonly");
    const r = await apiSend("PATCH", `/api/v1/projects/${shop.id}`, { github_credential_id: acme.id });
    if (r.status !== 200) throw new Error(JSON.stringify(r));
    await navigate("/admin/github-credentials", "acme-readonly");
    await waitFor("count 1", async () => (await bodyText()).split("\n").includes("1"));
    await clickText("acme-readonly");
    await waitFor("panel", hasText("Replace token"));
    await clickText("Delete");
    await waitFor("confirm", hasText("Delete this credential?"));
    await clickText("Delete");
    await waitFor("conflict", hasText("This conflicts with the current state."));
    await mustHave("acme-readonly");
    await clickText("Close");
    await clickText("ci-token");
    await waitFor("panel", hasText("Replace token"));
    await clickText("Delete");
    await waitFor("confirm", hasText("Delete this credential?"));
    await clickText("Delete");
    await waitFor("deleted", hasText("Credential “ci-token” was deleted."));
    await waitFor("gone", async () => !(await bodyText()).split("\n").includes("ci-token"));
  });

  // --- audit log -----------------------------------------------------------------------------

  await step("audit log: newest first, keyset paging with 'Load older entries' until the end", async () => {
    await navigate("/admin/audit-log", "Audit log");
    await waitFor("first block", hasText("50 entries shown"), 15000);
    await mustHave("Load older entries", "project.updated");
    await clickText("Load older entries");
    await waitFor("second block", hasText("100 entries shown"));
    await clickText("Load older entries");
    await waitFor("end", async () => /1[3-9]\d entries shown/.test(await bodyText()) && !(await bodyText()).includes("Load older entries"));
  });

  await step("audit log: filters (action prefix, exact action, actor), reset, detail view", async () => {
    await typeLabel("Action or action prefix", "user.mfa.reset");
    await clickText("Apply filters");
    await waitFor("one entry", hasText("1 entries shown"));
    await mustLack("Load older entries");
    await clickText("user.mfa.reset");
    await waitFor("detail", hasText("Request id"));
    await mustHave("Details", "Entry id", "127.0.0.1", "Browser");
    await clickText("Close");
    await typeLabel("Action or action prefix", "auth.");
    await clickText("Apply filters");
    await waitFor("auth entries", hasText("40 entries shown"));
    await mustLack("user.created");
    await typeLabel("Action or action prefix", "no.such.action");
    await clickText("Apply filters");
    await waitFor("empty", hasText("Nothing here yet."));
    await typeLabel("Actor (user id)", "not-a-uuid");
    await clickText("Apply filters");
    await waitFor("invalid actor", hasText("The format is not valid."));
    await clickText("Reset");
    await waitFor("reset", hasText("50 entries shown"));
    await typeLabel("From day", "2999-01-01");
    await clickText("Apply filters");
    await waitFor("nothing in the future", hasText("0 entries shown"));
    await clickText("Reset");
    await waitFor("reset again", hasText("50 entries shown"));
  });

  // --- Czech and a user without admin rights --------------------------------------------------

  await step("language: the admin pages follow the locale (cs)", async () => {
    await navigate("/admin/users", "Carol Svoboda");
    await clickText("Main Admin ▾");
    await clickText("CS");
    await waitFor("cs title", hasText("Nový uživatel"));
    await mustHave("Uživatelé", "Zakázané účty", "Hledat", "aktivní", "nikdy");
    await navigate("/admin/audit-log", "Auditní záznam");
    await mustHave("Použít filtry", "Akce nebo začátek akce");
    await navigate("/admin/github-credentials", "Přístupy ke GitHubu");
    await mustHave("Nový přístup");
    await clickText("Main Admin ▾");
    await clickText("EN");
    await waitFor("en again", hasText("New credential"));
  });

  await step("non-admin: a reader sees overview and members but no admin controls; settings is forbidden", async () => {
    // Make carol a reader of payments-api (as the admin), then sign in as carol.
    const projects = await apiJson("/api/v1/projects");
    const payments = projects.items.find((i) => i.slug === "payments-api");
    const carol = (await apiJson("/api/v1/users?q=carol")).items[0];
    const r = await apiSend("PUT", `/api/v1/projects/${payments.id}/members/${carol.id}`, { level: "reader" });
    if (r.status !== 200) throw new Error(JSON.stringify(r));
    await signOut();
    await passwordLogin("carol", "carol-password-1");
    await waitFor("projects", hasText("Payments API"), 15000);
    await navigate(`/projects/${payments.id}/members`, "Members");
    await waitFor("members listed", hasText("Carol Svoboda"));
    await mustHave("Overview", "Members");
    await mustLack("Settings", "Add a member", "Remove", "Make Resolver", "Make Reader");
    await navigate(`/projects/${payments.id}/settings`, "This page is for administrators only.");
    await mustLack("Project settings", "Archive project");
    await navigate(`/projects/${payments.id}`, "Project details");
    await mustLack("GitHub credential");
    await navigate("/admin/users", "This page is for administrators only.");
    const status = await apiStatus("/api/v1/users");
    if (status !== 403) throw new Error(`GET /users as a user: ${status}`);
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
