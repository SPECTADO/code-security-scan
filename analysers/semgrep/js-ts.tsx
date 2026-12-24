// Rule tests for js-ts.yaml (semgrep --test). An annotation applies to the next line.
import * as fs from "fs";
import * as https from "https";
import * as crypto from "crypto";
import * as path from "path";
import * as child_process from "child_process";

const req: any = {};
const res: any = {};
const db: any = {};
const jwt: any = {};
const axios: any = {};
const document: any = {};
const el: any = {};

export function evalCases(code: string) {
  // ruleid: css.js.dynamic-code-eval
  eval(code);
  // ruleid: css.js.dynamic-code-eval
  const f = new Function("a", code);
  // ok: css.js.dynamic-code-eval
  eval("1 + 1");
}

export function commandCases() {
  // ruleid: css.js.command-from-request, css.js.shell-with-dynamic-string
  child_process.exec("ls " + req.query.dir);
  const safe = "ls";
  // ok: css.js.command-from-request
  child_process.exec(safe);
}

export function sqlTaintCases() {
  // ruleid: css.js.sql-built-from-request, css.js.sql-string-concatenation
  db.query("SELECT * FROM t WHERE id = " + req.params.id);
  // ok: css.js.sql-built-from-request
  db.query("SELECT * FROM t WHERE id = $1", [req.params.id]);
  // The request rule stays silent (parseInt sanitises); the concatenation rule asks for a check.
  // ruleid: css.js.sql-string-concatenation
  db.query("SELECT * FROM t LIMIT " + parseInt(req.query.limit));
}

export function sqlConcatCases(table: string, id: string) {
  // ruleid: css.js.sql-string-concatenation
  db.query("SELECT * FROM " + table + " WHERE id = 1");
  // ruleid: css.js.sql-string-concatenation
  db.query(`SELECT * FROM ${table}`);
  // ok: css.js.sql-string-concatenation
  db.query("SELECT * FROM t WHERE id = $1", [id]);
}

export function pathCases() {
  // ruleid: css.js.file-path-from-request
  fs.readFile("/data/" + req.query.name, () => {});
  // ok: css.js.file-path-from-request
  fs.readFile("/data/fixed.txt", () => {});
  // ok: css.js.file-path-from-request
  fs.readFile("/data/" + path.basename(req.query.name), () => {});
}

export function ssrfCases() {
  // ruleid: css.js.request-url-fetched
  fetch(req.body.url);
  // ok: css.js.request-url-fetched
  fetch("https://api.example.invalid/v1");
}

export function redirectCases() {
  // ruleid: css.js.redirect-to-request-value
  res.redirect(req.query.next);
  // ok: css.js.redirect-to-request-value
  res.redirect("/home");
}

export function htmlCases(x: string) {
  // ruleid: css.js.html-from-variable
  el.innerHTML = x;
  // ruleid: css.js.html-from-variable
  document.write(x);
  // ok: css.js.html-from-variable
  el.innerHTML = "<b>static</b>";
  // ok: css.js.html-from-variable
  el.textContent = x;
}

export function hashCases() {
  // ruleid: css.js.weak-hash
  crypto.createHash("md5");
  // ok: css.js.weak-hash
  crypto.createHash("sha256");
}

export function randomCases() {
  // ruleid: css.js.predictable-random-for-secret
  const resetToken = Math.random().toString(36);
  // ok: css.js.predictable-random-for-secret
  const jitter = Math.random() * 100;
  // ok: css.js.predictable-random-for-secret
  const sessionId = crypto.randomUUID();
}

export function jwtCases(t: string, k: string) {
  // ruleid: css.js.jwt-none-algorithm
  jwt.sign({ a: 1 }, k, { algorithm: "none" });
  // ruleid: css.js.jwt-none-algorithm
  jwt.verify(t, k, { algorithms: ["HS256", "none"] });
  // ok: css.js.jwt-none-algorithm
  jwt.verify(t, k, { algorithms: ["HS256"] });
}

export function tlsCases() {
  // ruleid: css.js.tls-verification-disabled
  new https.Agent({ rejectUnauthorized: false });
  // ruleid: css.js.tls-verification-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  // ok: css.js.tls-verification-disabled
  new https.Agent({ rejectUnauthorized: true });
}

export function cookieCases() {
  // ruleid: css.js.cookie-without-http-only
  res.cookie("sid", "v", { httpOnly: false });
  // ok: css.js.cookie-without-http-only
  res.cookie("sid", "v", { httpOnly: true });
}

declare const request: any, ctx: any, reply: any, _: any, cors: any, app: any, DOMPurify: any;
declare const exec: any, jwtDecode: any, base64: any, readFile: any;

export function secureCookieCases() {
  // ruleid: css.js.cookie-without-secure
  res.cookie("sid", "v", { httpOnly: true, secure: false });
  // ok: css.js.cookie-without-secure
  res.cookie("sid", "v", { httpOnly: true, secure: true });
}

export function dynamicShellCases(name: string) {
  // ruleid: css.js.shell-with-dynamic-string
  exec(`convert ${name} out.png`);
  // ruleid: css.js.shell-with-dynamic-string
  child_process.execSync("ls " + name);
  // ok: css.js.shell-with-dynamic-string
  child_process.execFile("convert", [name, "out.png"]);
  // ok: css.js.shell-with-dynamic-string
  exec("git " + "status");
  // ok: css.js.shell-with-dynamic-string
  app.log(`started ${name}`);
}

export function jwtDecodeCases(t: string, k: string) {
  // ruleid: css.js.jwt-decoded-without-verification
  const a = jwt.decode(t);
  // ruleid: css.js.jwt-decoded-without-verification
  const b = jwtDecode(t);
  // ok: css.js.jwt-decoded-without-verification
  const c = jwt.verify(t, k, { algorithms: ["HS256"] });
  // ok: css.js.jwt-decoded-without-verification
  const d = base64.decode(t);
}

export function corsCases() {
  // ruleid: css.js.cors-any-origin-with-credentials
  app.use(cors({ origin: true, credentials: true }));
  // ruleid: css.js.cors-any-origin-with-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  // ok: css.js.cors-any-origin-with-credentials
  app.use(cors({ origin: "https://app.example.invalid", credentials: true }));
  // ok: css.js.cors-any-origin-with-credentials
  res.setHeader("Access-Control-Allow-Origin", "https://app.example.invalid");
}

export function pollutionCases(store: any) {
  // ruleid: css.js.prototype-pollution-from-request
  _.merge(store, req.body);
  // ruleid: css.js.prototype-pollution-from-request
  store[req.params.group][req.params.key] = "v";
  // ok: css.js.prototype-pollution-from-request
  _.merge(store, { theme: "dark" });
  // ok: css.js.prototype-pollution-from-request
  store.theme = req.body.theme;
  // ok: css.js.prototype-pollution-from-request
  res.cookies.set("theme", req.body.theme);
}

// The same rules with the request objects of Fastify, Koa and the fetch API (Next.js).
export async function otherFrameworks(url: URL) {
  // ruleid: css.js.request-url-fetched
  await fetch(url.searchParams.get("target") as string);
  const body = await request.json();
  // ruleid: css.js.command-from-request, css.js.shell-with-dynamic-string
  exec("ping " + body.host);
  // ruleid: css.js.file-path-from-request
  readFile("/data/" + ctx.params.name);
  // ruleid: css.js.redirect-to-request-value
  reply.redirect(request.query.next);
  // ruleid: css.js.sql-built-from-request, css.js.sql-string-concatenation
  await db.query("SELECT * FROM t WHERE id = " + ctx.request.body.id);
}

export function reactCases(html: string) {
  // ruleid: css.js.html-from-variable
  const a = <div className="x" dangerouslySetInnerHTML={{ __html: html }} />;
  // ok: css.js.html-from-variable
  const b = <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
  // ok: css.js.html-from-variable
  const c = <div>{html}</div>;
  // ruleid: css.js.html-from-variable
  el.insertAdjacentHTML("beforeend", html);
}
