// Rule tests for packs/express/rules/js-ts.yaml (semgrep --test). An annotation applies to the
// next line.
import * as path from "path";

const req: any = {};
const res: any = {};
const app: any = {};
const express: any = {};
const bodyParser: any = {};
const helmet: any = {};
const cors: any = {};
const multer: any = {};
const session: any = {};
const cookieSession: any = {};
const _: any = {};
const allowed: Set<string> = new Set();
function escapeStringRegexp(s: string): string {
  return s;
}
const process: any = {};
const __dirname: string = "";
function escapeRegExp(s: string): string {
  return s;
}

export function helmetCases() {
  // ruleid: css.pack.express.helmet-protections-off
  app.use(helmet({ contentSecurityPolicy: false }));
  // ruleid: css.pack.express.helmet-protections-off
  app.use(helmet({ hsts: false, frameguard: false }));
  // ok: css.pack.express.helmet-protections-off
  app.use(helmet());
  // ok: css.pack.express.helmet-protections-off
  app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"] } } }));
}

export function trustProxyCases() {
  // ruleid: css.pack.express.trust-proxy-any
  app.set("trust proxy", true);
  // ok: css.pack.express.trust-proxy-any
  app.set("trust proxy", 1);
  // ok: css.pack.express.trust-proxy-any
  app.set("trust proxy", "loopback");
}

export function corsCases() {
  // ruleid: css.pack.express.cors-credentials-any-origin
  app.use(cors({ origin: true, credentials: true }));
  // ruleid: css.pack.express.cors-credentials-any-origin
  app.use(cors({ credentials: true, maxAge: 600, origin: true }));
  // ruleid: css.pack.express.cors-credentials-any-origin
  app.use(cors({ credentials: true, origin: (origin: any, cb: any) => cb(null, true) }));
  // ruleid: css.pack.express.cors-credentials-any-origin
  app.use(cors({ origin: function (origin: any, callback: any) { callback(null, true); }, credentials: true }));
  // ok: css.pack.express.cors-credentials-any-origin
  app.use(cors({ origin: ["https://app.example.org"], credentials: true }));
  // ok: css.pack.express.cors-credentials-any-origin
  app.use(cors({ origin: "*" }));
  // ok: css.pack.express.cors-credentials-any-origin
  app.use(cors({ origin: "*", credentials: true }));
  // ok: css.pack.express.cors-credentials-any-origin
  app.use(cors({ origin: true }));
  // ok: css.pack.express.cors-credentials-any-origin
  app.use(cors({ credentials: true, origin: (o: any, cb: any) => cb(null, allowed.has(o)) }));
}

export function corsOptionsInVariable() {
  const corsOptions = { origin: true, credentials: true };
  // ruleid: css.pack.express.cors-credentials-any-origin
  app.use(cors(corsOptions));
}

export function corsOptionsInVariableSafe() {
  const corsOptions = { origin: ["https://app.example.org"], credentials: true };
  // ok: css.pack.express.cors-credentials-any-origin
  app.use(cors(corsOptions));
}

export function bodyParserCases() {
  // ruleid: css.pack.express.body-parser-limit-huge
  app.use(express.json({ limit: "100mb" }));
  // ruleid: css.pack.express.body-parser-limit-huge
  app.use(bodyParser.json({ limit: "2gb" }));
  // ok: css.pack.express.body-parser-limit-huge
  app.use(express.json({ limit: "1mb" }));
  // ok: css.pack.express.body-parser-limit-huge
  app.use(express.json());
  // ruleid: css.pack.express.body-parser-any-type
  app.use(express.json({ type: "*/*" }));
  // ok: css.pack.express.body-parser-any-type
  app.use(express.json({ type: "application/json" }));
}

export function multerCases() {
  // ruleid: css.pack.express.multer-without-limits
  const a = multer({ dest: "uploads/" });
  // ruleid: css.pack.express.multer-without-limits
  const b = multer();
  // ok: css.pack.express.multer-without-limits
  const c = multer({ dest: "uploads/", limits: { fileSize: 1000000, files: 1 } });
}

export function staticCases() {
  // ruleid: css.pack.express.static-root
  app.use(express.static("."));
  // ruleid: css.pack.express.static-root
  app.use(express.static(__dirname));
  // ruleid: css.pack.express.static-root
  app.use(express.static("public", { dotfiles: "allow" }));
  // ok: css.pack.express.static-root
  app.use(express.static("public"));
  // ok: css.pack.express.static-root
  app.use(express.static("public", { dotfiles: "deny" }));
}

export function regexCases() {
  // ruleid: css.pack.express.regex-from-request
  const r1 = new RegExp(req.query.q);
  // ruleid: css.pack.express.regex-from-request
  const r1b = RegExp("^" + req.params.prefix, "i");
  // ok: css.pack.express.regex-from-request
  const r2 = new RegExp(escapeRegExp(req.query.q));
  // ok: css.pack.express.regex-from-request
  const r2b = new RegExp(_.escapeRegExp(req.query.q));
  // ok: css.pack.express.regex-from-request
  const r2c = new RegExp(escapeStringRegexp(req.body.name));
  // ok: css.pack.express.regex-from-request
  const r2d = new RegExp(String(req.query.q).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  // ok: css.pack.express.regex-from-request
  const r3 = new RegExp("^[a-z]+$");
}

export function sessionCases() {
  // ruleid: css.pack.express.session-literal-secret
  app.use(session({ secret: "keyboard cat", resave: false }));
  // ruleid: css.pack.express.session-literal-secret
  app.use(cookieSession({ name: "s", secret: ["one", "two"] }));
  // ok: css.pack.express.session-literal-secret
  app.use(session({ secret: process.env.SESSION_SECRET, resave: false }));
  // ok: css.pack.express.session-literal-secret
  app.use(session({ secret: [process.env.SESSION_SECRET], cookie: { secure: true } }));
}
