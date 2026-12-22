// Rule tests for packs/signin-sessions/rules/js-ts.yaml (semgrep --test). An annotation applies
// to the next line.
const res: any = {};
const app: any = {};
const jwt: any = {};
const bcrypt: any = {};
const crypto: any = {};
const session: any = {};
const cookieSession: any = {};
const jsonwebtoken: any = {};
const localStorage: any = {};
const sessionStorage: any = {};
const process: any = {};
const req: any = {};
const password: string = "";
const secret: string = "";

export function cookieCases() {
  // ruleid: css.pack.signin-sessions.cookie-flag-off
  res.cookie("sid", "x", { secure: false, httpOnly: true });
  // ruleid: css.pack.signin-sessions.cookie-flag-off
  app.use(session({ secret: process.env.S, cookie: { secure: false } }));
  // ruleid: css.pack.signin-sessions.cookie-flag-off
  app.use(session({ secret: process.env.S, cookie: { httpOnly: false } }));
  // ruleid: css.pack.signin-sessions.cookie-flag-off
  app.use(cookieSession({ name: "s", keys: ["k"], secure: false }));
  // ok: css.pack.signin-sessions.cookie-flag-off
  res.cookie("sid", "x", { secure: true, httpOnly: true, sameSite: "lax" });
  // ok: css.pack.signin-sessions.cookie-flag-off
  app.use(session({ secret: process.env.S, cookie: { secure: true, httpOnly: true } }));
  // ruleid: css.pack.signin-sessions.cookie-samesite-none-insecure
  res.cookie("sid", "x", { sameSite: "none", httpOnly: true });
  // ok: css.pack.signin-sessions.cookie-samesite-none-insecure
  res.cookie("sid", "x", { sameSite: "none", secure: true });
  // ok: css.pack.signin-sessions.cookie-samesite-none-insecure
  res.cookie("sid", "x", { sameSite: "lax" });
}

export function jwtCases(token: string) {
  // ruleid: css.pack.signin-sessions.jwt-verify-without-algorithms
  jwt.verify(token, process.env.KEY);
  // ruleid: css.pack.signin-sessions.jwt-verify-without-algorithms
  jwt.verify(token, process.env.KEY, { issuer: "a" });
  // ruleid: css.pack.signin-sessions.jwt-verify-without-algorithms
  jsonwebtoken.verify(token, process.env.KEY, (err: any, d: any) => d);
  // ok: css.pack.signin-sessions.jwt-verify-without-algorithms
  jwt.verify(token, process.env.KEY, { algorithms: ["RS256"] });
  // ruleid: css.pack.signin-sessions.jwt-literal-secret
  jwt.sign({ id: 1 }, "keyboard cat", { expiresIn: "1h" });
  // ruleid: css.pack.signin-sessions.jwt-literal-secret
  jwt.verify(token, process.env.JWT_SECRET || "dev", { algorithms: ["HS256"] });
  // ok: css.pack.signin-sessions.jwt-literal-secret
  jwt.sign({ id: 1 }, process.env.JWT_SECRET, { expiresIn: "1h" });
  // ruleid: css.pack.signin-sessions.jwt-no-expiry
  jwt.sign({ id: 1 }, process.env.JWT_SECRET);
  // ruleid: css.pack.signin-sessions.jwt-no-expiry
  jwt.sign({ id: 1 }, process.env.JWT_SECRET, { algorithm: "HS256" });
  // ok: css.pack.signin-sessions.jwt-no-expiry
  jwt.sign({ id: 1 }, process.env.JWT_SECRET, { expiresIn: "15m" });
  // ok: css.pack.signin-sessions.jwt-no-expiry
  jwt.sign({ id: 1, exp: 1999999999 }, process.env.JWT_SECRET);
}

export function passwordCases() {
  // ruleid: css.pack.signin-sessions.password-fast-hash
  const h1 = crypto.createHash("sha256").update(password).digest("hex");
  // ruleid: css.pack.signin-sessions.password-fast-hash
  const h2 = crypto.createHash("sha512").update(req.body.password + "salt").digest("hex");
  // ok: css.pack.signin-sessions.password-fast-hash
  const h3 = crypto.createHash("sha256").update(req.body.fileContent).digest("hex");
  // ruleid: css.pack.signin-sessions.password-bcrypt-low-cost
  bcrypt.hashSync(password, 4);
  // ruleid: css.pack.signin-sessions.password-bcrypt-low-cost
  bcrypt.hash(password, 8);
  // ok: css.pack.signin-sessions.password-bcrypt-low-cost
  bcrypt.hash(password, 12);
  // ruleid: css.pack.signin-sessions.password-pbkdf2-few-rounds
  crypto.pbkdf2Sync(password, "salt", 1000, 32, "sha256");
  // ok: css.pack.signin-sessions.password-pbkdf2-few-rounds
  crypto.pbkdf2Sync(password, "salt", 600000, 32, "sha256");
}

export function compareCases(signature: string, expected: string, token: string) {
  // ruleid: css.pack.signin-sessions.secret-compared-directly
  if (signature === expected) { return true; }
  // ruleid: css.pack.signin-sessions.secret-compared-directly
  if (req.body.otp !== expected) { return false; }
  // ok: css.pack.signin-sessions.secret-compared-directly
  if (signature === undefined) { return false; }
  // ok: css.pack.signin-sessions.secret-compared-directly
  if (token === expected) { return true; }
  // ok: css.pack.signin-sessions.secret-compared-directly
  if (signature === "") { return false; }
}

export function storageCases(t: string) {
  // ruleid: css.pack.signin-sessions.token-in-web-storage
  localStorage.setItem("token", t);
  // ruleid: css.pack.signin-sessions.token-in-web-storage
  sessionStorage.setItem("jwt", t);
  // ok: css.pack.signin-sessions.token-in-web-storage
  localStorage.setItem("theme", "dark");
}
