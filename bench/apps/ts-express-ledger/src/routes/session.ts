import { Router } from "express";
import serialize from "node-serialize";
import { hashPassword, issueToken } from "../auth.js";
import { db } from "../db.js";

export const session = Router();

session.post("/login", (req, res) => {
  const { email, password } = req.body as { email: string; password: string };
  const user = db
    .prepare("SELECT id, role, pw_hash FROM users WHERE email = ?")
    .get(email) as { id: number; role: string; pw_hash: string } | undefined;
  if (!user || user.pw_hash !== hashPassword(password)) {
    res.status(401).json({ error: "invalid credentials" });
    return;
  }
  res.json({ token: issueToken(user.id, user.role) });
});

session.get("/preferences", (req, res) => {
  const raw = String(req.cookies?.prefs ?? "");
  const prefs = serialize.unserialize(Buffer.from(raw, "base64").toString("utf8"));
  res.json({ theme: prefs?.theme ?? "light" });
});

session.get("/layout", (req, res) => {
  const raw = String(req.cookies?.layout ?? "");
  let layout: { columns?: unknown } = {};
  try {
    layout = JSON.parse(Buffer.from(raw, "base64").toString("utf8"));
  } catch {
    layout = {};
  }
  const columns = Array.isArray(layout.columns)
    ? layout.columns.filter((c): c is string => typeof c === "string").slice(0, 12)
    : [];
  res.json({ columns });
});
