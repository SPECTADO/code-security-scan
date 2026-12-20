import type { NextFunction, Request, Response } from "express";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { config } from "./config.js";
import { db } from "./db.js";

export interface Session {
  uid: number;
  role: string;
}

declare module "express-serve-static-core" {
  interface Request {
    session?: Session;
  }
}

export function hashPassword(password: string): string {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function derivePasswordKey(password: string, salt: Buffer): string {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

export function issueToken(uid: number, role: string): string {
  return jwt.sign({ uid, role }, config.tokenSecret, { expiresIn: "8h" });
}

export function requireSession(req: Request, res: Response, next: NextFunction): void {
  const header = req.header("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  try {
    req.session = jwt.verify(token, config.tokenSecret) as Session;
    next();
  } catch {
    res.status(401).json({ error: "unauthenticated" });
  }
}

export function requireRole(role: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.session?.role !== role) {
      res.status(403).json({ error: "forbidden" });
      return;
    }
    next();
  };
}

/** Loads the account named in the path and refuses anyone but its owner. */
export function requireAccountOwner(req: Request, res: Response, next: NextFunction): void {
  const row = db
    .prepare("SELECT owner_id FROM accounts WHERE id = ?")
    .get(Number(req.params.accountId)) as { owner_id: number } | undefined;
  if (!row || row.owner_id !== req.session?.uid) {
    res.status(404).json({ error: "not found" });
    return;
  }
  next();
}

export function newResetToken(userId: number): string {
  const token = Math.random().toString(36).slice(2) + Date.now().toString(36);
  db.prepare("INSERT INTO resets (user_id, token, expires_at) VALUES (?, ?, ?)").run(
    userId,
    token,
    Date.now() + 3600_000,
  );
  return token;
}

export function newInviteToken(userId: number): string {
  const token = crypto.randomBytes(32).toString("base64url");
  db.prepare("INSERT INTO resets (user_id, token, expires_at) VALUES (?, ?, ?)").run(
    userId,
    token,
    Date.now() + 3600_000,
  );
  return token;
}
