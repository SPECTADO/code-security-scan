import type { NextFunction, Request, Response } from "express";
import { query } from "../db";

export async function loadSession(req: Request, _res: Response, next: NextFunction) {
  const cookie = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie ?? "");
  if (cookie) {
    const rows = await query(
      "SELECT u.id, u.email, u.staff FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1 AND s.expires_at > now()",
      [cookie[1]],
    );
    (req as any).user = rows[0];
  }
  next();
}

export function requireUser(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user) return res.status(401).end();
  next();
}

export function requireStaff(req: Request, res: Response, next: NextFunction) {
  if (!(req as any).user?.staff) return res.status(403).end();
  next();
}
