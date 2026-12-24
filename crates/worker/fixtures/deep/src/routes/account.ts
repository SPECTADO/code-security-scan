import type { Request, Response } from "express";
import { hashPassword, newResetToken } from "../lib/tokens";
import { sendMail } from "../lib/mail";
import { query } from "../db";

export async function requestReset(req: Request, res: Response) {
  const email = String(req.body.email ?? "").toLowerCase();
  const [user] = await query("SELECT id FROM users WHERE email = $1", [email]);
  if (user) {
    const token = newResetToken();
    await query(
      "INSERT INTO resets (user_id, token, expires_at) VALUES ($1, $2, now() + interval '1 hour')",
      [user.id, token],
    );
    await sendMail(email, "Password reset", `https://parcels.example/reset?token=${token}`);
  }
  res.status(202).end();
}

export async function resetPassword(req: Request, res: Response) {
  const [reset] = await query(
    "DELETE FROM resets WHERE token = $1 AND expires_at > now() RETURNING user_id",
    [String(req.body.token ?? "")],
  );
  if (!reset) return res.status(400).end();
  const hash = await hashPassword(String(req.body.password ?? ""));
  await query("UPDATE users SET password_hash = $2 WHERE id = $1", [reset.user_id, hash]);
  res.status(204).end();
}
