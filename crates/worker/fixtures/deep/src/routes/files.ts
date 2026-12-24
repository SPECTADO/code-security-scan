import type { Request, Response } from "express";
import { attachmentPath, invoicePath } from "../lib/paths";

export function downloadAttachment(req: Request, res: Response) {
  const file = attachmentPath(String(req.query.name ?? ""));
  res.sendFile(file, { dotfiles: "allow" });
}

export function downloadInvoice(req: Request, res: Response) {
  const user = (req as any).user;
  const file = invoicePath(user.id, String(req.query.name ?? ""));
  if (!file) return res.status(400).end();
  res.sendFile(file);
}
