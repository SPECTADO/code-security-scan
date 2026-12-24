import type { Request, Response } from "express";
import { renderPreview, sendToPrinter } from "../lib/printer";

export async function printLabel(req: Request, res: Response) {
  const printer = String(req.body.printer ?? "front-desk");
  const copies = Number(req.body.copies ?? 1);
  await sendToPrinter(printer, copies, "/var/labels/current.pdf");
  res.status(202).end();
}

export async function previewLabel(req: Request, res: Response) {
  const text = String(req.body.text ?? "").slice(0, 200);
  const image = await renderPreview(text);
  res.type("png").send(image);
}
