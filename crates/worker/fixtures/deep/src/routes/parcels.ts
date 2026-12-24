import type { Request, Response } from "express";
import { refundAmount } from "../lib/pricing";
import { findOwnedParcel, findParcel, saveNote, saveRefund, searchParcels } from "../repo/parcels";

export async function listParcels(req: Request, res: Response) {
  const user = (req as any).user;
  const order = String(req.query.order ?? "created_at");
  res.json(await searchParcels(user.id, order));
}

export async function showParcel(req: Request, res: Response) {
  const parcel = await findParcel(req.params.id);
  if (!parcel) return res.status(404).end();
  res.json({
    id: parcel.id,
    recipient: parcel.recipient,
    address: parcel.address,
    phone: parcel.phone,
    note: parcel.note,
  });
}

export async function updateNote(req: Request, res: Response) {
  const user = (req as any).user;
  const parcel = await findOwnedParcel(user.id, req.params.id);
  if (!parcel) return res.status(404).end();
  await saveNote(parcel.id, String(req.body.note ?? "").slice(0, 500));
  res.status(204).end();
}

export async function refundParcel(req: Request, res: Response) {
  const user = (req as any).user;
  const parcel = await findOwnedParcel(user.id, req.params.id);
  if (!parcel || parcel.status !== "lost") return res.status(409).end();
  const amount = refundAmount(parcel.paid_cents, Number(req.body.amount_cents));
  await saveRefund(parcel.id, user.id, amount);
  res.json({ refunded_cents: amount });
}
