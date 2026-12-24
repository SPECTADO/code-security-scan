import type { Request, Response } from "express";
import { escapeHtml, formatWeight, statusLabel } from "../lib/format";
import { cacheTag } from "../lib/tokens";
import { query } from "../db";

const RATES = [
  { grams: 1000, cents: 590 },
  { grams: 5000, cents: 990 },
  { grams: 20000, cents: 1890 },
];

export function health(_req: Request, res: Response) {
  res.send("ok");
}

export function rateTable(req: Request, res: Response) {
  const body = JSON.stringify(RATES.map((r) => ({ up_to: formatWeight(r.grams), cents: r.cents })));
  const tag = cacheTag(body);
  if (req.headers["if-none-match"] === tag) return res.status(304).end();
  res.set("etag", tag).type("json").send(body);
}

export async function trackingPage(req: Request, res: Response) {
  const code = String(req.query.code ?? "");
  const [parcel] = await query("SELECT status FROM parcels WHERE tracking_code = $1", [code]);
  const status = parcel ? statusLabel(parcel.status) : "not found";
  res.type("html").send(`<h1>Parcel ${escapeHtml(code)}</h1><p>Status: ${status}</p>`);
}
