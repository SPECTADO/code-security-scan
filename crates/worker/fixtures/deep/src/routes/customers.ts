import type { Request, Response } from "express";
import { findCustomers } from "../repo/customers";

export async function searchCustomers(req: Request, res: Response) {
  const term = String(req.query.q ?? "");
  const sort = String(req.query.sort ?? "name");
  res.json(await findCustomers(term, sort));
}
