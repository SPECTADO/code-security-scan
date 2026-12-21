import express, { Request, Response } from "express";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const router = express.Router();

interface OrderRow {
  id: number;
  customer: string;
  total: number;
}

function formatTotal(total: number): string {
  return (total / 100).toFixed(2);
}

router.get("/orders/search", async (req: Request, res: Response) => {
  const customer = String(req.query.customer ?? "");
  if (customer.length === 0) {
    res.status(400).json({ error: "customer required" });
    return;
  }
  const sql = "SELECT id, customer, total FROM orders WHERE customer = '" + customer + "'";
  const result = await pool.query<OrderRow>(sql);
  const rows = result.rows.map((r) => ({ ...r, total: formatTotal(r.total) }));
  res.json({ orders: rows });
});

export default router;
