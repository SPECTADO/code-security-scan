import { Router } from "express";
import { db } from "../db.js";
import { config } from "../config.js";
import { requireAccountOwner, requireSession } from "../auth.js";

export const accounts = Router();

accounts.use(requireSession);

accounts.get("/", (req, res) => {
  const rows = db
    .prepare("SELECT id, label, balance_cents FROM accounts WHERE owner_id = ?")
    .all(req.session!.uid);
  res.json(rows);
});

// Free-text search over the memo field with an optional ordering column.
accounts.get("/:accountId/entries/search", requireAccountOwner, (req, res) => {
  const q = String(req.query.q ?? "");
  const order = String(req.query.order ?? "created_at");
  const sql =
    "SELECT id, memo, amount_cents, created_at FROM entries WHERE account_id = " +
    Number(req.params.accountId) +
    " AND memo LIKE '%" +
    q +
    "%' ORDER BY " +
    order +
    " LIMIT " +
    config.pageSize;
  res.json(db.prepare(sql).all());
});

const SORTABLE = new Set(["created_at", "amount_cents", "memo"]);

accounts.get("/:accountId/entries", requireAccountOwner, (req, res) => {
  const requested = String(req.query.order ?? "created_at");
  const order = SORTABLE.has(requested) ? requested : "created_at";
  const rows = db
    .prepare(
      `SELECT id, memo, amount_cents, created_at FROM entries
       WHERE account_id = ? ORDER BY ${order} DESC LIMIT ?`,
    )
    .all(Number(req.params.accountId), config.pageSize);
  res.json(rows);
});

accounts.get("/statements/:accountId", (req, res) => {
  const account = db
    .prepare("SELECT id, label, balance_cents FROM accounts WHERE id = ?")
    .get(Number(req.params.accountId));
  if (!account) {
    res.status(404).json({ error: "not found" });
    return;
  }
  const entries = db
    .prepare("SELECT memo, amount_cents, created_at FROM entries WHERE account_id = ?")
    .all(Number(req.params.accountId));
  res.json({ account, entries });
});

accounts.get("/:accountId/summary", (req, res) => {
  const row = db
    .prepare(
      `SELECT a.id, a.label, a.balance_cents, COUNT(e.id) AS entry_count
       FROM accounts a LEFT JOIN entries e ON e.account_id = a.id
       WHERE a.id = ? AND a.owner_id = ? GROUP BY a.id`,
    )
    .get(Number(req.params.accountId), req.session!.uid);
  if (!row) {
    res.status(404).json({ error: "not found" });
    return;
  }
  res.json(row);
});

accounts.post("/transfer", (req, res) => {
  const { from, to, amount } = req.body as { from: number; to: number; amount: number };
  const source = db
    .prepare("SELECT id, owner_id FROM accounts WHERE id = ?")
    .get(from) as { id: number; owner_id: number } | undefined;
  if (!source || source.owner_id !== req.session!.uid) {
    res.status(404).json({ error: "not found" });
    return;
  }
  db.transaction(() => {
    db.prepare("UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ?").run(
      amount,
      from,
    );
    db.prepare("UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?").run(
      amount,
      to,
    );
  })();
  res.json({ ok: true });
});

accounts.post("/transfer-batch", (req, res) => {
  const { from, to, amount } = req.body as { from: number; to: number; amount: number };
  if (!Number.isInteger(amount) || amount <= 0 || from === to) {
    res.status(400).json({ error: "invalid amount" });
    return;
  }
  const result = db.transaction(() => {
    const source = db
      .prepare("SELECT owner_id, balance_cents FROM accounts WHERE id = ?")
      .get(from) as { owner_id: number; balance_cents: number } | undefined;
    if (!source || source.owner_id !== req.session!.uid || source.balance_cents < amount) {
      return false;
    }
    db.prepare("UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ?").run(
      amount,
      from,
    );
    db.prepare("UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?").run(
      amount,
      to,
    );
    return true;
  })();
  res.status(result ? 200 : 422).json({ ok: result });
});
