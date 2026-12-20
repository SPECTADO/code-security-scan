import express, { Request, Response } from "express";
import { orders } from "../core/orders";
import { format } from "../core/money";
import { bus } from "../core/events";

const app = express();

bus.on((p) => console.log(p));

async function getTotal(req: Request, res: Response) {
  const value = await orders.total(req.params.id);
  res.send(format(value));
}

app.get("/orders/:id/total", getTotal);

export default app;
