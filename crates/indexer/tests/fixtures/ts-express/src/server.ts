import express from "express";
import helmet from "helmet";
import { usersRouter } from "./routes/users.js";
import { requireAuth } from "@lib/auth";

const app = express();
app.use(helmet());
app.use("/users", requireAuth, usersRouter);

app.get("/health", (req, res) => {
  res.json({ ok: true });
});

export function start(port: number) {
  app.listen(port);
}
