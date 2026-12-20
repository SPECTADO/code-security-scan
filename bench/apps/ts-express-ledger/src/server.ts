import cookieParser from "cookie-parser";
import express from "express";
import { accounts } from "./routes/accounts.js";
import { files } from "./routes/files.js";
import { hooks } from "./routes/hooks.js";
import { session } from "./routes/session.js";
import { config } from "./config.js";

const app = express();
app.use(express.json({ limit: "256kb" }));
app.use(cookieParser());

app.get("/healthz", (_req, res) => {
  res.json({ ok: true });
});

app.use("/session", session);
app.use("/accounts", accounts);
app.use("/files", files);
app.use("/hooks", hooks);

app.listen(config.port, () => {
  console.log(`listening on ${config.port}`);
});
