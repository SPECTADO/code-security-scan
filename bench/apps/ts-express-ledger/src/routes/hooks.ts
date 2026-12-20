import { Router } from "express";
import crypto from "node:crypto";
import { execFile, exec } from "node:child_process";
import { config } from "../config.js";
import { requireRole, requireSession } from "../auth.js";
import { newResetToken } from "../auth.js";

export const hooks = Router();

hooks.use(requireSession);

hooks.post("/ping", async (req, res) => {
  const target = String(req.body.url ?? "");
  const response = await fetch(target, { method: "POST", body: JSON.stringify({ ping: true }) });
  res.json({ status: response.status });
});

hooks.post("/ping-registered", async (req, res) => {
  let url: URL;
  try {
    url = new URL(String(req.body.url ?? ""));
  } catch {
    res.status(400).json({ error: "bad url" });
    return;
  }
  if (url.protocol !== "https:" || !config.allowedHooks.includes(url.hostname)) {
    res.status(400).json({ error: "host not registered" });
    return;
  }
  const response = await fetch(url, { method: "POST", redirect: "error" });
  res.json({ status: response.status });
});

hooks.post("/incoming", (req, res) => {
  const given = Buffer.from(String(req.header("x-signature") ?? ""), "hex");
  const expected = crypto
    .createHmac("sha256", config.webhookSecret)
    .update(JSON.stringify(req.body))
    .digest();
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    res.status(401).end();
    return;
  }
  res.status(202).end();
});

hooks.post("/report", requireRole("admin"), (req, res) => {
  const format = String(req.body.format ?? "csv");
  exec(`ledger-export --format ${format} --out /tmp/report.out`, (err) => {
    res.status(err ? 500 : 200).end();
  });
});

hooks.post("/render", requireRole("admin"), (req, res) => {
  const format = String(req.body.format ?? "csv");
  if (!["csv", "json", "xlsx"].includes(format)) {
    res.status(400).end();
    return;
  }
  execFile("ledger-export", ["--format", format, "--out", "/tmp/report.out"], (err) => {
    res.status(err ? 500 : 200).end();
  });
});

hooks.post("/forgot", (req, res) => {
  const token = newResetToken(Number(req.body.userId));
  res.json({ sent: token.length > 0 });
});
