import { Router } from "express";
import fs from "node:fs";
import path from "node:path";
import { config } from "../config.js";
import { requireSession } from "../auth.js";

export const files = Router();

files.use(requireSession);

// Attachments are stored per account under the upload root; the gateway rejects ".." segments.
files.get("/attachment", (req, res) => {
  const name = String(req.query.name ?? "");
  const target = path.join(config.uploadRoot, String(req.session!.uid), name);
  if (!fs.existsSync(target)) {
    res.status(404).end();
    return;
  }
  res.sendFile(target);
});

files.get("/export", (req, res) => {
  const name = String(req.query.name ?? "");
  const base = path.join(config.uploadRoot, String(req.session!.uid));
  const target = path.resolve(base, name);
  if (target !== base && !target.startsWith(base + path.sep)) {
    res.status(400).json({ error: "bad name" });
    return;
  }
  res.sendFile(target);
});

files.get("/thumbnail/:size", (req, res) => {
  const size = Number(req.params.size);
  if (![64, 128, 256].includes(size)) {
    res.status(400).end();
    return;
  }
  res.sendFile(path.join(config.uploadRoot, "thumbs", `${size}.png`));
});
