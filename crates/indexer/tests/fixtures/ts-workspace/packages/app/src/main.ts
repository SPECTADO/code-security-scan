import express from "express";
import { slug, hashPassword } from "@acme/core";
import { hashPassword as hash2 } from "@acme/core/crypto";

const app = express();
app.post("/signup", (req, res) => {
  res.json({ user: slug(req.body.name), pw: hashPassword(req.body.pw), again: hash2("x") });
});
