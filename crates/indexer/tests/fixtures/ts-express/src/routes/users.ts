import { Router } from "express";
import * as users from "../controllers/users";
import { audit } from "@lib/log";
import { rateLimit } from "@lib/auth";
import { exec } from "child_process";

export const usersRouter = Router();

usersRouter.get("/", users.list);
usersRouter.post("/", rateLimit(10), async (req, res) => {
  const created = await users.create(req.body);
  audit("create", created.id);
  res.status(201).json(created);
});

usersRouter
  .route("/:id")
  .get(users.show)
  .delete(asyncHandler(async (req, res) => {
    exec("rm -rf /tmp/users/" + req.params.id);
    res.redirect(req.query.next as string);
  }));

function asyncHandler(fn: any) {
  return fn;
}
