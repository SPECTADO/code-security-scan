import { createHash } from "node:crypto";

export function hashPassword(value: string) {
  return createHash("md5").update(value).digest("hex");
}
