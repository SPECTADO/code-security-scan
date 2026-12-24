import { createHash, randomBytes, scrypt } from "node:crypto";
import { promisify } from "node:util";

const derive = promisify(scrypt) as (p: string, s: Buffer, n: number) => Promise<Buffer>;

export function newResetToken(): string {
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await derive(password, salt, 32);
  return `${salt.toString("hex")}:${key.toString("hex")}`;
}

export function cacheTag(body: string): string {
  return createHash("md5").update(body).digest("hex");
}
