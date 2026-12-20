import jwt from "jsonwebtoken";
import { jwtVerify } from "jose";
import { cookies } from "next/headers";

export interface Principal {
  sub: string;
  orgId: string;
  role: "member" | "admin";
}

const key = new TextEncoder().encode(process.env.SESSION_KEY ?? "");

export async function currentPrincipal(): Promise<Principal | null> {
  const raw = cookies().get("session")?.value;
  if (!raw) return null;
  try {
    const { payload } = await jwtVerify(raw, key, { algorithms: ["HS256"] });
    return payload as unknown as Principal;
  } catch {
    return null;
  }
}

export function principalFromBearer(header: string | null): Principal | null {
  if (!header?.startsWith("Bearer ")) return null;
  const decoded = jwt.decode(header.slice(7));
  if (!decoded || typeof decoded === "string") return null;
  return decoded as unknown as Principal;
}
