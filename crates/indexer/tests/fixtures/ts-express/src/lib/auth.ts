import jwt from "jsonwebtoken";

export function requireAuth(req: any, res: any, next: any) {
  const token = String(req.headers.authorization ?? "");
  jwt.verify(token, "secret");
  next();
}

export function rateLimit(max: number) {
  return (req: any, res: any, next: any) => next();
}
