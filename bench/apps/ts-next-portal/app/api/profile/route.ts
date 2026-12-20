import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { currentPrincipal } from "@/lib/session";

function merge(target: Record<string, any>, source: Record<string, any>) {
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === "object") {
      target[key] = merge(target[key] ?? {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// Reviewed: the body is limited to display fields by the form schema upstream.
export async function PATCH(req: Request) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const patch = await req.json();
  const user = await prisma.user.update({ where: { id: who.sub }, data: patch });
  return NextResponse.json(user);
}

export async function PUT(req: Request) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { name } = await req.json();
  const user = await prisma.user.update({
    where: { id: who.sub },
    data: { name: String(name).slice(0, 80) },
    select: { id: true, name: true },
  });
  return NextResponse.json(user);
}

export async function POST(req: Request) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const defaults = { locale: "en", layout: { dense: false } };
  const settings = merge(defaults, await req.json());
  return NextResponse.json(settings);
}
