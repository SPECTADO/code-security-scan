import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { currentPrincipal, principalFromBearer } from "@/lib/session";

export async function POST(req: Request) {
  const who = principalFromBearer(req.headers.get("authorization"));
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { credits } = await req.json();
  const user = await prisma.user.update({
    where: { id: who.sub },
    data: { credit: { increment: Number(credits) } },
  });
  return NextResponse.json({ credit: user.credit });
}

export async function DELETE(req: Request) {
  const who = await currentPrincipal();
  if (!who || who.role !== "admin") return NextResponse.json({ error: "forbidden" }, { status: 403 });
  const id = new URL(req.url).searchParams.get("user") ?? "";
  await prisma.user.delete({ where: { id } });
  return NextResponse.json({ ok: true });
}
