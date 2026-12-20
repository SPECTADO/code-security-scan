import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { currentPrincipal } from "@/lib/session";

type Ctx = { params: { id: string } };

export async function GET(_req: Request, { params }: Ctx) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const note = await prisma.note.findUnique({ where: { id: params.id } });
  if (!note) return NextResponse.json({ error: "not found" }, { status: 404 });
  return NextResponse.json(note);
}

export async function PUT(req: Request, { params }: Ctx) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { title, body } = await req.json();
  const result = await prisma.note.updateMany({
    where: { id: params.id, orgId: who.orgId, ownerId: who.sub },
    data: { title: String(title), body: String(body) },
  });
  return NextResponse.json({ updated: result.count });
}
