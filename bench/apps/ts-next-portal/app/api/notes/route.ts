import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { currentPrincipal } from "@/lib/session";

export async function GET(req: Request) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const term = new URL(req.url).searchParams.get("q") ?? "";
  const rows = await prisma.$queryRawUnsafe(
    `SELECT id, title FROM "Note" WHERE "orgId" = '${who.orgId}' AND title ILIKE '%${term}%' LIMIT 50`,
  );
  return NextResponse.json(rows);
}

export async function POST(req: Request) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { title, body } = await req.json();
  const note = await prisma.note.create({
    data: { title: String(title), body: String(body), orgId: who.orgId, ownerId: who.sub },
  });
  return NextResponse.json(note, { status: 201 });
}
