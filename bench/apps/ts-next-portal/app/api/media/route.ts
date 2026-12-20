import { NextResponse } from "next/server";
import { currentPrincipal } from "@/lib/session";

const CDN_HOSTS = new Set(["assets.teamdesk-cdn.example", "img.teamdesk-cdn.example"]);

export async function GET(req: Request) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const src = new URL(req.url).searchParams.get("src") ?? "";
  const upstream = await fetch(src);
  return new NextResponse(upstream.body, {
    headers: { "content-type": upstream.headers.get("content-type") ?? "application/octet-stream" },
  });
}

export async function POST(req: Request) {
  const who = await currentPrincipal();
  if (!who) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { src } = await req.json();
  let target: URL;
  try {
    target = new URL(String(src));
  } catch {
    return NextResponse.json({ error: "bad url" }, { status: 400 });
  }
  if (target.protocol !== "https:" || !CDN_HOSTS.has(target.hostname)) {
    return NextResponse.json({ error: "host not allowed" }, { status: 400 });
  }
  const upstream = await fetch(target, { redirect: "manual" });
  return new NextResponse(upstream.body, { status: upstream.status });
}
