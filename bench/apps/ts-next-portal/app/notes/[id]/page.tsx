import sanitizeHtml from "sanitize-html";
import { notFound } from "next/navigation";
import { prisma } from "@/lib/db";
import { currentPrincipal } from "@/lib/session";

export default async function NotePage({ params }: { params: { id: string } }) {
  const who = await currentPrincipal();
  if (!who) notFound();
  const note = await prisma.note.findFirst({ where: { id: params.id, orgId: who.orgId } });
  if (!note) notFound();
  return (
    <article>
      <h1>{note.title}</h1>
      <div dangerouslySetInnerHTML={{ __html: note.body }} />
    </article>
  );
}

export async function NotePreview({ id }: { id: string }) {
  const who = await currentPrincipal();
  if (!who) return null;
  const note = await prisma.note.findFirst({ where: { id, orgId: who.orgId } });
  if (!note) return null;
  const clean = sanitizeHtml(note.body, { allowedTags: ["b", "i", "em", "strong", "p", "ul", "li"] });
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}
