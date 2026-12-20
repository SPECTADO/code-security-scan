import { getUser, deleteUser } from "@/lib/users";

export async function GET(req: Request, ctx: { params: { id: string } }) {
  return Response.json(await getUser(ctx.params.id));
}

export const DELETE = async (req: Request, ctx: { params: { id: string } }) => {
  await deleteUser(ctx.params.id);
  return new Response(null, { status: 204 });
};
