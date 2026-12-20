import { initTRPC } from "@trpc/server";
import { findUser } from "./resolvers";

const t = initTRPC.create();
export const publicProcedure = t.procedure;

export const appRouter = t.router({
  userById: publicProcedure.input((v: unknown) => String(v)).query(({ input }) => findUser(input)),
  ping: publicProcedure.mutation(() => "pong"),
});
