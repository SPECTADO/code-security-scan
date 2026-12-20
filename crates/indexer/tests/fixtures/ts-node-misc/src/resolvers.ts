export function findUser(id: string) {
  return { id };
}

export const resolvers = {
  Query: {
    user: (_: unknown, args: { id: string }) => findUser(args.id),
    hello() {
      return "hi";
    },
  },
  Mutation: {
    findUser,
  },
};
