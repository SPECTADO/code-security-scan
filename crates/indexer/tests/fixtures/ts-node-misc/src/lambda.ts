import { findUser } from "./resolvers";

export const handler = async (event: { id: string }) => {
  return findUser(event.id);
};
