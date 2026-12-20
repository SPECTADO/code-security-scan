"use server";

import { deleteUser } from "@/lib/users";

export async function purge(id: string) {
  await deleteUser(id);
}

export async function rename(id: string, name: string) {
  return { id, name };
}
