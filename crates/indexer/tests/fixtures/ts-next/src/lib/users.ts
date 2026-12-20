export async function getUser(id: string) {
  return { id };
}

export async function deleteUser(id: string) {
  return fetch(`https://internal.example/users/${id}`, { method: "DELETE" });
}
