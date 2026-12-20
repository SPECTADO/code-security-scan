export function audit(action: string, id: unknown) {
  console.log(format(action, id));
}

function format(action: string, id: unknown) {
  return `${action}:${String(id)}`;
}
