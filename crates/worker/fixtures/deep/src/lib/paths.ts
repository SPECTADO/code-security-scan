import path from "node:path";

const ATTACHMENTS = "/srv/parcel-desk/attachments";
const INVOICES = "/srv/parcel-desk/invoices";

export function attachmentPath(name: string): string {
  return path.join(ATTACHMENTS, name);
}

export function invoicePath(userId: number, name: string): string | null {
  const root = path.join(INVOICES, String(userId));
  const file = path.resolve(root, name);
  return file.startsWith(root + path.sep) ? file : null;
}
