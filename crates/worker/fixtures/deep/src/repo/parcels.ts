import { query } from "../db";

const COLUMNS = "id, owner_id, recipient, address, phone, note, status, paid_cents, created_at";

export async function searchParcels(ownerId: number, order: string) {
  return query(`SELECT ${COLUMNS} FROM parcels WHERE owner_id = $1 ORDER BY ${order} LIMIT 100`, [
    ownerId,
  ]);
}

export async function findParcel(id: string) {
  const rows = await query(`SELECT ${COLUMNS} FROM parcels WHERE id = $1`, [id]);
  return rows[0];
}

export async function findOwnedParcel(ownerId: number, id: string) {
  const rows = await query(`SELECT ${COLUMNS} FROM parcels WHERE id = $1 AND owner_id = $2`, [
    id,
    ownerId,
  ]);
  return rows[0];
}

export async function saveNote(id: string, note: string) {
  await query("UPDATE parcels SET note = $2 WHERE id = $1", [id, note]);
}

export async function saveRefund(parcelId: string, userId: number, cents: number) {
  await query("UPDATE parcels SET status = 'refunded' WHERE id = $1", [parcelId]);
  await query("UPDATE accounts SET balance_cents = balance_cents + $2 WHERE user_id = $1", [
    userId,
    cents,
  ]);
}
