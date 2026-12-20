import { Pool } from "pg";

const pool = new Pool();

export async function query(sql: string, params: unknown[] = []) {
  const result = await pool.query(sql, params);
  return result.rows;
}
