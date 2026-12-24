import { query } from "../db";

export async function findCustomers(term: string, sort: string) {
  const order = sort === "city" ? "city, name" : "name";
  const sql = "SELECT id, name, city FROM customers WHERE name ILIKE $1 ORDER BY " + order;
  return query(sql, [`%${term}%`]);
}
