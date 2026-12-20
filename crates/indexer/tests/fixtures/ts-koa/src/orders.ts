import { Sequelize } from "sequelize";

const sequelize = new Sequelize("sqlite::memory:");

export async function listOrders(status: string) {
  return sequelize.query("SELECT * FROM orders WHERE status = '" + status + "'");
}
