import { BaseRepo } from "./types";

export class SqlRepo extends BaseRepo {
  async find(id: string) {
    return this.run(`select ${id}`);
  }
  private run(sql: string) {
    return sql;
  }
}
