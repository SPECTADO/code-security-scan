import { Injectable } from "@nestjs/common";
import { Cron } from "@nestjs/schedule";
import { DataSource } from "typeorm";

@Injectable()
export class UsersService {
  constructor(private readonly ds: DataSource) {}

  findOne(id: string) {
    return this.ds.query(`SELECT * FROM users WHERE id = '${id}'`);
  }

  create(name: string) {
    return this.ds.query("INSERT INTO users (name) VALUES ($1)", [name]);
  }

  sync(data: unknown) {
    return this.findOne(String(data));
  }

  @Cron("0 * * * *")
  cleanup() {
    return this.ds.query("DELETE FROM sessions");
  }
}
