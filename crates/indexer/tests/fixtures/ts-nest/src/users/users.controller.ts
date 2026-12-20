import { Controller, Get, Post, Param, Body, UseGuards } from "@nestjs/common";
import { MessagePattern } from "@nestjs/microservices";
import { AuthGuard } from "./auth.guard";
import { UsersService } from "./users.service";

@Controller("users")
@UseGuards(AuthGuard)
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get(":id")
  findOne(@Param("id") id: string) {
    return this.users.findOne(id);
  }

  @Post()
  create(@Body() body: { name: string }) {
    return this.users.create(body.name);
  }

  @MessagePattern({ cmd: "user.sync" })
  sync(data: unknown) {
    return this.users.sync(data);
  }
}
