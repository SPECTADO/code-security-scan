import { Resolver, Query, Args } from "@nestjs/graphql";
import { UsersService } from "./users.service";

@Resolver()
export class UsersResolver {
  constructor(private readonly users: UsersService) {}

  @Query()
  user(@Args("id") id: string) {
    return this.users.findOne(id);
  }
}
