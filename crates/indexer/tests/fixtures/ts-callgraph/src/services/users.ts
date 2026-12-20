import { Repository } from "../repo/types";
import { SqlRepo, InMemory } from "../repo";
import format from "./format";
import * as text from "./text";

export class UserService {
  constructor(private readonly repo: Repository) {}

  async get(id: string) {
    const raw = await this.repo.find(id);
    return format(text.normalise(raw));
  }

  async rename(id: string, name: string) {
    await this.repo.save(name);
    return this.get(id);
  }
}

export function makeService(test: boolean) {
  const repo = test ? new InMemory() : new SqlRepo();
  const direct = new SqlRepo();
  direct.find("1");
  return new UserService(repo);
}

export const helpers = {
  greet(name: string) {
    return text.normalise(name);
  },
  shout: (name: string) => helpers.greet(name).toUpperCase(),
};
