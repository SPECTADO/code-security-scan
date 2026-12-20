import type { Repository } from "./types";

export class MemoryRepo implements Repository {
  private items = new Map<string, string>();
  async find(id: string) {
    return this.items.get(id) ?? "";
  }
  async save(value: string) {
    this.items.set(value, value);
  }
}
