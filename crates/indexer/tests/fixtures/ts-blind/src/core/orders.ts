import { bus } from "./events";
import { createCache, type Cache } from "./cache";
import * as money from "./money";

export class OrderService {
  private cache: Cache;

  constructor() {
    this.cache = createCache();
  }

  async total(id: string) {
    const hit = this.cache.get(id);
    if (hit) return Number(hit);
    const value = money.round(await this.fetchTotal(id));
    this.cache.set(id, String(value));
    bus.emit(`total:${id}`);
    return value;
  }

  private async fetchTotal(id: string) {
    return id.length * 10.5;
  }
}

export const orders = new OrderService();
