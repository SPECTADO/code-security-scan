export interface Cache {
  get(key: string): string | undefined;
  set(key: string, value: string): void;
}

export class LruCache implements Cache {
  private map = new Map<string, string>();
  get(key: string) {
    return this.map.get(key);
  }
  set(key: string, value: string) {
    this.evict();
    this.map.set(key, value);
  }
  private evict() {
    if (this.map.size > 100) this.map.clear();
  }
}

export function createCache(): Cache {
  return new LruCache();
}
