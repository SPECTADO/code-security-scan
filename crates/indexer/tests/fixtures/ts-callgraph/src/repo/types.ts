export interface Repository {
  find(id: string): Promise<string>;
  save(value: string): Promise<void>;
}

export abstract class BaseRepo implements Repository {
  abstract find(id: string): Promise<string>;
  async save(value: string): Promise<void> {
    this.log(value);
  }
  protected log(value: string) {
    return value;
  }
}
