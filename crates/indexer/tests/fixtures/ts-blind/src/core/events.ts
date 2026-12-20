type Listener = (payload: string) => void;

export class EventBus {
  private listeners: Listener[] = [];

  on(fn: Listener) {
    this.listeners.push(fn);
  }

  emit(payload: string) {
    for (const l of this.listeners) l(payload);
    this.trace(payload);
  }

  private trace(payload: string) {
    return payload.length;
  }
}

export const bus = new EventBus();
