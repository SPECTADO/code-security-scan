import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { isApiError } from "@/api/errors";
import { WsClient, type WsClientOptions } from "@/api/ws/client";

// A scripted stand-in for the browser WebSocket. Tests drive the server side by hand.
class FakeSocket {
  static instances: FakeSocket[] = [];
  readyState = 0;
  sent: { type: string; id: string; method: string; params: unknown }[] = [];
  closedWith: number | null = null;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(
    readonly url: string,
    readonly protocols: string[],
  ) {
    FakeSocket.instances.push(this);
  }

  send(data: string) {
    this.sent.push(JSON.parse(data));
  }

  close(code = 1000) {
    this.closedWith = code;
    this.readyState = 3;
  }

  // --- server side ---
  open() {
    this.readyState = 1;
    this.onopen?.();
  }

  hello() {
    this.push({
      type: "hello",
      protocol: "css.v1",
      user_id: "u1",
      session_id: "s1",
      server_time: "2026-12-19T10:00:00Z",
      reauthenticated_until: null,
      heartbeat_secs: 25,
      limits: { max_message_bytes: 1048576, max_in_flight: 16, max_subscriptions: 64 },
    });
  }

  push(msg: unknown) {
    this.onmessage?.({ data: JSON.stringify(msg) });
  }

  reply(id: string, result: unknown) {
    this.push({ type: "response", id, ok: true, result });
  }

  fail(id: string, code: string) {
    this.push({
      type: "response",
      id,
      ok: false,
      error: { code, message: code, request_id: "req-1" },
    });
  }

  drop(code: number) {
    this.readyState = 3;
    this.onclose?.({ code });
  }

  last(method: string) {
    const m = [...this.sent].reverse().find((s) => s.method === method);
    if (!m) throw new Error(`no ${method} request sent`);
    return m;
  }
}

const latest = () => FakeSocket.instances[FakeSocket.instances.length - 1]!;

function makeClient(overrides: Partial<WsClientOptions> = {}) {
  const opts: WsClientOptions = {
    url: "wss://scan.test/api/v1/ws",
    checkSession: vi.fn(async () => "full" as const),
    onSessionEnded: vi.fn(),
    WebSocketImpl: FakeSocket as unknown as typeof WebSocket,
    random: () => 1,
    windowEvents: false,
    ...overrides,
  };
  return { client: new WsClient(opts), opts };
}

async function connected(overrides: Partial<WsClientOptions> = {}) {
  const made = makeClient(overrides);
  made.client.connect();
  latest().open();
  latest().hello();
  return { ...made, socket: latest() };
}

beforeEach(() => {
  FakeSocket.instances = [];
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("WsClient", () => {
  it("connects with the css.v1 subprotocol and reports the open state after hello", () => {
    const { client } = makeClient();
    const states: string[] = [];
    client.onState((s) => states.push(s));
    client.connect();
    expect(latest().protocols).toEqual(["css.v1"]);
    latest().open();
    expect(client.state).toBe("connecting");
    latest().hello();
    expect(client.state).toBe("open");
    expect(client.hello?.session_id).toBe("s1");
    expect(states).toEqual(["connecting", "open"]);
  });

  it("correlates responses by request id", async () => {
    const { client, socket } = await connected();
    const a = client.rpc("projects.get", { id: "p1" });
    const b = client.rpc("projects.get", { id: "p2" });
    const [ra, rb] = socket.sent;
    expect(ra!.id).not.toBe(rb!.id);
    expect(ra).toMatchObject({ type: "request", method: "projects.get", params: { id: "p1" } });
    socket.reply(rb!.id, { name: "two" });
    socket.reply(ra!.id, { name: "one" });
    await expect(a).resolves.toEqual({ name: "one" });
    await expect(b).resolves.toEqual({ name: "two" });
  });

  it("rejects with the server error code", async () => {
    const { client, socket } = await connected();
    const p = client.rpc("projects.get", { id: "p1" });
    socket.fail(socket.last("projects.get").id, "not_found");
    await expect(p).rejects.toMatchObject({ code: "not_found", requestId: "req-1" });
  });

  it("queues requests made before the socket is open", async () => {
    const { client } = makeClient();
    client.connect();
    const p = client.rpc("projects.list", {});
    expect(latest().sent).toHaveLength(0);
    latest().open();
    expect(latest().sent.map((s) => s.method)).toEqual(["projects.list"]);
    latest().reply(latest().sent[0]!.id, { items: [] });
    await expect(p).resolves.toEqual({ items: [] });
  });

  it("times out a request that gets no response", async () => {
    const { client } = await connected({ requestTimeoutMs: 1000 });
    const p = client.rpc("projects.list", {});
    const check = expect(p).rejects.toMatchObject({ code: "timeout" });
    vi.advanceTimersByTime(1001);
    await check;
  });

  it("keeps at most maxInFlight requests on the wire", async () => {
    const { client, socket } = await connected({ maxInFlight: 2 });
    const ps = [1, 2, 3].map((n) => client.rpc("projects.get", { id: `p${n}` }));
    expect(socket.sent).toHaveLength(2);
    socket.reply(socket.sent[0]!.id, {});
    expect(socket.sent).toHaveLength(3);
    expect(socket.sent[2]!.params).toEqual({ id: "p3" });
    socket.reply(socket.sent[1]!.id, {});
    socket.reply(socket.sent[2]!.id, {});
    await Promise.all(ps);
  });

  it("fails requests already sent with connection_lost when the socket drops, and resends queued ones", async () => {
    const { client, socket } = await connected({ maxInFlight: 1 });
    const sent = client.rpc("projects.get", { id: "sent" });
    const queued = client.rpc("projects.get", { id: "queued" });
    const lost = expect(sent).rejects.toMatchObject({ code: "connection_lost" });
    socket.drop(1006);
    await lost;
    vi.advanceTimersByTime(500);
    const next = latest();
    expect(next).not.toBe(socket);
    next.open();
    expect(next.sent.map((s) => s.params)).toEqual([{ id: "queued" }]);
    next.reply(next.sent[0]!.id, { ok: 1 });
    await expect(queued).resolves.toEqual({ ok: 1 });
  });

  it("reconnects with exponential backoff capped at backoffCapMs", async () => {
    const { client } = makeClient({ backoffBaseMs: 500, backoffCapMs: 4000 });
    client.connect();
    latest().open();
    latest().hello();
    const delays: number[] = [];
    for (let i = 0; i < 5; i++) {
      const before = FakeSocket.instances.length;
      latest().drop(1011);
      let waited = 0;
      while (FakeSocket.instances.length === before) {
        vi.advanceTimersByTime(100);
        waited += 100;
      }
      delays.push(waited);
      latest().open(); // opened but no hello: stays unstable, attempts keep counting
    }
    expect(delays).toEqual([500, 1000, 2000, 4000, 4000]);
  });

  it("waits at least 30 s after a 4008 flooding close", async () => {
    const { socket } = await connected();
    socket.drop(4008);
    vi.advanceTimersByTime(29_000);
    expect(FakeSocket.instances).toHaveLength(1);
    vi.advanceTimersByTime(1_000);
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it("on 4001 checks the session and ends when it is gone", async () => {
    const checkSession = vi.fn(async () => "ended" as const);
    const { client, opts, socket } = await connected({ checkSession });
    socket.drop(4001);
    await vi.runAllTimersAsync();
    expect(checkSession).toHaveBeenCalledTimes(1);
    expect(opts.onSessionEnded).toHaveBeenCalledTimes(1);
    expect(client.state).toBe("ended");
    expect(FakeSocket.instances).toHaveLength(1);
    await expect(client.rpc("projects.list", {})).rejects.toMatchObject({
      code: "unauthenticated",
    });
  });

  it("on 4001 reconnects when the session is still valid", async () => {
    const { opts, socket } = await connected();
    socket.drop(4001);
    await vi.advanceTimersByTimeAsync(600);
    expect(opts.checkSession).toHaveBeenCalledTimes(1);
    expect(opts.onSessionEnded).not.toHaveBeenCalled();
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it("treats a failed handshake (closed before open) like a possible session end", async () => {
    const checkSession = vi.fn(async () => "ended" as const);
    const { client, opts } = makeClient({ checkSession });
    client.connect();
    latest().drop(1006);
    await vi.runAllTimersAsync();
    expect(checkSession).toHaveBeenCalledTimes(1);
    expect(opts.onSessionEnded).toHaveBeenCalledTimes(1);
  });

  it("re-subscribes after every hello and routes events to the topic handler", async () => {
    const { client, socket } = await connected();
    const handler = vi.fn();
    client.subscribe("project:p1", handler);
    const sub = socket.last("events.subscribe");
    expect(sub.params).toEqual({ topic: "project:p1" });
    socket.reply(sub.id, { subscription_id: "sub-1", topic: "project:p1" });
    await vi.advanceTimersByTimeAsync(0);
    socket.push({
      type: "event",
      event: "project.updated",
      topic: "project:p1",
      subscription_id: "sub-1",
      data: { id: "p1" },
    });
    expect(handler).toHaveBeenCalledTimes(1);

    const reconnected = vi.fn();
    client.onReconnect(reconnected);
    socket.drop(1006);
    await vi.advanceTimersByTimeAsync(600);
    const next = latest();
    next.open();
    next.hello();
    expect(next.last("events.subscribe").params).toEqual({ topic: "project:p1" });
    expect(reconnected).toHaveBeenCalledTimes(1);
  });

  it("unsubscribes on the server when the last handler leaves", async () => {
    const { client, socket } = await connected();
    const off = client.subscribe("projects", () => undefined);
    socket.reply(socket.last("events.subscribe").id, {
      subscription_id: "sub-9",
      topic: "projects",
    });
    await vi.advanceTimersByTimeAsync(0);
    off();
    expect(socket.last("events.unsubscribe").params).toEqual({ subscription_id: "sub-9" });
  });

  it("asks for re-authentication once and resends the request", async () => {
    const onReauthRequired = vi.fn(async () => true);
    const { client, socket } = await connected({ onReauthRequired });
    const p = client.rpc("users.delete", { id: "u2" });
    const first = socket.last("users.delete");
    socket.fail(first.id, "reauthentication_required");
    await vi.advanceTimersByTimeAsync(0);
    expect(onReauthRequired).toHaveBeenCalledTimes(1);
    const second = socket.last("users.delete");
    expect(second.id).not.toBe(first.id);
    socket.fail(second.id, "reauthentication_required");
    const err = await p.catch((e: unknown) => e);
    expect(isApiError(err) && err.code).toBe("reauthentication_required");
    expect(onReauthRequired).toHaveBeenCalledTimes(1);
  });

  it("rejects with the original error when re-authentication is cancelled", async () => {
    const { client, socket } = await connected({ onReauthRequired: async () => false });
    const p = client.rpc("users.delete", { id: "u2" });
    socket.fail(socket.last("users.delete").id, "reauthentication_required");
    await expect(p).rejects.toMatchObject({ code: "reauthentication_required" });
  });

  it("drops a half-open socket when the heartbeat gets no pong", async () => {
    const { socket } = await connected({ heartbeatMs: 1000, pongTimeoutMs: 500 });
    vi.advanceTimersByTime(1000);
    expect(socket.last("system.ping")).toBeTruthy();
    vi.advanceTimersByTime(500);
    expect(socket.closedWith).toBe(3000);
    await vi.advanceTimersByTimeAsync(600);
    expect(FakeSocket.instances.length).toBeGreaterThan(1);
  });

  it("disconnect() closes normally, fails pending requests and does not reconnect", async () => {
    const { client, socket } = await connected();
    const p = client.rpc("projects.list", {});
    client.disconnect();
    await expect(p).rejects.toMatchObject({ code: "connection_lost" });
    expect(socket.closedWith).toBe(1000);
    vi.advanceTimersByTime(60_000);
    expect(FakeSocket.instances).toHaveLength(1);
    expect(client.state).toBe("idle");
  });

  it("ignores frames that are not valid protocol JSON", async () => {
    const { client, socket } = await connected();
    const p = client.rpc("projects.list", {});
    socket.onmessage?.({ data: "not json" });
    socket.onmessage?.({ data: JSON.stringify({ type: "mystery" }) });
    socket.reply(socket.last("projects.list").id, { items: [] });
    await expect(p).resolves.toEqual({ items: [] });
  });
});
