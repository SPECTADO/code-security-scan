import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let wsState = "open";
const health = vi.fn();

vi.mock("@/api/connection", () => ({ useConnectionState: () => wsState }));
vi.mock("@/api/rest", () => ({ rest: { health: () => health() } }));

import { useLinkStatus } from "@/api/linkStatus";

function setOnline(value: boolean) {
  Object.defineProperty(navigator, "onLine", { configurable: true, get: () => value });
  window.dispatchEvent(new Event(value ? "online" : "offline"));
}

describe("useLinkStatus", () => {
  beforeEach(() => {
    wsState = "open";
    health.mockReset();
    health.mockResolvedValue({ status: "ok", version: "1.2.3", database: true });
    setOnline(true);
  });
  afterEach(() => setOnline(true));

  it("is live with the server version while the socket is open", async () => {
    const { result } = renderHook(() => useLinkStatus());
    expect(result.current.status).toBe("live");
    await waitFor(() => expect(result.current.apiVersion).toBe("1.2.3"));
  });

  it("reports no internet when the device is offline, without probing the server", async () => {
    wsState = "reconnecting";
    const { result } = renderHook(() => useLinkStatus());
    act(() => setOnline(false));
    expect(result.current.status).toBe("no_internet");
    expect(health).toHaveBeenCalledTimes(1); // the probe from before going offline only
  });

  it("reports the server offline when the network is up but the health check fails", async () => {
    wsState = "reconnecting";
    health.mockRejectedValue(new Error("network_error"));
    const { result } = renderHook(() => useLinkStatus());
    await waitFor(() => expect(result.current.status).toBe("server_offline"));
  });

  it("treats a degraded health answer as server offline", async () => {
    wsState = "reconnecting";
    health.mockResolvedValue({ status: "degraded", version: "1.2.3", database: false });
    const { result } = renderHook(() => useLinkStatus());
    await waitFor(() => expect(result.current.status).toBe("server_offline"));
  });

  it("stays on reconnecting while the server answers the health check", async () => {
    wsState = "reconnecting";
    const { result } = renderHook(() => useLinkStatus());
    await waitFor(() => expect(health).toHaveBeenCalled());
    expect(result.current.status).toBe("reconnecting");
  });
});
