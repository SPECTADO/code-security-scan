// ADR 0056: with LLM_LOCALHOST_IS_DOCKER_HOST on, the connector form says under the address that
// a loopback address goes to the machine that runs Docker; off, or for any other host, it says
// nothing.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { PublicConfig } from "@/api/types";
import { ToastProvider } from "@/components/feedback/Toaster";
import { ConnectorDialog } from "@/features/admin/llm/ConnectorDialog";
import { isLoopbackUrl } from "@/features/admin/llm/logic";
import { I18nProvider } from "@/i18n";

const session = vi.hoisted(() => ({ config: null as PublicConfig | null }));
vi.mock("@/app/session", () => ({ usePublicConfig: () => session.config }));

beforeAll(() => {
  // Radix measures elements; jsdom has no ResizeObserver.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

function config(on: boolean): PublicConfig {
  return {
    insecure_transport_allowed: false,
    supported_locales: ["en", "cs"],
    ws_path: "/api/v1/ws",
    ws_protocol: "css.v1",
    reauth_window_secs: 600,
    llm_localhost_is_docker_host: on,
  };
}

function Providers({ children, locale }: { children: ReactNode; locale: "en" | "cs" }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <ToastProvider closeLabel="Close">
          <MemoryRouter>{children}</MemoryRouter>
        </ToastProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}

function open(locale: "en" | "cs" = "en") {
  render(
    <Providers locale={locale}>
      <ConnectorDialog open connector={null} onClose={() => undefined} />
    </Providers>,
  );
  const url = document.getElementById("lc-url") as HTMLInputElement;
  return (value: string) => fireEvent.change(url, { target: { value } });
}

describe("loopback LLM address routed to the Docker host", () => {
  beforeEach(() => {
    session.config = null;
  });

  it("recognises exactly localhost, 127.0.0.1 and [::1]", () => {
    for (const u of [
      "http://localhost:11434",
      "http://LOCALHOST:11434/v1",
      "http://127.0.0.1:8080",
      "http://[::1]:1234",
      " https://localhost ",
    ]) {
      expect(isLoopbackUrl(u), u).toBe(true);
    }
    for (const u of [
      "http://ollama:11434",
      "http://127.0.0.2:11434",
      "http://localhost.example.com",
      "http://host.docker.internal:11434",
      "https://api.openai.com/v1",
      "localhost:11434",
      "",
    ]) {
      expect(isLoopbackUrl(u), u).toBe(false);
    }
  });

  it("shows the note under a loopback address when the setting is on", () => {
    session.config = config(true);
    const type = open();
    expect(screen.queryByTestId("lc-url-docker-host")).toBeNull();
    type("http://localhost:11434");
    const note = screen.getByTestId("lc-url-docker-host");
    expect(note.textContent).toContain("routed to the machine that runs Docker");
    expect(document.getElementById("lc-url")?.getAttribute("aria-describedby")).toContain(
      "lc-url-docker",
    );
    type("https://api.openai.com/v1");
    expect(screen.queryByTestId("lc-url-docker-host")).toBeNull();
  });

  it("says it in Czech", () => {
    session.config = config(true);
    open("cs")("http://127.0.0.1:11434");
    expect(screen.getByTestId("lc-url-docker-host").textContent).toContain(
      "směruje na počítač, na kterém běží Docker",
    );
  });

  it("shows nothing when the setting is off or the configuration is not loaded", () => {
    for (const c of [config(false), null]) {
      session.config = c;
      const type = open();
      type("http://localhost:11434");
      expect(screen.queryByTestId("lc-url-docker-host")).toBeNull();
      cleanup();
    }
  });
});
