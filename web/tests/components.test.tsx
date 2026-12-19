import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "@/app/App";
import { ToastProvider } from "@/components/feedback/Toaster";
import { Donut } from "@/components/viz/Donut";
import { ProgressRing } from "@/components/viz/ProgressRing";

describe("Donut", () => {
  it("draws one arc per non-zero segment and describes all segments", () => {
    const { container } = render(
      <Donut
        label="Team"
        segments={[
          { label: "Resolver", value: 2, className: "a" },
          { label: "Reader", value: 0, className: "b" },
          { label: "Admin", value: 1, className: "c" },
        ]}
      />,
    );
    expect(
      screen.getByRole("img", { name: "Team. Resolver: 2, Reader: 0, Admin: 1" }),
    ).toBeTruthy();
    expect(container.querySelectorAll("path")).toHaveLength(2);
  });

  it("draws a full circle for a single segment", () => {
    const { container } = render(
      <Donut label="All" segments={[{ label: "Admin", value: 3, className: "x" }]} />,
    );
    expect(container.querySelectorAll("path")).toHaveLength(0);
    expect(container.querySelectorAll("circle.x")).toHaveLength(1);
  });
});

describe("ProgressRing", () => {
  it("prints the value unless told not to", () => {
    const { container, rerender } = render(<ProgressRing value={2} max={4} label="Ready" />);
    expect(container.textContent).toBe("2/4");
    rerender(<ProgressRing value={2} max={4} label="Ready" showValue={false} />);
    expect(container.textContent).toBe("");
    expect(screen.getByRole("img", { name: "Ready" })).toBeTruthy();
  });
});

describe("insecure transport warning", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve(insecure: boolean) {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const path = new URL(String(input), "https://scan.test").pathname;
        const body =
          path === "/api/v1/config"
            ? {
                insecure_transport_allowed: insecure,
                supported_locales: ["en", "cs"],
                ws_path: "/api/v1/ws",
                ws_protocol: "css.v1",
                reauth_window_secs: 300,
              }
            : path === "/api/v1/setup/status"
              ? { initialized: true, supported_locales: ["en", "cs"] }
              : { code: "unauthenticated", message: "unauthenticated", request_id: "r" };
        const status = path === "/api/v1/me" ? 401 : 200;
        return new Response(JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        });
      }),
    );
  }

  it("is shown on the sign-in page when the server allows insecure transport", async () => {
    serve(true);
    window.history.replaceState(null, "", "/sign-in");
    render(<App />);
    const bar = await screen.findByTestId("insecure-transport-bar");
    expect(bar.getAttribute("role")).toBe("alert");
    expect(bar.querySelector("button")).toBeNull(); // not dismissible
  });

  it("is also shown when the page itself is plain http (jsdom serves http://localhost)", async () => {
    serve(false);
    window.history.replaceState(null, "", "/sign-in");
    render(<App />);
    await waitFor(() => expect(document.getElementById("sign-in-form")).not.toBeNull());
    expect(screen.getByTestId("insecure-transport-bar").textContent).toMatch(/http/i);
  });
});

describe("Toaster placement", () => {
  it("sits at the top on phones (bottom sheets keep their buttons) and bottom right from sm", () => {
    render(
      <ToastProvider closeLabel="Close">
        <span />
      </ToastProvider>,
    );
    const classes = screen.getByTestId("toaster").className.split(/\s+/);
    expect(classes).toContain("top-0");
    expect(classes).not.toContain("bottom-0");
    expect(classes).toEqual(expect.arrayContaining(["sm:top-auto", "sm:bottom-0", "sm:items-end"]));
  });
});
