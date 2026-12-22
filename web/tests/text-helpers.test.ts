import { describe, expect, it } from "vitest";
import { bufferToB64url } from "@/api/webauthn";
import { formatUsd, microsToText } from "@/features/admin/scan-settings/money";
import { buildQuery, EMPTY_FILTERS, PER_PAGE } from "@/features/findings/logic";
import { groupThousands, trimChar, trimEndChar } from "@/lib/text";
import { repoShortName } from "@/lib/utils";

const HOSTILE = 200_000;
const fast = (fn: () => void) => {
  const t = performance.now();
  fn();
  expect(performance.now() - t).toBeLessThan(500);
};

describe("trimEndChar / trimChar", () => {
  it("behaves like the regular expressions they replace", () => {
    for (const s of ["", "=", "abc", "abc==", "==abc==", "a=b=", "///", "/a/b//"]) {
      expect(trimEndChar(s, "=")).toBe(s.replace(/=+$/, ""));
      expect(trimEndChar(s, "/")).toBe(s.replace(/\/+$/, ""));
      expect(trimChar(s, "/")).toBe(s.replace(/^\/+|\/+$/g, ""));
    }
  });
  it("finishes fast on a long hostile input", () => {
    const s = `${"=".repeat(HOSTILE)}x`;
    fast(() => expect(trimEndChar(s, "=")).toBe(s));
    const p = `${"/".repeat(HOSTILE)}x${"/".repeat(HOSTILE)}y`;
    fast(() => expect(trimChar(p, "/")).toBe(p.slice(HOSTILE)));
  });
});

describe("groupThousands", () => {
  it("matches the lookahead regular expression", () => {
    for (const s of ["0", "12", "123", "1234", "12345", "123456", "1234567", "123456789012"]) {
      expect(groupThousands(s, "|")).toBe(s.replace(/\B(?=(\d{3})+(?!\d))/g, "|"));
    }
  });
});

describe("callers keep their behaviour", () => {
  it("formatUsd and microsToText", () => {
    expect(formatUsd(20_000_000)).toBe("$20.00");
    expect(formatUsd(1_234_567_000_000, "cs")).toBe("$1\u202f234\u202f567,00");
    expect(formatUsd(3_500)).toBe("$0.0035");
    expect(microsToText(1_500_000)).toBe("1.5");
    expect(microsToText(2_000_000)).toBe("2");
  });
  it("bufferToB64url strips padding", () => {
    expect(bufferToB64url(new Uint8Array([251, 255]))).toBe("-_8");
    expect(bufferToB64url(new Uint8Array([1]))).toBe("AQ");
  });
  it("repoShortName", () => {
    expect(repoShortName("https://github.com/acme/payments-api")).toBe("acme/payments-api");
    expect(repoShortName("https://github.com/acme/api/")).toBe("acme/api");
    expect(repoShortName("not a url")).toBe("not a url");
  });
  it("buildQuery defaults paging to the filters", () => {
    const f = { ...EMPTY_FILTERS, page: 3 };
    expect(buildQuery("p1", f).page).toBe(3);
    expect(buildQuery("p1", f).per_page).toBe(PER_PAGE);
    const q = buildQuery("p1", f, { page: 1, perPage: 1 });
    expect([q.page, q.per_page]).toEqual([1, 1]);
  });
});
