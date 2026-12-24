import { expect, test } from "vitest";
import { formatWeight } from "../src/lib/format";

test("weights of a kilogram and more are shown in kilograms", () => {
  expect(formatWeight(1500)).toBe("1.5 kg");
});
