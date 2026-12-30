import { expect, test } from "vitest";
import { latestOnly } from "./latest";

test("only the newest request may apply its answer", () => {
  const begin = latestOnly();
  const first = begin();
  expect(first()).toBe(true);
  const second = begin();
  expect(first()).toBe(false);
  expect(second()).toBe(true);
});
