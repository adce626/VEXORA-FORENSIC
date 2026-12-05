import { describe, expect, it } from "vitest";
import { duration, messages, pick, t } from "./i18n";

const placeholders = (text: string) =>
  [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe("i18n", () => {
  it("has both languages for every message", () => {
    const empty = Object.entries(messages)
      .filter(([, entry]) => !entry.ar.trim() || !entry.en.trim())
      .map(([key]) => key);
    expect(empty).toEqual([]);
  });

  it("keeps the same placeholders in Arabic and English", () => {
    const mismatched = Object.entries(messages)
      .filter(
        ([, entry]) =>
          JSON.stringify(placeholders(entry.ar)) !==
          JSON.stringify(placeholders(entry.en)),
      )
      .map(([key]) => key);
    expect(mismatched).toEqual([]);
  });

  it("renders the key itself for an unknown message", () => {
    expect(t("ar", "no-such-message")).toBe("no-such-message");
  });

  it("fills known placeholders and leaves unknown ones untouched", () => {
    expect(t("ar", "from-earlier-runs", { runs: 3 })).toContain("3");
    expect(t("en", "from-earlier-runs", {})).toContain("{runs}");
  });

  it("picks the right side of a bilingual entry", () => {
    expect(pick("ar", { ar: "مرحبا", en: "Hello" })).toBe("مرحبا");
    expect(pick("en", { ar: "مرحبا", en: "Hello" })).toBe("Hello");
  });

  it("formats durations per language", () => {
    expect(duration("en", 45)).toBe("45 s");
    expect(duration("ar", 45)).toBe("45 ث");
    expect(duration("en", 0)).toBe("—");
  });

  it("message catalogue snapshot", () => {
    expect({
      keys: Object.keys(messages).length,
      languages: ["ar", "en"],
    }).toMatchSnapshot();
  });
});
