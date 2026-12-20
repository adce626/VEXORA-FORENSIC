import { describe, expect, it } from "vitest";

type Fs = { readFileSync(path: URL, encoding: string): string };
const fs = (
  globalThis as unknown as {
    process: { getBuiltinModule(id: string): Fs };
  }
).process.getBuiltinModule("node:fs");
const appCss = fs.readFileSync(new URL("./styles/app.css", import.meta.url), "utf8");

describe("styles", () => {
  it("uses logical properties instead of physical left/right offsets", () => {
    expect(appCss).not.toMatch(/(^|[;{\s])(left|right)\s*:/m);
    expect(appCss).toContain("inset-inline-start: -9999px");
    expect(appCss).toContain("inset-inline: 0");
  });
});
