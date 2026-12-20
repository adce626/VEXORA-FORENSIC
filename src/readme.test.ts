import { describe, expect, it } from "vitest";
import { PLUGINS } from "./data/plugins";

type Fs = { readFileSync(path: URL, encoding: string): string };
const fs = (
  globalThis as unknown as {
    process: { getBuiltinModule(id: string): Fs };
  }
).process.getBuiltinModule("node:fs");
const read = (path: string) => fs.readFileSync(new URL(path, import.meta.url), "utf8");

const readme = read("../README.md");
const readmeAr = read("../README.ar.md");
const volSource = read("../src-tauri/src/vol.rs");

describe("README consistency", () => {
  it("matches the plugin library counts in src/data/plugins.ts", () => {
    const total = PLUGINS.length;
    const symbols = PLUGINS.filter((p) => p.symbols).length;
    const rawOnly = PLUGINS.filter((p) => p.rawOnly).length;
    expect({ total, symbols, rawOnly }).toEqual({ total: 32, symbols: 31, rawOnly: 19 });
    expect(readme).toContain(`${symbols}/${total}`);
    expect(readme).toContain(`${rawOnly}/${total}`);
  });

  it("matches the backend allow-list length", () => {
    const match = volSource.match(/ALLOWED_PLUGINS: \[&str; (\d+)\] = \[([\s\S]*?)\n\];/);
    expect(match).not.toBeNull();
    const declared = Number(match?.[1]);
    const ids = match?.[2].match(/"[^"]+"/g) ?? [];
    expect(ids).toHaveLength(declared);
    expect(readme).toContain(`${declared} allow-listed plugin ids`);
    expect(readmeAr).toContain(`${declared} معرّف إضافة مسموحاً`);
  });

  it("documents the current test count and symbols path without stale numbers", () => {
    expect(readme).toContain("tests-230");
    expect(readmeAr).toContain("tests-230");
    expect(readme).not.toContain("tests-174");
    expect(readmeAr).not.toContain("tests-174");
    expect(readme).toContain("%LOCALAPPDATA%\\VEXORA\\symbols");
    expect(readmeAr).toContain("%LOCALAPPDATA%\\VEXORA\\symbols");
  });

  it("lists every outbound path in the offline claim", () => {
    expect(readme).toContain("trigger an enrichment lookup");
    expect(readmeAr).toContain("طلب إثراء");
  });
});
