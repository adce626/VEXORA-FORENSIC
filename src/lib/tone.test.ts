import { describe, expect, it } from "vitest";
import { t } from "../i18n";
import { coverageTone, memoryTone, questionLabel, questionTone, scoreTone } from "./tone";

type Fs = { readFileSync(path: URL, encoding: string): string; readdirSync(path: URL): string[] };
const fs = (
  globalThis as unknown as { process: { getBuiltinModule(id: string): Fs } }
).process.getBuiltinModule("node:fs");

describe("status colours", () => {
  it("the score is red only when the level is high", () => {
    expect(scoreTone("high", 3, 0)).toBe("danger");
    expect(scoreTone("sus", 1, 0)).toBe("warn");
  });

  it("a zero score is green only when nothing is left to review or repeat", () => {
    expect(scoreTone("clean", 0, 0)).toBe("ok");
    expect(scoreTone("clean", 2, 0)).toBe("quiet");
    expect(scoreTone("clean", 0, 1)).toBe("quiet");
    expect(scoreTone(null, 0, 0)).toBe("quiet");
  });

  it("an unanswered question is grey and one needing a look is amber", () => {
    expect(questionTone("flagged")).toBe("warn");
    expect(questionTone("clear")).toBe("ok");
    expect(questionTone("unknown")).toBe("quiet");
    expect(questionTone("usual")).toBe("quiet");
    expect(questionTone("anything else")).toBe("quiet");
  });

  it("usual findings are named as such, not as unanswered", () => {
    expect(t("en", questionLabel("usual"))).toBe("within the usual");
    expect(questionLabel("anything else")).toBe("question-unknown");
  });

  it("memory is amber only when regions were found", () => {
    expect(memoryTone(2)).toBe("warn");
    expect(memoryTone(0)).toBe("quiet");
    expect(memoryTone(undefined)).toBe("quiet");
  });
});

describe("coverage chips", () => {
  const net = ["netscan", "netstat"];
  it("a check that never ran is grey, and only a failed one is red", () => {
    expect(coverageTone(net, [], [])).toBe("quiet");
    expect(coverageTone(net, [], ["windows.netscan.NetScan"])).toBe("danger");
    expect(coverageTone(net, ["windows.netstat.NetStat"], ["windows.netscan.NetScan"])).toBe("ok");
  });
});

describe("type scale", () => {
  const files = ["../pages/", "../components/"].flatMap((dir) =>
    fs
      .readdirSync(new URL(dir, import.meta.url))
      .filter((f) => f.endsWith(".tsx") && !f.includes(".test."))
      .map((f) => new URL(dir + f, import.meta.url)),
  );

  it("screens take their font sizes from the shared scale", () => {
    const loose = files.flatMap((f) => fs.readFileSync(f, "utf8").match(/fontSize: *[0-9.]+/g) ?? []);
    expect(loose).toEqual([]);
  });

  it("nothing in the stylesheet is smaller than 12px", () => {
    const css = fs.readFileSync(new URL("../styles/app.css", import.meta.url), "utf8");
    const sizes = [...css.matchAll(/(?:font-size|--fs-[a-z]+): *([0-9.]+)px/g)].map((m) => Number(m[1]));
    expect(sizes.length).toBeGreaterThan(4);
    expect(Math.min(...sizes)).toBeGreaterThanOrEqual(12);
  });
});
