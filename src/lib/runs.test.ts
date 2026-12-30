import { describe, expect, test } from "vitest";
import type { PluginRun } from "./ipc";
import { pluginStatus } from "./runs";

let nextId = 0;
const run = (plugin: string, over: Partial<PluginRun> = {}) =>
  ({
    id: ++nextId,
    plugin,
    ok: true,
    analyzed: true,
    rowsTruncated: false,
    rawTruncated: false,
    ...over,
  }) as PluginRun;
const FAILED = { ok: false, analyzed: false };

describe("pluginStatus", () => {
  test("a plugin that succeeds on re-run is no longer failed", () => {
    const status = pluginStatus([run("PsTree", FAILED), run("PsTree")]);
    expect(status.failed).toEqual([]);
    expect(status.run).toEqual(["PsTree"]);
  });

  test("a plugin whose latest run failed is not also counted as run", () => {
    const status = pluginStatus([run("PsTree"), run("PsTree", FAILED)]);
    expect(status.failed).toEqual(["PsTree"]);
    expect(status.run).toEqual([]);
  });

  test("raw-only and truncated come from the latest run too", () => {
    const status = pluginStatus([
      run("CmdLine", { analyzed: false }),
      run("NetScan", { rowsTruncated: true }),
      run("CmdLine"),
      run("NetScan"),
      run("Vad", { analyzed: false, rawTruncated: true }),
    ]);
    expect(status.rawOnly).toEqual(["Vad"]);
    expect(status.truncated).toEqual(["Vad"]);
    expect(status.run).toEqual(["CmdLine", "NetScan"]);
  });

  test("a plugin that failed twice is listed once", () => {
    expect(pluginStatus([run("PsTree", FAILED), run("PsTree", FAILED)]).failed).toEqual(["PsTree"]);
  });
});
