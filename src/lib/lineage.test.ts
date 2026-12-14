import { describe, expect, it } from "vitest";
import { buildLineage } from "./lineage";
import type { ProcRow } from "../types";
import corpus from "../../src-tauri/tests/fixtures/clean-win11.rows.json";

const proc = (over: Partial<ProcRow> & { pid: number; name: string }): ProcRow => ({
  ppid: 4,
  path: null,
  cmd: null,
  depth: 0,
  created: null,
  state: null,
  stateTone: null,
  evidence: [],
  sourcePlugin: null,
  sourceLine: null,
  ...over,
});

const utc = (seconds: number) => new Date(Date.UTC(2026, 11, 12, 9, 0, seconds)).toISOString();

describe("buildLineage", () => {
  it("accepts the parent Windows starts each system binary under", () => {
    const report = buildLineage([
      proc({ pid: 700, ppid: 4, name: "services.exe", created: utc(0) }),
      proc({ pid: 900, ppid: 700, name: "svchost.exe", created: utc(10) }),
    ]);
    expect(report.rows).toHaveLength(0);
    expect(report.alerts).toBe(0);
    // services.exe is checked too; its own parent is not in this slice.
    expect(report.checked).toBe(2);
    expect(report.orphans).toBe(1);
  });

  it("alerts when an older parent is a different program", () => {
    const report = buildLineage([
      proc({ pid: 1000, ppid: 4, name: "explorer.exe", created: utc(0) }),
      proc({ pid: 902, ppid: 1000, name: "svchost.exe", created: utc(40) }),
    ]);
    expect(report.alerts).toBe(1);
    expect(report.rows[0].signal).toBe("wrong-parent");
    expect(report.rows[0].evidence).toContain("Windows starts svchost.exe under services.exe");
  });

  it("calls a parent that appeared later a reused number, not an alert", () => {
    const report = buildLineage([
      proc({ pid: 480, ppid: 4, name: "csrss.exe", created: utc(0) }),
      proc({ pid: 700, ppid: 4, name: "notepad.exe", created: utc(300) }),
      proc({ pid: 480 + 220, ppid: 700, name: "csrss.exe", created: utc(10) }),
    ]);
    expect(report.alerts).toBe(0);
    const reused = report.rows.find((r) => r.pid === 700);
    expect(reused?.signal).toBe("reused-parent");
    expect(reused?.severity).toBe("review");
  });

  it("stays an observation when the creation second cannot decide", () => {
    const report = buildLineage([
      proc({ pid: 484, ppid: 4, name: "LogonUI.exe", created: utc(5) }),
      proc({ pid: 496, ppid: 484, name: "csrss.exe", created: utc(5) }),
    ]);
    expect(report.alerts).toBe(0);
    expect(report.rows[0].signal).toBe("undecided-parent");
  });

  it("does not open a row for a parent that already exited, it counts it", () => {
    const report = buildLineage([
      proc({ pid: 588, ppid: 560, name: "csrss.exe", created: utc(5) }),
    ]);
    expect(report.rows).toHaveLength(0);
    expect(report.orphans).toBe(1);
  });

  it("drops a row whose number is outside the Windows PID range", () => {
    const report = buildLineage([
      proc({ pid: 128017663995251, ppid: 73862031895649, name: "Milliseconds,MS" }),
    ]);
    expect(report.rows).toHaveLength(1);
    expect(report.rows[0].signal).toBe("invalid-row");
    expect(report.alerts).toBe(0);
  });

  it("keeps kernel processes out of the check", () => {
    const report = buildLineage([
      proc({ pid: 4, ppid: 0, name: "System" }),
      proc({ pid: 156, ppid: 4, name: "Registry" }),
    ]);
    expect(report.rows).toHaveLength(0);
    expect(report.checked).toBe(0);
  });

  it("finds both spoofed parents of the known-bad sample and nothing else", () => {
    const report = buildLineage([
      proc({ pid: 700, ppid: 400, name: "services.exe", created: utc(0) }),
      proc({ pid: 720, ppid: 700, name: "lsass.exe", created: utc(30) }),
      proc({ pid: 1000, ppid: 4, name: "explorer.exe", created: utc(5) }),
      proc({ pid: 900, ppid: 1000, name: "svchost.exe", created: utc(30) }),
      proc({ pid: 910, ppid: 700, name: "svchost.exe", created: utc(40) }),
    ]);
    expect(report.alerts).toBe(2);
    expect(report.observations).toBe(0);
    expect(report.rows.map((r) => r.pid)).toEqual([720, 900]);
  });

  it("measures the clean Windows image: 103 processes, no alert", () => {
    // Real rows from Win11Dump.mem, the same fixture the rules benchmark uses
    // (see docs/LINEAGE-BENCHMARK.md). Nothing is edited.
    const procs = corpus.procs.map<ProcRow>((p) => ({
      pid: p.pid,
      ppid: p.ppid,
      name: p.name,
      path: p.path,
      cmd: p.cmd,
      depth: p.depth,
      created: p.createdUtc,
      state: null,
      stateTone: null,
      evidence: [],
      sourcePlugin: null,
      sourceLine: null,
    }));

    const report = buildLineage(procs);
    expect(procs).toHaveLength(103);
    expect(report.alerts).toBe(0);
    expect(report.rows.every((r) => r.severity === "review")).toBe(true);
    // Two system children point at a PID that Windows later gave to LogonUI.
    const undecided = report.rows.filter((r) => r.signal === "undecided-parent");
    expect(undecided.map((r) => r.pid).sort((a, b) => a - b)).toEqual([496, 568]);
    // smss.exe (PID 560) had exited before the capture; csrss.exe and
    // winlogon.exe still carry its number.
    expect(report.orphans).toBe(2);
    expect(report.checked).toBe(40);
    // The engine printed one row that is not a process at all.
    expect(report.rows.filter((r) => r.signal === "invalid-row")).toHaveLength(1);
  });
});
