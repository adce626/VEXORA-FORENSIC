import { describe, expect, it } from "vitest";
import { buildLeads, countAlerts } from "./leads";
import type { FindingRow } from "./ipc";

const finding = (over: Partial<FindingRow>): FindingRow => ({
  kind: "proc",
  pid: 100,
  ruleId: "PS-001",
  tone: "danger",
  state: "candidate",
  weight: 30,
  evidence: "cmdline of powershell.exe (PID 100) contains \"-enc\"",
  target: null,
  sourcePlugin: null,
  sourceLine: null,
  attackId: "T1059.001",
  attackName: "Command and Scripting Interpreter: PowerShell",
  attackTactic: "Execution",
  ...over,
});

describe("buildLeads", () => {
  it("merges findings of one process into one thread", () => {
    const leads = buildLeads({
      findings: [
        finding({}),
        finding({ ruleId: "NS-002", kind: "net", weight: 35, attackTactic: "Command and Control", evidence: "powershell.exe (PID 100) connects to 45.9.1.2:4444 over tcp" }),
      ],
    });
    expect(leads).toHaveLength(1);
    expect(leads[0].ruleIds).toEqual(["NS-002", "PS-001"]);
    expect(leads[0].tactics).toEqual(["Execution", "Command and Control"]);
    expect(leads[0].evidence).toHaveLength(2);
  });

  it("scores agreement higher than a single rule", () => {
    const single = buildLeads({ findings: [finding({})] })[0];
    const agreed = buildLeads({
      findings: [finding({}), finding({ ruleId: "PS-003", weight: 35, attackTactic: "Defense Evasion", evidence: "svchost.exe (PID 100) runs from C:\\Temp, outside the Windows directory" })],
    })[0];
    expect(single.severity).toBe("high");
    expect(agreed.score).toBeGreaterThan(single.score);
    expect(agreed.severity).toBe("critical");
  });

  it("lists a review-tone rule as an observation, never as an alert", () => {
    const leads = buildLeads({
      findings: [finding({ tone: "review", weight: 0, ruleId: "PS-005", attackTactic: null, evidence: "setup.exe (PID 100) executes from C:\\Users\\msi\\AppData\\Local\\Temp" })],
    });
    expect(leads[0].severity).toBe("review");
    expect(countAlerts(leads)).toBe(0);
  });

  it("drops a finding that quotes nothing", () => {
    expect(buildLeads({ findings: [finding({ evidence: "  " })] })).toHaveLength(0);
  });

  it("suggests the next step of the strongest known rule", () => {
    const leads = buildLeads({ findings: [finding({})] });
    expect(leads[0].nextAr).toContain("سطر الأوامر");
    expect(leads[0].nextEn).toContain("command line");
  });

  it("puts alerts before observations", () => {
    const leads = buildLeads({
      findings: [
        finding({ pid: 200, tone: "review", weight: 0, ruleId: "PS-005", attackTactic: null, evidence: "a.exe (PID 200) executes from C:\\Temp" }),
        finding({ pid: 300 }),
      ],
    });
    expect(leads.map((l) => l.pid)).toEqual([300, 200]);
  });

  it("does not open a thread for a routine public connection alone", () => {
    const leads = buildLeads({
      findings: [
        finding({ pid: 600, kind: "net", tone: "review", weight: 0, ruleId: "NS-001", attackTactic: null, evidence: "msedge.exe (PID 600) has TCPv4 52.231.207.240:443 in state ESTABLISHED" }),
      ],
    });
    expect(leads).toHaveLength(0);
  });

  it("attaches a routine connection to a process that already has a signal", () => {
    const leads = buildLeads({
      findings: [
        finding({ pid: 600 }),
        finding({ pid: 600, kind: "net", tone: "review", weight: 0, ruleId: "NS-001", attackTactic: null, evidence: "powershell.exe (PID 600) has TCPv4 45.9.1.2:443 in state ESTABLISHED" }),
      ],
    });
    expect(leads).toHaveLength(1);
    expect(leads[0].evidence).toHaveLength(2);
    expect(leads[0].severity).toBe("high");
  });

  it("turns the eight malfind regions of the clean image into observations only", () => {
    // Real rows from Win11Dump.mem (see docs/LEADS-BENCHMARK.md): the clean
    // image has 8 PAGE_EXECUTE_READWRITE regions, all benign.
    const rwx = [
      { pid: 2316, name: "MsMpEng.exe", range: "1937495752704–1937496854527" },
      { pid: 2316, name: "MsMpEng.exe", range: "1937957257216–1937958359039" },
      { pid: 2316, name: "MsMpEng.exe", range: "1938485870592–1938486919167" },
      { pid: 2316, name: "MsMpEng.exe", range: "1938486919168–1938489016319" },
      { pid: 3376, name: "SearchHost.exe", range: "1928267038720–1928267169791" },
      { pid: 3376, name: "SearchHost.exe", range: "1928308195328–1928308604927" },
      { pid: 3456, name: "smartscreen.ex", range: "1834272161792–1834272292863" },
      { pid: 4788, name: "OneDrive.exe", range: "2671896297472–2671896363007" },
    ].map((r) =>
      finding({
        pid: r.pid,
        kind: "mem",
        ruleId: "MS-001",
        tone: "review",
        weight: 0,
        attackTactic: "Defense Evasion",
        evidence: `malfind reported PAGE_EXECUTE_READWRITE at ${r.range} inside ${r.name} (PID ${r.pid})`,
      }),
    );
    const leads = buildLeads({ findings: rwx });
    expect(leads).toHaveLength(4);
    expect(leads.every((l) => l.severity === "review")).toBe(true);
    expect(countAlerts(leads)).toBe(0);
    expect(leads.find((l) => l.pid === 2316)?.ruleIds).toEqual(["MS-001"]);
  });

  it("keeps an unowned network row separate from every process", () => {
    const leads = buildLeads({
      findings: [
        finding({ pid: -1, kind: "net", ruleId: "NS-002", weight: 35, attackTactic: "Command and Control", evidence: "? (? ) connects to 45.9.1.2:4444 over tcp" }),
      ],
    });
    expect(leads[0].pid).toBeNull();
    expect(leads[0].name).toBe("—");
  });
});

it("an injected executable opens an alert, and tells the analyst what to check", () => {
  const [lead] = buildLeads({
    findings: [
      finding({ kind: "mem", attackTactic: null, ruleId: "MS-002", tone: "danger", weight: 45, evidence: "executable image at 11993088" }),
      finding({ kind: "mem", attackTactic: null, ruleId: "MS-001", tone: "review", weight: 0, evidence: "RWX at 13303808" }),
    ],
  });
  expect(lead.severity).not.toBe("review");
  expect(lead.nextEn).toContain("dump");
});
