/** Shapes mirror the real Volatility 3 JSON rows (see fixtures in phase 4). */

export type ProcRow = {
  pid: number;
  ppid: number;
  name: string;
  path: string | null;
  cmd: string | null;
  depth: number;
  created: string | null;
  state: string | null;
  stateTone: "ok" | "warn" | "danger" | "review" | null;
  evidence: string[];
  sourcePlugin: string | null;
  sourceLine: number | null;
};

export type NetRow = {
  owner: string;
  pid: number;
  proto: string;
  local: string;
  localPort: number;
  foreign: string;
  foreignPort: number;
  state: string;
  created: string | null;
  suspicious: boolean;
  sourcePlugin: string | null;
  sourceLine: number | null;
};

export type AttackCard = {
  id: string;
  name: string;
  tactic: string;
  tone: "danger" | "warn" | "info";
  status: "candidate" | "confirmed" | "rejected";
  evidence: string[];
};

export type TimelineEvent = {
  time: string;
  label: string;
  source: string;
  tone: "accent" | "warn" | "danger" | "violet";
};

export type CaseData = {
  id: string;
  image: string;
  sizeBytes: number;
  sha256: string | null;
  engine: string | null;
  score: number | null;
  level: string | null;
  scoreLevel: string | null;
  matched: number | null;
  rulesCount: number | null;
  findingsCount: number | null;
  pluginsRun: string[];
  pluginsFailed: string[];
  pluginsRawOnly: string[];
  pluginsTruncated: string[];
  procs: ProcRow[];
  net: NetRow[];
  attack: AttackCard[];
  timeline: TimelineEvent[];
  selectedPid: number | null;
};

export type CaseSummary = {
  id: string;
  image: string;
  system: string;
  date: string;
  score: number | null;
  level: "high" | "sus" | "clean" | "pending";
  /** False while a plugin of the scan failed or none has run. */
  complete: boolean;
};
