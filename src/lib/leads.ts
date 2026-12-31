/**
 * "Top leads" lens: turns the flat list of rule findings into a short, ranked
 * list of threads an analyst should read first.
 *
 * A thread is one process (or one unowned network row) with every finding that
 * mentions it. Ranking uses the same danger weights the case score uses, plus
 * small bonuses when independent signals agree (two rules, memory, network,
 * two MITRE tactics). Review-tone rules never become an alert: they are listed
 * as observations so the false-positive count stays honest.
 */

import type { ProcRow, NetRow } from "../types";
import type { FindingRow } from "./ipc";

export type LeadSeverity = "critical" | "high" | "review";

export type Lead = {
  key: string;
  pid: number | null;
  name: string;
  severity: LeadSeverity;
  score: number;
  titleAr: string;
  titleEn: string;
  evidence: string[];
  nextAr: string;
  nextEn: string;
  ruleIds: string[];
  tactics: string[];
};

const TACTIC_AR: Record<string, string> = {
  Execution: "تنفيذ أوامر",
  "Command and Control": "اتصال قيادة وتحكم",
  "Credential Access": "سرقة بيانات دخول",
  "Defense Evasion": "تمويه أو حقن",
  "Initial Access": "دخول أولي",
  Persistence: "بقاء على الجهاز",
  "Privilege Escalation": "تصعيد صلاحيات",
  Discovery: "استطلاع",
  Exfiltration: "تسريب بيانات",
  Impact: "تأثير وتخريب",
  "Lateral Movement": "حركة جانبية",
};

const NEXT: Record<string, { ar: string; en: string }> = {
  "PS-001": {
    ar: "اقرأ سطر الأوامر كاملًا، وحدد ما نُزّل أو نُفّذ.",
    en: "Read the full command line; name what was downloaded or run.",
  },
  "PS-002": {
    ar: "تتبّع الوسيط (http أو مجلد مؤقت) للوصول إلى الملف الأصلي.",
    en: "Follow the remote or staging argument back to the dropped file.",
  },
  "PS-003": {
    ar: "قارن مسار الملف ببصمته على نظام سليم.",
    en: "Compare the executable path with a known-good system.",
  },
  "PS-004": {
    ar: "افحص الملف الذي يحمل الاسم الحقيقي، لا الاسم المعروض.",
    en: "Inspect the file behind the real name, not the displayed one.",
  },
  "PS-005": {
    ar: "مجلد قابل للكتابة: سياق فقط. تحقق من الموقّع قبل أي حكم.",
    en: "Writable folder: context only. Check the signer before judging.",
  },
  "PS-006": {
    ar: "افتح المستند الذي أطلق هذه العملية وافحص الماكرو.",
    en: "Open the document that spawned this process and check its macro.",
  },
  "PS-007": {
    ar: "استخرج نسخة من الملف للتحليل الثابت واحسب بصمته.",
    en: "Extract the file for static analysis and hash it.",
  },
  "PS-008": {
    ar: "افحص الملف في المجلد المؤقت وتاريخ إنشائه.",
    en: "Check the file in the temporary folder and when it was created.",
  },
  "NS-002": {
    ar: "افحص وجهة الاتصال وحجم البيانات المنقولة.",
    en: "Check the destination and how much data moved.",
  },
  "NS-004": {
    ar: "اربط الاتصال بالعملية المصنّفة، ثم افحص استمراريته.",
    en: "Tie the connection to the flagged process, then check persistence.",
  },
  "XV-001": {
    ar: "قارن PsScan مع PsList لهذا الرقم، ثم افحص اتصالات العملية وذاكرتها.",
    en: "Compare PsScan with PsList for this PID, then check its connections and memory.",
  },
  "LM-001": {
    ar: "افتح المنطقة في malfind عند العنوان نفسه قبل الحكم بالحقن.",
    en: "Look at the same address in malfind before calling it injection.",
  },
  "LM-002": {
    ar: "استخرج الملف واحسب بصمته، وتحقق أنه ليس مفتوحًا كبيانات فقط.",
    en: "Extract and hash the file, and check it is not just open as data.",
  },
  "LM-003": {
    ar: "وحدة مدرجة في قائمة دون أخرى: قارن عنوانها ومسارها بملف القرص.",
    en: "Listed in one load list but not another: compare its address and path with the file on disk.",
  },
  "MS-002": {
    ar: "استخرج المنطقة بـ malfind مع --dump واحسب بصمتها، ثم قارن العنوان بنتيجة LdrModules.",
    en: "Extract the region with malfind --dump and hash it, then compare its address with LdrModules.",
  },
  "MS-001": {
    ar: "أكّد الحقن بقائمة وحدات العملية، لا بالحماية وحدها.",
    en: "Confirm injection with the module list, not the protection alone.",
  },
};

/**
 * Routine network observations: every browser and updater keeps HTTPS
 * connections open and binds high ports. They stay in the findings table, but
 * they are not a thread on their own; they only join a process that already
 * has a real signal.
 */
const ROUTINE_NET = new Set(["NS-001", "NS-003"]);

const GENERIC_NEXT = {
  ar: "افتح العملية وتحقّق من الدليل قبل تسجيل النتيجة.",
  en: "Open the process and verify the evidence before recording a result.",
};

function nextStep(ruleIds: string[]): { ar: string; en: string } {
  for (const id of ruleIds) {
    const step = NEXT[id];
    if (step) return step;
  }
  return GENERIC_NEXT;
}

function tacticPhrase(tactics: string[], ar: boolean): string {
  const names = tactics
    .map((t) => (ar ? TACTIC_AR[t] : t))
    .filter((name): name is string => Boolean(name));
  if (names.length === 0) return ar ? "دليل يحتاج مراجعة" : "Evidence to review";
  if (names.length === 1) return names[0];
  return ar ? `${names[0]} + ${names[1]}` : `${names[0]} + ${names[1]}`;
}

type Bucket = {
  pid: number | null;
  name: string;
  findings: FindingRow[];
};

/**
 * Groups findings by owner. A finding without evidence is dropped: a lead must
 * always quote the bytes that produced it.
 */
export function buildLeads(input: {
  findings: FindingRow[];
  procs?: ProcRow[];
  net?: NetRow[];
}): Lead[] {
  const byPid = new Map<number, ProcRow>();
  for (const p of input.procs ?? []) byPid.set(p.pid, p);
  const netOwner = new Map<number, string>();
  for (const n of input.net ?? []) if (n.pid > 0) netOwner.set(n.pid, n.owner);

  const buckets = new Map<string, Bucket>();
  for (const f of input.findings) {
    if (!f.evidence || !f.evidence.trim()) continue;
    const owned = f.pid > 0;
    const key = owned ? `pid:${f.pid}` : `row:${f.ruleId}:${f.evidence}`;
    let bucket = buckets.get(key);
    if (!bucket) {
      const name = owned
        ? (byPid.get(f.pid)?.name ?? netOwner.get(f.pid) ?? `PID ${f.pid}`)
        : "—";
      bucket = { pid: owned ? f.pid : null, name, findings: [] };
      buckets.set(key, bucket);
    }
    bucket.findings.push(f);
  }

  const leads: Lead[] = [];
  for (const [key, bucket] of buckets) {
    const danger = bucket.findings.filter((f) => f.tone === "danger");
    if (danger.length === 0 && bucket.findings.every((f) => ROUTINE_NET.has(f.ruleId))) continue;
    const ruleIds = Array.from(new Set(danger.map((f) => f.ruleId)));
    const tactics = Array.from(
      new Set(danger.map((f) => f.attackTactic).filter((t): t is string => Boolean(t))),
    );
    const weights = new Map<string, number>();
    for (const f of danger) {
      if (!weights.has(f.ruleId)) weights.set(f.ruleId, Math.max(0, f.weight));
    }
    const base = Array.from(weights.values()).reduce((sum, w) => sum + w, 0);
    let bonus = 0;
    if (ruleIds.length >= 2) bonus += 12;
    if (danger.some((f) => f.kind === "mem")) bonus += 6;
    if (danger.some((f) => f.kind === "net")) bonus += 6;
    if (tactics.length >= 2) bonus += 8;

    const isAlert = danger.length > 0;
    const score = isAlert ? Math.min(100, base + bonus) : Math.min(20, bucket.findings.length * 4);
    const severity: LeadSeverity = !isAlert ? "review" : score >= 55 ? "critical" : "high";
    const step = nextStep(ruleIds.length ? ruleIds : bucket.findings.map((f) => f.ruleId));

    leads.push({
      key,
      pid: bucket.pid,
      name: bucket.name,
      severity,
      score,
      titleAr: `${tacticPhrase(tactics, true)} — ${bucket.name}`,
      titleEn: `${tacticPhrase(tactics, false)} — ${bucket.name}`,
      evidence: Array.from(new Set(bucket.findings.map((f) => f.evidence))).slice(0, 4),
      nextAr: step.ar,
      nextEn: step.en,
      ruleIds: Array.from(new Set(bucket.findings.map((f) => f.ruleId))).sort(),
      tactics,
    });
  }

  return leads.sort((a, b) => {
    const rank = (s: LeadSeverity) => (s === "critical" ? 2 : s === "high" ? 1 : 0);
    if (rank(a.severity) !== rank(b.severity)) return rank(b.severity) - rank(a.severity);
    if (b.score !== a.score) return b.score - a.score;
    return a.name.localeCompare(b.name);
  });
}

/** Alerts only: observations (review) are not counted as detections. */
export function countAlerts(leads: Lead[]): number {
  return leads.filter((l) => l.severity !== "review").length;
}
