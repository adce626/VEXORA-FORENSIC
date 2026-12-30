/**
 * "Process lineage" lens: checks the parent of every Windows system process
 * against the parent Windows starts it under.
 *
 * A wrong parent is only an alert when the parent really existed before the
 * child. A parent created after the child means the PID was reused after the
 * real parent exited, so the row is an observation. When the engine prints the
 * creation time to the second only, the two cases cannot be told apart and the
 * row stays an observation too: the lens never guesses.
 */

import type { ProcRow } from "../types";

export type LineageSignal =
  | "wrong-parent"
  | "reused-parent"
  | "undecided-parent"
  | "invalid-row";

export type LineageSeverity = "alert" | "review";

export type LineageRow = {
  key: string;
  pid: number;
  ppid: number;
  name: string;
  signal: LineageSignal;
  severity: LineageSeverity;
  evidence: string;
  nextAr: string;
  nextEn: string;
};

export type LineageReport = {
  rows: LineageRow[];
  alerts: number;
  observations: number;
  /** Processes whose parent number is not in the image (the parent exited). */
  orphans: number;
  /** System processes the parent table predicts something for. */
  checked: number;
};

/**
 * The parent Windows starts a system binary under. Only pairs that are stable
 * across supported builds are listed; anything absent is left unchecked rather
 * than guessed.
 */
const EXPECTED_PARENT: Record<string, string[]> = {
  "smss.exe": ["system"],
  "csrss.exe": ["smss.exe"],
  "wininit.exe": ["smss.exe"],
  "winlogon.exe": ["smss.exe"],
  "services.exe": ["wininit.exe"],
  "lsass.exe": ["wininit.exe"],
  "svchost.exe": ["services.exe"],
  "spoolsv.exe": ["services.exe"],
  "explorer.exe": ["userinit.exe"],
  "logonui.exe": ["winlogon.exe"],
  "taskhostw.exe": ["svchost.exe", "services.exe"],
  "sihost.exe": ["svchost.exe"],
  "runtimebroker.exe": ["svchost.exe", "explorer.exe"],
};

/** dwm.exe moved from a service in svchost.exe to winlogon.exe in Windows 8. */
function dwmParents(os: string | null | undefined): string[] {
  const nt = /NT (\d+)(?:\.(\d+))?/.exec(os ?? "");
  // The engine can also give the build text, such as "7601.24214.x86fre…".
  const build = /^(\d{4,5})\./.exec(os ?? "");
  if (!nt && !build) return ["winlogon.exe", "svchost.exe"];
  const old = nt
    ? Number(nt[1]) < 6 || (Number(nt[1]) === 6 && Number(nt[2] ?? 0) < 2)
    : Number(build?.[1]) < 9200;
  return old ? ["svchost.exe"] : ["winlogon.exe"];
}

/** Kernel and pseudo processes: not spawned by a user-mode parent. */
const KERNEL_NAMES = new Set(["system", "registry", "memcompression", "idle", "secure system"]);

/** Windows allocates PIDs below 2^22; the engine has printed larger garbage. */
const MAX_PID = 4_194_304;

/** The engine prints seconds, so a one-second gap proves nothing. */
const TOLERANCE_MS = 1000;

function parseUtc(value: string | null | undefined): number | null {
  if (!value) return null;
  let text = value.trim();
  if (!text) return null;
  if (text.includes(" ")) text = text.replace(" ", "T");
  if (!/([zZ]|[+-]\d{2}:?\d{2})$/.test(text)) text += "Z";
  const ms = Date.parse(text);
  return Number.isNaN(ms) ? null : ms;
}

const NEXT: Record<LineageSignal, { ar: string; en: string }> = {
  "wrong-parent": {
    ar: "افتح العملية الأصل أولًا: إن كانت برنامجًا آخر فعلًا، فالعملية تتنكّر لعملية نظام.",
    en: "Open the parent first: if it really is another program, the process is wearing a system name.",
  },
  "reused-parent": {
    ar: "رقم الأب أُعيد استخدامه بعد خروج الأب الأصلي. ابحث عن الأب الحقيقي في psxview.",
    en: "The parent number was reused after the real parent exited. Find the real parent in psxview.",
  },
  "undecided-parent": {
    ar: "التوقيت لا يفصل بين إعادة الاستخدام وأب خاطئ. راجع psxview قبل أي حكم.",
    en: "The timing cannot separate reuse from a wrong parent. Check psxview before judging.",
  },
  "invalid-row": {
    ar: "الصف ليس عملية: رقمه خارج نطاق Windows. استبعده ولا تبنِ عليه نتيجة.",
    en: "This row is not a process: its number is outside the Windows range. Drop it; do not build on it.",
  },
};

function row(
  proc: ProcRow,
  signal: LineageSignal,
  severity: LineageSeverity,
  evidence: string,
): LineageRow {
  return {
    key: `${signal}:${proc.pid}`,
    pid: proc.pid,
    ppid: proc.ppid,
    name: proc.name,
    signal,
    severity,
    evidence,
    nextAr: NEXT[signal].ar,
    nextEn: NEXT[signal].en,
  };
}

const fmt = (ms: number) => new Date(ms).toISOString().replace(".000", "");

/**
 * Reads one case's process rows and returns the lineage anomalies. The input
 * is the stored data only; nothing is fetched and nothing is guessed. `os` is
 * the stored system name; without it, a parent that depends on it is not judged.
 */
export function buildLineage(procs: ProcRow[], os?: string | null): LineageReport {
  const byPid = new Map<number, ProcRow>();
  for (const p of procs) if (!byPid.has(p.pid)) byPid.set(p.pid, p);

  const rows: LineageRow[] = [];
  let orphans = 0;
  let checked = 0;

  for (const proc of procs) {
    const name = proc.name.toLowerCase();
    if (KERNEL_NAMES.has(name) || proc.pid <= 4) continue;

    if (proc.pid > MAX_PID || proc.ppid > MAX_PID || proc.ppid < 0) {
      rows.push(
        row(
          proc,
          "invalid-row",
          "review",
          `${proc.name} (PID ${proc.pid}) has PPID ${proc.ppid}, outside the Windows PID range`,
        ),
      );
      continue;
    }

    const expected = name === "dwm.exe" ? dwmParents(os) : EXPECTED_PARENT[name];
    const parent = byPid.get(proc.ppid);
    if (!expected) continue;
    checked += 1;

    if (!parent) {
      // smss.exe exits after boot, so most system children have no parent row.
      orphans += 1;
      continue;
    }

    const parentName = parent.name.toLowerCase();
    if (expected.includes(parentName)) continue;

    const childTime = parseUtc(proc.created);
    const parentTime = parseUtc(parent.created);
    const wanted = expected.join(" or ");

    if (childTime !== null && parentTime !== null && parentTime < childTime - TOLERANCE_MS) {
      rows.push(
        row(
          proc,
          "wrong-parent",
          "alert",
          `${proc.name} (PID ${proc.pid}, created ${fmt(childTime)}) points at ${parent.name} (PID ${proc.ppid}, created ${fmt(parentTime)}); Windows starts ${proc.name} under ${wanted}`,
        ),
      );
    } else if (childTime !== null && parentTime !== null && parentTime > childTime + TOLERANCE_MS) {
      rows.push(
        row(
          proc,
          "reused-parent",
          "review",
          `${proc.name} (PID ${proc.pid}, created ${fmt(childTime)}) points at ${parent.name} (PID ${proc.ppid}, created ${fmt(parentTime)}, later): the PID was reused after ${wanted} exited`,
        ),
      );
    } else {
      rows.push(
        row(
          proc,
          "undecided-parent",
          "review",
          `${proc.name} (PID ${proc.pid}) points at ${parent.name} (PID ${proc.ppid}); the creation second is the same, so reuse and a wrong parent look alike`,
        ),
      );
    }
  }

  rows.sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === "alert" ? -1 : 1;
    if (a.signal !== b.signal) return a.signal.localeCompare(b.signal);
    return a.pid - b.pid;
  });

  const alerts = rows.filter((r) => r.severity === "alert").length;
  return { rows, alerts, observations: rows.length - alerts, orphans, checked };
}
