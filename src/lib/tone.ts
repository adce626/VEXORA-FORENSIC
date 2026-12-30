/**
 * One meaning per colour, whatever identity colour the analyst picked:
 * red is confirmed danger, amber needs a review, green was checked and is
 * clean, grey was not checked or cannot be judged yet.
 */
export type Tone = "danger" | "warn" | "ok" | "quiet";

export const TONE_COLOR: Record<Tone, string> = {
  danger: "var(--danger-2)",
  warn: "var(--amber-2)",
  ok: "var(--ok)",
  quiet: "var(--ink-2)",
};

/** Zero is a clean result only when no lead is open and no plugin failed. */
export function scoreTone(level: string | null | undefined, leads: number, failed: number): Tone {
  if (level === "high") return "danger";
  if (level === "sus") return "warn";
  return level === "clean" && leads === 0 && failed === 0 ? "ok" : "quiet";
}

export function questionTone(status: string): Tone {
  if (status === "flagged") return "warn";
  return status === "clear" ? "ok" : "quiet";
}

/** Text key of a question's status; an unknown status never reads as an answer. */
export function questionLabel(status: string): string {
  return ["flagged", "usual", "clear"].includes(status) ? `question-${status}` : "question-unknown";
}

export function memoryTone(regions: number | undefined): Tone {
  return regions ? "warn" : "quiet";
}

/** Whether one kind of evidence was read: any plugin named by `keys` counts. */
export function coverageTone(keys: string[], run: string[], failed: string[]): Tone {
  const has = (ids: string[]) => ids.some((id) => keys.some((k) => id.toLowerCase().includes(k)));
  if (has(run)) return "ok";
  return has(failed) ? "danger" : "quiet";
}
