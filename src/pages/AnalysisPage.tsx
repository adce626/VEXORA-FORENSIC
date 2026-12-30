import { TONE_COLOR, coverageTone, memoryTone, scoreTone, type Tone } from "../lib/tone";
import { duration, t, type Lang } from "../i18n";
import { useEffect, useMemo, useState } from "react";
import { List, type RowComponentProps } from "react-window";
import { open } from "@tauri-apps/plugin-dialog";
import { useStore } from "../state/store";
import { formatNumber } from "../lib/fmt";
import { useCases, type ScanSegment } from "../state/caseStore";
import { shortPluginName, PLUGINS } from "../data/plugins";
import type { AttackCard, CaseData, ProcRow } from "../types";
import type { CaseDetail } from "../lib/ipc";
import * as ipc from "../lib/ipc";
import { latestOnly } from "../lib/latest";
import { EmptyState } from "../components/Bits";
import { RelationshipGraph } from "../components/RelationshipGraph";
import { buildLeads, countAlerts } from "../lib/leads";
import { buildLineage } from "../lib/lineage";

/** The four windows.info keys worth showing on the dashboard. */
const INFO_KEYS = ["NtBuildLab", "Is64Bit", "Kernel Base", "NtSystemRoot"];

const persistKey = (f: ipc.PersistenceFinding) => `${f.kind}::${f.path}`;
const normPath = (p: string) => p.replace(/\\/g, "/").replace(/^\.\//, "").toLowerCase();

/** Names and tactics for the persistence findings, which carry only an ATT&CK id. */
const PERSIST_ATTACK: Record<string, { name: string; tactic: string }> = {
  "T1547.006": { name: "Kernel Modules and Extensions", tactic: "Persistence" },
  "T1547.015": { name: "Login Items", tactic: "Persistence" },
  "T1546.004": { name: "Unix Shell Configuration Modification", tactic: "Persistence" },
  "T1543.001": { name: "Launch Agent", tactic: "Persistence" },
  "T1543.002": { name: "Systemd Service", tactic: "Persistence" },
  "T1053.003": { name: "Cron", tactic: "Execution / Persistence" },
  "T1053.006": { name: "Systemd Timers", tactic: "Execution / Persistence" },
  "T1037.004": { name: "RC Scripts", tactic: "Persistence" },
};

const TONE: Record<string, string> = {
  ok: "var(--accent-text)",
  warn: "var(--amber-2)",
  danger: "var(--danger-2)",
  review: "var(--amber-2)",
};

function RiskRing({ score, tone, lang }: { score: number | null; tone: Tone; lang: Lang }) {
  const has = score !== null;
  // A round cap would draw a dot at zero, so an empty ring stays empty.
  const tint = has && score > 0 ? TONE_COLOR[tone] : "transparent";
  const dash = has ? `${Math.round((score / 100) * 327)} 327` : "0 327";
  return (
    <svg
      width={82}
      height={82}
      viewBox="0 0 120 120"
      role="img"
      aria-label={
        has
          ? t(lang, "risk-score-aria", { score: score ?? 0 })
          : t(lang, "risk-score-unavailable")
      }
    >
      <circle cx="60" cy="60" r="52" fill="none" stroke={tone === "danger" ? "#3A1E2B" : "var(--line-3)"} strokeWidth="12" />
      <circle
        cx="60"
        cy="60"
        r="52"
        fill="none"
        stroke={tint}
        strokeWidth="12"
        strokeLinecap="round"
        strokeDasharray={dash}
        transform="rotate(-90 60 60)"
        style={{ animation: "draw 1.8s ease-out" }}
      />
      <text x="60" y="71" textAnchor="middle" fill="#FFFFFF" fontSize="34" fontWeight="700" fontFamily="var(--display)">
        {has ? score : "—"}
      </text>
    </svg>
  );
}

/// Row metrics shared by the virtualized process list.
const PROC_ROW_HEIGHT = 44;
const PROC_ROW_GAP = 5;
const PROC_ROW_STEP = PROC_ROW_HEIGHT + PROC_ROW_GAP;
const PROC_VIEWPORT = 520;

type ProcLineProps = {
  procs: ProcRow[];
  selected: number | null;
  onSelect: (pid: number) => void;
};

/// One process row. Only the visible rows are mounted, so a 100k-row tree stays responsive.
function ProcLine({ index, style, procs, selected, onSelect, ariaAttributes }: RowComponentProps<ProcLineProps>) {
  const p = procs[index];
  const on = selected === p.pid;
  return (
    <button
      {...ariaAttributes}
      type="button"
      aria-pressed={on}
      aria-label={`${p.name} (PID ${p.pid}, PPID ${p.ppid})`}
      onClick={() => onSelect(p.pid)}
      style={{
        ...style,
        height: PROC_ROW_HEIGHT,
        display: "grid",
        gridTemplateColumns: "1fr 64px 64px 92px",
        alignItems: "center",
        textAlign: "left",
        padding: "0 10px",
        borderRadius: 10,
        border: `1px solid ${on ? "var(--accent)" : "transparent"}`,
        background: on ? "#1D2748" : "#0C1222",
        color: "var(--ink)",
        fontFamily: "var(--mono)",
        fontSize: "var(--fs-md)",
      }}
    >
      <span style={{ paddingInlineStart: p.depth * 18 }}>{p.depth ? "└" : "▸"} {p.name}</span>
      <span>{p.pid}</span>
      <span style={{ color: "var(--ink-4)" }}>{p.ppid}</span>
      <span style={{ color: p.stateTone ? TONE[p.stateTone] : "var(--ink-4)" }}>
        ● {p.state ?? "—"}
      </span>
    </button>
  );
}

function ProcTree({
  procs,
  selected,
  onSelect,
  note,
  lang,
}: {
  procs: ProcRow[];
  selected: number | null;
  onSelect: (pid: number) => void;
  note?: string;
  lang: Lang;
}) {
  return (
    <div dir="ltr" style={{ overflowX: "auto" }}>
      <div style={{ minWidth: 480, display: "flex", flexDirection: "column", gap: 5, fontFamily: "var(--mono)", fontSize: "var(--fs-md)" }}>
        {/* `stable` reserves the same scrollbar width the list loses, so the
            header columns stay on top of the row cells at every scroll offset. */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 64px 64px 92px", padding: "0 10px", overflowY: "auto", scrollbarGutter: "stable", color: "var(--ink-4)", fontSize: "var(--fs-xs)" }}>
          <span>{t(lang, "col-process")}</span>
          <span>{t(lang, "col-pid")}</span>
          <span>{t(lang, "col-ppid")}</span>
          <span>{t(lang, "col-state")}</span>
        </div>
        {procs.length === 0 ? (
          <div style={{ color: "var(--ink-3)", fontFamily: "var(--sans)", fontSize: "var(--fs-md)", padding: "10px 2px", lineHeight: 1.7 }}>
            {note ?? t(lang, "no-procs")}
          </div>
        ) : (
          <List<ProcLineProps>
            rowCount={procs.length}
            rowHeight={PROC_ROW_STEP}
            rowComponent={ProcLine}
            rowProps={{ procs, selected, onSelect }}
            defaultHeight={PROC_VIEWPORT}
            style={{
              height: Math.min(PROC_VIEWPORT, Math.max(PROC_ROW_STEP, procs.length * PROC_ROW_STEP)),
              minWidth: 480,
            }}
          />
        )}
      </div>
    </div>
  );
}

export function AnalysisPage({ data, detail }: { data: CaseData | null; detail: CaseDetail | null }) {
  const { lang, settings, update } = useStore();
  const { scan, scanSegments, busy, stopScan, rerunFailed, resumeScan, verdict, verifying } = useCases();
  const ar = lang === "ar";
  const [selected, setSelected] = useState<number | null>(null);
  const [allLeads, setAllLeads] = useState(false);
  const [allLineage, setAllLineage] = useState(false);
  const [notes, setNotes] = useState<ipc.NoteRow[]>([]);
  const [noteText, setNoteText] = useState("");
  const [noteStatus, setNoteStatus] = useState<"confirmed" | "review" | "false_positive">("review");
  const [noteBusy, setNoteBusy] = useState(false);
  const [rawTarget, setRawTarget] = useState<{ plugin: string; line: number | null } | null>(null);
  const [rawText, setRawText] = useState<string | null>(null);
  const [rawLoading, setRawLoading] = useState(false);
  const [symBusy, setSymBusy] = useState(false);
  const [symMsg, setSymMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [verifyMsg, setVerifyMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [persistRoot, setPersistRoot] = useState<string>("");
  const [persistFindings, setPersistFindings] = useState<ipc.PersistenceFinding[]>([]);
  const [persistBusy, setPersistBusy] = useState(false);
  const [persistError, setPersistError] = useState<string | null>(null);
  const [persistKind, setPersistKind] = useState("all");
  const [persistOs, setPersistOs] = useState("all");
  const [persistMitre, setPersistMitre] = useState("all");
  const [persistConfidence, setPersistConfidence] = useState("all");
  const [persistNoteFor, setPersistNoteFor] = useState<string | null>(null);
  const [persistNoteText, setPersistNoteText] = useState("");
  const [persistNoteTag, setPersistNoteTag] = useState("");
  const [persistNoteStatus, setPersistNoteStatus] = useState<"confirmed" | "review" | "false_positive">("review");
  const [yaraRules, setYaraRules] = useState("");
  const [yaraBusy, setYaraBusy] = useState(false);
  const [yaraMsg, setYaraMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [yaraMatches, setYaraMatches] = useState<Record<string, ipc.YaraFileMatch[]>>({});
  const [enrichProvider, setEnrichProvider] = useState("virustotal");
  const [enrichBusy, setEnrichBusy] = useState(false);
  const [enrichMsg, setEnrichMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [enrichHits, setEnrichHits] = useState<Record<string, ipc.EnrichmentHit>>({});
  const [enrichRefresh, setEnrichRefresh] = useState(false);

  const [beginNotes] = useState(latestOnly);
  const refreshNotes = async () => {
    if (!data?.id || !ipc.isDesktop()) return;
    const isLatest = beginNotes();
    try {
      const rows = await ipc.listNotes(data.id);
      if (isLatest()) setNotes(rows);
    } catch {
      if (isLatest()) setNotes([]);
    }
  };

  useEffect(() => {
    void refreshNotes();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data?.id]);

  useEffect(() => {
    setSelected(null);
    setRawTarget(null);
    setRawText(null);
  }, [data?.id]);

  useEffect(() => {
    if (!rawTarget || !data?.id || !ipc.isDesktop()) return;
    let cancelled = false;
    setRawLoading(true);
    setRawText(null);
    ipc
      .readRawOutput(data.id, rawTarget.plugin)
      .then((text) => {
        if (!cancelled) setRawText(text);
      })
      .catch(() => {
        if (!cancelled) setRawText(null);
      })
      .finally(() => {
        if (!cancelled) setRawLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [rawTarget, data?.id]);

  /** Fetches the symbols this image needs, then adopts the folder for offline runs. */
  const downloadSymbols = async () => {
    const imagePath = detail?.record.imagePath;
    if (!imagePath || !ipc.isDesktop()) return;
    setSymBusy(true);
    setSymMsg(null);
    try {
      const prep = await ipc.prepareSymbols({
        image: imagePath,
        volPath: settings.volPath,
        symbolsDir: settings.symbolsPath,
        timeoutSecs: settings.scanTimeoutMin * 60,
      });
      update({ symbolsPath: prep.dir });
      setSymMsg({
        ok: true,
        text:
          t(lang, "symbols-ready", {
            kernel: prep.kernel ?? "—",
            files: prep.files,
            mb: formatNumber(lang, prep.bytes / 1048576, { maximumFractionDigits: 1 }),
          }) + (prep.cached ? " · cache" : ""),
      });
      if (data?.id) {
        void ipc.auditNote(data.id, "symbols.downloaded", `${prep.dir} · ${prep.files}`).catch(() => undefined);
      }
    } catch (e) {
      setSymMsg({ ok: false, text: String(e) });
    } finally {
      setSymBusy(false);
    }
  };

  const sel = data?.procs.find((p) => p.pid === (selected ?? data.selectedPid)) ?? null;
  const disabled = !data;
  const scanning = busy === "scan";
  const ran = (ids: string[]) => Boolean(data && ids.some((id) => data.pluginsRun.includes(id)));
  const infoChips = detail
    ? INFO_KEYS.map((k) => [k, detail.info.find((r) => r.key === k)?.value] as [string, string | undefined])
        .filter((pair): pair is [string, string] => Boolean(pair[1]) && pair[1] !== "—")
        .slice(0, 3)
    : [];
  const memHits = detail ? detail.findings.filter((f) => f.kind === "mem").length : 0;
  const leads = buildLeads({
    findings: detail?.findings ?? [],
    procs: data?.procs ?? [],
    net: data?.net ?? [],
  });
  const alerts = countAlerts(leads);
  const observations = leads.length - alerts;
  const riskTone = scoreTone(data?.level, leads.length, data?.pluginsFailed.length ?? 0);
  const shownLeads = allLeads ? leads : leads.slice(0, 5);
  // Parents are checked against the table Windows starts each binary under;
  // the corpus and the false-positive count live in docs/LINEAGE-BENCHMARK.md.
  const lineage = buildLineage(data?.procs ?? [], detail?.record.osName);
  const shownLineage = allLineage ? lineage.rows : lineage.rows.slice(0, 5);

  // Live segments while a scan runs; a finished case falls back to the stored
  // runs, so the bar still shows which plugin failed and where.
  const segments = useMemo<ScanSegment[]>(() => {
    if (scanSegments.length) return scanSegments;
    const byPlugin = new Map<string, ScanSegment>();
    for (const run of detail?.runs ?? []) {
      const error = (run.error ?? "").toLowerCase();
      byPlugin.set(run.plugin, {
        plugin: run.plugin,
        state: !run.ok ? (error.includes("timeout") ? "timeout" : "failed") : run.analyzed ? "ok" : "raw",
      });
    }
    return [...byPlugin.values()];
  }, [scanSegments, detail]);

  // The weights and the corpus behind this panel are measured by the
  // benchmark in docs/LEADS-BENCHMARK.md; keep the two in step.
  const leadTone = (s: "critical" | "high" | "review") =>
    s === "critical" ? "var(--danger-2)" : s === "high" ? "var(--amber-2)" : "var(--ink-3)";
  const leadLabel = (s: "critical" | "high" | "review") =>
    s === "review" ? t(lang, "lead-observations") : t(lang, "lead-alerts");
  const runSet = new Set(data?.pluginsRun ?? []);
  const failedSet = new Set(data?.pluginsFailed ?? []);
  const rawSet = new Set(data?.pluginsRawOnly ?? []);
  const truncatedSet = new Set(data?.pluginsTruncated ?? []);
  const notRunPlugins = PLUGINS.map((p) => p.id).filter(
    (id) => !runSet.has(id) && !failedSet.has(id) && !rawSet.has(id),
  );

  // Re-running failures costs the same as they did last time; say so before
  // the analyst starts, not after the scan blocks the window.
  const failedList = [...failedSet];
  const failedKey = failedList.join("|");
  const [failedEstimate, setFailedEstimate] = useState<ipc.ScanEstimate | null>(null);
  useEffect(() => {
    if (!ipc.isDesktop() || failedKey === "") {
      setFailedEstimate(null);
      return;
    }
    let cancelled = false;
    ipc
      .scanEstimate(failedKey.split("|"))
      .then((value) => {
        if (!cancelled) setFailedEstimate(value);
      })
      .catch(() => {
        if (!cancelled) setFailedEstimate(null);
      });
    return () => {
      cancelled = true;
    };
  }, [failedKey]);

  const persistKinds = Array.from(new Set(persistFindings.map((f) => f.kind))).sort();
  const persistOses = Array.from(new Set(persistFindings.map((f) => f.os))).sort();
  const persistMitres = Array.from(
    new Set(persistFindings.map((f) => f.mitre).filter((m): m is string => Boolean(m))),
  ).sort();
  const persistFiltered = persistFindings.filter(
    (f) =>
      (persistKind === "all" || f.kind === persistKind) &&
      (persistOs === "all" || f.os === persistOs) &&
      (persistMitre === "all" || f.mitre === persistMitre) &&
      (persistConfidence === "all" || f.confidence === persistConfidence),
  );
  const persistAttack = Array.from(
    persistFindings.reduce((map, f) => {
      if (f.mitre) map.set(f.mitre, (map.get(f.mitre) ?? 0) + 1);
      return map;
    }, new Map<string, number>()),
  ).sort((a, b) => b[1] - a[1]);
  const persistCards: AttackCard[] = persistAttack.map(([id, n]) => ({
    id,
    name: PERSIST_ATTACK[id]?.name ?? id,
    tactic: PERSIST_ATTACK[id]?.tactic ?? "Persistence",
    tone: "warn",
    status: "candidate",
    evidence: [`${t(lang, "persistence-analysis")}: ${n}`],
  }));
  const attackCards: AttackCard[] = [...(data?.attack ?? []), ...persistCards];
  const unmappedFindings = (detail?.findings ?? []).filter((f) => !f.attackId);

  return (
    <div className="fs-page tight">
      <header className="fs-between" style={{ gap: 14 }}>
        <div>
          <h1 className="fs-h1 sm">
            {data ? data.id : t(lang, "no-open-case")}{" "}
            <span
              style={{
                fontSize: "var(--fs-md)",
                fontWeight: 400,
                padding: "3px 10px",
                borderRadius: 99,
                background: "#1A2443",
                color: "var(--ink-2)",
              }}
            >
              {t(lang, "live-database")}
            </span>
          </h1>
          <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "var(--ink-3)", textAlign: "start" }}>
            {data ? `${data.image} · ${data.sha256 ?? "SHA-256: —"}` : "—"}
          </div>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          {verdict || verifying ? (
            <span
              title={verdict?.detail}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 8,
                minHeight: 44,
                padding: "0 16px",
                borderRadius: 12,
                fontSize: "var(--fs-md)",
                background: !verdict ? "var(--card)" : verdict.state === "match" ? "#0F2C29" : "#2A1218",
                color: !verdict ? "var(--ink-3)" : verdict.state === "match" ? "var(--ok)" : "var(--danger-2)",
              }}
            >
              {!verdict
                ? t(lang, "verifying-the-image")
                : `${verdict.state === "match" ? "✓" : "✗"} ${
                    verdict.state === "match"
                      ? t(lang, "image-match")
                      : verdict.state === "changed"
                        ? t(lang, "image-changed")
                        : verdict.state === "missing"
                          ? t(lang, "image-missing")
                          : t(lang, "image-unreadable")
                  }`}
            </span>
          ) : null}
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 8,
              minHeight: 44,
              padding: "0 16px",
              borderRadius: 12,
              background: data?.sha256 ? "#0F2C29" : "var(--card)",
              color: data?.sha256 ? "var(--accent-text)" : "var(--ink-3)",
              fontSize: "var(--fs-md)",
            }}
          >
            {data?.sha256 ? (t(lang, "hash-verified-read-only")) : t(lang, "hash-not-computed")}
          </span>
          {detail?.record?.id ? (
            <button
              type="button"
              className="btn soft"
              disabled={verifyBusy}
              onClick={async () => {
                if (!detail?.record?.id) return;
                setVerifyBusy(true);
                setVerifyMsg(null);
                try {
                  const r = await ipc.verifyImage(detail.record.id);
                  setVerifyMsg({ ok: r.matches, text: r.matches ? t(lang, "verify-image-match") : t(lang, "verify-image-mismatch") });
                } catch (e) {
                  setVerifyMsg({ ok: false, text: String(e) });
                } finally {
                  setVerifyBusy(false);
                }
              }}
            >
              {verifyBusy ? "..." : t(lang, "verify-image")}
            </button>
          ) : null}
          {verifyMsg ? (
            <span style={{ fontSize: "var(--fs-md)", color: verifyMsg.ok ? "var(--accent-text)" : "var(--danger-2)" }}>{verifyMsg.text}</span>
          ) : null}
          <button
            type="button"
            className="btn soft"
            disabled={!scanning}
            onClick={() => void stopScan()}
            style={{ opacity: scanning ? 1 : 0.5, cursor: scanning ? "pointer" : "not-allowed" }}
          >
            {t(lang, "stop")}
          </button>
          {!scanning &&
          (detail?.record.status === "scan_stopped" ||
            detail?.record.status === "scan_partial" ||
            detail?.record.status === "scanning") ? (
            <button
              type="button"
              className="btn soft"
              onClick={() => void resumeScan()}
              title={lang === "ar" ? "يكمل خطة الفحص ويتخطى الإضافات الناجحة" : "Continues the saved plan and skips plugins that succeeded"}
            >
              {lang === "ar" ? "استئناف" : "Resume"}
            </button>
          ) : null}
          <button
            type="button"
            className="btn primary"
            disabled={disabled}
            style={{ opacity: disabled ? 0.5 : 1, cursor: disabled ? "not-allowed" : "pointer" }}
            onClick={() => {
              window.location.hash = "#/reports";
            }}
          >
            {t(lang, "export-report")}
          </button>
        </div>
      </header>

      <section
        aria-label={t(lang, "scan-progress")}
        style={{
          padding: "12px 16px",
          borderRadius: "var(--r-xl)",
          background: "var(--card)",
          border: "1px solid var(--line-2)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, fontSize: "var(--fs-md)" }}>
          <span>
            {t(lang, "status")}
            <span dir="ltr" style={{ fontFamily: "var(--mono)", color: disabled ? "var(--ink-3)" : scanning ? "var(--amber-2)" : "var(--accent-text)" }}>
              {scanning && scan
                ? `${shortPluginName(scan.plugin)} ${scan.done}/${scan.total}${scan.percent != null ? ` · ${scan.percent}%` : ""}${scan.skipped ? ` · ${scan.skipped} ${t(lang, "resumed")}` : ""}${scan.etaSeconds != null && scan.etaSeconds > 0 ? ` · ~${duration(lang, scan.etaSeconds)}` : ""}`
                : disabled
                  ? "—"
                  : data?.pluginsFailed.length
                    ? t(lang, "failed")
                    : t(lang, "done")}
            </span>
          </span>
          <span style={{ color: "var(--ink-3)" }}>
            {data
              ? `${data.pluginsRun.length} ${t(lang, "plugins")} · ${data.pluginsFailed.length} ${t(lang, "failed")}${data.pluginsRawOnly.length ? ` · ${data.pluginsRawOnly.length} ${t(lang, "raw-only")}` : ""}`
              : t(lang, "no-scan-running")}
          </span>
        </div>
        <div
          className="fs-segments"
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={Math.max(1, segments.length)}
          aria-valuenow={segments.filter((s) => s.state !== "pending" && s.state !== "running").length}
          aria-label={t(lang, "scan-progress")}
        >
          {segments.length === 0 ? (
            <span className="fs-seg" data-state="pending" />
          ) : (
            segments.map((s, i) => (
              <span
                key={`${i}-${s.plugin}`}
                className="fs-seg"
                data-state={s.state}
                title={`${shortPluginName(s.plugin) || "—"} · ${s.state}`}
              />
            ))
          )}
        </div>
        {infoChips.length ? (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
            {infoChips.map(([k, v]) => (
              <span key={k} dir="ltr" style={{ padding: "4px 9px", borderRadius: 8, background: "#172140", color: "#C8D3EE" }}>
                <span style={{ color: "var(--ink-4)" }}>{k}</span> {v.length > 60 ? `${v.slice(0, 60)}…` : v}
              </span>
            ))}
          </div>
        ) : null}
      </section>

      <section
        aria-label={t(lang, "symbols-for-offline-analysis")}
        style={{
          padding: "12px 16px",
          borderRadius: "var(--r-xl)",
          background: "var(--card)",
          border: "1px solid var(--line-2)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
          <b style={{ fontSize: "var(--fs-md)" }}>{t(lang, "symbols-for-offline-analysis")}</b>
          <button
            type="button"
            className="btn soft"
            disabled={symBusy || !detail}
            onClick={() => void downloadSymbols()}
            style={{ opacity: symBusy || !detail ? 0.5 : 1, cursor: symBusy || !detail ? "not-allowed" : "pointer" }}
          >
            {symBusy ? t(lang, "downloading-symbols") : t(lang, "download-symbols")}
          </button>
        </div>
        <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", lineHeight: 1.7 }}>
          {t(lang, "symbols-hint")}
        </div>
        <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", overflowWrap: "anywhere" }}>
          {settings.symbolsPath || "—"}
        </div>
        {symMsg ? (
          <div
            role="status"
            style={{ fontSize: "var(--fs-sm)", lineHeight: 1.7, color: symMsg.ok ? "var(--ok)" : "var(--danger-2)", overflowWrap: "anywhere" }}
          >
            {symMsg.text}
          </div>
        ) : null}
      </section>

      <section
        aria-label={t(lang, "coverage")}
        style={{
          padding: "12px 16px",
          borderRadius: "var(--r-xl)",
          background: "var(--card)",
          border: "1px solid var(--line-2)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, fontSize: "var(--fs-md)" }}>
          <b>{t(lang, "coverage")}</b>
          <span style={{ color: "var(--ink-3)" }}>
            {data
              ? `${data.pluginsRun.length} ${t(lang, "ran")} · ${data.pluginsFailed.length} ${t(lang, "failed-2")} · ${data.pluginsRawOnly.length} ${t(lang, "raw-only")} · ${data.pluginsTruncated.length} ${t(lang, "truncated")}`
              : t(lang, "no-open-case")}
          </span>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, fontSize: "var(--fs-sm)" }}>
          {[
            { label: t(lang, "processes"), keys: ["pstree", "pslist"] },
            { label: t(lang, "network"), keys: ["netscan", "netstat"] },
            { label: t(lang, "memory"), keys: ["malfind"] },
            { label: t(lang, "system-info"), keys: ["info.info"] },
          ].map((c) => {
            const tone = coverageTone(c.keys, data?.pluginsRun ?? [], data?.pluginsFailed ?? []);
            return (
              <span
                key={c.label}
                style={{
                  padding: "4px 10px",
                  borderRadius: 99,
                  background: tone === "ok" ? "#0F2C29" : tone === "danger" ? "var(--danger-bg)" : "var(--panel)",
                  color: TONE_COLOR[tone],
                  border: `1px solid ${tone === "ok" ? "#225E52" : tone === "danger" ? "var(--danger-line)" : "var(--line-2)"}`,
                }}
              >
                {tone === "ok" ? "✓" : tone === "danger" ? "✗" : "–"} {c.label}
              </span>
            );
          })}
        </div>
        {data && data.pluginsFailed.length > 0 ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--danger-2)", lineHeight: 1.7 }}>
            {t(lang, "failed-3")}
            {data.pluginsFailed.join(", ")}
          </div>
        ) : null}
        {data && data.pluginsRawOnly.length > 0 ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--amber-2)", lineHeight: 1.7 }}>
            {t(lang, "raw-only-note")}
            <span dir="ltr" style={{ display: "block", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
              {data.pluginsRawOnly.join(", ")}
            </span>
          </div>
        ) : null}
        {data && data.pluginsTruncated.length > 0 ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--amber-2)", lineHeight: 1.7 }}>
            <b>{t(lang, "truncated-runs")}:</b> {t(lang, "truncated-note")}
            <span dir="ltr" style={{ display: "block", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
              {data.pluginsTruncated.join(", ")}
            </span>
          </div>
        ) : null}
        {data && failedSet.size > 0 ? (
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <button type="button" className="btn soft" disabled={scanning} onClick={() => void rerunFailed()}>
              {scanning ? t(lang, "scanning") : t(lang, "rerun-failed")} ({failedSet.size})
            </button>
            {failedEstimate && failedEstimate.perPlugin.length > 0 ? (
              <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                ~{duration(lang, failedEstimate.totalSecs)} · {t(lang, "from-earlier-runs", { runs: failedEstimate.samples })}
                {failedEstimate.unknown.length > 0
                  ? ` · ${failedEstimate.unknown.length} ${t(lang, "no-timing-yet")}`
                  : ""}
              </span>
            ) : null}
          </div>
        ) : null}
        <details style={{ fontSize: "var(--fs-sm)", color: "var(--ink-2)" }}>
          <summary style={{ cursor: "pointer", color: "var(--ink-3)" }}>
            {t(lang, "coverage-details")} · {runSet.size} {t(lang, "checked")} · {failedSet.size} {t(lang, "failed")} · {rawSet.size} {t(lang, "raw-only")} · {truncatedSet.size} {t(lang, "truncated")} · {notRunPlugins.length} {t(lang, "not-run")}
          </summary>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10, marginTop: 8 }}>
            <div>
              <div style={{ color: "var(--accent-text)", fontWeight: 600, marginBottom: 4 }}>{t(lang, "checked-2")} ({runSet.size})</div>
              <ul style={{ margin: 0, paddingInlineStart: 16, lineHeight: 1.7 }}>
                {[...runSet].map((id) => (
                  <li key={id} dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                    {id}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <div style={{ color: "var(--danger-2)", fontWeight: 600, marginBottom: 4 }}>{t(lang, "failed-4")} ({failedSet.size})</div>
              <ul style={{ margin: 0, paddingInlineStart: 16, lineHeight: 1.7 }}>
                {[...failedSet].map((id) => (
                  <li key={id} dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                    {id}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <div style={{ color: "var(--amber-2)", fontWeight: 600, marginBottom: 4 }}>{t(lang, "raw-only-plugins")} ({rawSet.size})</div>
              <ul style={{ margin: 0, paddingInlineStart: 16, lineHeight: 1.7 }}>
                {[...rawSet].map((id) => (
                  <li key={id} dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                    {id}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <div style={{ color: "var(--ink-3)", fontWeight: 600, marginBottom: 4 }}>{t(lang, "not-run-2")} ({notRunPlugins.length})</div>
              <ul style={{ margin: 0, paddingInlineStart: 16, lineHeight: 1.7 }}>
                {notRunPlugins.map((id) => (
                  <li key={id} dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                    {id}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </details>
        <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", lineHeight: 1.7 }}>
          {t(lang, "no-indicators-means-within-what-was-checked-only")}
        </div>
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 12 }}>
        <div
          className="fs-card"
          data-tone={riskTone}
          style={{
            flexDirection: "row",
            alignItems: "center",
            gap: 14,
            padding: "14px 16px",
            background: riskTone === "danger" ? "var(--danger-bg)" : riskTone === "warn" ? "var(--warn-bg)" : "var(--card)",
            borderColor: riskTone === "danger" ? "var(--danger-line)" : riskTone === "warn" ? "var(--warn-line)" : "var(--line-2)",
            animation: "rise .5s both",
          }}
        >
          <RiskRing score={data?.score ?? null} tone={riskTone} lang={lang} />
          <div>
            <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)" }}>
              {t(lang, "risk-score")}
            </div>
            <div className="num" style={{ fontSize: "var(--fs-lg)", fontWeight: 700, color: TONE_COLOR[riskTone] }}>
              {data?.scoreLevel ?? t(lang, data ? "level-pending" : "dash-placeholder")}
            </div>
            <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{t(lang, "heuristic")}</div>
            {detail?.mem.some((m) => !m.headerRead) ? (
              <div style={{ fontSize: "var(--fs-xs)", color: TONE_COLOR.warn }}>{t(lang, "score-headers-unread")}</div>
            ) : null}
            <button
              type="button"
              className="fs-why"
              onClick={() => document.getElementById("top-leads")?.scrollIntoView({ block: "start", behavior: "smooth" })}
            >
              {t(lang, "risk-why")}
            </button>
          </div>
        </div>
        {[
          {
            label: t(lang, "processes"),
            // A count is only shown when a listing plugin actually ran.
            value: ran(["windows.pstree.PsTree", "windows.pslist.PsList", "linux.pslist.PsList", "mac.pslist.PsList"]) ? data?.procs.length : undefined,
            tone: undefined,
            sev: undefined,
            note: undefined,
          },
          {
            label: t(lang, "network-connections"),
            value: ran(["windows.netscan.NetScan", "windows.netstat.NetStat", "linux.sockstat.Sockstat", "mac.netstat.Netstat"]) ? data?.net.length : undefined,
            tone: "var(--blue)",
            sev: undefined,
            note: undefined,
          },
          {
            label: t(lang, "suspicious-memory-regions"),
            value: memHits || (ran(["windows.malware.malfind.Malfind", "windows.malfind.Malfind", "linux.malware.malfind.Malfind", "mac.malfind.Malfind"]) ? 0 : undefined),
            tone: memHits ? "var(--amber)" : undefined,
            sev: memoryTone(memHits),
            note: t(lang, "malfind-needs-validation"),
          },
          {
            label: t(lang, "candidate-att-ck-techniques"),
            value: data?.attack.length ? data.attack.length : undefined,
            tone: "var(--violet-2)",
            note: undefined,
          },
        ].map((s) => (
          <article key={s.label} className="stat" data-tone={s.sev}>
            <div className="stat-label">{s.label}</div>
            <div className="stat-value" style={{ color: s.tone }}>
              {s.value ?? "—"}
            </div>
            <div className="stat-note" style={{ color: "var(--ink-3)" }}>
              {data ? s.note ?? "—" : t(lang, "awaiting-a-run")}
            </div>
          </article>
        ))}
      </section>

      {data ? (
        <section id="top-leads" className="fs-card" aria-label={t(lang, "top-leads")}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
            <h2 className="fs-h2" style={{ margin: 0 }}>
              {t(lang, "top-leads")}
            </h2>
            <span style={{ display: "flex", gap: 8, fontSize: "var(--fs-sm)" }}>
              <span style={{ padding: "3px 10px", borderRadius: 99, background: alerts ? "#2A1218" : "#172140", color: alerts ? "var(--danger-2)" : "var(--ink-3)" }}>
                {alerts} {t(lang, "lead-alerts")}
              </span>
              <span style={{ padding: "3px 10px", borderRadius: 99, background: "#172140", color: "var(--ink-3)" }}>
                {observations} {t(lang, "lead-observations")}
              </span>
            </span>
          </div>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", lineHeight: 1.7 }}>{t(lang, "top-leads-hint")}</div>
          {leads.length === 0 ? (
            <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)", lineHeight: 1.7 }}>{t(lang, "leads-none")}</div>
          ) : (
            <ol style={{ listStyle: "none", margin: 0, padding: 0, display: "flex", flexDirection: "column", gap: 8 }}>
              {shownLeads.map((lead, index) => (
                <li
                  key={lead.key}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "28px 1fr auto",
                    gap: 10,
                    alignItems: "start",
                    padding: "10px 12px",
                    borderRadius: 12,
                    background: "#0C1222",
                    border: `1px solid ${lead.severity === "review" ? "var(--line-2)" : "#4A2433"}`,
                  }}
                >
                  <span
                    aria-hidden
                    style={{ fontFamily: "var(--display)", fontSize: "var(--fs-lg)", fontWeight: 700, color: leadTone(lead.severity), lineHeight: 1.2 }}
                  >
                    {index + 1}
                  </span>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
                    <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                      <b style={{ fontSize: "var(--fs-md)" }}>{ar ? lead.titleAr : lead.titleEn}</b>
                      <span style={{ fontSize: "var(--fs-xs)", color: leadTone(lead.severity) }}>
                        ● {leadLabel(lead.severity)}
                      </span>
                      {lead.pid !== null ? (
                        <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                          PID {lead.pid}
                        </span>
                      ) : null}
                      <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                        {lead.ruleIds.join(" ")}
                      </span>
                    </div>
                    <ul dir="ltr" style={{ margin: 0, paddingInlineStart: 16, fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "#C8D3EE", lineHeight: 1.7, overflowWrap: "anywhere" }}>
                      {lead.evidence.map((line) => (
                        <li key={line}>{line}</li>
                      ))}
                    </ul>
                    <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", lineHeight: 1.6 }}>
                      <span style={{ color: "var(--ink-4)" }}>{t(lang, "lead-next")}: </span>
                      {ar ? lead.nextAr : lead.nextEn}
                    </div>
                  </div>
                  {lead.pid !== null ? (
                    <button
                      type="button"
                      className="btn soft"
                      onClick={() => setSelected(lead.pid)}
                      aria-label={`${t(lang, "lead-open-process")} ${lead.name} (PID ${lead.pid})`}
                    >
                      {lead.pid}
                    </button>
                  ) : (
                    <span />
                  )}
                </li>
              ))}
            </ol>
          )}
          {leads.length > 5 ? (
            <button type="button" className="btn soft" onClick={() => setAllLeads(!allLeads)} style={{ alignSelf: "flex-start" }}>
              {allLeads ? t(lang, "leads-show-less") : t(lang, "leads-show-all")}
            </button>
          ) : null}
        </section>
      ) : null}

      {data ? (
        <section
          aria-label={t(lang, "lineage-title")}
          style={{
            padding: 16,
            borderRadius: "var(--r-xl)",
            background: "var(--card)",
            border: "1px solid var(--line-2)",
            display: "flex",
            flexDirection: "column",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
            <h2 className="fs-h2" style={{ margin: 0 }}>
              {t(lang, "lineage-title")}
            </h2>
            <span style={{ display: "flex", flexWrap: "wrap", gap: 8, fontSize: "var(--fs-sm)" }}>
              <span style={{ padding: "3px 10px", borderRadius: 99, background: lineage.alerts ? "#2A1218" : "#172140", color: lineage.alerts ? "var(--danger-2)" : "var(--ink-3)" }}>
                {lineage.alerts} {t(lang, "lead-alerts")}
              </span>
              <span style={{ padding: "3px 10px", borderRadius: 99, background: "#172140", color: "var(--ink-3)" }}>
                {lineage.observations} {t(lang, "lead-observations")}
              </span>
              <span dir="ltr" style={{ padding: "3px 10px", borderRadius: 99, background: "#172140", color: "var(--ink-3)" }}>
                {lineage.checked} {t(lang, "lineage-checked")} · {lineage.orphans} {t(lang, "lineage-orphans")}
              </span>
            </span>
          </div>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", lineHeight: 1.7 }}>{t(lang, "lineage-hint")}</div>
          {lineage.rows.length === 0 ? (
            <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)", lineHeight: 1.7 }}>{t(lang, "lineage-none")}</div>
          ) : (
            <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "flex", flexDirection: "column", gap: 8 }}>
              {shownLineage.map((r) => (
                <li
                  key={r.key}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "1fr auto",
                    gap: 10,
                    alignItems: "start",
                    padding: "10px 12px",
                    borderRadius: 12,
                    background: "#0C1222",
                    border: `1px solid ${r.severity === "alert" ? "#4A2433" : "var(--line-2)"}`,
                  }}
                >
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
                    <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                      <b style={{ fontSize: "var(--fs-md)" }}>{r.name}</b>
                      <span
                        style={{
                          fontSize: "var(--fs-xs)",
                          color: r.severity === "alert" ? "var(--danger-2)" : "var(--ink-3)",
                        }}
                      >
                        ● {t(lang, `lineage-signal-${r.signal}`)}
                      </span>
                      <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                        PID {r.pid} · PPID {r.ppid}
                      </span>
                    </div>
                    <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "#C8D3EE", lineHeight: 1.7, overflowWrap: "anywhere" }}>
                      {r.evidence}
                    </div>
                    <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", lineHeight: 1.6 }}>
                      <span style={{ color: "var(--ink-4)" }}>{t(lang, "lead-next")}: </span>
                      {ar ? r.nextAr : r.nextEn}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn soft"
                    onClick={() => setSelected(r.pid)}
                    aria-label={`${t(lang, "lead-open-process")} ${r.name} (PID ${r.pid})`}
                  >
                    {r.pid}
                  </button>
                </li>
              ))}
            </ul>
          )}
          {lineage.rows.length > 5 ? (
            <button type="button" className="btn soft" onClick={() => setAllLineage(!allLineage)} style={{ alignSelf: "flex-start" }}>
              {allLineage ? t(lang, "leads-show-less") : t(lang, "leads-show-all")}
            </button>
          ) : null}
        </section>
      ) : null}

      <div style={{ display: "flex", flexWrap: "wrap", gap: 14, alignItems: "stretch" }}>
        <section className="fs-card" style={{ flex: "3 1 520px", minWidth: 0, gap: 8 }}>
          <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
            <h2 className="fs-h2">{t(lang, "process-tree")}</h2>
            <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
              windows.pstree.PsTree
            </span>
          </div>
          <ProcTree
            procs={data?.procs ?? []}
            selected={selected ?? data?.selectedPid ?? null}
            onSelect={setSelected}
            lang={lang}
            note={
              detail?.runs.some((r) => r.plugin.includes("pstree") || r.plugin.includes("pslist"))
                ? t(lang, "the-listing-plugin-returned-zero-processes-check")
                : t(lang, "pstree-pslist-has-not-run-for-this-case-yet")
            }
          />
        </section>

        <aside
          aria-live="polite"
          style={{
            flex: "2 1 320px",
            minWidth: 0,
            padding: 16,
            borderRadius: "var(--r-xl)",
            background: "var(--card-2)",
            border: "1px solid #35416C",
            display: "flex",
            flexDirection: "column",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span
              style={{
                width: 12,
                height: 12,
                borderRadius: "50%",
                background: sel?.stateTone ? TONE[sel.stateTone] : "#3A4466",
                animation: sel?.stateTone === "danger" ? "pulse 1.6s infinite" : undefined,
              }}
            />
            <h2 className="fs-h2">{t(lang, "process-details")}</h2>
          </div>
          {sel ? (
            <>
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-lg)", textAlign: "start" }}>
                {sel.name} · {sel.pid}
              </div>
              <p style={{ margin: 0, fontSize: "var(--fs-md)", color: "#C8D3EE" }}>{sel.evidence.join(" · ") || (t(lang, "no-indicators-recorded"))}</p>
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "command-line")}</div>
              <div
                dir="ltr"
                style={{
                  padding: 12,
                  borderRadius: 12,
                  background: "var(--well-2)",
                  fontFamily: "var(--mono)",
                  fontSize: "var(--fs-sm)",
                  color: "#9FF5DA",
                  overflowWrap: "anywhere",
                }}
              >
                {sel.cmd ?? "—"}
              </div>
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "evidence-source")}</div>
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", textAlign: "start" }}>
                {sel.evidence.join(" · ") || "—"}
              </div>
              {sel.sourcePlugin ? (
                <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
                  {t(lang, "source-plugin-line")}: {" "}
                  <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>
                    {sel.sourcePlugin}:{sel.sourceLine ?? "—"}
                  </span>
                  <button
                    type="button"
                    className="btn soft"
                    style={{ marginInlineStart: 8, minHeight: 30, padding: "0 10px", fontSize: "var(--fs-xs)" }}
                    onClick={() => setRawTarget({ plugin: sel.sourcePlugin as string, line: sel.sourceLine })}
                  >
                    {t(lang, "open-raw-line")}
                  </button>
                </div>
              ) : null}
            </>
          ) : (
            <EmptyState title={t(lang, "no-process-selected")} icon={null} style={{ padding: "18px 14px" }}>
              {t(lang, "pick-a-process-to-see-its-command-line-and-evide")}
            </EmptyState>
          )}
          <div style={{ flexGrow: 1 }} />
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button type="button" className="btn violet" style={{ flex: "1 1 130px" }} disabled={!sel} title={sel ? undefined : t(lang, "select-a-process-first")} onClick={() => undefined}>
              {t(lang, "add-to-evidence")}
            </button>
            <button type="button" className="btn" style={{ flex: "1 1 130px" }} disabled={!sel}>
              {t(lang, "extract-for-review")}
            </button>
          </div>
        </aside>
      </div>

      <section className="fs-card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <h2 className="fs-h2">{t(lang, "contradiction-review")}</h2>
          <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "review-items-not-proof-of-hiding")}</span>
        </div>
        {(detail?.contradictions?.length ?? 0) === 0 ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {t(lang, "no-contradictions-detected-or-pslist-psscan-psxv")}
          </div>
        ) : (
          <ul style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexDirection: "column", gap: 8 }}>
            {detail!.contradictions.map((c, i) => (
              <li key={`${c.pid}-${c.kind}-${i}`} style={{ padding: 10, borderRadius: 10, background: "#0C1222", border: "1px solid var(--line-2)", fontSize: "var(--fs-sm)", display: "flex", flexDirection: "column", gap: 3 }}>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                  <span style={{ padding: "2px 8px", borderRadius: 99, background: "#1A2443", color: "var(--ink-2)" }}>{c.kind}</span>
                  <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>{c.name} · PID {c.pid}</span>
                </div>
                <div style={{ color: "var(--ink)", lineHeight: 1.6 }}>{c.detail}</div>
                <div style={{ color: "var(--ink-4)", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>{c.source}</div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="fs-card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <h2 className="fs-h2">{t(lang, "analyst-notebook")}</h2>
          <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "notes-and-tags-on-evidence")}</span>
        </div>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!data || !noteText.trim() || !ipc.isDesktop()) return;
            setNoteBusy(true);
            try {
              await ipc.addNote({
                caseId: data.id,
                targetKind: selected ? "process" : "case",
                targetId: selected ? String(selected) : null,
                text: noteText.trim(),
                tag: null,
                status: noteStatus,
              });
              setNoteText("");
              await refreshNotes();
            } catch {
              // ignore
            } finally {
              setNoteBusy(false);
            }
          }}
          style={{ display: "flex", flexDirection: "column", gap: 8 }}
        >
          <textarea
            value={noteText}
            onChange={(e) => setNoteText(e.currentTarget.value)}
            placeholder={t(lang, "note-on-evidence-pid-or-case")}
            rows={3}
            style={{ padding: 10, borderRadius: 10, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-md)", resize: "vertical" }}
          />
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <select
              value={noteStatus}
              onChange={(e) => setNoteStatus(e.currentTarget.value as typeof noteStatus)}
              style={{ padding: "6px 10px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)" }}
            >
              <option value="confirmed">{t(lang, "confirmed")}</option>
              <option value="review">{t(lang, "needs-review")}</option>
              <option value="false_positive">{t(lang, "false-positive")}</option>
            </select>
            <button type="submit" className="btn primary" disabled={noteBusy || !noteText.trim() || !data} style={{ opacity: noteBusy ? 0.6 : 1 }}>
              {noteBusy ? (t(lang, "ellipsis-placeholder")) : t(lang, "add-note")}
            </button>
          </div>
        </form>
        {notes.length === 0 ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "no-notes-yet")}</div>
        ) : (
          <ul style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexDirection: "column", gap: 8 }}>
            {notes.map((n) => (
              <li key={n.id} style={{ padding: 10, borderRadius: 10, background: "#0C1222", border: "1px solid var(--line-2)", fontSize: "var(--fs-sm)", display: "flex", flexDirection: "column", gap: 4 }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ color: "var(--ink-4)", fontFamily: "var(--mono)" }}>
                    {n.targetKind}{n.targetId ? ` · ${n.targetId}` : ""} · {n.createdUtc.slice(0, 16).replace("T", " ")}
                  </span>
                  <select
                    value={n.status}
                    onChange={async (e) => {
                      if (!ipc.isDesktop()) return;
                      await ipc.setNoteStatus(n.id, e.currentTarget.value);
                      await refreshNotes();
                    }}
                    style={{ padding: "2px 6px", borderRadius: 6, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-xs)" }}
                  >
                    <option value="confirmed">{t(lang, "confirmed")}</option>
                    <option value="review">{t(lang, "review")}</option>
                    <option value="false_positive">{t(lang, "false")}</option>
                  </select>
                </div>
                <div style={{ color: "var(--ink)", lineHeight: 1.6 }}>{n.text}</div>
                <button
                  type="button"
                  onClick={async () => {
                    if (!ipc.isDesktop()) return;
                    await ipc.deleteNote(n.id);
                    await refreshNotes();
                  }}
                  style={{ alignSelf: "flex-end", fontSize: "var(--fs-xs)", color: "var(--danger-2)", background: "transparent", border: 0, cursor: "pointer" }}
                >
                  {t(lang, "delete")}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="fs-card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <h2 className="fs-h2">{t(lang, "mitre-att-ck-map")}</h2>
          <span style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)" }}>{t(lang, "rule-based-mapping-needs-review")}</span>
        </div>
        {unmappedFindings.length > 0 ? (
          <div style={{ marginBottom: 10, fontSize: "var(--fs-sm)", color: "var(--amber-2)" }}>
            {t(lang, "unmapped-findings-notice", { count: unmappedFindings.length })}
          </div>
        ) : null}
        {attackCards.length ? (
          <div dir="ltr" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: 10, fontSize: "var(--fs-md)" }}>
            {attackCards.map((a) => (
              <div
                key={a.id}
                style={{
                  padding: 12,
                  borderRadius: "var(--r-xl)",
                  background: a.tone === "danger" ? "var(--danger-bg)" : a.tone === "warn" ? "var(--warn-bg)" : "var(--info-bg)",
                  border: `1px solid ${a.tone === "danger" ? "var(--danger-line)" : a.tone === "warn" ? "var(--warn-line)" : "var(--info-line)"}`,
                }}
              >
                <div style={{ color: a.tone === "danger" ? "var(--danger-2)" : a.tone === "warn" ? "#FFC76E" : "#C0B7FF", fontFamily: "var(--mono)" }}>{a.id}</div>
                <b>{a.name}</b>
                <div style={{ color: "#BDC8E5" }}>{a.tactic}</div>
                <div style={{ marginTop: 4, fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>{t(lang, "needs-review")}</div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState title={t(lang, "no-mapped-techniques")} style={{ padding: "18px 16px" }}>
            {t(lang, "no-card-is-shown-without-evidence-from-a-plugin")}
          </EmptyState>
        )}
      </section>

      <RelationshipGraph caseId={data?.id ?? ""} ar={ar} />

      <div style={{ display: "flex", flexWrap: "wrap", gap: 14 }}>
        <section style={{ flex: "3 1 480px", minWidth: 0, padding: 16, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid var(--line-2)" }}>
          <h2 style={{ margin: "0 0 8px", fontSize: "var(--fs-lg)" }}>{t(lang, "network-connections")}</h2>
          <div className="table-wrap">
            <table dir="ltr" style={{ width: "100%", minWidth: 460, borderCollapse: "collapse", fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", textAlign: "left" }}>
              <thead>
                <tr style={{ color: "var(--ink-4)" }}>
                  <th className="th">{t(lang, "col-owner")}</th>
                  <th className="th">{t(lang, "col-remote")}</th>
                  <th className="th">{t(lang, "col-port")}</th>
                  <th className="th">{t(lang, "col-state")}</th>
                  <th className="th">{t(lang, "col-raw")}</th>
                </tr>
              </thead>
              <tbody>
                {data?.net.length ? (
                  data.net.map((n, i) => (
                    <tr key={`${n.owner}-${i}`} style={{ background: n.suspicious ? "var(--danger-bg)" : undefined, borderBottom: "1px solid var(--line-2)" }}>
                      <td className="td">{n.owner}</td>
                      {/* A listener has no remote peer; netscan reports 0.0.0.0
                          or *, so the bound endpoint is the real datum. */}
                      <td className="td">{!n.state || n.state === "LISTENING" ? n.local : n.foreign}</td>
                      <td className="td">{!n.state || n.state === "LISTENING" ? n.localPort : n.foreignPort}</td>
                      <td className="td" style={{ color: n.suspicious ? "var(--danger-2)" : "var(--accent-text)" }}>
                        {n.state || "—"}
                      </td>
                      <td className="td">
                        {n.sourcePlugin ? (
                          <button
                            type="button"
                            className="btn soft"
                            style={{ minHeight: 28, padding: "0 8px", fontSize: "var(--fs-xs)" }}
                            onClick={() => setRawTarget({ plugin: n.sourcePlugin as string, line: n.sourceLine })}
                          >
                            {n.sourceLine ?? "raw"}
                          </button>
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td className="td" colSpan={4} style={{ color: "var(--ink-3)" }}>
                      {t(lang, "no-connections-in-this-case")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
        <section style={{ flex: "2 1 320px", minWidth: 0, padding: 16, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid var(--line-2)" }}>
          <h2 style={{ margin: "0 0 10px", fontSize: "var(--fs-lg)" }}>
            {t(lang, "timeline")} <span style={{ fontSize: "var(--fs-sm)", fontWeight: 400, color: "var(--ink-3)" }}>UTC</span>
          </h2>
          {data?.timeline.length ? (
            <ol style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexDirection: "column", gap: 10, fontSize: "var(--fs-md)" }}>
              {data.timeline.map((e, i) => (
                <li key={`${e.time}-${i}`} style={{ display: "flex", gap: 12 }}>
                  <span dir="ltr" style={{ fontFamily: "var(--mono)", color: e.tone === "danger" ? "var(--danger-2)" : e.tone === "warn" ? "var(--amber-2)" : e.tone === "violet" ? "var(--violet-2)" : "var(--accent-text)" }}>
                    {e.time}
                  </span>
                  <span>{e.label}</span>
                </li>
              ))}
            </ol>
          ) : (
            <EmptyState title={t(lang, "no-events-yet")} style={{ padding: "18px 14px" }}>
              {t(lang, "events-come-only-from-real-timestamps-in-plugin")}
            </EmptyState>
          )}
        </section>
      </div>

      {rawTarget ? (
        <div
          onClick={() => setRawTarget(null)}
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(5, 8, 18, 0.72)",
            zIndex: 1000,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: 16,
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(900px, 96vw)",
              maxHeight: "80vh",
              background: "var(--card)",
              border: "1px solid var(--line-3)",
              borderRadius: 16,
              padding: 14,
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <b dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-md)" }}>
                {rawTarget.plugin}{rawTarget.line ? ` · line ${rawTarget.line}` : ""}
              </b>
              <button type="button" className="btn soft" onClick={() => setRawTarget(null)}>
                {t(lang, "close")}
              </button>
            </div>
            <div style={{ overflow: "auto", maxHeight: "70vh", background: "#0C1222", borderRadius: 10, padding: 10 }}>
              {rawLoading ? (
                <div style={{ color: "var(--ink-3)", fontSize: "var(--fs-sm)" }}>{t(lang, "loading")}</div>
              ) : rawText ? (
                <pre dir="ltr" style={{ margin: 0, fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", lineHeight: 1.6, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                  {rawText.split("\n").map((line, idx) => {
                    const n = idx + 1;
                    const hit = rawTarget.line === n;
                    return (
                      <span key={n} style={{ display: "block", background: hit ? "#2A1218" : "transparent", color: hit ? "var(--danger-2)" : "#C8D3EE" }}>
                        {String(n).padStart(5, " ")}  {line}
                      </span>
                    );
                  })}
                </pre>
              ) : (
                <div style={{ color: "var(--danger-2)", fontSize: "var(--fs-sm)" }}>{t(lang, "could-not-read-file")}</div>
              )}
            </div>
          </div>
        </div>
      ) : null}

      <section className="fs-card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <h2 className="fs-h2">{t(lang, "persistence-analysis")}</h2>
          <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "persistence-sub")}</span>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <input
            value={persistRoot}
            onChange={(e) => setPersistRoot(e.currentTarget.value)}
            placeholder={t(lang, "persistence-root-placeholder")}
            style={{ flex: "1 1 260px", padding: "8px 10px", borderRadius: 10, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)", fontFamily: "var(--mono)" }}
          />
          <button
            type="button"
            className="btn soft"
            onClick={async () => {
              const picked = await ipc.pickFolder(t(lang, "persistence-pick-title"));
              if (picked) setPersistRoot(picked);
            }}
          >
            {t(lang, "browse")}
          </button>
          <button
            type="button"
            className="btn primary"
            disabled={persistBusy || !persistRoot.trim() || !ipc.isDesktop()}
            onClick={async () => {
              if (!persistRoot.trim()) return;
              setPersistBusy(true);
              setPersistError(null);
              setPersistFindings([]);
              setYaraMatches({});
              setYaraMsg(null);
              setEnrichHits({});
              setEnrichMsg(null);
              try {
                setPersistFindings(await ipc.analyzePersistence(persistRoot.trim(), data?.id ?? null));
              } catch (e) {
                setPersistError(String(e));
              } finally {
                setPersistBusy(false);
              }
            }}
          >
            {persistBusy ? "..." : t(lang, "analyze")}
          </button>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <input
            value={yaraRules}
            onChange={(e) => setYaraRules(e.currentTarget.value)}
            placeholder="YARA rules (.yar)"
            style={{ flex: "1 1 240px", padding: "8px 10px", borderRadius: 10, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)", fontFamily: "var(--mono)" }}
          />
          <button
            type="button"
            className="btn soft"
            onClick={async () => {
              if (!ipc.isDesktop()) return;
              const picked = await open({
                multiple: false,
                directory: false,
                title: t(lang, "choose-a-yara-rules-file"),
                filters: [
                  { name: "YARA rules", extensions: ["yar", "yara", "rule"] },
                  { name: "All files", extensions: ["*"] },
                ],
              });
              if (typeof picked === "string") setYaraRules(picked);
            }}
          >
            {t(lang, "browse")}
          </button>
          <button
            type="button"
            className="btn violet"
            disabled={yaraBusy || !data?.id || !yaraRules.trim() || !persistRoot.trim() || persistFiltered.length === 0}
            onClick={async () => {
              if (!data?.id || !yaraRules.trim()) return;
              setYaraBusy(true);
              setYaraMsg(null);
              try {
                const res = await ipc.yaraScanFiles({
                  caseId: data.id,
                  rulesPath: yaraRules.trim(),
                  root: persistRoot.trim(),
                  volPath: settings.volPath,
                  paths: Array.from(new Set(persistFindings.map((f) => f.path))),
                });
                const map: Record<string, ipc.YaraFileMatch[]> = {};
                for (const m of res.matches) {
                  const key = normPath(m.rel);
                  (map[key] ??= []).push(m);
                }
                setYaraMatches(map);
                setYaraMsg({ ok: true, text: res.note });
              } catch (e) {
                setYaraMsg({ ok: false, text: String(e) });
              } finally {
                setYaraBusy(false);
              }
            }}
          >
            {yaraBusy ? "..." : "YARA scan"}
          </button>
          {yaraMsg ? (
            <span style={{ fontSize: "var(--fs-xs)", color: yaraMsg.ok ? "var(--ok)" : "var(--danger-2)" }}>{yaraMsg.text}</span>
          ) : null}
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
          <select
            value={enrichProvider}
            onChange={(e) => setEnrichProvider(e.currentTarget.value)}
            style={{ padding: "6px 8px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-xs)" }}
          >
            <option value="virustotal">VirusTotal</option>
            <option value="malwarebazaar">MalwareBazaar</option>
            <option value="hashlookup">HashLookup</option>
          </select>
          <label style={{ display: "flex", gap: 4, alignItems: "center", fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>
            <input type="checkbox" checked={enrichRefresh} onChange={(e) => setEnrichRefresh(e.currentTarget.checked)} />
            refresh
          </label>
          <button
            type="button"
            className="btn soft"
            disabled={enrichBusy || !data?.id || persistFindings.length === 0}
            onClick={async () => {
              if (!data?.id) return;
              setEnrichBusy(true);
              setEnrichMsg(null);
              try {
                const res = await ipc.enrichmentLookup({
                  caseId: data.id,
                  provider: enrichProvider,
                  hashes: Array.from(new Set(persistFindings.map((f) => f.sha256).filter((h): h is string => Boolean(h)))),
                  refresh: enrichRefresh,
                });
                setEnrichHits((prev) => {
                  const next = { ...prev };
                  for (const hit of res.hits) next[`${hit.provider}:${hit.hash}`] = hit;
                  return next;
                });
                setEnrichMsg({ ok: true, text: res.note });
              } catch (e) {
                setEnrichMsg({ ok: false, text: String(e) });
              } finally {
                setEnrichBusy(false);
              }
            }}
          >
            {enrichBusy ? "..." : "Enrich hashes"}
          </button>
          {enrichMsg ? (
            <span style={{ fontSize: "var(--fs-xs)", color: enrichMsg.ok ? "var(--ok)" : "var(--danger-2)" }}>{enrichMsg.text}</span>
          ) : null}
        </div>
        {persistError ? <div style={{ fontSize: "var(--fs-sm)", color: "var(--danger-2)" }}>{persistError}</div> : null}
        {persistFindings.length > 0 ? (
          <>
            {persistAttack.length > 0 ? (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>ATT&CK:</span>
                {persistAttack.map(([id, n]) => (
                  <span key={id} style={{ padding: "2px 8px", borderRadius: 99, background: "#1A2443", color: "var(--ink-2)", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                    {id} ×{n}
                  </span>
                ))}
              </div>
            ) : null}
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {[
                { value: persistKind, set: setPersistKind, label: "kind", options: persistKinds },
                { value: persistOs, set: setPersistOs, label: "os", options: persistOses },
                { value: persistMitre, set: setPersistMitre, label: "mitre", options: persistMitres },
                { value: persistConfidence, set: setPersistConfidence, label: "confidence", options: ["confirmed", "suspicious", "benign"] },
              ].map((f) => (
                <select
                  key={f.label}
                  value={f.value}
                  onChange={(e) => f.set(e.currentTarget.value)}
                  style={{ padding: "4px 8px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-xs)" }}
                >
                  <option value="all">{f.label}: all</option>
                  {f.options.map((o) => (
                    <option key={o} value={o}>
                      {o}
                    </option>
                  ))}
                </select>
              ))}
            </div>
          </>
        ) : null}
        {persistFindings.length === 0 && !persistBusy && !persistError ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "no-persistence-found")}</div>
        ) : persistFiltered.length === 0 ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "no-persistence-found")}</div>
        ) : (
          <ul style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexDirection: "column", gap: 6 }}>
            {persistFiltered.map((f, i) => {
              const key = persistKey(f);
              const linkedNotes = notes.filter((n) => n.targetKind === "persistence" && n.targetId === key);
              const yaraHits = yaraMatches[normPath(f.path)] ?? [];
              const enrichHit = f.sha256 ? enrichHits[`${enrichProvider}:${f.sha256}`] : undefined;
              return (
                <li key={`${key}-${i}`} style={{ padding: 10, borderRadius: 10, background: "#0C1222", border: "1px solid var(--line-2)", fontSize: "var(--fs-sm)", display: "flex", flexDirection: "column", gap: 4 }}>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                    <span style={{ padding: "2px 8px", borderRadius: 99, background: "#1A2443", color: "var(--ink-2)" }}>{f.kind} · {f.os}</span>
                    <span
                      title={f.confidence}
                      style={{
                        padding: "2px 8px",
                        borderRadius: 99,
                        fontSize: "var(--fs-xs)",
                        fontWeight: 600,
                        background: f.confidence === "confirmed" ? "#0F2C29" : f.confidence === "suspicious" ? "#2A1E0F" : "#1A2443",
                        color: f.confidence === "confirmed" ? "#7FE3C8" : f.confidence === "suspicious" ? "#FFC56E" : "#9FB0D0",
                      }}
                    >
                      {f.confidence}
                    </span>
                    {f.mitre ? <span style={{ fontFamily: "var(--mono)", color: "var(--ink-4)", fontSize: "var(--fs-xs)" }}>{f.mitre}</span> : null}
                    <button
                      type="button"
                      className="btn soft"
                      style={{ minHeight: 26, padding: "0 8px", fontSize: "var(--fs-xs)" }}
                      onClick={() => setPersistNoteFor(persistNoteFor === key ? null : key)}
                    >
                      + note
                    </button>
                  </div>
                  <div style={{ fontFamily: "var(--mono)", color: "var(--ink-3)", fontSize: "var(--fs-xs)", overflowWrap: "anywhere" }}>{f.path}</div>
                  <div style={{ color: "var(--ink)", lineHeight: 1.6 }}>{f.detail}</div>
                  <div style={{ display: "flex", gap: 10, flexWrap: "wrap", color: "var(--ink-4)", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                    {f.sha256 ? <span title={f.sha256}>sha256 {f.sha256.slice(0, 16)}…</span> : null}
                    {f.sourcePid ? <span>PID {f.sourcePid}</span> : null}
                    {f.sourceProcess ? <span>{f.sourceProcess}</span> : null}
                  </div>
                  {enrichHit ? (
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                      <span
                        title={enrichHit.detail}
                        style={{
                          padding: "2px 8px",
                          borderRadius: 99,
                          fontSize: "var(--fs-xs)",
                          background: enrichHit.verdict === "malicious" ? "#2A1218" : enrichHit.verdict === "suspicious" ? "#2A1E0F" : "#0F2C29",
                          color: enrichHit.verdict === "malicious" ? "var(--danger-2)" : enrichHit.verdict === "suspicious" ? "#FFC56E" : "#7FE3C8",
                        }}
                      >
                        {enrichHit.provider}: {enrichHit.status === "not_found" ? "not found" : enrichHit.verdict}
                        {enrichHit.cached ? " · cache" : ""}
                      </span>
                    </div>
                  ) : null}
                  {yaraHits.length > 0 ? (
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                      <span style={{ fontSize: "var(--fs-xs)", color: "var(--danger-2)", fontWeight: 600 }}>YARA</span>
                      {yaraHits.map((m, idx) => (
                        <span key={`${m.rule}-${idx}`} title={m.namespace ?? undefined} style={{ padding: "2px 8px", borderRadius: 99, background: "#2A1218", color: "var(--danger-2)", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                          {m.rule}
                          {m.tags.length > 0 ? ` · ${m.tags.join(",")}` : ""}
                        </span>
                      ))}
                    </div>
                  ) : null}
                  {linkedNotes.map((n) => (
                    <div key={n.id} style={{ padding: 6, borderRadius: 8, background: "#141C33", color: "var(--ink-2)", fontSize: "var(--fs-xs)" }}>
                      {n.tag ? <span style={{ color: "var(--accent-text)", marginInlineEnd: 6 }}>#{n.tag}</span> : null}
                      {n.text}
                    </div>
                  ))}
                  {persistNoteFor === key ? (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (!data?.id || !persistNoteText.trim() || !ipc.isDesktop()) return;
                        setNoteBusy(true);
                        try {
                          await ipc.addNote({
                            caseId: data.id,
                            targetKind: "persistence",
                            targetId: key,
                            text: persistNoteText.trim(),
                            tag: persistNoteTag.trim() || null,
                            status: persistNoteStatus,
                          });
                          setPersistNoteText("");
                          setPersistNoteTag("");
                          setPersistNoteFor(null);
                          await refreshNotes();
                        } catch {
                          // ignore
                        } finally {
                          setNoteBusy(false);
                        }
                      }}
                      style={{ display: "flex", flexDirection: "column", gap: 6, paddingTop: 4 }}
                    >
                      <textarea
                        value={persistNoteText}
                        onChange={(e) => setPersistNoteText(e.currentTarget.value)}
                        placeholder={t(lang, "note-on-evidence-pid-or-case")}
                        rows={2}
                        style={{ padding: 8, borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)" }}
                      />
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                        <input
                          value={persistNoteTag}
                          onChange={(e) => setPersistNoteTag(e.currentTarget.value)}
                          placeholder="tag"
                          style={{ width: 110, padding: "4px 8px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-xs)" }}
                        />
                        <select
                          value={persistNoteStatus}
                          onChange={(e) => setPersistNoteStatus(e.currentTarget.value as typeof persistNoteStatus)}
                          style={{ padding: "4px 8px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-xs)" }}
                        >
                          <option value="confirmed">{t(lang, "confirmed")}</option>
                          <option value="review">{t(lang, "needs-review")}</option>
                          <option value="false_positive">{t(lang, "false-positive")}</option>
                        </select>
                        <button type="submit" className="btn primary" disabled={noteBusy || !persistNoteText.trim()} style={{ minHeight: 30, padding: "0 12px", fontSize: "var(--fs-xs)" }}>
                          {t(lang, "add-note")}
                        </button>
                      </div>
                    </form>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
