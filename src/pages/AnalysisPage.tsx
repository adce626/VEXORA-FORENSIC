import { duration, t } from "../i18n";
import { useEffect, useState } from "react";
import { useStore } from "../state/store";
import { formatNumber } from "../lib/fmt";
import { useCases } from "../state/caseStore";
import { shortPluginName, PLUGINS } from "../data/plugins";
import type { CaseData, ProcRow } from "../types";
import type { CaseDetail } from "../lib/ipc";
import * as ipc from "../lib/ipc";
import { EmptyState } from "../components/Bits";
import { RelationshipGraph } from "../components/RelationshipGraph";

/** The four windows.info keys worth showing on the dashboard. */
const INFO_KEYS = ["NtBuildLab", "Is64Bit", "Kernel Base", "NtSystemRoot"];

const TONE: Record<string, string> = {
  ok: "var(--accent-text)",
  warn: "var(--amber-2)",
  danger: "var(--danger-2)",
  review: "var(--amber-2)",
};

function RiskRing({ score }: { score: number | null }) {
  const has = score !== null;
  const tint = !has ? "#2B3A66" : score >= 70 ? "var(--danger)" : score >= 40 ? "var(--amber)" : "var(--accent)";
  const dash = has ? `${Math.round((score / 100) * 327)} 327` : "0 327";
  return (
    <svg width={82} height={82} viewBox="0 0 120 120" role="img" aria-label={has ? `Risk score ${score} of 100` : "Risk score unavailable"}>
      <circle cx="60" cy="60" r="52" fill="none" stroke="#3A1E2B" strokeWidth="12" />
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

function ProcTree({
  procs,
  selected,
  onSelect,
  note,
}: {
  procs: ProcRow[];
  selected: number | null;
  onSelect: (pid: number) => void;
  note?: string;
}) {
  return (
    <div dir="ltr" style={{ overflowX: "auto" }}>
      <div style={{ minWidth: 480, display: "flex", flexDirection: "column", gap: 5, fontFamily: "var(--mono)", fontSize: 13 }}>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 64px 64px 92px", padding: "0 10px", color: "var(--ink-4)", fontSize: 11 }}>
          <span>PROCESS</span>
          <span>PID</span>
          <span>PPID</span>
          <span>STATE</span>
        </div>
        {procs.length === 0 ? (
          <div dir="rtl" style={{ color: "var(--ink-3)", fontFamily: "var(--sans)", fontSize: 13, padding: "10px 2px", lineHeight: 1.7 }}>
            {note ?? "لا توجد عمليات لعرضها بعد."}
          </div>
        ) : (
          procs.map((p) => {
            const on = selected === p.pid;
            return (
              <button
                key={`${p.pid}-${p.name}`}
                type="button"
                aria-pressed={on}
                onClick={() => onSelect(p.pid)}
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 64px 64px 92px",
                  alignItems: "center",
                  textAlign: "left",
                  minHeight: 44,
                  padding: "0 10px",
                  borderRadius: 10,
                  border: `1px solid ${on ? "var(--accent)" : "transparent"}`,
                  background: on ? "#1D2748" : "#0C1222",
                  color: "var(--ink)",
                  fontFamily: "var(--mono)",
                  fontSize: 13,
                }}
              >
                <span style={{ paddingLeft: p.depth * 18 }}>{p.depth ? "└" : "▸"} {p.name}</span>
                <span>{p.pid}</span>
                <span style={{ color: "var(--ink-4)" }}>{p.ppid}</span>
                <span style={{ color: p.stateTone ? TONE[p.stateTone] : "var(--ink-4)" }}>
                  ● {p.state ?? "—"}
                </span>
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}

export function AnalysisPage({ data, detail }: { data: CaseData | null; detail: CaseDetail | null }) {
  const { lang, settings, update } = useStore();
  const { scan, busy, stopScan, rerunFailed, verdict, verifying } = useCases();
  const ar = lang === "ar";
  const [selected, setSelected] = useState<number | null>(null);
  const [notes, setNotes] = useState<ipc.NoteRow[]>([]);
  const [noteText, setNoteText] = useState("");
  const [noteStatus, setNoteStatus] = useState<"confirmed" | "review" | "false_positive">("review");
  const [noteBusy, setNoteBusy] = useState(false);
  const [rawTarget, setRawTarget] = useState<{ plugin: string; line: number | null } | null>(null);
  const [rawText, setRawText] = useState<string | null>(null);
  const [rawLoading, setRawLoading] = useState(false);
  const [symBusy, setSymBusy] = useState(false);
  const [symMsg, setSymMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const refreshNotes = async () => {
    if (!data?.id || !ipc.isDesktop()) return;
    try {
      setNotes(await ipc.listNotes(data.id));
    } catch {
      setNotes([]);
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
        text: t(lang, "symbols-ready", {
          kernel: prep.kernel ?? "—",
          files: prep.files,
          mb: formatNumber(lang, prep.bytes / 1048576, { maximumFractionDigits: 1 }),
        }),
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
  const runSet = new Set(data?.pluginsRun ?? []);
  const failedSet = new Set(data?.pluginsFailed ?? []);
  const notRunPlugins = PLUGINS.map((p) => p.id).filter((id) => !runSet.has(id) && !failedSet.has(id));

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

  return (
    <div className="fs-page tight">
      <header className="fs-between" style={{ gap: 14 }}>
        <div>
          <h1 className="fs-h1 sm">
            {data ? data.id : t(lang, "no-open-case")}{" "}
            <span
              style={{
                fontSize: 13,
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
          <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--ink-3)", textAlign: "start" }}>
            {data ? `${data.image} · ${data.sha256 ?? "SHA-256: —"}` : "—"}
          </div>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          {verdict || verifying ? (
            <span
              dir="rtl"
              title={verdict?.detail}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 8,
                minHeight: 44,
                padding: "0 16px",
                borderRadius: 12,
                fontSize: 14,
                background: !verdict ? "var(--card)" : verdict.state === "match" ? "#0F2C29" : "#2A1218",
                color: !verdict ? "var(--ink-3)" : verdict.state === "match" ? "var(--accent-text)" : "#FF9DA8",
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
              fontSize: 14,
            }}
          >
            {data?.sha256 ? (t(lang, "hash-verified-read-only")) : t(lang, "hash-not-computed")}
          </span>
          <button
            type="button"
            className="btn soft"
            disabled={!scanning}
            onClick={() => void stopScan()}
            style={{ opacity: scanning ? 1 : 0.5, cursor: scanning ? "pointer" : "not-allowed" }}
          >
            {t(lang, "stop")}
          </button>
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
          borderRadius: 14,
          background: "var(--card)",
          border: "1px solid var(--line-2)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, fontSize: 13 }}>
          <span>
            {t(lang, "status")}
            <span dir="ltr" style={{ fontFamily: "var(--mono)", color: disabled ? "var(--ink-3)" : scanning ? "var(--amber-2)" : "var(--accent-text)" }}>
              {scanning && scan
                ? `${shortPluginName(scan.plugin)} ${scan.done}/${scan.total}`
                : disabled
                  ? "—"
                  : data?.pluginsFailed.length
                    ? t(lang, "failed")
                    : t(lang, "done")}
            </span>
          </span>
          <span style={{ color: "var(--ink-3)" }}>
            {data ? `${data.pluginsRun.length} ${t(lang, "plugins")} · ${data.pluginsFailed.length} ${t(lang, "failed")}` : t(lang, "no-scan-running")}
          </span>
        </div>
        <div style={{ height: 8, borderRadius: 99, background: "#1D2748", overflow: "hidden" }}>
          <div
            style={{
              width: `${scan ? Math.max(3, (scan.done / Math.max(1, scan.total)) * 100) : data ? 100 : 0}%`,
              height: "100%",
              borderRadius: 99,
              background: "var(--accent)",
              transformOrigin: "right",
              animation: "grow 1.6s ease-out both, shimmer 2s infinite",
            }}
          />
        </div>
        {infoChips.length ? (
          <div dir="rtl" style={{ display: "flex", flexWrap: "wrap", gap: 8, fontFamily: "var(--mono)", fontSize: 11 }}>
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
          borderRadius: 14,
          background: "var(--card)",
          border: "1px solid var(--line-2)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
          <b style={{ fontSize: 13 }}>{t(lang, "symbols-for-offline-analysis")}</b>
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
        <div dir="rtl" style={{ fontSize: 12, color: "var(--ink-3)", lineHeight: 1.7 }}>
          {t(lang, "symbols-hint")}
        </div>
        <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--ink-4)", overflowWrap: "anywhere" }}>
          {settings.symbolsPath || "—"}
        </div>
        {symMsg ? (
          <div
            role="status"
            dir="rtl"
            style={{ fontSize: 12, lineHeight: 1.7, color: symMsg.ok ? "var(--accent-text)" : "#FF9DA8", overflowWrap: "anywhere" }}
          >
            {symMsg.text}
          </div>
        ) : null}
      </section>

      <section
        aria-label={t(lang, "coverage")}
        style={{
          padding: "12px 16px",
          borderRadius: 14,
          background: "var(--card)",
          border: "1px solid var(--line-2)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, fontSize: 13 }}>
          <b>{t(lang, "coverage")}</b>
          <span style={{ color: "var(--ink-3)" }}>
            {data
              ? `${data.pluginsRun.length} ${t(lang, "ran")} · ${data.pluginsFailed.length} ${t(lang, "failed-2")}`
              : t(lang, "no-open-case")}
          </span>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, fontSize: 12 }}>
          {[
            { label: t(lang, "processes"), ok: data?.pluginsRun.some((p) => p.includes("pstree") || p.includes("pslist")) ?? false },
            { label: t(lang, "network"), ok: data?.pluginsRun.some((p) => p.includes("netscan") || p.includes("netstat")) ?? false },
            { label: t(lang, "memory"), ok: data?.pluginsRun.some((p) => p.toLowerCase().includes("malfind")) ?? false },
            { label: t(lang, "system-info"), ok: data?.pluginsRun.some((p) => p.includes("info.Info")) ?? false },
          ].map((c) => (
            <span
              key={c.label}
              style={{
                padding: "4px 10px",
                borderRadius: 99,
                background: c.ok ? "#0F2C29" : "#2A1218",
                color: c.ok ? "var(--accent-text)" : "#FF9DA8",
                border: `1px solid ${c.ok ? "#225E52" : "#6B2C3E"}`,
              }}
            >
              {c.ok ? "✓" : "✗"} {c.label}
            </span>
          ))}
        </div>
        {data && data.pluginsFailed.length > 0 ? (
          <div style={{ fontSize: 12, color: "#FF9DA8", lineHeight: 1.7 }}>
            {t(lang, "failed-3")}
            {data.pluginsFailed.join(", ")}
          </div>
        ) : null}
        {data && failedSet.size > 0 ? (
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <button type="button" className="btn soft" disabled={scanning} onClick={() => void rerunFailed()}>
              {scanning ? t(lang, "scanning") : t(lang, "rerun-failed")} ({failedSet.size})
            </button>
            {failedEstimate && failedEstimate.perPlugin.length > 0 ? (
              <span style={{ fontSize: 11, color: "var(--ink-4)" }}>
                ~{duration(lang, failedEstimate.totalSecs)} · {t(lang, "from-earlier-runs", { runs: failedEstimate.samples })}
                {failedEstimate.unknown.length > 0
                  ? ` · ${failedEstimate.unknown.length} ${t(lang, "no-timing-yet")}`
                  : ""}
              </span>
            ) : null}
          </div>
        ) : null}
        <details style={{ fontSize: 12, color: "var(--ink-2)" }}>
          <summary style={{ cursor: "pointer", color: "var(--ink-3)" }}>
            {t(lang, "coverage-details")} · {runSet.size} {t(lang, "checked")} · {failedSet.size} {t(lang, "failed")} · {notRunPlugins.length} {t(lang, "not-run")}
          </summary>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10, marginTop: 8 }}>
            <div>
              <div style={{ color: "var(--accent-text)", fontWeight: 600, marginBottom: 4 }}>{t(lang, "checked-2")} ({runSet.size})</div>
              <ul style={{ margin: 0, paddingInlineStart: 16, lineHeight: 1.7 }}>
                {[...runSet].map((id) => (
                  <li key={id} dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11 }}>
                    {id}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <div style={{ color: "#FF9DA8", fontWeight: 600, marginBottom: 4 }}>{t(lang, "failed-4")} ({failedSet.size})</div>
              <ul style={{ margin: 0, paddingInlineStart: 16, lineHeight: 1.7 }}>
                {[...failedSet].map((id) => (
                  <li key={id} dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11 }}>
                    {id}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <div style={{ color: "var(--ink-3)", fontWeight: 600, marginBottom: 4 }}>{t(lang, "not-run-2")} ({notRunPlugins.length})</div>
              <ul style={{ margin: 0, paddingInlineStart: 16, lineHeight: 1.7 }}>
                {notRunPlugins.map((id) => (
                  <li key={id} dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11 }}>
                    {id}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </details>
        <div style={{ fontSize: 12, color: "var(--ink-3)", lineHeight: 1.7 }}>
          {t(lang, "no-indicators-means-within-what-was-checked-only")}
        </div>
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 12 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 14,
            padding: "14px 16px",
            borderRadius: 18,
            background: data?.score !== null && data ? "#1D111C" : "var(--card)",
            border: `1px solid ${data?.score !== null && data ? "#6B2C3E" : "var(--line-2)"}`,
            animation: "rise .5s both",
          }}
        >
          <RiskRing score={data?.score ?? null} />
          <div>
            <div style={{ fontSize: 13, color: data?.score !== null && data ? "#D7B9C4" : "var(--ink-3)" }}>
              {t(lang, "risk-score")}
            </div>
            <div style={{ fontSize: 20, fontWeight: 700, color: data?.score !== null && data ? "var(--danger-2)" : "var(--ink-3)" }}>
              {data?.scoreLevel ?? (t(lang, "dash-placeholder"))}
            </div>
            <div style={{ fontSize: 11, color: "var(--ink-4)" }}>{t(lang, "heuristic")}</div>
          </div>
        </div>
        {[
          {
            label: t(lang, "processes"),
            // A count is only shown when a listing plugin actually ran.
            value: ran(["windows.pstree.PsTree", "windows.pslist.PsList", "linux.pslist.PsList", "mac.pslist.PsList"]) ? data?.procs.length : undefined,
            tone: undefined,
            note: undefined,
          },
          {
            label: t(lang, "network-connections"),
            value: ran(["windows.netscan.NetScan", "windows.netstat.NetStat", "linux.sockstat.Sockstat", "mac.netstat.Netstat"]) ? data?.net.length : undefined,
            tone: "var(--blue)",
            note: undefined,
          },
          {
            label: t(lang, "suspicious-memory-regions"),
            value: memHits || (ran(["windows.malware.malfind.Malfind", "windows.malfind.Malfind", "linux.malware.malfind.Malfind", "mac.malfind.Malfind"]) ? 0 : undefined),
            tone: "var(--amber)",
            note: t(lang, "malfind-needs-validation"),
          },
          {
            label: t(lang, "candidate-att-ck-techniques"),
            value: data?.attack.length ? data.attack.length : undefined,
            tone: "var(--violet-2)",
            note: undefined,
          },
        ].map((s) => (
          <article key={s.label} className="stat">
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

      <div style={{ display: "flex", flexWrap: "wrap", gap: 14, alignItems: "stretch" }}>
        <section
          style={{
            flex: "3 1 520px",
            minWidth: 0,
            padding: 16,
            borderRadius: 18,
            background: "var(--card)",
            border: "1px solid var(--line-2)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
            <h2 className="fs-h2">{t(lang, "process-tree")}</h2>
            <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--ink-3)" }}>
              windows.pstree.PsTree
            </span>
          </div>
          <ProcTree
            procs={data?.procs ?? []}
            selected={data?.selectedPid ?? null}
            onSelect={setSelected}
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
            borderRadius: 18,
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
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 18, textAlign: "start" }}>
                {sel.name} · {sel.pid}
              </div>
              <p style={{ margin: 0, fontSize: 14, color: "#C8D3EE" }}>{sel.evidence.join(" · ") || (t(lang, "no-indicators-recorded"))}</p>
              <div style={{ fontSize: 12, color: "var(--ink-3)" }}>{t(lang, "command-line")}</div>
              <div
                dir="ltr"
                style={{
                  padding: 12,
                  borderRadius: 12,
                  background: "var(--well-2)",
                  fontFamily: "var(--mono)",
                  fontSize: 12,
                  color: "#9FF5DA",
                  overflowWrap: "anywhere",
                }}
              >
                {sel.cmd ?? "—"}
              </div>
              <div style={{ fontSize: 12, color: "var(--ink-3)" }}>{t(lang, "evidence-source")}</div>
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 12, textAlign: "start" }}>
                {sel.evidence.join(" · ") || "—"}
              </div>
              {sel.sourcePlugin ? (
                <div style={{ fontSize: 12, color: "var(--ink-3)" }}>
                  {t(lang, "source-plugin-line")}: {" "}
                  <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>
                    {sel.sourcePlugin}:{sel.sourceLine ?? "—"}
                  </span>
                  <button
                    type="button"
                    className="btn soft"
                    style={{ marginInlineStart: 8, minHeight: 30, padding: "0 10px", fontSize: 11 }}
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

      <section style={{ padding: 16, borderRadius: 18, background: "var(--card)", border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <h2 className="fs-h2">{t(lang, "contradiction-review")}</h2>
          <span style={{ fontSize: 12, color: "var(--ink-3)" }}>{t(lang, "review-items-not-proof-of-hiding")}</span>
        </div>
        {(detail?.contradictions?.length ?? 0) === 0 ? (
          <div style={{ fontSize: 12, color: "var(--ink-3)" }}>
            {t(lang, "no-contradictions-detected-or-pslist-psscan-psxv")}
          </div>
        ) : (
          <ul style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexDirection: "column", gap: 8 }}>
            {detail!.contradictions.map((c, i) => (
              <li key={`${c.pid}-${c.kind}-${i}`} style={{ padding: 10, borderRadius: 10, background: "#0C1222", border: "1px solid var(--line-2)", fontSize: 12, display: "flex", flexDirection: "column", gap: 3 }}>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                  <span style={{ padding: "2px 8px", borderRadius: 99, background: "#1A2443", color: "var(--ink-2)" }}>{c.kind}</span>
                  <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>{c.name} · PID {c.pid}</span>
                </div>
                <div style={{ color: "var(--ink)", lineHeight: 1.6 }}>{c.detail}</div>
                <div style={{ color: "var(--ink-4)", fontFamily: "var(--mono)", fontSize: 11 }}>{c.source}</div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section style={{ padding: 16, borderRadius: 18, background: "var(--card)", border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <h2 className="fs-h2">{t(lang, "analyst-notebook")}</h2>
          <span style={{ fontSize: 12, color: "var(--ink-3)" }}>{t(lang, "notes-and-tags-on-evidence")}</span>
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
            style={{ padding: 10, borderRadius: 10, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: 13, resize: "vertical" }}
          />
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <select
              value={noteStatus}
              onChange={(e) => setNoteStatus(e.currentTarget.value as typeof noteStatus)}
              style={{ padding: "6px 10px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: 12 }}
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
          <div style={{ fontSize: 12, color: "var(--ink-3)" }}>{t(lang, "no-notes-yet")}</div>
        ) : (
          <ul style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexDirection: "column", gap: 8 }}>
            {notes.map((n) => (
              <li key={n.id} style={{ padding: 10, borderRadius: 10, background: "#0C1222", border: "1px solid var(--line-2)", fontSize: 12, display: "flex", flexDirection: "column", gap: 4 }}>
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
                    style={{ padding: "2px 6px", borderRadius: 6, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: 11 }}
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
                  style={{ alignSelf: "flex-end", fontSize: 11, color: "#FF9DA8", background: "transparent", border: 0, cursor: "pointer" }}
                >
                  {t(lang, "delete")}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section style={{ padding: 16, borderRadius: 18, background: "var(--card)", border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <h2 className="fs-h2">{t(lang, "mitre-att-ck-map")}</h2>
          <span style={{ fontSize: 13, color: "var(--ink-3)" }}>{t(lang, "rule-based-mapping-needs-review")}</span>
        </div>
        {data?.attack.length ? (
          <div dir="ltr" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: 10, fontSize: 13 }}>
            {data.attack.map((a) => (
              <div
                key={a.id}
                style={{
                  padding: 12,
                  borderRadius: 14,
                  background: a.tone === "danger" ? "var(--danger-bg)" : a.tone === "warn" ? "var(--warn-bg)" : "var(--info-bg)",
                  border: `1px solid ${a.tone === "danger" ? "var(--danger-line)" : a.tone === "warn" ? "var(--warn-line)" : "var(--info-line)"}`,
                }}
              >
                <div style={{ color: a.tone === "danger" ? "#FF9DA8" : a.tone === "warn" ? "#FFC76E" : "#C0B7FF", fontFamily: "var(--mono)" }}>{a.id}</div>
                <b>{a.name}</b>
                <div style={{ color: "#BDC8E5" }}>{a.tactic}</div>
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
        <section style={{ flex: "3 1 480px", minWidth: 0, padding: 16, borderRadius: 18, background: "var(--card)", border: "1px solid var(--line-2)" }}>
          <h2 style={{ margin: "0 0 8px", fontSize: 17 }}>{t(lang, "network-connections")}</h2>
          <div className="table-wrap">
            <table dir="ltr" style={{ width: "100%", minWidth: 460, borderCollapse: "collapse", fontFamily: "var(--mono)", fontSize: 12, textAlign: "left" }}>
              <thead>
                <tr style={{ color: "var(--ink-4)" }}>
                  <th className="th">OWNER</th>
                  <th className="th">REMOTE</th>
                  <th className="th">PORT</th>
                  <th className="th">STATE</th>
                  <th className="th">RAW</th>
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
                      <td className="td" style={{ color: n.suspicious ? "#FF9DA8" : "var(--accent-text)" }}>
                        {n.state || "—"}
                      </td>
                      <td className="td">
                        {n.sourcePlugin ? (
                          <button
                            type="button"
                            className="btn soft"
                            style={{ minHeight: 28, padding: "0 8px", fontSize: 11 }}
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
        <section style={{ flex: "2 1 320px", minWidth: 0, padding: 16, borderRadius: 18, background: "var(--card)", border: "1px solid var(--line-2)" }}>
          <h2 style={{ margin: "0 0 10px", fontSize: 17 }}>
            {t(lang, "timeline")} <span style={{ fontSize: 12, fontWeight: 400, color: "var(--ink-3)" }}>UTC</span>
          </h2>
          {data?.timeline.length ? (
            <ol style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexDirection: "column", gap: 10, fontSize: 14 }}>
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
              <b dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 13 }}>
                {rawTarget.plugin}{rawTarget.line ? ` · line ${rawTarget.line}` : ""}
              </b>
              <button type="button" className="btn soft" onClick={() => setRawTarget(null)}>
                {t(lang, "close")}
              </button>
            </div>
            <div style={{ overflow: "auto", maxHeight: "70vh", background: "#0C1222", borderRadius: 10, padding: 10 }}>
              {rawLoading ? (
                <div style={{ color: "var(--ink-3)", fontSize: 12 }}>{t(lang, "loading")}</div>
              ) : rawText ? (
                <pre dir="ltr" style={{ margin: 0, fontFamily: "var(--mono)", fontSize: 11, lineHeight: 1.6, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                  {rawText.split("\n").map((line, idx) => {
                    const n = idx + 1;
                    const hit = rawTarget.line === n;
                    return (
                      <span key={n} style={{ display: "block", background: hit ? "#2A1218" : "transparent", color: hit ? "#FF9DA8" : "#C8D3EE" }}>
                        {String(n).padStart(5, " ")}  {line}
                      </span>
                    );
                  })}
                </pre>
              ) : (
                <div style={{ color: "#FF9DA8", fontSize: 12 }}>{t(lang, "could-not-read-file")}</div>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
