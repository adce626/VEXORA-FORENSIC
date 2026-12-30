import { t } from "../i18n";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { useStore } from "../state/store";
import { useCases } from "../state/caseStore";
import * as ipc from "../lib/ipc";
import type { FlagHit, FlagScanResult } from "../lib/ipc";

const DEFAULT_KEYWORDS = "flag, ctf, htb, picoctf";

function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

function shortPath(p: string): string {
  const parts = p.split(/[\\/]/);
  return parts.length > 2 ? `…/${parts.slice(-2).join("/")}` : p;
}

/** Wraps the exact match inside the stored context, so the eye lands on it. */
function MatchText({ text, match }: { text: string; match: string }) {
  const i = match ? text.indexOf(match) : -1;
  if (i < 0) return <>{text}</>;
  return (
    <>
      {text.slice(0, i)}
      <mark className="ms-match">{match}</mark>
      {text.slice(i + match.length)}
    </>
  );
}

function Stat({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="ms-stat">
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

function Toggle({
  checked,
  onChange,
  children,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  children: ReactNode;
}) {
  return (
    <label className="ms-toggle" data-on={checked ? "1" : "0"}>
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.currentTarget.checked)}
        style={{ position: "absolute", opacity: 0, pointerEvents: "none" }}
      />
      <span className="ms-knob" aria-hidden />
      <span>{children}</span>
    </label>
  );
}

/** The resting state: a slow radar sweep instead of a blank panel. */
function RadarEmpty({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="ms-empty">
      <svg width="112" height="112" viewBox="0 0 120 120" aria-hidden>
        <circle cx="60" cy="60" r="48" fill="none" stroke="var(--line-3)" strokeWidth="1" />
        <circle cx="60" cy="60" r="32" fill="none" stroke="var(--line-2)" strokeWidth="1" />
        <circle cx="60" cy="60" r="16" fill="none" stroke="var(--line-3)" strokeWidth="1" />
        <path d="M60 12v8M60 100v8M12 60h8M100 60h8" stroke="var(--line-4)" strokeWidth="1" />
        <g style={{ transformOrigin: "60px 60px", animation: "spin 3.4s linear infinite" }}>
          <path
            d="M60 60 60 14"
            stroke="var(--accent)"
            strokeWidth="2"
            strokeLinecap="round"
            opacity="0.85"
          />
          <circle cx="60" cy="60" r="3.5" fill="var(--accent)" />
        </g>
        <circle cx="82" cy="38" r="3" fill="var(--accent)" opacity="0.9" />
      </svg>
      <strong>{title}</strong>
      <span style={{ fontSize: "var(--fs-sm)", maxWidth: 420, lineHeight: 1.7 }}>{children}</span>
    </div>
  );
}

export function FlagsPage() {
  const { lang } = useStore();
  const { cases, refreshCases } = useCases();
  const [caseId, setCaseId] = useState("");
  const [keywords, setKeywords] = useState(DEFAULT_KEYWORDS);
  const [includeDumps, setIncludeDumps] = useState(true);
  const [includeUtf16, setIncludeUtf16] = useState(true);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<ipc.FlagProgress | null>(null);
  const [result, setResult] = useState<FlagScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [csvMessage, setCsvMessage] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [filterText, setFilterText] = useState("");
  const [filterSource, setFilterSource] = useState("all");
  const [filterEncoding, setFilterEncoding] = useState("all");
  const [uniqueOnly, setUniqueOnly] = useState(false);
  const scanStarted = useRef(0);

  useEffect(() => {
    void refreshCases();
  }, [refreshCases]);

  useEffect(() => {
    let unlisten: ipc.UnlistenFn | null = null;
    let cancelled = false;
    ipc
      .onFlagProgress((p) => setProgress(p))
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (unlisten) unlisten();
    };
  }, []);

  // Show the hits already saved with the case before the analyst scans again.
  useEffect(() => {
    if (!caseId || !ipc.isDesktop()) return;
    let cancelled = false;
    const at = scanStarted.current;
    ipc
      .flagHits(caseId)
      .then((hits) => {
        if (cancelled || scanStarted.current !== at || hits.length === 0) return;
        setResult({
          hits,
          scannedBytes: 0,
          scannedFiles: 0,
          truncated: false,
          cancelled: false,
          saved: hits.length,
          saveError: null,
          note: t(lang, "flag-saved-note"),
        });
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [caseId, lang]);

  const run = async () => {
    if (!caseId) {
      setError(t(lang, "flag-select-case"));
      return;
    }
    if (!ipc.isDesktop()) {
      setError(t(lang, "flag-scan-runs-in-the-desktop-app-only"));
      return;
    }
    scanStarted.current += 1;
    setBusy(true);
    setError(null);
    setResult(null);
    setCsvMessage(null);
    setProgress(null);
    setFilterText("");
    setFilterSource("all");
    setFilterEncoding("all");
    setUniqueOnly(false);
    try {
      const list = keywords
        .split(/[\n,;|]+/)
        .map((k) => k.trim())
        .filter(Boolean);
      setResult(
        await ipc.flagScan({
          caseId,
          keywords: list,
          includeDumps,
          includeUtf16,
        }),
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    try {
      await ipc.stopFlagScan();
    } catch {
      // The scan command reports its own cancellation state.
    }
  };

  const uniqueCount = useMemo(
    () => new Set((result?.hits ?? []).map((h) => h.value.toLowerCase())).size,
    [result],
  );

  const encodings = useMemo(
    () => Array.from(new Set((result?.hits ?? []).map((h) => h.encoding))).sort(),
    [result],
  );

  const visibleHits = useMemo(() => {
    if (!result) return [];
    const q = filterText.trim().toLowerCase();
    const seen = new Set<string>();
    return result.hits.filter((h) => {
      if (filterSource !== "all" && h.source !== filterSource) return false;
      if (filterEncoding !== "all" && h.encoding !== filterEncoding) return false;
      if (q && !`${h.value} ${h.context} ${h.path}`.toLowerCase().includes(q)) return false;
      if (uniqueOnly) {
        const key = h.value.toLowerCase();
        if (seen.has(key)) return false;
        seen.add(key);
      }
      return true;
    });
  }, [result, filterText, filterSource, filterEncoding, uniqueOnly]);

  const exportCsv = async () => {
    if (!result || !ipc.isDesktop() || visibleHits.length === 0) return;
    const target = await save({
      defaultPath: "flag-hits.csv",
      filters: [{ name: "CSV", extensions: ["csv"] }],
    });
    if (typeof target !== "string") return;
    try {
      const count = await ipc.flagExportCsv(visibleHits, target);
      setCsvMessage(t(lang, "flag-exported", { count, path: target }));
      setError(null);
    } catch (e) {
      setCsvMessage(null);
      setError(String(e));
    }
  };

  const copy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(value);
      setTimeout(() => setCopied(null), 1200);
    } catch {
      // Clipboard permission is not essential; the value stays visible.
    }
  };

  const sourceLabel = (s: string) =>
    s === "image" ? t(lang, "flag-source-image") : t(lang, "flag-source-dump");

  const stageLabel = (stage: string) =>
    stage === "image"
      ? t(lang, "flag-source-image")
      : stage === "dump"
        ? t(lang, "flag-source-dump")
        : t(lang, "flag-scanning");

  const pct = Math.max(2, Math.min(100, progress?.percent ?? 0));

  return (
    <div className="fs-page tight">
      <section className="ms-hero">
        <div className="ms-radar" aria-hidden>
          <svg width="30" height="30" viewBox="0 0 24 24" fill="none">
            <circle cx="10.5" cy="10.5" r="6.5" stroke="var(--accent)" strokeWidth="1.6" />
            <path d="M15.5 15.5 20 20" stroke="var(--accent)" strokeWidth="1.6" strokeLinecap="round" />
            <path d="M7 10.5h7M10.5 7v7" stroke="var(--accent)" strokeWidth="1.1" strokeLinecap="round" opacity="0.55" />
          </svg>
        </div>
        <div style={{ flex: 1, minWidth: 240, position: "relative", zIndex: 1 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <h1 className="fs-h1 sm" style={{ margin: 0 }}>
              {t(lang, "flag-title")}
            </h1>
            <span className="ms-chip">{t(lang, "ms-chip")}</span>
          </div>
          <p style={{ margin: "6px 0 0", fontSize: "var(--fs-md)", color: "var(--ink-3)", lineHeight: 1.7, maxWidth: 760 }}>
            {t(lang, "flag-desc")}
          </p>
          <div style={{ display: "flex", gap: 8, marginTop: 10, flexWrap: "wrap", alignItems: "center" }}>
            <span className="ms-chip accent">{t(lang, "ms-accuracy")}</span>
            {result ? (
              <span className="ms-chip">
                {t(lang, "ms-unique")}: {uniqueCount}
              </span>
            ) : null}
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", position: "relative", zIndex: 1 }}>
          <Stat label={t(lang, "flag-hits")} value={result ? result.hits.length : 0} />
          <Stat label={t(lang, "ms-files")} value={result ? result.scannedFiles : 0} />
        </div>
      </section>

      <section className="ms-card">
        <div className="ms-grid">
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <label className="ms-label">{t(lang, "ms-case-label")}</label>
            <select
              value={caseId}
              onChange={(e) => setCaseId(e.target.value)}
              style={{
                padding: "10px 12px",
                borderRadius: 10,
                border: "1px solid var(--line-3)",
                background: "var(--well)",
                color: "var(--ink)",
                fontSize: "var(--fs-md)",
              }}
            >
              <option value="">—</option>
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} · {c.imageName}
                </option>
              ))}
            </select>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 4 }}>
              <Toggle checked={includeDumps} onChange={setIncludeDumps}>
                {t(lang, "flag-include-dumps")}
              </Toggle>
              <Toggle checked={includeUtf16} onChange={setIncludeUtf16}>
                {t(lang, "flag-include-utf16")}
              </Toggle>
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <label className="ms-label">{t(lang, "ms-keywords-label")}</label>
            <textarea
              value={keywords}
              onChange={(e) => setKeywords(e.target.value)}
              placeholder={t(lang, "flag-keywords-hint")}
              dir="ltr"
              style={{
                width: "100%",
                minHeight: 92,
                borderRadius: 10,
                border: "1px solid var(--line-3)",
                background: "var(--well)",
                color: "var(--ink)",
                fontSize: "var(--fs-sm)",
                padding: 10,
                fontFamily: "var(--mono)",
                textAlign: "left",
                resize: "vertical",
              }}
            />
            <div className="hint">{t(lang, "flag-keywords-hint")}</div>
          </div>
        </div>

        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <button type="button" className="btn primary lg" disabled={busy || !caseId} onClick={() => void run()}>
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden>
              <circle cx="10.5" cy="10.5" r="6.5" stroke="currentColor" strokeWidth="2" />
              <path d="M15.5 15.5 20 20" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
            </svg>
            {busy ? t(lang, "flag-scanning") : t(lang, "flag-scan")}
          </button>
          <button type="button" className="btn soft" disabled={!busy} onClick={() => void stop()}>
            {t(lang, "flag-stop")}
          </button>
          <button
            type="button"
            className="btn soft"
            disabled={visibleHits.length === 0}
            onClick={() => void exportCsv()}
          >
            {t(lang, "flag-export-csv")}
          </button>
          {csvMessage ? (
            <span dir="ltr" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)", fontFamily: "var(--mono)" }}>
              {csvMessage}
            </span>
          ) : null}
          <span className="hint" style={{ marginInlineStart: "auto" }}>
            {t(lang, "flag-scan-start")}
          </span>
        </div>

        {busy ? (
          <div className="ms-progress">
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: "var(--fs-sm)" }}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <span className="ms-dot" aria-hidden />
                {progress ? stageLabel(progress.stage) : t(lang, "flag-scanning")}
              </span>
              <span dir="ltr" style={{ fontFamily: "var(--mono)", color: "var(--accent-text)" }}>
                {pct.toFixed(0)}%
              </span>
            </div>
            <div className="ms-track">
              <div className="ms-fill" style={{ width: `${pct}%` }} />
              <div className="ms-scanline" />
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
              <span>
                {progress ? `${progress.hits} ${t(lang, "flag-hits")}` : "—"}
              </span>
              <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>
                {progress ? `${formatBytes(progress.bytes)} / ${formatBytes(progress.total)}` : ""}
              </span>
            </div>
          </div>
        ) : null}

        {error ? <div style={{ color: "var(--danger-2)", fontSize: "var(--fs-sm)" }}>{error}</div> : null}
      </section>

      {result ? (
        <section className="ms-card">
          <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap", alignItems: "flex-start" }}>
            <div style={{ minWidth: 220 }}>
              <h2 className="fs-h2" style={{ margin: 0 }}>
                {t(lang, "ms-results-title")}
              </h2>
              <div className="hint" style={{ marginTop: 4 }}>
                {result.note}
              </div>
            </div>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <span className="ms-chip">{result.hits.length} {t(lang, "flag-hits")}</span>
              <span className="ms-chip">{uniqueCount} {t(lang, "ms-unique")}</span>
              {result.saved > 0 ? (
                <span className="ms-chip accent">{t(lang, "flag-saved", { count: result.saved })}</span>
              ) : null}
              {result.saveError ? (
                <span className="ms-chip" style={{ borderColor: "var(--warn-line)", color: "var(--amber-2)" }}>
                  {t(lang, "flag-save-failed", { error: result.saveError })}
                </span>
              ) : null}
              {result.truncated ? (
                <span className="ms-chip" style={{ borderColor: "var(--warn-line)", color: "var(--amber-2)" }}>
                  {t(lang, "flag-cap")}
                </span>
              ) : null}
            </div>
          </div>

          <div className="ms-filters">
            <input
              type="text"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder={t(lang, "ms-filter")}
            />
            <select value={filterSource} onChange={(e) => setFilterSource(e.target.value)}>
              <option value="all">{t(lang, "ms-all-sources")}</option>
              <option value="image">{t(lang, "flag-source-image")}</option>
              <option value="dump">{t(lang, "flag-source-dump")}</option>
            </select>
            <select value={filterEncoding} onChange={(e) => setFilterEncoding(e.target.value)}>
              <option value="all">{t(lang, "ms-all-encodings")}</option>
              {encodings.map((enc) => (
                <option key={enc} value={enc}>
                  {enc}
                </option>
              ))}
            </select>
            <label
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                fontSize: "var(--fs-sm)",
                color: "var(--ink-2)",
                padding: "7px 10px",
                borderRadius: 9,
                border: "1px solid var(--line-2)",
                background: "var(--well)",
              }}
            >
              <input type="checkbox" checked={uniqueOnly} onChange={(e) => setUniqueOnly(e.currentTarget.checked)} />
              {t(lang, "ms-unique-only")}
            </label>
          </div>

          {result.hits.length === 0 ? (
            <RadarEmpty title={t(lang, "flag-no-hits")}>{t(lang, "flag-empty")}</RadarEmpty>
          ) : visibleHits.length === 0 ? (
            <RadarEmpty title={t(lang, "flag-no-hits")}>{t(lang, "ms-no-filter-results")}</RadarEmpty>
          ) : (
            <div style={{ display: "grid", gap: 8 }}>
              {visibleHits.map((h: FlagHit, i: number) => (
                <div
                  key={`${h.path}-${h.offset}-${h.encoding}-${i}`}
                  className="ms-result"
                  style={{
                    padding: "12px 14px",
                    borderRadius: "var(--r-xl)",
                    border: "1px solid var(--line-2)",
                    background: "linear-gradient(180deg, #0d1428, #0b1120)",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                    <code className="ms-value">{h.value}</code>
                    <span className="ms-offset">{`0x${h.offset.toString(16)}`}</span>
                    <button
                      type="button"
                      className="btn soft"
                      style={{ minHeight: 30, padding: "0 10px", fontSize: "var(--fs-xs)", marginInlineStart: "auto" }}
                      onClick={() => void copy(h.value)}
                    >
                      {copied === h.value ? t(lang, "flag-copied") : t(lang, "flag-copy")}
                    </button>
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8 }}>
                    <span className="ms-chip">{sourceLabel(h.source)}</span>
                    <span className="ms-chip">{h.encoding}</span>
                    <span className="ms-chip" dir="ltr" title={h.path}>
                      {shortPath(h.path)}
                    </span>
                  </div>
                  <div className="ms-context" title={h.context}>
                    <MatchText text={h.context} match={h.value} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      ) : (
        <section className="ms-card">
          <RadarEmpty title={t(lang, "ms-ready-title")}>{t(lang, "ms-ready-desc")}</RadarEmpty>
        </section>
      )}
    </div>
  );
}
