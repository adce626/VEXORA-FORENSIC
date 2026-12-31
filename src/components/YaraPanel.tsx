import { t } from "../i18n";
import { useCallback, useEffect, useState } from "react";
import { List, type RowComponentProps } from "react-window";
import { open, save } from "@tauri-apps/plugin-dialog";
import { useStore } from "../state/store";
import { useCases } from "../state/caseStore";
import * as ipc from "../lib/ipc";
import { latestOnly } from "../lib/latest";

function cell(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/// Column layout shared by the virtualized header and its rows.
const MATCH_GRID = "minmax(140px, 1.2fr) 96px 64px minmax(120px, 1fr) minmax(160px, 2fr)";
const MATCH_ROW_HEIGHT = 26;
const MATCH_VIEWPORT = 420;
/** Rows fetched when the analyst asks for the saved matches (lazy, on demand). */
const STORED_PAGE = 2000;

/// Badge colour and label per confidence grade, shared by the merged list.
const CONFIDENCE: Record<string, { color: string; key: string }> = {
  high: { color: "#3EF0C0", key: "confidence-high" },
  medium: { color: "#FFB547", key: "confidence-medium" },
  low: { color: "#B7C3E0", key: "confidence-low" },
};

type MatchRowProps = { rows: ipc.YaraMatchRow[] };

function StoredMatchRow({ index, style, rows, ariaAttributes }: RowComponentProps<MatchRowProps>) {
  const row = rows[index];
  return (
    <div
      {...ariaAttributes}
      style={{
        ...style,
        display: "grid",
        gridTemplateColumns: MATCH_GRID,
        alignItems: "center",
        gap: 8,
        padding: "0 10px",
        borderBottom: "1px solid var(--line-2)",
        fontFamily: "var(--mono)",
        fontSize: "var(--fs-xs)",
      }}
    >
      <span style={{ color: "var(--accent-text)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={row.rule}>
        {row.rule}
      </span>
      <span>{row.offset ?? "—"}</span>
      <span>{row.pid ?? "—"}</span>
      <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={row.target ?? ""}>
        {row.target ?? "—"}
      </span>
      <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={row.value ?? ""}>
        {row.value || "—"}
      </span>
    </div>
  );
}

/**
 * Analyst-chosen YARA rules against the current memory image.
 * The `vol -vv -h` diagnosis is surfaced before a scan so a missing
 * yara-x/yara-python module is never mistaken for "no matches".
 */
export function YaraPanel() {
  const { lang, settings } = useStore();
  const { cases, refreshCases } = useCases();
  const [status, setStatus] = useState<ipc.YaraStatus | null>(null);
  const [statusBusy, setStatusBusy] = useState(false);
  const [rulesPath, setRulesPath] = useState("");
  const [plugin, setPlugin] = useState("windows.vadyarascan.VadYaraScan");
  const [caseId, setCaseId] = useState("");
  const [result, setResult] = useState<ipc.YaraScanResult | null>(null);
  const [stored, setStored] = useState<ipc.YaraStored | null>(null);
  const [storedLoaded, setStoredLoaded] = useState(0);
  const [storedFilter, setStoredFilter] = useState("");
  const [csvMessage, setCsvMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [merged, setMerged] = useState<ipc.YaraMerged | null>(null);

  useEffect(() => {
    void refreshCases();
  }, [refreshCases]);

  useEffect(() => {
    if (!caseId && cases.length > 0) setCaseId(cases[0].id);
  }, [cases, caseId]);

  // Show the stored matches of the selected case, so a previous scan survives closing the panel.
  // The engine streams "Progress: 64.75" while a scan runs; show it instead of a silent spinner.
  useEffect(() => {
    if (!ipc.isDesktop()) return;
    let unlisten: (() => void) | undefined;
    void ipc.onYaraProgress((p) => setProgress(p.percent)).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten?.();
  }, []);

  // Saved matches load lazily: one row on mount carries the rules path, hash
  // and timestamp plus the totals, and the rows arrive only when asked for.
  const [beginStored] = useState(latestOnly);
  const loadStored = useCallback(
    async (limit: number) => {
      const isLatest = beginStored();
      if (!caseId || !ipc.isDesktop()) {
        setStored(null);
        setStoredLoaded(0);
        return;
      }
      try {
        const page = await ipc.yaraMatches(caseId, limit);
        if (!isLatest()) return;
        setStored(page);
        setStoredLoaded(page.rows.length);
      } catch {
        if (!isLatest()) return;
        setStored(null);
        setStoredLoaded(0);
      }
    },
    [caseId, beginStored],
  );

  useEffect(() => {
    setStoredLoaded(0);
    void loadStored(1);
  }, [loadStored]);

  // One row per rule, graded by how many scanners agree, so 15k rows become a
  // handful of decisions instead of a wall of matches.
  const [beginMerged] = useState(latestOnly);
  const loadMerged = useCallback(async () => {
    const isLatest = beginMerged();
    if (!caseId || !ipc.isDesktop()) {
      setMerged(null);
      return;
    }
    try {
      const rules = await ipc.yaraMerged(caseId);
      if (isLatest()) setMerged(rules);
    } catch {
      if (isLatest()) setMerged(null);
    }
  }, [caseId, beginMerged]);

  useEffect(() => {
    void loadMerged();
  }, [loadMerged]);

  const checkStatus = useCallback(async () => {
    if (!ipc.isDesktop()) {
      setError(t(lang, "yara-checks-run-in-the-desktop-app-only"));
      return;
    }
    setStatusBusy(true);
    setError(null);
    try {
      setStatus(await ipc.yaraStatus(settings.volPath));
    } catch (e) {
      setStatus(null);
      setError(String(e));
    } finally {
      setStatusBusy(false);
    }
  }, [lang, settings.volPath]);

  useEffect(() => {
    void checkStatus();
    // Diagnose once per configured engine path.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settings.volPath]);

  const importRules = async () => {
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
    if (typeof picked === "string") setRulesPath(picked);
  };

  const run = async () => {
    if (!caseId) {
      setError(t(lang, "open-a-case-first"));
      return;
    }
    if (!rulesPath.trim()) {
      setError(t(lang, "choose-a-yara-rules-file-2"));
      return;
    }
    if (!ipc.isDesktop()) {
      setError(t(lang, "yara-scans-run-in-the-desktop-app-only"));
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    setProgress(0);
    try {
      const scan = await ipc.yaraScan({
        caseId,
        plugin,
        rulesPath,
        volPath: settings.volPath,
        symbolsPath: settings.symbolsPath,
        offline: settings.offline,
        parallelism: settings.parallelism,
        timeoutSecs: settings.scanTimeoutMin * 60,
      });
      setResult(scan);
      void loadStored(STORED_PAGE);
      void loadMerged();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  const storedRows = (stored?.rows ?? []).filter((row) => {
    const query = storedFilter.trim().toLowerCase();
    if (!query) return true;
    return `${row.rule} ${row.target ?? ""} ${row.value ?? ""} ${row.offset ?? ""}`.toLowerCase().includes(query);
  });

  const exportCsv = async () => {
    if (!caseId || !ipc.isDesktop()) return;
    const target = await save({
      defaultPath: `${caseId}-yara.csv`,
      filters: [{ name: "CSV", extensions: ["csv"] }],
    });
    if (typeof target !== "string") return;
    try {
      const written = await ipc.yaraExportCsv(caseId, target);
      setCsvMessage(
        written.truncated
          ? t(lang, "exported-rows-of-total", { rows: written.rows, total: written.total, path: target })
          : t(lang, "exported-rows-to", { count: written.rows, path: target }),
      );
      setError(null);
    } catch (e) {
      setCsvMessage(null);
      setError(String(e));
    }
  };

  const selectStyle = {
    padding: "6px 10px",
    borderRadius: 8,
    border: "1px solid var(--line-3)",
    background: "var(--well)",
    color: "var(--ink)",
    fontSize: "var(--fs-sm)",
    minWidth: 200,
  };

  return (
    <section
      style={{
        padding: "16px 18px",
        borderRadius: "var(--r-xl)",
        background: "var(--card)",
        border: "1px solid var(--line-2)",
        display: "flex",
        flexDirection: "column",
        gap: 12,
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
        <div>
          <h2 className="fs-h2" style={{ margin: 0 }}>{t(lang, "yara-rules")}</h2>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {t(lang, "scan-the-memory-image-with-rules-you-choose-raw")}
          </div>
        </div>
        <button type="button" className="btn soft" disabled={statusBusy} onClick={() => void checkStatus()}>
          {statusBusy ? (t(lang, "checking")) : t(lang, "check-yara-status-vol-vv-h")}
        </button>
      </div>

      <div
        style={{
          padding: "10px 12px",
          borderRadius: 12,
          background: status?.available ? "#0E2323" : "#211A0D",
          border: `1px solid ${status?.available ? "#225E52" : "#705421"}`,
          color: status?.available ? "var(--accent-text)" : "var(--amber-2)",
          fontSize: "var(--fs-sm)",
        }}
      >
        <strong>
          {status
            ? status.available
              ? t(lang, "yara-plugins-are-loaded")
              : t(lang, "yara-plugins-are-not-loaded")
            : statusBusy
              ? t(lang, "running-vol-vv-h")
              : t(lang, "yara-status-unknown")}
        </strong>
        {status ? <div style={{ marginTop: 4 }}>{status.reason}</div> : null}
        {status && !status.available ? (
          <details style={{ marginTop: 6 }}>
            <summary style={{ cursor: "pointer" }}>{t(lang, "show-vol-vv-h-output")}</summary>
            <pre
              dir="ltr"
              style={{
                maxHeight: 220,
                overflow: "auto",
                fontFamily: "var(--mono)",
                fontSize: "var(--fs-xs)",
                background: "#140F08",
                padding: 8,
                borderRadius: 8,
                marginTop: 6,
              }}
            >
              {status.raw}
            </pre>
          </details>
        ) : null}
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
        <label style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "case")}</label>
        <select value={caseId} onChange={(e) => setCaseId(e.target.value)} style={selectStyle}>
          {cases.length === 0 ? <option value="">{t(lang, "no-cases")}</option> : null}
          {cases.map((c) => (
            <option key={c.id} value={c.id}>{c.id} · {c.imageName}</option>
          ))}
        </select>
        <label style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "plugin")}</label>
        <select value={plugin} onChange={(e) => setPlugin(e.target.value)} style={selectStyle}>
          <option value="windows.vadyarascan.VadYaraScan">windows.vadyarascan.VadYaraScan</option>
          <option value="yarascan.YaraScan">yarascan.YaraScan</option>
        </select>
        <button type="button" className="btn" onClick={() => void importRules()}>
          {t(lang, "choose-rules-file")}
        </button>
        <button type="button" className="btn primary" disabled={busy || !status?.available} onClick={() => void run()}>
          {busy ? (t(lang, "scanning")) : t(lang, "run-yara")}
          {busy && progress !== null ? ` ${progress}%` : ""}
        </button>
      </div>
      {busy && progress !== null ? (
        <div
          role="progressbar"
          aria-valuenow={progress}
          aria-valuemin={0}
          aria-valuemax={100}
          style={{ height: 6, borderRadius: 999, background: "var(--well)", overflow: "hidden" }}
        >
          <div style={{ width: `${Math.max(2, progress)}%`, height: "100%", background: "var(--accent)", transition: "width 240ms ease" }} />
        </div>
      ) : null}
      <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: rulesPath ? "var(--ink-2)" : "var(--ink-4)", textAlign: "start" }}>
        {rulesPath || (t(lang, "no-rules-file-selected-yet"))}
      </div>
      {!status?.available ? (
        <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
          {t(lang, "to-enable-it-install-yara-x-or-yara-python-in-th")}
        </div>
      ) : null}
      {error ? <div style={{ color: "var(--danger-2)", fontSize: "var(--fs-sm)" }}>{error}</div> : null}

      {merged && merged.rules.length > 0 ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 6, padding: "10px 12px", borderRadius: 12, background: "var(--well)", border: "1px solid var(--line-2)" }}>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-2)", fontWeight: 600 }}>
            {t(lang, "yara-merged")} · {merged.rules.length} · {t(lang, "matches")}: {merged.total}
          </div>
          {merged.rules.slice(0, 12).map((rule) => (
            <div key={rule.rule} style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "baseline", fontSize: "var(--fs-xs)" }}>
              <span
                style={{
                  padding: "2px 8px",
                  borderRadius: 99,
                  background: "#1A2443",
                  color: CONFIDENCE[rule.confidence]?.color ?? "var(--ink-2)",
                  whiteSpace: "nowrap",
                }}
              >
                {t(lang, CONFIDENCE[rule.confidence]?.key ?? "confidence-low")}
              </span>
              <span dir="ltr" style={{ fontFamily: "var(--mono)", color: "var(--accent-text)" }}>{rule.rule}</span>
              <span style={{ color: "var(--ink-3)" }}>
                {t(lang, "merged-in-plugins", { n: rule.plugins.length })} · {t(lang, "merged-in-processes", { n: rule.processes })} · {rule.matches}
              </span>
              <span style={{ color: "var(--ink-4)" }}>{rule.reason}</span>
            </div>
          ))}
          <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{merged.note}</div>
        </div>
      ) : null}

      {result === null && stored && stored.total > 0 ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {t(lang, "yara-matches-stored-for-this-case")}: {stored.total}
            {stored.rows[0] ? (
              <> · <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>{stored.rows[0].rulesPath}</span></>
            ) : null}
          </div>
          {stored.rows[0] ? (
            <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
              {t(lang, "rules-sha256")}: <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>{stored.rows[0].rulesSha256 || "—"}</span> · {t(lang, "last-scan")}: <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>{stored.rows[0].scannedUtc}</span>
            </div>
          ) : null}
          <div dir="ltr" style={{ display: "flex", flexWrap: "wrap", gap: 8, fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>
            {stored.counts.map((c) => (
              <span key={`${c.plugin}:${c.rule}`} style={{ padding: "2px 8px", borderRadius: 999, background: "var(--well)", border: "1px solid var(--line-2)" }}>
                {c.rule} · {c.count}
              </span>
            ))}
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
            <input
              value={storedFilter}
              onChange={(e) => setStoredFilter(e.target.value)}
              placeholder={t(lang, "filter-by-rule-target-or-value")}
              style={{ padding: "6px 10px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)", minWidth: 260 }}
            />
            {storedLoaded > 1 ? (
              <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                {t(lang, "showing-rows-of", { shown: storedRows.length, total: stored.total })}
              </span>
            ) : null}
            <button type="button" className="btn soft" onClick={() => void exportCsv()}>
              {t(lang, "export-csv")}
            </button>
          </div>
          {csvMessage ? <div style={{ fontSize: "var(--fs-xs)", color: "var(--accent-text)" }}>{csvMessage}</div> : null}
          {storedLoaded > 1 ? (
            <div dir="ltr" style={{ border: "1px solid var(--line-2)", borderRadius: 10, overflow: "hidden" }}>
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: MATCH_GRID,
                  gap: 8,
                  padding: "6px 10px",
                  color: "var(--ink-4)",
                  fontSize: "var(--fs-xs)",
                  borderBottom: "1px solid var(--line-2)",
                  background: "var(--well)",
                }}
              >
                <span>{t(lang, "col-rule")}</span>
                <span>{t(lang, "col-offset")}</span>
                <span>{t(lang, "col-pid")}</span>
                <span>{t(lang, "col-process")}</span>
                <span>{t(lang, "col-value")}</span>
              </div>
              {/* Only the visible rows are mounted: 15k+ matches keep the panel responsive. */}
              {storedRows.length === 0 ? (
                <div style={{ padding: "10px 12px", fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
                  {t(lang, "no-matches-for-these-rules-in-what-was-scanned")}
                </div>
              ) : (
              <List<MatchRowProps>
                rowCount={storedRows.length}
                rowHeight={MATCH_ROW_HEIGHT}
                rowComponent={StoredMatchRow}
                rowProps={{ rows: storedRows }}
                defaultHeight={MATCH_VIEWPORT}
                style={{ height: Math.min(MATCH_VIEWPORT, Math.max(MATCH_ROW_HEIGHT, storedRows.length * MATCH_ROW_HEIGHT)) }}
              />
              )}
            </div>
          ) : (
            <button type="button" className="btn soft" onClick={() => void loadStored(STORED_PAGE)}>
              {t(lang, "show-stored-matches", { count: stored.total })}
            </button>
          )}
          <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
            {t(lang, "these-matches-are-included-in-the-report-when-th")}
          </div>
        </div>
      ) : null}

      {result ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {result.plugin} · {t(lang, "matches")}: {result.rows.length} · <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>{result.rawPath}</span>
          </div>
          <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
            {t(lang, "stored-in-case")}: {result.stored}
            {result.truncated ? (t(lang, "truncated-full-output-in-raw")) : ""} · {t(lang, "rules-sha256")}: <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>{result.rulesSha256 || "—"}</span>
          </div>
          {result.counts.length > 0 ? (
            <div dir="ltr" style={{ display: "flex", flexWrap: "wrap", gap: 8, fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>
              {result.counts.map((c) => (
                <span key={`${c.plugin}:${c.rule}`} style={{ padding: "2px 8px", borderRadius: 999, background: "var(--well)", border: "1px solid var(--line-2)" }}>
                  {c.rule} · {c.count}
                </span>
              ))}
            </div>
          ) : null}
          <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{result.note}</div>
          {result.rows.length === 0 ? (
            <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "no-matches-for-these-rules-in-what-was-scanned")}</div>
          ) : (
            <div className="table-wrap">
              <table dir="ltr" style={{ width: "100%", borderCollapse: "collapse", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", textAlign: "left" }}>
                <thead>
                  <tr style={{ color: "var(--ink-4)" }}>
                    <th className="th">{t(lang, "col-offset")}</th>
                    <th className="th">{t(lang, "col-rule")}</th>
                    <th className="th">{t(lang, "col-component")}</th>
                    <th className="th">{t(lang, "col-pid")}</th>
                    <th className="th">{t(lang, "col-image-file-name")}</th>
                    <th className="th">{t(lang, "col-value")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.rows.slice(0, 300).map((row, i) => (
                    <tr key={i} style={{ borderBottom: "1px solid var(--line-2)" }}>
                      <td className="td">{cell(row.Offset ?? row.offset)}</td>
                      <td className="td" style={{ color: "var(--accent-text)" }}>{cell(row.Rule ?? row.rule)}</td>
                      <td className="td">{cell(row.Component ?? row.component)}</td>
                      <td className="td">{cell(row.PID ?? row.pid)}</td>
                      <td className="td">{cell(row.ImageFileName ?? row.image_file_name)}</td>
                      <td className="td" style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={cell(row.Value ?? row.value)}>
                        {cell(row.Value ?? row.value)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}
    </section>
  );
}
