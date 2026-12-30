import { t } from "../i18n";
import { useEffect, useState } from "react";
import { useStore } from "../state/store";
import { useCases } from "../state/caseStore";
import * as ipc from "../lib/ipc";
import type { IocHit, IocSearchResult } from "../lib/ipc";
import { EmptyState } from "../components/Bits";
import { open, save } from "@tauri-apps/plugin-dialog";

export function IocPage() {
  const { lang, settings } = useStore();
  const { cases, refreshCases } = useCases();
  const [text, setText] = useState("");
  const [caseId, setCaseId] = useState<string>("__all__");
  const [result, setResult] = useState<IocSearchResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pid, setPid] = useState("");
  const [filter, setFilter] = useState("");
  const [dumpBusy, setDumpBusy] = useState(false);
  const [dumpResult, setDumpResult] = useState<ipc.DumpFilesResult | null>(null);
  const [dumpError, setDumpError] = useState<string | null>(null);
  const [csvMessage, setCsvMessage] = useState<string | null>(null);

  useEffect(() => {
    void refreshCases();
  }, [refreshCases]);

  const importFile = async () => {
    if (!ipc.isDesktop()) return;
    const picked = await open({ multiple: false, directory: false, title: t(lang, "import-ioc-list"), filters: [{ name: "Text", extensions: ["txt", "csv", "ioc"] }, { name: "All", extensions: ["*"] }] });
    if (typeof picked !== "string") return;
    try {
      const content = await ipc.readTextFile(picked);
      setText((prev) => (prev.trim() ? prev + "\n" + content : content));
    } catch (e) {
      setError(String(e));
    }
  };

  const run = async () => {
    if (!text.trim()) {
      setError(t(lang, "enter-indicators-to-search"));
      return;
    }
    if (!ipc.isDesktop()) {
      setError(t(lang, "search-runs-in-the-desktop-app-only"));
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const ids = caseId === "__all__" ? [] : [caseId];
      setResult(await ipc.iocSearch(ids, text));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const runDump = async () => {
    if (caseId === "__all__") {
      setDumpError(t(lang, "select-a-single-case-to-extract"));
      return;
    }
    if (!ipc.isDesktop()) {
      setDumpError(t(lang, "extraction-runs-in-the-desktop-app-only"));
      return;
    }
    setDumpBusy(true);
    setDumpError(null);
    setDumpResult(null);
    try {
      setDumpResult(
        await ipc.dumpFiles({
          caseId,
          volPath: settings.volPath,
          symbolsPath: settings.symbolsPath,
          offline: settings.offline,
          parallelism: settings.parallelism,
          pid: pid.trim() ? Number(pid.trim()) : null,
          filter: filter.trim() || null,
          timeoutSecs: settings.scanTimeoutMin * 60,
        }),
      );
    } catch (e) {
      setDumpError(String(e));
    } finally {
      setDumpBusy(false);
    }
  };

  const exportCsv = async () => {
    if (!result || !ipc.isDesktop()) return;
    const target = await save({
      defaultPath: "ioc-hits.csv",
      filters: [{ name: "CSV", extensions: ["csv"] }],
    });
    if (typeof target !== "string") return;
    try {
      const count = await ipc.iocExportCsv(result.hits, target);
      setCsvMessage(t(lang, "exported-rows-to", { count, path: target }));
      setError(null);
    } catch (e) {
      setCsvMessage(null);
      setError(String(e));
    }
  };

  const kindLabel = (k: string) =>
    k === "ip" ? (t(lang, "ip")) :
    k === "domain" ? (t(lang, "domain")) :
    k === "hash" ? (t(lang, "hash")) :
    (t(lang, "filename"));

  const sourceLabel = (h: IocHit) => (h.sourcePlugin ? `${h.sourcePlugin}${h.sourceLine ? `:${h.sourceLine}` : ""}` : "—");

  const selectStyle = { padding: "6px 10px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)", minWidth: 220 };
  const inputStyle = { padding: "6px 10px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)", width: 180 };

  return (
    <div className="fs-page tight">
      <header className="fs-between" style={{ gap: 14 }}>
        <div>
          <h1 className="fs-h1 sm">{t(lang, "ioc-search")}</h1>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {t(lang, "import-a-list-of-ips-domains-filenames-and-hashe")}
          </div>
        </div>
      </header>

      <section style={{ padding: 16, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
          <label style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "scope")}</label>
          <select value={caseId} onChange={(e) => setCaseId(e.target.value)} style={selectStyle}>
            <option value="__all__">{t(lang, "all-cases")}</option>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>{c.id} · {c.imageName}</option>
            ))}
          </select>
          <button type="button" className="btn" onClick={() => void importFile()}>
            {t(lang, "import-file")}
          </button>
          <button type="button" className="btn primary" disabled={busy} onClick={() => void run()}>
            {busy ? (t(lang, "running")) : t(lang, "search")}
          </button>
        </div>
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={t(lang, "enter-indicators-ip-domain-filename-hash-one-per")}
          style={{ width: "100%", minHeight: 120, borderRadius: 10, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)", padding: 10, fontFamily: "var(--mono)" }}
        />
        {error ? <div style={{ color: "var(--danger-2)", fontSize: "var(--fs-sm)" }}>{error}</div> : null}
      </section>

      <section style={{ padding: 16, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
        <div>
          <h2 className="fs-h2" style={{ margin: 0 }}>{t(lang, "extract-files-and-hash-them")}</h2>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {t(lang, "runs-windows-dumpfiles-dumpfiles-on-the-selected")}
          </div>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
          <input value={pid} onChange={(e) => setPid(e.target.value)} inputMode="numeric" placeholder={t(lang, "pid-optional")} style={inputStyle} />
          <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t(lang, "name-filter-regex")} style={{ ...inputStyle, width: 240 }} />
          <button type="button" className="btn" disabled={dumpBusy || caseId === "__all__"} onClick={() => void runDump()}>
            {dumpBusy ? (t(lang, "extracting")) : t(lang, "extract-and-hash")}
          </button>
        </div>
        {dumpResult ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", display: "flex", flexDirection: "column", gap: 4 }}>
            <div>
              {t(lang, "extracted-files")}: {dumpResult.files} · {t(lang, "bytes")}: {dumpResult.bytes} · {t(lang, "skipped")}: {dumpResult.skipped}
            </div>
            <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{dumpResult.dir}</div>
            <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{dumpResult.note}</div>
          </div>
        ) : null}
        {dumpError ? <div style={{ color: "var(--danger-2)", fontSize: "var(--fs-sm)" }}>{dumpError}</div> : null}
      </section>

      {result ? (
        <>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
            <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
              {t(lang, "iocs")}: {result.iocs.length} · {t(lang, "cases-scanned")}: {result.casesScanned} · {t(lang, "hits")}: {result.hits.length} · {t(lang, "hashed-files")}: {result.hashedFiles}
            </div>
            <button type="button" className="btn soft" disabled={result.hits.length === 0} onClick={() => void exportCsv()}>
              {t(lang, "export-csv")}
            </button>
            {csvMessage ? (
              <span dir="ltr" style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)", fontFamily: "var(--mono)" }}>{csvMessage}</span>
            ) : null}
          </div>
          {result.truncated ? (
            <div style={{ fontSize: "var(--fs-sm)", color: "var(--amber-2)" }}>
              {t(lang, "results-were-capped-at-500-more-matches-may-exis")}
            </div>
          ) : null}
          <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)", padding: "4px 0" }}>{result.note}</div>
          {result.hits.length === 0 ? (
            <EmptyState title={t(lang, "no-matches")} style={{ padding: "18px 16px" }}>
              {t(lang, "no-indicator-matched-the-stored-data")}
            </EmptyState>
          ) : (
            <section style={{ padding: 16, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid var(--line-2)" }}>
              <div className="table-wrap">
                <table dir="ltr" style={{ width: "100%", borderCollapse: "collapse", fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", textAlign: "left" }}>
                  <thead>
                    <tr style={{ color: "var(--ink-4)" }}>
                      <th className="th">{t(lang, "ioc")}</th>
                      <th className="th">{t(lang, "type")}</th>
                      <th className="th">{t(lang, "case-2")}</th>
                      <th className="th">{t(lang, "kind")}</th>
                      <th className="th">{t(lang, "title")}</th>
                      <th className="th">{t(lang, "detail")}</th>
                      <th className="th">{t(lang, "evidence-plugin-line")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.hits.map((h: IocHit, i: number) => (
                      <tr key={`${h.ioc}-${h.caseId}-${i}`} style={{ borderBottom: "1px solid var(--line-2)" }}>
                        <td className="td" style={{ color: "var(--accent-text)" }}>{h.ioc}</td>
                        <td className="td">{kindLabel(h.iocType)}</td>
                        <td className="td">{h.caseId}</td>
                        <td className="td">{h.kind}</td>
                        <td className="td">{h.title}</td>
                        <td className="td" style={{ color: "var(--ink-3)", maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={h.detail}>{h.detail}</td>
                        <td className="td" style={{ color: "var(--ink-3)" }}>{sourceLabel(h)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      ) : (
        <EmptyState title={t(lang, "no-results-yet")} style={{ padding: "18px 16px" }}>
          {t(lang, "enter-indicators-and-choose-a-scope")}
        </EmptyState>
      )}
    </div>
  );
}
