import { t } from "../i18n";
import { useEffect, useState } from "react";
import { useStore } from "../state/store";
import { useCases } from "../state/caseStore";
import * as ipc from "../lib/ipc";
import type { DiffItem } from "../lib/ipc";
import { EmptyState } from "../components/Bits";

function DiffTable({ title, items, ar }: { title: string; items: DiffItem[]; ar: boolean }) {
  const lang = ar ? "ar" : "en";
  const color = (s: string) =>
    s === "added" ? "var(--accent-text)" : s === "removed" ? "var(--danger-2)" : "var(--amber-2)";
  const label = (s: string) =>
    s === "added" ? (t(lang, "added")) : s === "removed" ? (t(lang, "removed")) : t(lang, "changed");
  return (
    <section style={{ padding: 16, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h2 className="fs-h2">{title}</h2>
        <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
          {items.length} {t(lang, "diffs")}
        </span>
      </div>
      {items.length === 0 ? (
        <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "no-differences")}</div>
      ) : (
        <div className="table-wrap">
          <table dir="ltr" style={{ width: "100%", borderCollapse: "collapse", fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", textAlign: "left" }}>
            <thead>
              <tr style={{ color: "var(--ink-4)" }}>
                <th className="th">{t(lang, "status-2")}</th>
                <th className="th">{t(lang, "name")}</th>
                <th className="th">{t(lang, "path-detail")}</th>
                <th className="th">{t(lang, "baseline")}</th>
                <th className="th">{t(lang, "target")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((it, i) => (
                <tr key={`${it.key}-${i}`} style={{ borderBottom: "1px solid var(--line-2)" }}>
                  <td className="td" style={{ color: color(it.status), fontWeight: 600 }}>{label(it.status)}</td>
                  <td className="td">{it.label}</td>
                  <td className="td" style={{ color: "var(--ink-3)", maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={it.detail}>{it.detail}</td>
                  <td className="td" style={{ color: "var(--ink-3)", maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={it.baselineValue ?? ""}>{it.baselineValue ?? "—"}</td>
                  <td className="td" style={{ color: "var(--ink-3)", maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={it.targetValue ?? ""}>{it.targetValue ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function ComparePage() {
  const { lang } = useStore();
  const { cases, refreshCases } = useCases();
  const ar = lang === "ar";
  const [baseId, setBaseId] = useState<string>("");
  const [targetId, setTargetId] = useState<string>("");
  const [result, setResult] = useState<ipc.CompareResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void refreshCases();
  }, [refreshCases]);

  useEffect(() => {
    if (!baseId && cases.length > 0) setBaseId(cases[0].id);
    if (!targetId && cases.length > 1) setTargetId(cases[1].id);
  }, [cases, baseId, targetId]);

  const run = async () => {
    if (!baseId || !targetId || baseId === targetId) {
      setError(t(lang, "choose-two-different-cases"));
      return;
    }
    if (!ipc.isDesktop()) {
      setError(t(lang, "comparison-runs-in-the-desktop-app-only"));
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await ipc.compareCases(baseId, targetId));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const selectStyle = { padding: "6px 10px", borderRadius: 8, border: "1px solid var(--line-3)", background: "var(--well)", color: "var(--ink)", fontSize: "var(--fs-sm)", minWidth: 220 };

  return (
    <div className="fs-page tight">
      <header className="fs-between" style={{ gap: 14 }}>
        <div>
          <h1 className="fs-h1 sm">{t(lang, "memory-image-comparison")}</h1>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {t(lang, "show-new-processes-services-and-connections-matc")}
          </div>
        </div>
      </header>

      <section style={{ padding: 16, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
          <label style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "baseline-before-reference")}</label>
          <select value={baseId} onChange={(e) => setBaseId(e.target.value)} style={selectStyle}>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>{c.id} · {c.imageName}</option>
            ))}
          </select>
          <label style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "target-after-suspicious")}</label>
          <select value={targetId} onChange={(e) => setTargetId(e.target.value)} style={selectStyle}>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>{c.id} · {c.imageName}</option>
            ))}
          </select>
          <button type="button" className="btn primary" disabled={busy || cases.length < 2} onClick={() => void run()}>
            {busy ? (t(lang, "running")) : t(lang, "compare")}
          </button>
        </div>
        {error ? <div style={{ color: "var(--danger-2)", fontSize: "var(--fs-sm)" }}>{error}</div> : null}
        {cases.length < 2 ? (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "need-at-least-two-cases")}</div>
        ) : null}
      </section>

      {result ? (
        <>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {result.baselineImage} → {result.targetImage} ·{" "}
            {t(lang, "procs")} {result.processes.length} · {t(lang, "conns")} {result.connections.length} · {t(lang, "tasks")} {result.tasks.length}
          </div>
          <DiffTable title={t(lang, "processes")} items={result.processes} ar={ar} />
          <DiffTable title={t(lang, "connections")} items={result.connections} ar={ar} />
          <DiffTable title={t(lang, "scheduled-tasks")} items={result.tasks} ar={ar} />
        </>
      ) : (
        <EmptyState title={t(lang, "no-results-yet")} style={{ padding: "18px 16px" }}>
          {t(lang, "choose-two-cases-and-run-the-comparison")}
        </EmptyState>
      )}
    </div>
  );
}
