import { t } from "../i18n";
import { useCallback, useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { TONE_COLOR, questionLabel, questionTone } from "../lib/tone";
import { useStore } from "../state/store";
import { formatBytes } from "../lib/fmt";
import { useCases } from "../state/caseStore";
import * as ipc from "../lib/ipc";
import { latestOnly } from "../lib/latest";

const VERDICT_TINT: Record<string, string> = {
  matched: "#3EF0C0",
  "before-process": "#FFB547",
  "no-process": "#B7C3E0",
};

const VERDICT_KEY: Record<string, string> = {
  matched: "evtx-matched",
  "before-process": "evtx-reused",
  "no-process": "evtx-no-process",
};

/**
 * The identity screen: answers first, then the injection evidence behind them,
 * then the event-log records that tie both to a timeline.
 */
export function QuestionsPage() {
  const { lang, settings } = useStore();
  const { detail } = useCases();
  const caseId = detail?.record.id ?? null;

  const [questions, setQuestions] = useState<ipc.Question[]>([]);
  const [lab, setLab] = useState<ipc.LabReport | null>(null);
  const [ledger, setLedger] = useState<ipc.EvtxLedger | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [path, setPath] = useState("");

  const [beginLoad] = useState(latestOnly);
  const load = useCallback(async () => {
    const isLatest = beginLoad();
    if (!caseId || !ipc.isDesktop()) {
      setQuestions([]);
      setLab(null);
      setLedger(null);
      return;
    }
    try {
      const [answers, report, events] = await Promise.all([
        ipc.investigationQuestions(caseId),
        ipc.injectionLab(caseId),
        ipc.evtxEvents(caseId, 300),
      ]);
      if (!isLatest()) return;
      setQuestions(answers);
      setLab(report);
      setLedger(events);
      setError(null);
    } catch (e) {
      if (isLatest()) setError(String(e));
    }
  }, [caseId, beginLoad]);

  useEffect(() => {
    void load();
  }, [load]);

  const pickFile = async () => {
    if (!ipc.isDesktop()) return;
    const picked = await open({
      multiple: false,
      directory: false,
      title: t(lang, "evtx-choose"),
      filters: [
        { name: "Windows event log", extensions: ["evtx"] },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (typeof picked === "string") setPath(picked);
  };

  const importLog = async () => {
    if (!caseId || !path.trim() || !ipc.isDesktop()) return;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const done = await ipc.importEvtx({ caseId, path: path.trim(), limit: 5000 });
      setMessage(
        t(lang, "evtx-imported", {
          events: done.imported,
          linked: done.linked,
          reused: done.beforeProcess,
          ms: done.durationMs,
        }),
      );
      await load();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const card = "var(--card)";

  return (
    <div className="fs-page">
      <header className="fs-between">
        <div>
          <h1 className="fs-h1">{t(lang, "investigation-questions")}</h1>
          <p className="fs-sub">{t(lang, "questions-sub")}</p>
        </div>
        {caseId ? (
          <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            {caseId}
          </span>
        ) : null}
      </header>

      {error ? <div style={{ color: "var(--danger-2)", fontSize: "var(--fs-md)" }}>{error}</div> : null}
      {!caseId || !ipc.isDesktop() ? (
        <div style={{ padding: 16, borderRadius: "var(--r-xl)", background: card, border: "1px solid var(--line-2)", color: "var(--ink-3)" }}>
          {t(lang, "open-a-case-to-answer")}
        </div>
      ) : null}

      {caseId ? (
        <>
          <section style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {questions.map((q) => (
              <article key={q.id} style={{ padding: "12px 16px", borderRadius: "var(--r-xl)", background: card, border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                  <b style={{ fontSize: "var(--fs-md)" }}>{q.prompt}</b>
                  <span style={{ fontSize: "var(--fs-xs)", padding: "2px 10px", borderRadius: 99, background: "#1A2443", color: TONE_COLOR[questionTone(q.status)] }}>
                    {t(lang, questionLabel(q.status))}
                  </span>
                </div>
                <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-2)" }}>{q.answer}</div>
                {q.evidence.length > 0 ? (
                  <ul dir="ltr" style={{ margin: 0, paddingInlineStart: 18, fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>
                    {q.evidence.map((line) => (
                      <li key={line}>{line}</li>
                    ))}
                  </ul>
                ) : null}
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                  {q.pids.length > 0 ? <span dir="ltr">PID {q.pids.join(", ")}</span> : null}
                  <span>{t(lang, "needs-plugin", { plugin: q.needs })}</span>
                </div>
              </article>
            ))}
          </section>

          <section style={{ padding: "14px 16px", borderRadius: "var(--r-xl)", background: card, border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
            <div>
              <h2 className="fs-h2" style={{ margin: 0 }}>{t(lang, "injection-lab")}</h2>
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "injection-lab-sub")}</div>
            </div>
            {lab === null || lab.processes.length === 0 ? (
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "lab-empty")}</div>
            ) : (
              lab.processes.map((p) => (
                <div key={p.pid} style={{ borderTop: "1px solid var(--line-2)", paddingTop: 10, display: "flex", flexDirection: "column", gap: 6 }}>
                  <div style={{ display: "flex", gap: 10, alignItems: "baseline", flexWrap: "wrap" }}>
                    <b dir="ltr" style={{ fontFamily: "var(--mono)" }}>{p.process}</b>
                    <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>PID {p.pid}</span>
                    <span style={{ fontSize: "var(--fs-xs)", padding: "2px 10px", borderRadius: 99, background: "#1A2443", color: p.score >= 60 ? "var(--danger-2)" : p.score >= 30 ? "#FFB547" : "var(--ink-2)" }}>
                      {p.verdict} · {t(lang, "lab-score", { score: p.score })}
                    </span>
                    <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{t(lang, "lab-regions", { n: p.regions.length })}</span>
                  </div>
                  <ul style={{ margin: 0, paddingInlineStart: 18, fontSize: "var(--fs-sm)", color: "var(--ink-2)" }}>
                    {p.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                  {p.peers.length > 0 ? (
                    <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>
                      {t(lang, "lab-peers")}: {p.peers.join(", ")}
                    </div>
                  ) : null}
                  <div className="table-wrap">
                    <table dir="ltr" style={{ width: "100%", borderCollapse: "collapse", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                      <thead>
                        <tr style={{ color: "var(--ink-4)" }}>
                          <th className="th">{t(lang, "col-start")}</th>
                          <th className="th">{t(lang, "col-end")}</th>
                          <th className="th">{t(lang, "col-size")}</th>
                          <th className="th">{t(lang, "col-protection")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {p.regions.map((r) => (
                          <tr key={`${r.start}:${r.protection}`} style={{ borderBottom: "1px solid var(--line-2)", color: r.execWrite ? "var(--danger-2)" : "var(--ink-2)" }}>
                            <td className="td">{r.start}</td>
                            <td className="td">{r.end}</td>
                            <td className="td">{r.sizeBytes === null ? "—" : formatBytes(lang, r.sizeBytes)}</td>
                            <td className="td">{r.protection}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ))
            )}
            {lab ? <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{lab.note}</div> : null}
          </section>

          <section style={{ padding: "14px 16px", borderRadius: "var(--r-xl)", background: card, border: "1px solid var(--line-2)", display: "flex", flexDirection: "column", gap: 10 }}>
            <div>
              <h2 className="fs-h2" style={{ margin: 0 }}>{t(lang, "evtx-link")}</h2>
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "evtx-sub")}</div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              <button type="button" className="btn soft" onClick={() => void pickFile()}>
                {t(lang, "evtx-choose")}
              </button>
              <button type="button" className="btn primary" disabled={busy || !path.trim()} onClick={() => void importLog()}>
                {busy ? t(lang, "scanning") : t(lang, "evtx-import")}
              </button>
              <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: path ? "var(--ink-2)" : "var(--ink-4)", overflowWrap: "anywhere" }}>
                {path || t(lang, "evtx-no-file")}
              </span>
            </div>
            {message ? <div style={{ fontSize: "var(--fs-sm)", color: "var(--accent-text)" }}>{message}</div> : null}
            {ledger && ledger.total > 0 ? (
              <>
                <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
                  {ledger.rows.length} / {ledger.total}
                </div>
                <div className="table-wrap">
                  <table dir="ltr" style={{ width: "100%", borderCollapse: "collapse", fontFamily: "var(--mono)", fontSize: "var(--fs-xs)" }}>
                    <thead>
                      <tr style={{ color: "var(--ink-4)" }}>
                        <th className="th">{t(lang, "col-time-utc")}</th>
                        <th className="th">{t(lang, "col-provider")}</th>
                        <th className="th">{t(lang, "col-id")}</th>
                        <th className="th">{t(lang, "col-pid")}</th>
                        <th className="th">{t(lang, "col-process")}</th>
                        <th className="th">{t(lang, "col-link")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ledger.rows.map((row, i) => (
                        <tr key={`${row.utc}:${row.eventId}:${i}`} style={{ borderBottom: "1px solid var(--line-2)" }}>
                          <td className="td">{row.utc}</td>
                          <td className="td" style={{ maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={row.provider}>{row.provider}</td>
                          <td className="td">{row.eventId}</td>
                          <td className="td">{row.pid ?? "—"}</td>
                          <td className="td">{row.process ?? "—"}</td>
                          <td className="td" style={{ color: VERDICT_TINT[row.verdict] }}>
                            {t(lang, VERDICT_KEY[row.verdict] ?? "evtx-no-process")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ) : (
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "evtx-empty")}</div>
            )}
          </section>
        </>
      ) : null}

      {settings.analyst ? <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{settings.analyst}</div> : null}
    </div>
  );
}
