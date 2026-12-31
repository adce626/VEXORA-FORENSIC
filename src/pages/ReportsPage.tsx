import { TONE_COLOR } from "../lib/tone";
import { ltr, t } from "../i18n";
import { useEffect, useState } from "react";
import { useStore } from "../state/store";
import {
  auditChain,
  exportAuditCheckpoint,
  exportPackage,
  exportReport,
  onHashProgress,
  reopenCase,
  sealCase,
  sealState,
  verifyPackage,
  restorePackage,
  pickPackage,
  type ExportFormat,
  type ExportResult,
  type AuditCheckpoint,
  type PackageResult,
  type PackageVerifyResult,
  type RestoreResult,
  type SealInfo,
} from "../lib/ipc";
import type { CaseData } from "../types";

type Tpl = "exec" | "tech" | "custody";

const TEMPLATES: { id: Tpl; key: string; descKey: string; titleKey: string }[] = [
  { id: "exec", key: "tpl-exec", descKey: "tpl-exec-desc", titleKey: "tpl-exec-title" },
  { id: "tech", key: "tpl-tech", descKey: "tpl-tech-desc", titleKey: "tpl-tech-title" },
  { id: "custody", key: "tpl-custody", descKey: "tpl-custody-desc", titleKey: "tpl-custody-title" },
];

/** Badge colours on the white report preview; zero stays neutral. */
const PAPER_QUIET = { background: "#E3E8F5", color: "#3A4466" };
const PAPER_TONE: Record<string, typeof PAPER_QUIET> = {
  high: { background: "#FFE1E5", color: "#9C1530" },
  sus: { background: "#FFEFD0", color: "#7A4A00" },
};

export function ReportsPage({ data }: { data: CaseData | null }) {
  const { lang, settings } = useStore();
  const [tpl, setTpl] = useState<Tpl>("tech");
  const [reportLang, setReportLang] = useState<"ar" | "en">(lang);
  const [tree, setTree] = useState(true);
  const [mitre, setMitre] = useState(true);
  const [ioc, setIoc] = useState(true);
  const [yara, setYara] = useState(true);
  const [files, setFiles] = useState(true);
  // The "re-verify the hash" setting decides the default for every export.
  const [verify, setVerify] = useState(settings.reverify);
  const [exporting, setExporting] = useState<ExportFormat | null>(null);
  const [exported, setExported] = useState<ExportResult | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [hashPercent, setHashPercent] = useState<number | null>(null);
  const [sealInfo, setSealInfo] = useState<SealInfo | null>(null);
  const [pkg, setPkg] = useState<PackageResult | null>(null);
  const [checkpoint, setCheckpoint] = useState<AuditCheckpoint | null>(null);
  const [verifyRes, setVerifyRes] = useState<PackageVerifyResult | null>(null);
  const [restoreRes, setRestoreRes] = useState<RestoreResult | null>(null);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [archiveError, setArchiveError] = useState<string | null>(null);

  const runVerify = async () => {
    setArchiveBusy(true);
    setArchiveError(null);
    setVerifyRes(null);
    setRestoreRes(null);
    try {
      const p = await pickPackage();
      if (!p) return;
      setVerifyRes(await verifyPackage(p));
    } catch (e) {
      setArchiveError(String(e));
    } finally {
      setArchiveBusy(false);
    }
  };
  const runRestore = async () => {
    setArchiveBusy(true);
    setArchiveError(null);
    setRestoreRes(null);
    try {
      const p = await pickPackage();
      if (!p) return;
      setRestoreRes(await restorePackage(p));
    } catch (e) {
      setArchiveError(String(e));
    } finally {
      setArchiveBusy(false);
    }
  };
  const [reason, setReason] = useState("");
  // Signing is the default for every case; turning it off lasts for one seal.
  const [signSeal, setSignSeal] = useState(true);
  const [sealBusy, setSealBusy] = useState(false);
  const [sealError, setSealError] = useState<string | null>(null);

  // A full integrity check re-hashes the image; show that instead of a frozen spinner.
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onHashProgress((p) => setHashPercent(p.percent)).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten?.();
  }, []);

  // Chain health and seal state are read from the case itself, not cached. The
  // app rebuilds `data` on every render, so the effect follows the case id and
  // the exports made here, which add reports and chain entries.
  const caseId = data?.id;
  useEffect(() => setSignSeal(true), [caseId]);
  useEffect(() => {
    if (!caseId) {
      setSealInfo(null);
      return;
    }
    let cancelled = false;
    void sealState(caseId)
      .then((info) => {
        if (!cancelled) setSealInfo(info);
      })
      .catch(() => {
        if (!cancelled) setSealInfo(null);
      });
    return () => {
      cancelled = true;
    };
  }, [caseId, exported, pkg, checkpoint]);

  const refreshChain = async () => {
    if (!data) return;
    setSealError(null);
    try {
      const chain = await auditChain();
      setSealInfo((prev) =>
        prev
          ? {
              ...prev,
              chainOk: chain.ok,
              chainEntries: chain.entries,
              chainHead: chain.head,
              brokenAt: chain.brokenAt,
            }
          : prev,
      );
    } catch (e) {
      setSealError(String(e));
    }
  };

  const runSeal = async () => {
    if (!data) return;
    setSealBusy(true);
    setSealError(null);
    try {
      setSealInfo(await sealCase(data.id, signSeal));
      setSignSeal(true);
    } catch (e) {
      setSealError(String(e));
    } finally {
      setSealBusy(false);
    }
  };

  const runReopen = async () => {
    if (!data) return;
    setSealBusy(true);
    setSealError(null);
    try {
      setSealInfo(await reopenCase(data.id, reason));
      setReason("");
    } catch (e) {
      setSealError(String(e));
    } finally {
      setSealBusy(false);
    }
  };

  const runPackage = async () => {
    if (!data) return;
    setSealBusy(true);
    setSealError(null);
    setPkg(null);
    try {
      setPkg(await exportPackage(data.id));
    } catch (e) {
      setSealError(String(e));
    } finally {
      setSealBusy(false);
    }
  };

  const runCheckpoint = async () => {
    if (!data) return;
    setSealBusy(true);
    setSealError(null);
    try {
      setCheckpoint(await exportAuditCheckpoint(data.id));
    } catch (e) {
      setSealError(String(e));
    } finally {
      setSealBusy(false);
    }
  };

  const current = TEMPLATES.find((t) => t.id === tpl) ?? TEMPLATES[1];
  const canExport = Boolean(data);

  const run = async (format: ExportFormat) => {
    if (!data) return;
    setExporting(format);
    setExportError(null);
    setExported(null);
    setHashPercent(verify ? 0 : null);
    try {
      const result = await exportReport({
        caseId: data.id,
        format,
        template: tpl,
        includeTree: tree,
        includeMitre: mitre,
        includeIoc: ioc,
        includeYara: yara,
        includeFiles: files,
        verifyImage: verify,
        reportLang: reportLang,
      });
      setExported(result);
    } catch (e) {
      setExportError(String(e));
    } finally {
      setExporting(null);
      setHashPercent(null);
    }
  };

  return (
    <div className="fs-page">
      <header>
        <h1 className="fs-h1">{t(lang, "reports")}</h1>
        <p className="fs-sub">{data ? `${data.id} · ${data.image}` : t(lang, "no-open-case")}</p>
      </header>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 18, alignItems: "flex-start" }}>
        <section style={{ flex: "1 1 290px", display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <h2 className="fs-h2">{t(lang, "report-template")}</h2>
            {TEMPLATES.map((item) => {
              const on = tpl === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={on}
                  onClick={() => setTpl(item.id)}
                  style={{
                    textAlign: "start",
                    minHeight: 56,
                    padding: "8px 14px",
                    borderRadius: 12,
                    border: `2px solid ${on ? "var(--accent)" : "var(--line-2)"}`,
                    background: on ? "var(--accent-soft)" : "var(--well)",
                    color: "var(--ink)",
                  }}
                >
                  <b>{t(lang, item.key)}</b>
                  <br />
                  <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, item.descKey)}</span>
                </button>
              );
            })}
          </div>

          <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: "var(--fs-sm)" }}>
            {t(lang, "report-language")}
            <select value={reportLang} onChange={(e) => setReportLang(e.currentTarget.value as "ar" | "en")} style={{ padding: "4px 8px", borderRadius: 8, background: "var(--panel)", color: "var(--ink)", border: "1px solid var(--line-3)" }}>
              <option value="ar">العربية</option>
              <option value="en">English</option>
            </select>
          </label>

          <fieldset
            style={{
              margin: 0,
              padding: 16,
              borderRadius: "var(--r-xl)",
              background: "var(--card)",
              border: "1px solid var(--line-2)",
              display: "flex",
              flexDirection: "column",
            }}
          >
            <legend style={{ fontWeight: 700 }}>{t(lang, "sections")}</legend>
            {[
              { on: tree, set: setTree, label: t(lang, "process-chain") },
              { on: mitre, set: setMitre, label: "MITRE ATT&CK" },
              { on: ioc, set: setIoc, label: t(lang, "iocs-2") },
              { on: yara, set: setYara, label: t(lang, "yara-matches") },
              { on: files, set: setFiles, label: t(lang, "extracted-files-and-hashes") },
            ].map((row) => (
              <label key={row.label} style={{ display: "flex", alignItems: "center", gap: 10, minHeight: 44 }}>
                <input
                  type="checkbox"
                  checked={row.on}
                  onChange={(e) => row.set(e.currentTarget.checked)}
                  style={{ width: 20, height: 20, accentColor: "var(--accent)" }}
                />
                {row.label}
              </label>
            ))}
            <label style={{ display: "flex", alignItems: "flex-start", gap: 10, minHeight: 44, marginTop: 8, borderTop: "1px solid var(--line-2)", paddingTop: 10 }}>
              <input
                type="checkbox"
                checked={verify}
                onChange={(e) => setVerify(e.currentTarget.checked)}
                style={{ width: 20, height: 20, accentColor: "var(--accent)", marginTop: 2 }}
              />
              <span>
                {t(lang, "full-image-hash-verification")}
                <br />
                <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
                  {t(lang, "re-hashes-the-image-at-export-time-slow-on-large")}
                </span>
              </span>
            </label>
          </fieldset>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 8 }}>
            {["PDF", "DOCX", "JSON"].map((fmt) => (
              <button
                key={fmt}
                type="button"
                className="btn"
                disabled={!canExport || exporting !== null}
                onClick={() => void run(fmt.toLowerCase() as ExportFormat)}
                title={canExport ? undefined : t(lang, "open-a-case-first-2")}
                style={{
                  minHeight: 48,
                  opacity: canExport && exporting === null ? 1 : 0.45,
                  cursor: canExport && exporting === null ? "pointer" : "not-allowed",
                  background: fmt === "PDF" && canExport ? "var(--accent)" : "var(--card)",
                  color: fmt === "PDF" && canExport ? "var(--accent-ink)" : "var(--ink)",
                  border: fmt === "PDF" && canExport ? 0 : "1px solid var(--line-4)",
                  fontWeight: fmt === "PDF" ? 700 : 500,
                }}
              >
                {exporting === fmt.toLowerCase() ? `${fmt}…` : fmt}
              </button>
            ))}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 6, borderTop: "1px solid var(--line-2)", paddingTop: 10 }}>
            <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "interchange-formats")}</div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 8 }}>
              {([
                { fmt: "stix" as ExportFormat, label: t(lang, "stix-bundle") },
                { fmt: "misp" as ExportFormat, label: t(lang, "misp-event") },
              ]).map((f) => (
                <button
                  key={f.fmt}
                  type="button"
                  className="btn soft"
                  disabled={!canExport || exporting !== null}
                  onClick={() => void run(f.fmt)}
                  title={canExport ? t(lang, "stix-misp-hint") : t(lang, "open-a-case-first-2")}
                  style={{ opacity: canExport && exporting === null ? 1 : 0.45 }}
                >
                  {exporting === f.fmt ? `${f.label}…` : f.label}
                </button>
              ))}
            </div>
            <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>{t(lang, "stix-misp-hint")}</div>
          </div>
          {exporting && hashPercent !== null ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>
                {t(lang, "verifying-image-hash")} {Math.round(hashPercent)}%
              </div>
              <div
                role="progressbar"
                aria-valuenow={Math.round(hashPercent)}
                aria-valuemin={0}
                aria-valuemax={100}
                style={{ height: 6, borderRadius: 999, background: "var(--well)", overflow: "hidden" }}
              >
                <div style={{ width: `${Math.max(2, hashPercent)}%`, height: "100%", background: "var(--accent)", transition: "width 240ms ease" }} />
              </div>
            </div>
          ) : null}
          {exported ? (
            <div
              role="status"
              style={{ padding: 12, borderRadius: 12, background: "#0F2C29", border: "1px solid #225E52", fontSize: "var(--fs-sm)" }}
            >
              <b style={{ color: "var(--accent-text)" }}>{t(lang, "exported")}</b>
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "#9FF5DA", overflowWrap: "anywhere", marginTop: 4 }}>
                {exported.path}
              </div>
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", overflowWrap: "anywhere" }}>
                {exported.bytes} bytes · sha256 {exported.sha256.slice(0, 16)}…
              </div>
            </div>
          ) : null}
          {exportError ? (
            <div role="alert" style={{ padding: 12, borderRadius: 12, background: "#2A1218", border: "1px solid #6B2C3E", fontSize: "var(--fs-sm)", color: "var(--danger-2)", lineHeight: 1.7 }}>
              {exportError}
            </div>
          ) : null}
        </section>

        <article
          aria-label={t(lang, "report-preview")}
          style={{
            flex: "2 1 520px",
            minWidth: 0,
            padding: "36px 40px",
            borderRadius: 10,
            background: "#F7F9FF",
            color: "#121A33",
            display: "flex",
            flexDirection: "column",
            gap: 16,
            boxShadow: "var(--shadow-paper)",
            animation: "rise .6s ease-out",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, paddingBottom: 14, borderBottom: "4px solid #121A33" }}>
            <div>
              <div style={{ fontSize: "var(--fs-xl)", fontWeight: 700 }}>{t(lang, current.titleKey)}</div>
              <div style={{ fontSize: "var(--fs-md)", color: "#4A5578" }}>{data ? `${data.id} · ${data.image}` : `${t(lang, "case-3")} — · —`}</div>
            </div>
            <span style={{ padding: "6px 14px", borderRadius: 99, fontWeight: 700, ...PAPER_TONE[data?.level ?? ""] ?? PAPER_QUIET }}>
              {data?.score !== null && data ? `${data.score} · ${data.scoreLevel}` : t(lang, "no-results-2")}
            </span>
          </div>

          <section>
            <h3 className="fs-h3">{t(lang, "summary")}</h3>
            <p style={{ margin: 0, fontSize: "var(--fs-md)" }}>
              {data
                ? t(lang, "report-summary", {
                    rules: data.rulesCount ?? "—",
                    findings: data.findingsCount ?? 0,
                    matched: data.matched ?? 0,
                    score: data.score ?? "—",
                  })
                : t(lang, "no-open-case-the-preview-is-built-only-from-real")}
            </p>
          </section>

          <section style={{ fontSize: "var(--fs-md)" }}>
            <h3 className="fs-h3">{t(lang, "evidence-integrity")}</h3>
            <div dir="ltr" style={{ fontFamily: "var(--mono)", textAlign: lang === "ar" ? "right" : "left" }}>
              SHA-256: {data?.sha256 ?? "—"}
            </div>
            <div dir="ltr" style={{ fontFamily: "var(--mono)", textAlign: lang === "ar" ? "right" : "left", marginTop: 4 }}>
            </div>
            <div dir="ltr" style={{ fontFamily: "var(--mono)", textAlign: lang === "ar" ? "right" : "left", marginTop: 4 }}>
              Volatility: {data?.engine ?? "—"}
            </div>
            <div dir="ltr" style={{ fontFamily: "var(--mono)", textAlign: lang === "ar" ? "right" : "left", marginTop: 4 }}>
              Rules: {data?.rulesCount ?? "—"} · Observations: {data?.findingsCount ?? "—"} · Scored: {data?.matched ?? "—"}
            </div>
          </section>

          {tree ? (
            <section>
              <h3 className="fs-h3">{t(lang, "process-chain")}</h3>
              <div
                dir="ltr"
                style={{ padding: 12, borderRadius: 8, background: "#E6EBF8", fontFamily: "var(--mono)", fontSize: "var(--fs-md)" }}
              >
                {data?.procs.length
                  ? data.procs
                      .filter((p) => p.depth > 0)
                      .slice(0, 12)
                      .map((p) => `${p.name} (${p.pid})`)
                      .join(" → ")
                  : "—"}
              </div>
            </section>
          ) : null}

          {mitre ? (
            <section>
              <h3 className="fs-h3">{t(lang, "candidate-att-ck-techniques-needs-review")}</h3>
              {data?.attack.length ? (
                <ul style={{ margin: 0, paddingInlineStart: 18, fontSize: "var(--fs-md)", display: "flex", flexDirection: "column", gap: 8 }}>
                  {data.attack.map((a) => (
                    <li key={a.id}>
                      <span dir="ltr" style={{ fontFamily: "var(--mono)", fontWeight: 700 }}>
                        {a.id}
                      </span>{" "}
                      {a.name} · {a.tactic}
                      <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "#4A5578", textAlign: lang === "ar" ? "right" : "left" }}>
                        {a.evidence.join(" | ")}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p style={{ margin: 0, fontSize: "var(--fs-md)", color: "#4A5578" }}>
                  {t(lang, "no-card-is-shown-without-plugin-evidence")}
                </p>
              )}
            </section>
          ) : null}

          {ioc ? (
            <section>
              <h3 className="fs-h3">{t(lang, "indicators")}</h3>
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-md)", textAlign: lang === "ar" ? "right" : "left" }}>
                {data?.net.filter((n) => n.suspicious).map((n) => `${n.foreign}:${n.foreignPort}`).join(" · ") || "—"}
              </div>
            </section>
          ) : null}

          <footer style={{ paddingTop: 12, borderTop: "1px solid #C5CDE3", fontSize: "var(--fs-md)", color: "#4A5578" }}>
            {t(lang, "analyst")}
            {settings.analyst || (t(lang, "analyst-2"))} · {t(lang, "time-zone")}
            {settings.timezone}
          </footer>
        </article>
      </div>

      <section
        className="card"
        style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 18 }}
      >
        <div>
          <h2 className="fs-h2" style={{ margin: 0 }}>{t(lang, "readiness")}</h2>
          <p style={{ margin: "4px 0 0", fontSize: "var(--fs-md)", color: "var(--ink-3)" }}>
            {t(lang, "readiness-sub")}
          </p>
        </div>

        {sealInfo ? (
          <>
            <div style={{ display: "flex", gap: 16, flexWrap: "wrap", alignItems: "baseline", fontSize: "var(--fs-md)" }}>
              <span>
                <b>{t(lang, "audit-chain")}: </b>
                <span style={{ color: sealInfo.chainOk ? "var(--ok)" : "var(--danger-2)" }}>
                  {sealInfo.chainOk
                    ? t(lang, "chain-ok", { n: sealInfo.chainEntries })
                    : t(lang, "chain-broken", { id: sealInfo.brokenAt ?? 0 })}
                </span>
              </span>
              <button type="button" className="btn soft" onClick={() => void refreshChain()}>
                {t(lang, "chain-verify")}
              </button>
              <button
                type="button"
                className="btn soft"
                disabled={sealBusy || !sealInfo.chainOk}
                onClick={() => void runCheckpoint()}
              >
                {t(lang, "audit-checkpoint")}
              </button>
              <button type="button" className="btn soft" disabled={sealBusy} onClick={() => void runPackage()}>
                {t(lang, "export-package")}
              </button>
            </div>
            <div
              style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", overflowWrap: "anywhere" }}
            >
              {t(lang, "chain-head")}: <span dir="ltr">{`${sealInfo.chainHead.slice(0, 32)}…`}</span>
            </div>

            <div style={{ display: "flex", gap: 16, flexWrap: "wrap", alignItems: "baseline", fontSize: "var(--fs-md)" }}>
              <span>
                {sealInfo.sealed && sealInfo.sealedUtc
                  ? t(lang, "case-sealed", { utc: ltr(sealInfo.sealedUtc) })
                  : t(lang, "case-not-sealed")}
              </span>
              {sealInfo.sealed ? (
                <span style={{ color: sealInfo.reportsMatch ? "var(--ok)" : "var(--danger-2)" }}>
                  {sealInfo.reportsMatch
                    ? t(lang, "reports-match")
                    : t(lang, "reports-changed")}
                </span>
              ) : null}
              {sealInfo.sealed ? (
                <span style={{ color: sealInfo.signature ? "var(--ok)" : TONE_COLOR.warn }}>
                  {t(lang, sealInfo.signature ? "seal-signed" : "seal-unsigned")}
                </span>
              ) : null}
              {sealInfo.sealed && sealInfo.sealHashMatches !== null ? (
                <span style={{ color: sealInfo.sealHashMatches ? "var(--ok)" : "var(--danger-2)" }}>
                  {sealInfo.sealHashMatches
                    ? t(lang, "seal-hash-matches")
                    : t(lang, "seal-hash-mismatch")}
                </span>
              ) : null}
            </div>
            {sealInfo.sealed && sealInfo.sealHash ? (
              <div style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                {t(lang, "seal-hash")}: <span dir="ltr">{`${sealInfo.sealHash.slice(0, 32)}…`}</span>
              </div>
            ) : null}

            {!sealInfo.sealed ? (
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="btn primary"
                  disabled={sealBusy || !sealInfo.reports.length}
                  onClick={() => void runSeal()}
                  title={sealInfo.reports.length ? undefined : t(lang, "seal-needs-report")}
                >
                  {t(lang, "seal-now")}
                </button>
                <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-4)" }}>
                  {sealInfo.reports.length ? "" : t(lang, "seal-needs-report")}
                </span>
                <label style={{ display: "flex", gap: 6, alignItems: "center", fontSize: "var(--fs-sm)" }}>
                  <input type="checkbox" checked={signSeal} onChange={(e) => setSignSeal(e.target.checked)} />
                  {t(lang, "seal-sign")}
                </label>
                {signSeal ? null : (
                  <div style={{ flexBasis: "100%", fontSize: "var(--fs-sm)", color: TONE_COLOR.warn }}>
                    {t(lang, "seal-unsigned-warning")}
                  </div>
                )}
              </div>
            ) : (
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <input
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder={t(lang, "reopen-reason")}
                  aria-label={t(lang, "reopen-reason")}
                  style={{ flex: "1 1 240px", padding: "8px 10px", borderRadius: 10 }}
                />
                <button
                  type="button"
                  className="btn soft"
                  disabled={sealBusy || !reason.trim()}
                  onClick={() => void runReopen()}
                >
                  {t(lang, "reopen-case")}
                </button>
              </div>
            )}

            {checkpoint ? (
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--accent-text)", overflowWrap: "anywhere" }}>
                {t(lang, "checkpoint-done", {
                  entries: checkpoint.globalEntries,
                  path: ltr(checkpoint.path),
                })}
              </div>
            ) : null}
            {pkg ? (
              <div style={{ fontSize: "var(--fs-sm)", color: "var(--accent-text)", overflowWrap: "anywhere" }}>
                <div dir="ltr" style={{ fontFamily: "var(--mono)" }}>{pkg.path}</div>
                {t(lang, "package-done", {
                  files: pkg.files,
                  bytes: pkg.bytes,
                  sha: pkg.sha256.slice(0, 16),
                })}
              </div>
            ) : null}
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
              <button type="button" className="btn soft" disabled={archiveBusy} onClick={() => void runVerify()}>
                {t(lang, "archive-verify")}
              </button>
              <button type="button" className="btn soft" disabled={archiveBusy} onClick={() => void runRestore()}>
                {t(lang, "archive-restore")}
              </button>
            </div>
            {verifyRes ? (
              <div style={{ fontSize: "var(--fs-sm)", marginTop: 6, color: !verifyRes.ok ? "var(--danger-2)" : verifyRes.unsigned ? TONE_COLOR.warn : "var(--ok)" }}>
                {verifyRes.message}
                {verifyRes.missing.length
                  ? ` · ${t(lang, "missing-files")}: ${verifyRes.missing.join(", ")}`
                  : ""}
                {verifyRes.extra.length
                  ? ` · ${t(lang, "extra-files")}: ${verifyRes.extra.join(", ")}`
                  : ""}
                {verifyRes.checks.length ? (
                  <div style={{ marginTop: 4, color: "var(--ink-3)", fontSize: "var(--fs-xs)" }}>
                    {verifyRes.checks.map((c) => (
                      <div key={c.name} style={{ color: c.ok ? "var(--ink-3)" : "var(--danger-2)" }}>
                        {c.ok ? "✔" : "✘"} {c.name}: {c.detail}
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}
            {restoreRes ? (
              <div style={{ fontSize: "var(--fs-sm)", marginTop: 6, color: "var(--accent-text)" }}>
                {t(lang, "archive-restored", { id: restoreRes.caseId, files: restoreRes.files })}
              </div>
            ) : null}
            {archiveError ? <div style={{ fontSize: "var(--fs-sm)", color: "var(--danger-2)" }}>{archiveError}</div> : null}
            {sealError ? <div style={{ fontSize: "var(--fs-sm)", color: "var(--danger-2)" }}>{sealError}</div> : null}
          </>
        ) : (
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "no-open-case")}</div>
        )}
      </section>
    </div>
  );
}
