import { pick, t, type Lang } from "../i18n";
import { APP_NAME, APP_TAGLINE, APP_VERSION } from "../version";
import { useEffect, useRef, useState } from "react";
import { ACCENTS, useStore } from "../state/store";
import { useCases } from "../state/caseStore";
import { pickFolder } from "../lib/ipc";
import { engineIntegrity, isDesktop, rulesInfo, type EngineIntegrity, type RulesInfo } from "../lib/ipc";

function integrityLabel(lang: Lang, report: EngineIntegrity): string {
  if (report.state === "verified") return `✓ ${t(lang, "engine-integrity-verified")} ${report.checked}`;
  if (report.state === "failed") return `✗ ${t(lang, "engine-integrity-failed")} · ${report.detail}`;
  if (report.state === "pending") return `… ${t(lang, "engine-integrity-pending")}`;
  return t(lang, "engine-integrity-missing");
}
import { Toggle } from "../components/Bits";

export function SettingsPage() {
  const { lang, settings, update } = useStore();
  const { engine, engineError, probeEngine } = useCases();
  const ar = lang === "ar";
  const [saved, setSaved] = useState(false);
  const [rules, setRules] = useState<RulesInfo | null>(null);
  const [integrity, setIntegrity] = useState<EngineIntegrity | null>(null);
  const timer = useRef<number | null>(null);

  useEffect(() => () => (timer.current ? window.clearTimeout(timer.current) : undefined), []);

  useEffect(() => {
    if (!isDesktop()) return;
    rulesInfo()
      .then(setRules)
      .catch(() => undefined);
  }, []);

  // Verification runs off-thread at launch (~2 s); a page opened while it is
  // still pending would otherwise show that first snapshot for ever.
  useEffect(() => {
    if (!isDesktop()) return;
    let retry: number | undefined;
    let attempts = 0;
    let cancelled = false;
    const load = () => {
      engineIntegrity()
        .then((report) => {
          if (cancelled) return;
          setIntegrity(report);
          attempts += 1;
          if (report.state === "pending" && attempts < 40) {
            retry = window.setTimeout(load, 1500);
          }
        })
        .catch(() => undefined);
    };
    load();
    return () => {
      cancelled = true;
      if (retry) window.clearTimeout(retry);
    };
  }, []);

  const save = () => {
    // Settings persist on every change; this button confirms and gives feedback.
    setSaved(true);
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setSaved(false), 2200);
  };

  const card = { padding: 20, borderRadius: 20, background: "var(--card)", border: "1px solid #263256", display: "flex", flexDirection: "column", gap: 10 } as const;

  return (
    <div className="fs-page">
      <header className="fs-between">
        <div>
          <h1 className="fs-h1">{t(lang, "settings")}</h1>
          <p className="fs-sub">{t(lang, "engine-paths-appearance-and-evidence-safety")}</p>
        </div>
        <button type="button" className="btn primary lg" onClick={save}>
          {saved ? (t(lang, "saved")) : t(lang, "save-changes")}
        </button>
      </header>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(420px, 1fr))", gap: 16 }}>
        <section style={card}>
          <h2 style={{ margin: 0, fontSize: 18, color: "var(--accent-text)" }}>{t(lang, "volatility-engine")}</h2>
          <label htmlFor="vpath">{t(lang, "executable-path")}</label>
          <input
            id="vpath"
            dir="ltr"
            className="field"
            placeholder="C:\\path\\to\\vol.exe"
            value={settings.volPath}
            onChange={(e) => update({ volPath: e.currentTarget.value })}
          />
          <p style={{ margin: 0, fontSize: 12, color: "var(--ink-4)", lineHeight: 1.7 }}>
            {t(lang, "bundled-engine-hint")}
          </p>
          <label htmlFor="sym">{t(lang, "symbols-folder")}</label>
          <input
            id="sym"
            dir="ltr"
            className="field"
            placeholder="C:\\path\\to\\symbols"
            value={settings.symbolsPath}
            onChange={(e) => update({ symbolsPath: e.currentTarget.value })}
          />
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <button type="button" className="btn soft" onClick={() => void probeEngine(settings.volPath)}>
              {t(lang, "check-engine")}
            </button>
            {engine ? (
              <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 13, color: "var(--accent-text)" }}>
                ✓ {engine.version}
              </span>
            ) : null}
          </div>
          {engine ? (
            <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--ink-4)", overflowWrap: "anywhere" }}>
              {engine.path}
            </div>
          ) : null}
          {engine ? (
            <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--ink-4)", overflowWrap: "anywhere" }}>
              {t(lang, "engine-sha256")}: {engine.sha256}
            </div>
          ) : null}
          {integrity ? (
            <div
              dir="ltr"
              style={{
                fontFamily: "var(--mono)",
                fontSize: 11,
                lineHeight: 1.7,
                overflowWrap: "anywhere",
                color:
                  integrity.state === "verified"
                    ? "var(--accent-text)"
                    : integrity.state === "failed"
                      ? "var(--danger-2)"
                      : "var(--ink-4)",
              }}
            >
              {integrityLabel(lang, integrity)}
            </div>
          ) : null}
          {engine?.warning ? (
            <div role="status" style={{ fontSize: 12, color: "#E5B567", lineHeight: 1.7 }}>
              {engine.warning}
            </div>
          ) : null}
          {engineError ? (
            <div role="alert" style={{ fontSize: 12, color: "var(--danger-2)", lineHeight: 1.7 }}>
              {engineError}
            </div>
          ) : null}
          <div style={{ borderTop: "1px solid #263256", paddingTop: 10, display: "flex", flexDirection: "column", gap: 6 }}>
            <strong style={{ fontSize: 13 }}>{t(lang, "notices-and-licenses")}</strong>
            <p style={{ margin: 0, fontSize: 12, color: "var(--ink-4)", lineHeight: 1.7 }}>
              {t(lang, "third-party-notices")}
            </p>
            <p style={{ margin: 0, fontSize: 12, color: "var(--ink-4)", lineHeight: 1.7 }}>
              {t(lang, "source-publication")}
            </p>
            <a
              href="https://www.volatilityfoundation.org/license/vsl-v1.0"
              target="_blank"
              rel="noreferrer"
              style={{ fontSize: 12, color: "var(--accent-text)" }}
            >
              {t(lang, "volatility-license")}
            </a>
          </div>
          <label htmlFor="par">
            {t(lang, "parallelism")}
            <span dir="ltr" style={{ fontFamily: "var(--mono)" }}>
              (--parallelism)
            </span>
          </label>
          <select
            id="par"
            dir="ltr"
            className="field"
            value={settings.parallelism}
            onChange={(e) => update({ parallelism: e.currentTarget.value as typeof settings.parallelism })}
          >
            <option value="off">off</option>
            <option value="threads">threads</option>
            <option value="processes">processes</option>
          </select>
          <label htmlFor="timeout">{t(lang, "scan-timeout")}</label>
          <input
            id="timeout"
            dir="ltr"
            type="number"
            min={0}
            max={1440}
            className="field"
            value={settings.scanTimeoutMin}
            onChange={(e) => update({ scanTimeoutMin: Math.max(0, Number(e.currentTarget.value) || 0) })}
          />
          <p style={{ margin: 0, fontSize: 12, color: "var(--ink-4)", lineHeight: 1.7 }}>
            {t(lang, "scan-timeout-hint")}
          </p>
          <div style={{ borderTop: "1px solid #263256", paddingTop: 10, display: "flex", flexDirection: "column", gap: 4 }}>
            <b>{t(lang, "detection-rules-editable-json")}</b>
            <div style={{ fontSize: 13, color: "var(--ink-3)" }}>
              {rules
                ? `${rules.count} ${t(lang, "active-rules")}`
                : t(lang, "desktop-only")}
            </div>
            <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--ink-4)", overflowWrap: "anywhere" }}>
              {rules?.path ?? "—"}
            </div>
            {rules?.warning ? (
              <div role="alert" style={{ fontSize: 12, color: "var(--danger-2)", lineHeight: 1.7 }}>
                {rules.warning}
              </div>
            ) : null}
          </div>
        </section>

        <section style={card}>
          <h2 style={{ margin: 0, fontSize: 18, color: "var(--amber-2)" }}>{t(lang, "security-and-evidence-safety")}</h2>
          {[
            { key: "offline" as const, ar: "العمل بدون إنترنت", en: "Work offline", desc: t(lang, "requires-local-symbols") },
            { key: "hashing" as const, ar: "حساب SHA-256 تلقائياً", en: "Hash automatically", desc: t(lang, "before-any-analysis") },
            { key: "reverify" as const, ar: "إعادة التحقق من البصمة", en: "Re-verify the hash", desc: t(lang, "after-the-analysis") },
            { key: "auditLog" as const, ar: "سجل التدقيق", en: "Audit log", desc: t(lang, "every-command-and-its-utc-time") },
          ].map((row) => (
            <div
              key={row.key}
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 14,
                padding: "12px 14px",
                borderRadius: 14,
                background: "#0C1222",
              }}
            >
              <div>
                <b>{pick(lang, row)}</b>
                <div style={{ fontSize: 13, color: "var(--ink-3)" }}>{row.desc}</div>
              </div>
              <Toggle label={pick(lang, row)} on={settings[row.key]} onToggle={() => update({ [row.key]: !settings[row.key] })} />
            </div>
          ))}
        </section>

        <section style={card}>
          <h2 style={{ margin: 0, fontSize: 18, color: "var(--violet-2)" }}>{t(lang, "appearance-and-language")}</h2>
          <div>{t(lang, "accent-colour")}</div>
          <div style={{ display: "flex", gap: 12 }}>
            {ACCENTS.map((c) => {
              const on = settings.accent === c.id;
              return (
                <button
                  key={c.id}
                  type="button"
                  aria-pressed={on}
                  aria-label={ar ? c.name : c.nameEn}
                  title={ar ? c.name : c.nameEn}
                  onClick={() => update({ accent: c.id })}
                  style={{
                    width: 48,
                    height: 48,
                    borderRadius: 14,
                    border: `3px solid ${on ? "#FFFFFF" : "var(--card)"}`,
                    background: c.hex,
                  }}
                />
              );
            })}
          </div>
          <div
            style={{
              padding: 14,
              borderRadius: 14,
              background: "#0C1222",
              border: `1px solid ${settings.accent ? "var(--accent)" : "var(--line-2)"}`,
            }}
          >
            <b style={{ color: "var(--accent-text)" }}>{t(lang, "colour-preview")}</b>
            <div style={{ height: 8, marginTop: 8, width: "70%", borderRadius: 99, background: "var(--accent)" }} />
          </div>
          <label htmlFor="lang">{t(lang, "interface-language")}</label>
          <select
            id="lang"
            className="field"
            value={settings.lang}
            onChange={(e) => update({ lang: e.currentTarget.value as typeof settings.lang })}
          >
            <option value="ar">العربية</option>
            <option value="en">English</option>
          </select>
        </section>

        <section style={card}>
          <h2 style={{ margin: 0, fontSize: 18, color: "var(--blue)" }}>{t(lang, "cases-and-reports")}</h2>
          <label htmlFor="cdir">{t(lang, "case-folder")}</label>
          <input
            id="cdir"
            dir="ltr"
            className="field"
            placeholder="D:\\ForensicCases"
            value={settings.caseDir}
            onChange={(e) => update({ caseDir: e.currentTarget.value })}
          />
          <button
            type="button"
            className="btn soft"
            onClick={async () => {
              const dir = await pickFolder(t(lang, "case-folder"));
              if (dir) update({ caseDir: dir });
            }}
          >
            {t(lang, "choose-folder")}
          </button>
          <label htmlFor="who">{t(lang, "analyst-name")}</label>
          <input
            id="who"
            className="field"
            placeholder={t(lang, "shown-in-reports")}
            value={settings.analyst}
            onChange={(e) => update({ analyst: e.currentTarget.value })}
          />
          <label htmlFor="tz">{t(lang, "report-time-zone")}</label>
          <select id="tz" dir="ltr" className="field" value={settings.timezone} onChange={(e) => update({ timezone: e.currentTarget.value })}>
            <option value="UTC">UTC</option>
            <option value="Asia/Baghdad">Asia/Baghdad</option>
            <option value="Asia/Riyadh">Asia/Riyadh</option>
          </select>
        </section>
      </div>

      <p
        dir="ltr"
        style={{ margin: 0, paddingInlineStart: 4, fontFamily: "var(--mono)", fontSize: 11, color: "var(--ink-4)" }}
      >
        {APP_NAME} {APP_VERSION} · {APP_TAGLINE}
      </p>
    </div>
  );
}
