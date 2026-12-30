import { t, type Lang } from "../i18n";
import { APP_NAME, APP_TAGLINE, APP_VERSION } from "../version";
import { useEffect, useRef, useState } from "react";
import { ACCENTS, useStore } from "../state/store";
import { useCases } from "../state/caseStore";
import { pickFolder } from "../lib/ipc";
import {
  checkUpdate,
  discoverPlugins,
  engineIntegrity,
  enrichmentKeysStatus,
  installUpdate,
  isDesktop,
  rulesInfo,
  setEnrichmentKey,
  symbolsCache,
  type EngineIntegrity,
  type EnrichmentKeysStatus,
  type PluginDiscovery,
  type RulesInfo,
  type SymbolCache,
  type UpdateInfo,
} from "../lib/ipc";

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
  const [saved, setSaved] = useState(false);
  const [rules, setRules] = useState<RulesInfo | null>(null);
  const [integrity, setIntegrity] = useState<EngineIntegrity | null>(null);
  const [keys, setKeys] = useState<EnrichmentKeysStatus | null>(null);
  const [vtKey, setVtKey] = useState("");
  const [mbKey, setMbKey] = useState("");
  const [hlKey, setHlKey] = useState("");
  const [keyBusy, setKeyBusy] = useState(false);
  const [keyMsg, setKeyMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [cache, setCache] = useState<SymbolCache | null>(null);
  const [discovery, setDiscovery] = useState<PluginDiscovery | null>(null);
  const [opsBusy, setOpsBusy] = useState(false);
  const [opsMsg, setOpsMsg] = useState<string | null>(null);
  const [updateBusy, setUpdateBusy] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateMsg, setUpdateMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const timer = useRef<number | null>(null);

  const checkForUpdate = async () => {
    if (!isDesktop() || updateBusy) return;
    setUpdateBusy(true);
    setUpdateInfo(null);
    setUpdateMsg({ ok: true, text: t(lang, "update-checking") });
    try {
      const info = await checkUpdate();
      if (info) {
        setUpdateInfo(info);
        setUpdateMsg({ ok: true, text: t(lang, "update-found", { version: info.version }) });
      } else {
        setUpdateMsg({ ok: true, text: t(lang, "update-none") });
      }
    } catch (e) {
      setUpdateMsg({ ok: false, text: t(lang, "update-failed", { detail: String(e) }) });
    } finally {
      setUpdateBusy(false);
    }
  };

  const installFoundUpdate = async () => {
    if (!updateInfo || updateBusy) return;
    const ok = window.confirm(
      t(lang, "update-available", { version: updateInfo.version }) +
        "\n" +
        t(lang, "update-restart-note"),
    );
    if (!ok) return;
    setUpdateBusy(true);
    setUpdateMsg({ ok: true, text: t(lang, "update-installing") });
    try {
      await installUpdate();
    } catch (e) {
      setUpdateMsg({ ok: false, text: t(lang, "update-failed", { detail: String(e) }) });
      setUpdateBusy(false);
    }
  };

  useEffect(() => () => (timer.current ? window.clearTimeout(timer.current) : undefined), []);

  useEffect(() => {
    if (!isDesktop()) return;
    rulesInfo()
      .then(setRules)
      .catch(() => undefined);
    enrichmentKeysStatus()
      .then(setKeys)
      .catch(() => undefined);
  }, []);

  // Discovery is read-only and fast (`vol -h`); it runs when the configured
  // engine changes so the settings page shows what is actually available.
  useEffect(() => {
    if (!isDesktop()) return;
    let cancelled = false;
    discoverPlugins(settings.volPath)
      .then((d) => {
        if (!cancelled) setDiscovery(d);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [settings.volPath]);

  useEffect(() => {
    if (!isDesktop()) return;
    let cancelled = false;
    symbolsCache(settings.symbolsPath)
      .then((c) => {
        if (!cancelled) setCache(c);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [settings.symbolsPath]);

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

  const checkCache = async () => {
    if (!isDesktop()) return;
    setOpsBusy(true);
    setOpsMsg(null);
    try {
      setCache(await symbolsCache(settings.symbolsPath));
    } catch (e) {
      setOpsMsg(String(e));
    } finally {
      setOpsBusy(false);
    }
  };

  const checkPlugins = async () => {
    if (!isDesktop()) return;
    setOpsBusy(true);
    setOpsMsg(null);
    try {
      setDiscovery(await discoverPlugins(settings.volPath));
    } catch (e) {
      setOpsMsg(String(e));
    } finally {
      setOpsBusy(false);
    }
  };

  const saveKeys = async () => {
    if (!isDesktop()) return;
    setKeyBusy(true);
    setKeyMsg(null);
    try {
      if (vtKey.trim()) await setEnrichmentKey("virustotal", vtKey);
      if (mbKey.trim()) await setEnrichmentKey("malwarebazaar", mbKey);
      if (hlKey.trim()) await setEnrichmentKey("hashlookup", hlKey);
      setVtKey("");
      setMbKey("");
      setHlKey("");
      setKeys(await enrichmentKeysStatus());
      setKeyMsg({ ok: true, text: t(lang, "saved") });
    } catch (e) {
      setKeyMsg({ ok: false, text: String(e) });
    } finally {
      setKeyBusy(false);
    }
  };

  const clearKeys = async () => {
    if (!isDesktop()) return;
    setKeyBusy(true);
    setKeyMsg(null);
    try {
      for (const provider of ["virustotal", "malwarebazaar", "hashlookup"]) {
        await setEnrichmentKey(provider, "");
      }
      setKeys(await enrichmentKeysStatus());
      setKeyMsg({ ok: true, text: t(lang, "saved") });
    } catch (e) {
      setKeyMsg({ ok: false, text: String(e) });
    } finally {
      setKeyBusy(false);
    }
  };

  const save = () => {
    // Settings persist on every change; this button confirms and gives feedback.
    setSaved(true);
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setSaved(false), 2200);
  };

  const card = { padding: 20, borderRadius: "var(--r-xl)", background: "var(--card)", border: "1px solid #263256", display: "flex", flexDirection: "column", gap: 10 } as const;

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
          <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", color: "var(--accent-text)" }}>{t(lang, "volatility-engine")}</h2>
          <label htmlFor="vpath">{t(lang, "executable-path")}</label>
          <input
            id="vpath"
            dir="ltr"
            className="field"
            placeholder="C:\\path\\to\\vol.exe"
            value={settings.volPath}
            onChange={(e) => update({ volPath: e.currentTarget.value })}
          />
          <p style={{ margin: 0, fontSize: "var(--fs-sm)", color: "var(--ink-4)", lineHeight: 1.7 }}>
            {t(lang, "bundled-engine-hint")}
          </p>
          {settings.volPath.trim() !== "" ? (
            <p style={{ margin: 0, fontSize: "var(--fs-sm)", color: "var(--danger-2)", lineHeight: 1.7 }}>
              {t(lang, "external-engine-warning")}
            </p>
          ) : null}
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
            <button type="button" className="btn soft" disabled={opsBusy} onClick={() => void checkCache()}>
              {t(lang, "check-symbols-cache")}
            </button>
            {cache ? (
              <span style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                {t(lang, "symbols-cache-summary", {
                  files: cache.files,
                  mb: (cache.bytes / 1048576).toFixed(1),
                  kernels: cache.kernels.length,
                })}
              </span>
            ) : null}
          </div>
          {opsMsg ? <div style={{ fontSize: "var(--fs-xs)", color: "var(--danger-2)" }}>{opsMsg}</div> : null}
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <button type="button" className="btn soft" onClick={() => void probeEngine(settings.volPath)}>
              {t(lang, "check-engine")}
            </button>
            <button type="button" className="btn soft" disabled={opsBusy} onClick={() => void checkPlugins()}>
              {t(lang, "discover-plugins")}
            </button>
            {engine ? (
              <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-md)", color: "var(--accent-text)" }}>
                ✓ {engine.version}
              </span>
            ) : null}
          </div>
          {engine ? (
            <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", overflowWrap: "anywhere" }}>
              {engine.path}
            </div>
          ) : null}
          {discovery ? (
            <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
              {t(lang, "plugins")}: {discovery.installed.length}/
              {discovery.installed.length + discovery.missing.length}{" "}
              {t(lang, "allow-listed-available")} · {discovery.unlisted.length}{" "}
              {t(lang, "unlisted-not-runnable")}
            </div>
          ) : null}
          {engine ? (
            <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", overflowWrap: "anywhere" }}>
              {t(lang, "engine-sha256")}: {engine.sha256}
            </div>
          ) : null}
          {integrity ? (
            <div
              dir="ltr"
              style={{
                fontFamily: "var(--mono)",
                fontSize: "var(--fs-xs)",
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
            <div role="status" style={{ fontSize: "var(--fs-sm)", color: "#E5B567", lineHeight: 1.7 }}>
              {engine.warning}
            </div>
          ) : null}
          {engineError ? (
            <div role="alert" style={{ fontSize: "var(--fs-sm)", color: "var(--danger-2)", lineHeight: 1.7 }}>
              {engineError}
            </div>
          ) : null}
          <div style={{ borderTop: "1px solid #263256", paddingTop: 10, display: "flex", flexDirection: "column", gap: 6 }}>
            <strong style={{ fontSize: "var(--fs-md)" }}>{t(lang, "notices-and-licenses")}</strong>
            <p style={{ margin: 0, fontSize: "var(--fs-sm)", color: "var(--ink-4)", lineHeight: 1.7 }}>
              {t(lang, "third-party-notices")}
            </p>
            <p style={{ margin: 0, fontSize: "var(--fs-sm)", color: "var(--ink-4)", lineHeight: 1.7 }}>
              {t(lang, "source-publication")}
            </p>
            <a
              href="https://www.volatilityfoundation.org/license/vsl-v1.0"
              target="_blank"
              rel="noreferrer"
              style={{ fontSize: "var(--fs-sm)", color: "var(--accent-text)" }}
            >
              {t(lang, "volatility-license")}
            </a>
          </div>
          <label htmlFor="par">{t(lang, "parallelism")}</label>
          <select
            id="par"
            className="field"
            value={settings.parallelism}
            onChange={(e) => update({ parallelism: e.currentTarget.value as typeof settings.parallelism })}
          >
            <option value="off">{t(lang, "parallelism-off")}</option>
            <option value="threads">{t(lang, "parallelism-threads")}</option>
            <option value="processes">{t(lang, "parallelism-processes")}</option>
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
          <p style={{ margin: 0, fontSize: "var(--fs-sm)", color: "var(--ink-4)", lineHeight: 1.7 }}>
            {t(lang, "scan-timeout-hint")}
          </p>
          <div style={{ borderTop: "1px solid #263256", paddingTop: 10, display: "flex", flexDirection: "column", gap: 4 }}>
            <b>{t(lang, "detection-rules-editable-json")}</b>
            <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)" }}>
              {rules
                ? `${rules.count} ${t(lang, "active-rules")}`
                : t(lang, "desktop-only")}
            </div>
            <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", overflowWrap: "anywhere" }}>
              {rules?.path ?? "—"}
            </div>
            {rules?.warning ? (
              <div role="alert" style={{ fontSize: "var(--fs-sm)", color: "var(--danger-2)", lineHeight: 1.7 }}>
                {rules.warning}
              </div>
            ) : null}
          </div>
        </section>

        <section style={card}>
          <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", color: "var(--amber-2)" }}>{t(lang, "security-and-evidence-safety")}</h2>
          {[
            { key: "offline" as const, k: "setting-offline", desc: t(lang, "requires-local-symbols") },
            { key: "hashing" as const, k: "setting-hashing", desc: t(lang, "before-any-analysis") },
            { key: "reverify" as const, k: "setting-reverify", desc: t(lang, "after-the-analysis") },
            { key: "auditLog" as const, k: "setting-auditlog", desc: t(lang, "every-command-and-its-utc-time") },
          ].map((row) => (
            <div
              key={row.key}
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 14,
                padding: "12px 14px",
                borderRadius: "var(--r-xl)",
                background: "#0C1222",
              }}
            >
              <div>
                <b>{t(lang, row.k)}</b>
                <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)" }}>{row.desc}</div>
              </div>
              <Toggle label={t(lang, row.k)} on={settings[row.key]} onToggle={() => update({ [row.key]: !settings[row.key] })} />
            </div>
          ))}
        </section>

        <section style={card}>
          <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", color: "var(--violet-2)" }}>{t(lang, "appearance-and-language")}</h2>
          <div>{t(lang, "accent-colour")}</div>
          <div style={{ display: "flex", gap: 12 }}>
            {ACCENTS.map((c) => {
              const on = settings.accent === c.id;
              return (
                <button
                  key={c.id}
                  type="button"
                  aria-pressed={on}
                  aria-label={t(lang, c.key)}
                  title={t(lang, c.key)}
                  onClick={() => update({ accent: c.id })}
                  style={{
                    width: 48,
                    height: 48,
                    borderRadius: "var(--r-xl)",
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
              borderRadius: "var(--r-xl)",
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
          <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", color: "var(--danger-2)" }}>{t(lang, "enrichment-api-keys")}</h2>
          <p style={{ margin: 0, fontSize: "var(--fs-sm)", color: "var(--ink-4)", lineHeight: 1.7 }}>
            {t(lang, "enrichment-api-keys-note")}
          </p>
          <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
            VirusTotal: {keys?.virustotal ? t(lang, "enrichment-configured") : t(lang, "enrichment-not-set")} · MalwareBazaar: {keys?.malwarebazaar ? t(lang, "enrichment-configured") : t(lang, "enrichment-not-set")} · HashLookup: {keys?.hashlookup ? t(lang, "enrichment-configured") : t(lang, "enrichment-not-set")}
          </div>
          <label htmlFor="vtkey">{t(lang, "enrichment-virustotal-key")}</label>
          <input id="vtkey" dir="ltr" type="password" className="field" value={vtKey} onChange={(e) => setVtKey(e.currentTarget.value)} placeholder="••••••••" autoComplete="off" />
          <label htmlFor="mbkey">{t(lang, "enrichment-malwarebazaar-key")}</label>
          <input id="mbkey" dir="ltr" type="password" className="field" value={mbKey} onChange={(e) => setMbKey(e.currentTarget.value)} placeholder="••••••••" autoComplete="off" />
          <label htmlFor="hlkey">{t(lang, "enrichment-hashlookup-key")}</label>
          <input id="hlkey" dir="ltr" type="password" className="field" value={hlKey} onChange={(e) => setHlKey(e.currentTarget.value)} placeholder="••••••••" autoComplete="off" />
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <button type="button" className="btn primary" disabled={keyBusy} onClick={() => void saveKeys()}>
              {keyBusy ? "..." : t(lang, "save-keys")}
            </button>
            <button type="button" className="btn soft" disabled={keyBusy} onClick={() => void clearKeys()}>
              {t(lang, "clear-all")}
            </button>
            {keyMsg ? <span style={{ fontSize: "var(--fs-sm)", color: keyMsg.ok ? "var(--accent-text)" : "var(--danger-2)" }}>{keyMsg.text}</span> : null}
          </div>
        </section>

        <section style={card}>
          <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", color: "var(--blue)" }}>{t(lang, "update-section")}</h2>
          <p style={{ margin: 0, fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>{t(lang, "update-manual-note")}</p>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn soft"
              disabled={updateBusy || !isDesktop()}
              onClick={() => void checkForUpdate()}
            >
              {updateBusy && !updateInfo ? t(lang, "update-checking") : t(lang, "update-check")}
            </button>
            {updateInfo ? (
              <button
                type="button"
                className="btn"
                disabled={updateBusy}
                onClick={() => void installFoundUpdate()}
              >
                {updateBusy ? t(lang, "update-installing") : t(lang, "update-install")}
              </button>
            ) : null}
            {updateMsg ? (
              <span
                style={{
                  fontSize: "var(--fs-sm)",
                  color: updateMsg.ok ? "var(--accent-text)" : "var(--danger-2)",
                }}
              >
                {updateMsg.text}
              </span>
            ) : null}
          </div>
          {updateInfo ? (
            <div style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)", whiteSpace: "pre-wrap" }}>
              {updateInfo.version}
              {updateInfo.date ? ` · ${updateInfo.date}` : ""}
              {updateInfo.notes ? <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{updateInfo.notes}</pre> : null}
            </div>
          ) : null}
        </section>

        <section style={card}>
          <h2 style={{ margin: 0, fontSize: "var(--fs-lg)", color: "var(--blue)" }}>{t(lang, "cases-and-reports")}</h2>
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
        style={{ margin: 0, paddingInlineStart: 4, fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}
      >
        {APP_NAME} {APP_VERSION} · {APP_TAGLINE}
      </p>
    </div>
  );
}
