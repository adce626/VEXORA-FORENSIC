import { duration, t } from "../i18n";
import { useEffect, useState } from "react";
import { useStore } from "../state/store";
import { CATS, PLUGINS, PROFILES, type PluginCat, type ProfileId } from "../data/plugins";
import { isEnabled, pluginsFor, togglePlugin, useProfileOverrides } from "../data/profileStore";
import { YaraPanel } from "../components/YaraPanel";
import * as ipc from "../lib/ipc";
import { useCases } from "../state/caseStore";

export function PluginsPage() {
  const { lang, settings } = useStore();
  const { osDetection } = useCases();
  const [discovery, setDiscovery] = useState<ipc.PluginDiscovery | null>(null);
  const [cat, setCat] = useState<PluginCat | "all">("all");
  const [profile, setProfile] = useState<ProfileId>("malware");
  const overrides = useProfileOverrides();

  const active = pluginsFor(profile, overrides);
  const activeCount = active.length;
  const activeKey = active.join("|");
  const [estimate, setEstimate] = useState<ipc.ScanEstimate | null>(null);

  // The estimate is measured, not guessed: it comes from finished runs of the
  // same plugins on this machine, and the page says how many it leans on.
  useEffect(() => {
    if (!ipc.isDesktop() || activeCount === 0) {
      setEstimate(null);
      return;
    }
    let cancelled = false;
    ipc
      .scanEstimate(activeKey.split("|"))
      .then((value) => {
        if (!cancelled) setEstimate(value);
      })
      .catch(() => {
        if (!cancelled) setEstimate(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeKey, activeCount]);

  // The engine's own help output decides whether a listed plugin exists in the
  // installed build; missing ones are shown, never silently offered as runnable.
  useEffect(() => {
    if (!ipc.isDesktop()) return;
    let cancelled = false;
    ipc
      .discoverPlugins(settings.volPath)
      .then((value) => {
        if (!cancelled) setDiscovery(value);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [settings.volPath]);

  const timingFor = (id: string) => estimate?.perPlugin.find((p) => p.plugin === id) ?? null;
  const osFamily = osDetection?.family ?? "windows";
  const osPrefix = osFamily === "linux" ? "linux." : osFamily === "macos" ? "mac." : "windows.";
  const osPlugins = PLUGINS.filter((p) => p.id.startsWith(osPrefix) || p.id === "banners.Banners" || p.id === "timeliner.Timeliner");
  const shown = osPlugins.filter((p) => cat === "all" || p.cat === cat);
  const catMeta = (id: PluginCat) => CATS.find((c) => c.id === id) ?? CATS[0];

  return (
    <div className="fs-page">
      <header className="fs-between">
        <div>
          <h1 className="fs-h1">{t(lang, "plugin-library")}</h1>
          <p className="fs-sub">
            {t(lang, "volatility-3-plugins-found-on-this-machine")}
          </p>
        </div>
        <span
          style={{
            display: "inline-flex",
            alignItems: "center",
            minHeight: 44,
            padding: "0 18px",
            borderRadius: 12,
            background: "var(--accent-soft)",
            color: "var(--accent-text)",
          }}
        >
          {t(lang, "enabled-in-profile")}
          <b style={{ marginInlineStart: 8 }}>{activeCount}</b>
        </span>
      </header>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center", fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
        {estimate && estimate.perPlugin.length > 0 ? (
          <span>
            {t(lang, "estimated-duration")}: <b style={{ color: "var(--accent-text)" }}>{duration(lang, estimate.totalSecs)}</b> ·{" "}
            {t(lang, "from-earlier-runs", { runs: estimate.samples })}
            {estimate.unknown.length > 0 ? ` · ${estimate.unknown.length} ${t(lang, "no-timing-yet")}` : ""}
          </span>
        ) : (
          <span>{t(lang, "no-timing-yet")}</span>
        )}
        <span style={{ display: "inline-flex", gap: 6, alignItems: "center" }} title={t(lang, "symbols-note")}>
          <span style={{ padding: "2px 8px", borderRadius: 99, background: "var(--warn-bg)", color: "var(--amber-2)" }}>
            {t(lang, "needs-symbols")}
          </span>
          {PLUGINS.filter((p) => p.symbols).length}/{PLUGINS.length}
        </span>
        <span style={{ display: "inline-flex", gap: 6, alignItems: "center" }} title={t(lang, "raw-only-note")}>
          <span style={{ padding: "2px 8px", borderRadius: 99, background: "var(--warn-bg)", color: "var(--amber-2)" }}>
            {t(lang, "raw-only")}
          </span>
          {PLUGINS.filter((p) => p.rawOnly).length}/{PLUGINS.length}
        </span>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
        <span style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)" }}>{t(lang, "profile")}</span>
        {PROFILES.map((p) => {
          const on = profile === p.id;
          return (
            <button
              key={p.id}
              type="button"
              aria-pressed={on}
              onClick={() => setProfile(p.id)}
              style={{
                minHeight: 40,
                padding: "0 16px",
                borderRadius: 99,
                border: `1px solid ${on ? p.tint : "var(--line-3)"}`,
                background: on ? "var(--accent-soft)" : "var(--card)",
                color: on ? "var(--ink)" : "var(--ink-2)",
                fontWeight: on ? 600 : 400,
              }}
            >
              {t(lang, p.key)}
            </button>
          );
        })}
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
        {CATS.map((c) => {
          const on = cat === c.id;
          return (
            <button
              key={c.id}
              type="button"
              aria-pressed={on}
              onClick={() => setCat(c.id)}
              style={{
                minHeight: 44,
                padding: "0 18px",
                borderRadius: 99,
                border: `1px solid ${on ? "var(--accent)" : "var(--line-3)"}`,
                background: on ? "var(--accent-soft)" : "var(--card)",
                color: "var(--ink)",
              }}
            >
              {t(lang, c.key)}
            </button>
          );
        })}
      </div>

      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(250px, 1fr))", gap: 12 }}>
        {shown.map((p) => {
          const on = isEnabled(profile, p.id, overrides);
          const missing = discovery?.missing.includes(p.id) ?? false;
          const meta = catMeta(p.cat);
          return (
            <article
              key={p.id}
              className="card"
              style={{
                padding: 16,
                borderRadius: "var(--r-xl)",
                borderColor: on ? "#2F4A63" : "var(--line-2)",
                display: "flex",
                flexDirection: "column",
                gap: 9,
                animation: "rise .45s both",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <span style={{ fontSize: "var(--fs-sm)", padding: "3px 10px", borderRadius: 99, background: "#1A2443", color: meta.tint }}>
                    {t(lang, meta.key)}
                  </span>
                  {p.symbols ? (
                    <span
                      title={t(lang, "symbols-note")}
                      style={{ fontSize: "var(--fs-sm)", padding: "3px 10px", borderRadius: 99, background: "#211A0D", color: "var(--amber-2)" }}
                    >
                      {t(lang, "needs-symbols")}
                    </span>
                  ) : null}
                  {p.heavy ? (
                    <span style={{ fontSize: "var(--fs-sm)", padding: "3px 10px", borderRadius: 99, background: "var(--warn-bg)", color: "var(--amber-2)" }}>
                      {t(lang, "heavy")}
                    </span>
                  ) : null}
                  {p.rawOnly ? (
                    <span
                      title={t(lang, "raw-only-note")}
                      style={{ fontSize: "var(--fs-sm)", padding: "3px 10px", borderRadius: 99, background: "var(--warn-bg)", color: "var(--amber-2)" }}
                    >
                      {t(lang, "raw-only")}
                    </span>
                  ) : null}
                  {missing ? (
                    <span
                      title={t(lang, "missing-not-listed")}
                      style={{ fontSize: "var(--fs-sm)", padding: "3px 10px", borderRadius: 99, background: "#2A1218", color: "var(--danger-2)" }}
                    >
                      {t(lang, "missing")}
                    </span>
                  ) : null}
                </span>
                <span style={{ width: 9, height: 9, borderRadius: "50%", background: meta.tint, animation: "blink 2.4s infinite" }} />
              </div>
              <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-md)", fontWeight: 600, textAlign: lang === "ar" ? "right" : "left", overflowWrap: "anywhere" }}>
                {p.id}
              </div>
              <div style={{ fontSize: "var(--fs-md)", color: "#BDC8E5", flexGrow: 1 }}>{t(lang, p.key)}</div>
              <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
                {timingFor(p.id) ? `~${duration(lang, timingFor(p.id)!.secs)}` : t(lang, "no-timing-yet")}
              </div>
              <button
                type="button"
                aria-pressed={on}
                disabled={missing}
                onClick={() => togglePlugin(profile, p.id)}
                style={{
                  opacity: missing ? 0.45 : 1,
                  cursor: missing ? "not-allowed" : "pointer",
                  minHeight: 44,
                  borderRadius: 12,
                  border: `1px solid ${on ? "var(--accent-line)" : "var(--line-4)"}`,
                  background: on ? "var(--accent-soft)" : "transparent",
                  color: on ? "var(--accent-text)" : "var(--ink)",
                  fontWeight: 700,
                }}
              >
                {on ? (t(lang, "enabled")) : t(lang, "enable")}
              </button>
            </article>
          );
        })}
      </section>

      <YaraPanel />
    </div>
  );
}
