import { useEffect, useState } from "react";
import { t } from "../i18n";
import { NavIcon, type IconName } from "./NavIcon";
import { Logo } from "./Logo";
import { useStore, type Route } from "../state/store";
import * as ipc from "../lib/ipc";
import { APP_NAME, APP_TAGLINE } from "../version";

const ITEMS: { route: Route; icon: IconName; key: string }[] = [
  { route: "main", icon: "newCase", key: "nav-new-case" },
  { route: "analysis", icon: "analysis", key: "nav-analysis" },
  { route: "questions", icon: "questions", key: "nav-questions" },
  { route: "archive", icon: "archive", key: "nav-archive" },
  { route: "compare", icon: "compare", key: "nav-compare" },
  { route: "ioc", icon: "ioc", key: "nav-ioc" },
  { route: "flags", icon: "memory", key: "nav-flags" },
  { route: "plugins", icon: "plugins", key: "nav-plugins" },
  { route: "reports", icon: "reports", key: "nav-reports" },
  { route: "settings", icon: "settings", key: "nav-settings" },
];

/** Full sidebar (232px) used on every screen except Analysis. */
export function Sidebar({
  engineVersion,
  engineError,
}: {
  engineVersion: string | null;
  engineError: string | null;
}) {
  const { route, go, settings, lang } = useStore();
  const [missingPlugins, setMissingPlugins] = useState<number | null>(null);
  useEffect(() => {
    if (!ipc.isDesktop()) return;
    let cancelled = false;
    ipc
      .discoverPlugins(settings.volPath)
      .then((d) => {
        if (!cancelled) setMissingPlugins(d.missing.length);
      })
      .catch(() => {
        if (!cancelled) setMissingPlugins(null);
      });
    return () => {
      cancelled = true;
    };
  }, [settings.volPath]);

  return (
    <nav className="fs-nav" aria-label={t(lang, "main-menu")}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 10,
          padding: "0 6px 18px",
          fontFamily: "var(--display)",
          fontWeight: 700,
          direction: "ltr",
        }}
      >
        <Logo size={34} />
        {APP_NAME}
      </div>

      {ITEMS.map((item) => (
        <button
          key={item.route}
          type="button"
          className="fs-nav-item"
          aria-current={route === item.route ? "page" : undefined}
          onClick={() => go(item.route)}
        >
          <NavIcon name={item.icon} />
          {t(lang, item.key)}
        </button>
      ))}

      <div className="fs-spacer" />

      <section className="fs-engine" aria-label={t(lang, "engine-status")}>
        <strong>{t(lang, "engine")}</strong>
        <div className="fs-engine-row">
          <span>Volatility</span>
          <span style={{ color: engineVersion ? "var(--ok)" : engineError ? "var(--danger-2)" : "var(--ink-3)" }}>
            {engineVersion
              ? t(lang, "ready")
              : t(lang, engineError ? "engine-unavailable" : "not-detected")}
          </span>
        </div>
        {engineError ? (
          <div
            role="alert"
            style={{ fontSize: "var(--fs-xs)", color: "var(--danger-2)", lineHeight: 1.6, overflowWrap: "anywhere" }}
          >
            {engineError}
          </div>
        ) : null}
        <div className="fs-engine-row">
          <span>{t(lang, "mode")}</span>
          <span>{settings.offline ? (t(lang, "offline")) : t(lang, "online")}</span>
        </div>
        <div className="fs-engine-row">
          <span>{t(lang, "unloaded-plugins")}</span>
          <span style={{ color: missingPlugins ? "var(--amber-2)" : "var(--ink-3)" }}>
            {missingPlugins === null ? "—" : missingPlugins}
          </span>
        </div>
        <button type="button" className="fs-engine-btn" onClick={() => go("settings")}>
          {t(lang, "check-requirements")}
        </button>
      </section>
    </nav>
  );
}

/** 78px icon rail used on the Analysis screen. */
export function Rail() {
  const { route, go, lang } = useStore();
  return (
    <nav className="fs-rail" aria-label={t(lang, "main-menu")}>
      <span style={{ marginBottom: 6 }}>
        <Logo size={44} title={`${APP_NAME} — ${APP_TAGLINE}`} />
      </span>
      {ITEMS.map((item, i) => (
        <button
          key={item.route}
          type="button"
          className="fs-rail-item"
          aria-label={t(lang, item.key)}
          title={t(lang, item.key)}
          aria-current={route === item.route ? "page" : undefined}
          style={i === 0 ? { marginTop: 16 } : undefined}
          onClick={() => go(item.route)}
        >
          <NavIcon name={item.icon} size={21} />
        </button>
      ))}
    </nav>
  );
}
