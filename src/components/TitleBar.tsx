import { useEffect, useState } from "react";
import { APP_NAME, APP_TAGLINE, APP_VERSION } from "../version";
import { useStore } from "../state/store";
import { t } from "../i18n";

/** True only inside the Tauri shell; the same UI also runs in a plain browser for reviews. */
const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

type WinApi = {
  minimize: () => Promise<void>;
  toggleMaximize: () => Promise<void>;
  close: () => Promise<void>;
  isMaximized: () => Promise<boolean>;
  onResized: (cb: () => void) => Promise<() => void>;
};

async function api(): Promise<WinApi | null> {
  if (!isTauri) return null;
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  const w = getCurrentWindow();
  return {
    minimize: () => w.minimize(),
    toggleMaximize: () => w.toggleMaximize(),
    close: () => w.close(),
    isMaximized: () => w.isMaximized(),
    onResized: (cb) => w.onResized(cb),
  };
}

export function TitleBar({ engine, state }: { engine: string; state: "ready" | "refused" | "unchecked" }) {
  const { lang } = useStore();
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    let un: (() => void) | undefined;
    let alive = true;
    void (async () => {
      const a = await api();
      if (!a || !alive) return;
      setMaximized(await a.isMaximized());
      un = await a.onResized(async () => {
        const v = await a.isMaximized();
        if (alive) setMaximized(v);
      });
    })();
    return () => {
      alive = false;
      un?.();
    };
  }, []);

  const run = (fn: (a: WinApi) => Promise<void>) => async () => {
    const a = await api();
    if (a) await fn(a);
  };

  return (
    <header className="fs-titlebar" data-tauri-drag-region>
      <div className="fs-tb-brand">
        <span className="fs-tb-logo" aria-hidden="true" style={{ color: "var(--ink-2)", display: "inline-flex" }}>
          {/* Monochrome mark at 30px: same four cells and lens as the app icon. */}
          <svg width={30} height={30} viewBox="0 0 1024 1024" fill="none" focusable="false">
            <g fill="currentColor" fillOpacity={0.45}>
              <rect x="150" y="150" width="210" height="210" rx="46" />
              <rect x="150" y="390" width="210" height="210" rx="46" />
              <rect x="390" y="390" width="210" height="210" rx="46" />
            </g>
            <rect x="390" y="150" width="210" height="210" rx="46" fill="currentColor" />
            <path d="M850 850L938 938" stroke="currentColor" strokeWidth={120} strokeLinecap="round" />
            <circle cx="700" cy="700" r="170" stroke="currentColor" strokeWidth={110} />
          </svg>
        </span>
        <span className="fs-tb-name">{APP_NAME}</span>
        <span className="fs-tb-ver">{APP_VERSION}</span>
        <span className="fs-tb-tagline" dir="ltr">
          {APP_TAGLINE}
        </span>
      </div>

      <div className="fs-tb-status" title={engine}>
        <span className="fs-tb-dot" data-state={state} />
        <span>{engine}</span>
      </div>

      <div className="fs-tb-actions">
        <button className="fs-tb-btn" type="button" aria-label={t(lang, "tb-minimize")} title={t(lang, "tb-minimize")} onClick={run((a) => a.minimize())}>
          <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
            <path d="M2 6h8" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          </svg>
        </button>
        <button
          className="fs-tb-btn"
          type="button"
          aria-label={maximized ? t(lang, "tb-restore") : t(lang, "tb-maximize")}
          title={maximized ? t(lang, "tb-restore") : t(lang, "tb-maximize")}
          onClick={run(async (a) => {
            await a.toggleMaximize();
            setMaximized(await a.isMaximized());
          })}
        >
          {maximized ? (
            <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
              <rect x="3.2" y="1.6" width="7.2" height="7.2" rx="1" fill="none" stroke="currentColor" strokeWidth="1.3" />
              <path d="M1.6 3.4h7v6.9h-7z" fill="#0B0F1C" stroke="currentColor" strokeWidth="1.3" />
            </svg>
          ) : (
            <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
              <rect x="1.8" y="1.8" width="8.4" height="8.4" rx="1.2" fill="none" stroke="currentColor" strokeWidth="1.3" />
            </svg>
          )}
        </button>
        <button
          className="fs-tb-btn is-close"
          type="button"
          aria-label={t(lang, "tb-close")}
          title={t(lang, "tb-close")}
          onClick={run((a) => a.close())}
        >
          <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
            <path d="M2.4 2.4l7.2 7.2M9.6 2.4L2.4 9.6" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          </svg>
        </button>
      </div>
    </header>
  );
}
