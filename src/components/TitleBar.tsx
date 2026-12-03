import { useEffect, useState } from "react";
import { APP_NAME, APP_TAGLINE, APP_VERSION } from "../version";
import { useStore } from "../state/store";
import { t } from "../i18n";

/** True only inside the Tauri shell; the same UI also runs in a plain browser for reviews. */
export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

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

export function TitleBar({ engine }: { engine: string }) {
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
        <span className="fs-tb-logo" aria-hidden="true">
          {/* 30px mark, as in the design header */}
          <svg width={30} height={30} viewBox="0 0 32 32" focusable="false">
            <rect width="32" height="32" rx="8" fill="#121A30" />
            <g fill="#2B3A66">
              <rect x="6" y="6" width="6" height="6" rx="1.5" />
              <rect x="13" y="6" width="6" height="6" rx="1.5" />
              <rect x="6" y="13" width="6" height="6" rx="1.5" />
              <rect x="6" y="20" width="6" height="6" rx="1.5" />
            </g>
            <circle cx="19" cy="19" r="7" fill="none" stroke="var(--accent)" strokeWidth="2.5" />
            <rect x="16.5" y="16.5" width="5" height="5" rx="1" fill="#FFB547" />
            <path d="M24 24l4 4" stroke="var(--accent)" strokeWidth="3" strokeLinecap="round" />
          </svg>
        </span>
        <span className="fs-tb-name">{APP_NAME}</span>
        <span className="fs-tb-ver">{APP_VERSION}</span>
        <span
          dir="ltr"
          style={{
            marginInlineStart: 10,
            fontFamily: "var(--mono)",
            fontSize: 9,
            letterSpacing: 1.6,
            color: "var(--ink-4)",
          }}
        >
          {APP_TAGLINE}
        </span>
      </div>

      <div className="fs-tb-status" title={engine}>
        <span className="fs-tb-dot" />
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
