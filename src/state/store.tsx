import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export type Lang = "ar" | "en";
export type Accent = "mint" | "blue" | "violet" | "amber";
export type Route =
  | "main"
  | "analysis"
  | "questions"
  | "archive"
  | "compare"
  | "ioc"
  | "flags"
  | "plugins"
  | "reports"
  | "settings";

export type Settings = {
  volPath: string;
  symbolsPath: string;
  parallelism: "off" | "threads" | "processes";
  offline: boolean;
  hashing: boolean;
  reverify: boolean;
  /** Per-plugin deadline in minutes; 0 disables it. */
  scanTimeoutMin: number;
  auditLog: boolean;
  accent: Accent;
  lang: Lang;
  caseDir: string;
  analyst: string;
  timezone: string;
};

// Shared theme constants live with the settings store.
// eslint-disable-next-line react-refresh/only-export-components
export const ACCENTS: { id: Accent; key: string; hex: string }[] = [
  { id: "mint", key: "accent-mint", hex: "#3EF0C0" },
  { id: "blue", key: "accent-blue", hex: "#6CC4FF" },
  { id: "violet", key: "accent-violet", hex: "#B4A9FF" },
  { id: "amber", key: "accent-amber", hex: "#FFB547" },
];

const DEFAULT_SETTINGS: Settings = {
  volPath: "",
  symbolsPath: "",
  parallelism: "off",
  offline: true,
  hashing: true,
  reverify: true,
  scanTimeoutMin: 60,
  auditLog: true,
  accent: "mint",
  lang: "ar",
  caseDir: "",
  analyst: "",
  timezone: "UTC",
};

const STORAGE_KEY = "forensic-studio.settings.v1";

function loadSettings(): Settings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    return { ...DEFAULT_SETTINGS, ...(JSON.parse(raw) as Partial<Settings>) };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

type Store = {
  settings: Settings;
  update: (patch: Partial<Settings>) => void;
  route: Route;
  go: (r: Route) => void;
  lang: Lang;
  dir: "rtl" | "ltr";
};

const StoreContext = createContext<Store | null>(null);

const ROUTES: Route[] = [
  "main",
  "analysis",
  "questions",
  "archive",
  "compare",
  "ioc",
  "flags",
  "plugins",
  "reports",
  "settings",
];

function routeFromHash(): Route {
  const h = window.location.hash.replace(/^#\/?/, "");
  return (ROUTES as string[]).includes(h) ? (h as Route) : "main";
}

export function StoreProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<Settings>(loadSettings);
  const [route, setRoute] = useState<Route>(routeFromHash);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    const root = document.documentElement;
    root.dataset.accent = settings.accent;
    root.lang = settings.lang;
    // Direction follows the language: Arabic reads right to left, English
    // left to right. A fixed RTL root put English sentences in a mirrored
    // layout, which reads wrong.
    root.dir = settings.lang === "ar" ? "rtl" : "ltr";
  }, [settings]);

  useEffect(() => {
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const value = useMemo<Store>(
    () => ({
      settings,
      update: (patch) => setSettings((s) => ({ ...s, ...patch })),
      route,
      go: (r) => {
        window.location.hash = `#/${r}`;
        setRoute(r);
      },
      lang: settings.lang,
      dir: settings.lang === "ar" ? "rtl" : "ltr",
    }),
    [settings, route],
  );

  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

// The provider and its hook intentionally share one module.
// eslint-disable-next-line react-refresh/only-export-components
export function useStore(): Store {
  const ctx = useContext(StoreContext);
  if (!ctx) throw new Error("useStore outside StoreProvider");
  return ctx;
}
