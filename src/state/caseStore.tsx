import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useStore } from "./store";
import { t } from "../i18n";
import * as ipc from "../lib/ipc";
import { latestOnly } from "../lib/latest";
import { pluginStatus } from "../lib/runs";

type Busy = null | "hash" | "case" | "info" | "scan";

/** One bar segment: the plugin at this index and where it stands. */
export type ScanSegment = {
  plugin: string;
  state: string;
};

type CaseStore = {
  image: ipc.ImageMeta | null;
  sha256: string | null;
  hashPercent: number;
  busy: Busy;
  error: string | null;
  detail: ipc.CaseDetail | null;
  cases: ipc.CaseListItem[];
  engine: ipc.VolProbe | null;
  engineError: string | null;
  scan: ipc.ScanProgress | null;
  /** One entry per planned plugin, filled as the scan reports each index. */
  scanSegments: ScanSegment[];
  verdict: ipc.ImageVerdict | null;
  osDetection: ipc.OsDetection | null;
  verifying: boolean;
  chooseImage: () => Promise<void>;
  acceptPath: (path: string) => Promise<void>;
  acceptBrowserFile: (name: string, size: number) => void;
  startAnalysis: (plugins: string[]) => Promise<void>;
  stopScan: () => Promise<void>;
  /** Re-runs only the plugins that failed in the open case. */
  rerunFailed: () => Promise<void>;
  /** Continues the saved plan, skipping plugins that already succeeded. */
  resumeScan: () => Promise<void>;
  openCase: (id: string) => Promise<void>;
  refreshCases: () => Promise<void>;
  probeEngine: (configured?: string) => Promise<void>;
  clearError: () => void;
};

const Ctx = createContext<CaseStore | null>(null);

export function CaseProvider({ children }: { children: ReactNode }) {
  const { settings, go, lang } = useStore();
  const [image, setImage] = useState<ipc.ImageMeta | null>(null);
  const [sha256, setSha256] = useState<string | null>(null);
  const [hashPercent, setHashPercent] = useState(0);
  const [busy, setBusy] = useState<Busy>(null);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<ipc.CaseDetail | null>(null);
  const [cases, setCases] = useState<ipc.CaseListItem[]>([]);
  const [engine, setEngine] = useState<ipc.VolProbe | null>(null);
  const [engineError, setEngineError] = useState<string | null>(null);
  const [scan, setScan] = useState<ipc.ScanProgress | null>(null);
  const [scanSegments, setScanSegments] = useState<ScanSegment[]>([]);
  const [verdict, setVerdict] = useState<ipc.ImageVerdict | null>(null);
  const [osDetection, setOsDetection] = useState<ipc.OsDetection | null>(null);
  const [verifying, setVerifying] = useState(false);
  const verdictCase = useRef<string | null>(null);
  const [beginOpen] = useState(latestOnly);
  const hiddenInput = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!ipc.isDesktop()) return;
    let unlisten: ipc.UnlistenFn | null = null;
    let cancelled = false;
    ipc
      .onHashProgress((p) => setHashPercent(p.percent))
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    if (!ipc.isDesktop()) return;
    let unlisten: ipc.UnlistenFn | null = null;
    let cancelled = false;
    ipc
      .onScanProgress((p) => {
        // Keep one segment per plugin index, so the bar shows where the scan
        // stopped instead of one anonymous fill.
        setScanSegments((old) => {
          const next = Array.from({ length: Math.max(p.total, old.length) }, (_, i) =>
            old[i] ?? { plugin: "", state: "pending" },
          );
          next[p.index] = { plugin: p.plugin, state: p.state };
          return next;
        });
        const finished = p.state !== "running" && p.done >= p.total;
        setScan(finished ? null : p);
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (unlisten) unlisten();
    };
  }, []);

  const refreshCases = useCallback(async () => {
    if (!ipc.isDesktop()) return;
    try {
      setCases(await ipc.listCases());
    } catch (e) {
      setError(String(e));
    }
  }, []);

  const probeEngine = useCallback(
    async (configured?: string) => {
      if (!ipc.isDesktop()) {
        setEngineError(t(lang, "desktop-only-engine"));
        return;
      }
      setEngineError(null);
      try {
        const probe = await ipc.probeVol(configured ?? settings.volPath);
        setEngine(probe);
      } catch (e) {
        setEngine(null);
        setEngineError(String(e));
      }
    },
    [settings.volPath, lang],
  );

  useEffect(() => {
    void refreshCases();
    void probeEngine();
    // Engine probing only needs to happen on start-up with the saved path.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const hashPath = useCallback(async (path: string) => {
    setBusy("hash");
    setError(null);
    setSha256(null);
    setHashPercent(0);
    try {
      const digest = await ipc.hashImage(path);
      setSha256(digest);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  }, []);

  const detectOsImage = useCallback(async (path: string) => {
    if (!ipc.isDesktop()) return;
    setOsDetection(null);
    try {
      const det = await ipc.detectOs({
        caseId: null,
        volPath: settings.volPath,
        imagePath: path,
        offline: settings.offline,
        symbolsPath: settings.symbolsPath,
        parallelism: settings.parallelism,
      });
      setOsDetection(det);
    } catch (e) {
      setError(String(e));
    }
  }, [settings.volPath, settings.offline, settings.symbolsPath, settings.parallelism]);

  const acceptPath = useCallback(
    async (path: string) => {
      if (!ipc.isDesktop()) return;
      setError(null);
      setSha256(null);
      try {
        const meta = await ipc.imageMeta(path);
        setImage(meta);
        await hashPath(meta.path);
        void detectOsImage(meta.path);
      } catch (e) {
        setError(String(e));
        setBusy(null);
      }
    },
    [hashPath, detectOsImage],
  );

  const chooseImage = useCallback(async () => {
    if (!ipc.isDesktop()) {
      hiddenInput.current?.click();
      return;
    }
    setError(null);
    try {
      const picked = await ipc.pickImage();
      if (picked) {
        setImage(picked);
        await hashPath(picked.path);
      }
    } catch (e) {
      setError(String(e));
    }
  }, [hashPath]);

  const acceptBrowserFile = useCallback((name: string, size: number) => {
    setImage({ path: "", name, size });
    setSha256(null);
    setBusy(null);
    setError(t(lang, "desktop-only-hash"));
  }, [lang]);

  const startAnalysis = useCallback(
    async (plugins: string[]) => {
      if (!image || !sha256) return;
      if (!ipc.isDesktop()) {
        setError(t(lang, "desktop-only-run"));
        return;
      }
      setError(null);
      setScanSegments([]);
      try {
        setVerdict(null);
        setBusy("case");
        const record = await ipc.createCase({
          imagePath: image.path,
          sha256,
          caseDir: settings.caseDir,
          analyst: settings.analyst,
          volVersion: engine?.version ?? null,
        });
        setDetail({
          record,
          info: [],
          runs: [],
          procs: [],
          net: [],
          timeline: [],
          mem: [],
          findings: [],
          assessment: null,
          contradictions: [],
        });

        setBusy("scan");
        const updated = await ipc.runScan({
          caseId: record.id,
          plugins,
          volPath: settings.volPath,
          symbolsPath: settings.symbolsPath,
          offline: settings.offline,
          parallelism: settings.parallelism,
          timeoutSecs: settings.scanTimeoutMin * 60,
        });
        setDetail(updated);
        await refreshCases();
        go("analysis");
      } catch (e) {
        setError(String(e));
        await refreshCases();
      } finally {
        setScan(null);
        setBusy(null);
      }
    },
    [image, sha256, settings, engine, refreshCases, go, lang],
  );

  const resumeScan = useCallback(async () => {
    if (!detail || !ipc.isDesktop()) return;
    setError(null);
    setScanSegments([]);
    setBusy("scan");
    try {
      const updated = await ipc.runScan({
        caseId: detail.record.id,
        plugins: [],
        volPath: settings.volPath,
        symbolsPath: settings.symbolsPath,
        offline: settings.offline,
        parallelism: settings.parallelism,
        timeoutSecs: settings.scanTimeoutMin * 60,
        resume: true,
      });
      setDetail(updated);
      await refreshCases();
    } catch (e) {
      setError(String(e));
      await refreshCases();
    } finally {
      setScan(null);
      setBusy(null);
    }
  }, [detail, settings, refreshCases]);

  const stopScan = useCallback(async () => {
    if (!ipc.isDesktop()) return;
    try {
      await ipc.stopScan(scan?.caseId ?? detail?.record.id);
    } catch (e) {
      setError(String(e));
    }
  }, [scan, detail]);

  const rerunFailed = useCallback(async () => {
    if (!detail || !ipc.isDesktop()) return;
    const { failed } = pluginStatus(detail.runs);
    if (failed.length === 0) return;
    setError(null);
    setScanSegments([]);
    setBusy("scan");
    try {
      const updated = await ipc.runScan({
        caseId: detail.record.id,
        plugins: failed,
        volPath: settings.volPath,
        symbolsPath: settings.symbolsPath,
        offline: settings.offline,
        parallelism: settings.parallelism,
        timeoutSecs: settings.scanTimeoutMin * 60,
      });
      setDetail(updated);
      await refreshCases();
    } catch (e) {
      setError(String(e));
      await refreshCases();
    } finally {
      setScan(null);
      setBusy(null);
    }
  }, [detail, settings, refreshCases]);

  /** Re-hashes the opened case image; runs beside navigation, never blocking it. */
  const verifyOpenedCase = useCallback(
    async (id: string) => {
      verdictCase.current = id;
      setVerdict(null);
      if (!ipc.isDesktop() || !settings.reverify) {
        setVerifying(false);
        return;
      }
      setVerifying(true);
      try {
        const found = await ipc.verifyCaseImage(id);
        // A slower verdict for a previously opened case must not land here.
        if (verdictCase.current === id) setVerdict(found);
      } catch (e) {
        if (verdictCase.current === id) setError(String(e));
      } finally {
        if (verdictCase.current === id) setVerifying(false);
      }
    },
    [settings.reverify],
  );

  const openCase = useCallback(
    async (id: string) => {
      if (!ipc.isDesktop()) return;
      setError(null);
      const isLatest = beginOpen();
      try {
        const found = await ipc.getCase(id);
        if (!isLatest()) return;
        setDetail(found);
        setImage({ path: found.record.imagePath, name: found.record.imageName, size: found.record.imageSize });
        setSha256(found.record.sha256);
        void verifyOpenedCase(found.record.id);
        go("analysis");
      } catch (e) {
        if (isLatest()) setError(String(e));
      }
    },
    [go, verifyOpenedCase, beginOpen],
  );

  const value = useMemo<CaseStore>(
    () => ({
      image,
      sha256,
      hashPercent,
      busy,
      error,
      detail,
      cases,
      engine,
      engineError,
      scan,
      scanSegments,
      verdict,
      osDetection,
      verifying,
      chooseImage,
      acceptPath,
      acceptBrowserFile,
      startAnalysis,
      stopScan,
      rerunFailed,
      resumeScan,
      openCase,
      refreshCases,
      probeEngine,
      clearError: () => setError(null),
    }),
    [
      image,
      sha256,
      hashPercent,
      busy,
      error,
      detail,
      cases,
      engine,
      engineError,
      scan,
      scanSegments,
      verdict,
      osDetection,
      verifying,
      chooseImage,
      acceptPath,
      acceptBrowserFile,
      startAnalysis,
      stopScan,
      rerunFailed,
      resumeScan,
      openCase,
      refreshCases,
      probeEngine,
    ],
  );

  return (
    <Ctx.Provider value={value}>
      <input
        ref={hiddenInput}
        type="file"
        accept=".raw,.mem,.dmp,.vmem,.lime,.bin"
        style={{ position: "absolute", width: 1, height: 1, opacity: 0 }}
        onChange={(e) => {
          const f = e.currentTarget.files?.[0];
          if (f) acceptBrowserFile(f.name, f.size);
          e.currentTarget.value = "";
        }}
      />
      {children}
    </Ctx.Provider>
  );
}

// The provider and its hook intentionally share one module.
// eslint-disable-next-line react-refresh/only-export-components
export function useCases(): CaseStore {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useCases outside CaseProvider");
  return ctx;
}
