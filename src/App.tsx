import { useEffect } from "react";
import { TitleBar } from "./components/TitleBar";
import { GlobalSearch } from "./components/GlobalSearch";
import { Rail, Sidebar } from "./components/Nav";
import { MainPage } from "./pages/MainPage";
import { AnalysisPage } from "./pages/AnalysisPage";
import { QuestionsPage } from "./pages/QuestionsPage";
import { ComparePage } from "./pages/ComparePage";
import { IocPage } from "./pages/IocPage";
import { FlagsPage } from "./pages/FlagsPage";
import { ArchivePage } from "./pages/ArchivePage";
import { PluginsPage } from "./pages/PluginsPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { useStore } from "./state/store";
import { check } from "@tauri-apps/plugin-updater";
import { relaunch } from "@tauri-apps/plugin-process";
import { t } from "./i18n";
import { CaseProvider, useCases } from "./state/caseStore";
import type { AttackCard, CaseData, CaseSummary } from "./types";
import type { FindingRow } from "./lib/ipc";

const LEVEL_LABEL: Record<string, string> = {
  high: "level-high",
  sus: "level-sus",
  clean: "level-clean",
};

const TONE_OF: Record<string, "danger" | "warn" | "review"> = {
  danger: "danger",
  warn: "warn",
  review: "review",
  info: "review",
};

function Shell() {
  const { route, lang } = useStore();
  const { detail, cases, engine, openCase, refreshCases } = useCases();

  useEffect(() => {
    if (route === "main" || route === "archive") void refreshCases();
    // refreshCases is stable; re-run only when the screen changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [route]);

  // Check for app updates once on launch (Tauri updater).
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const update = await check();
        if (cancelled || !update) return;
        const ok = window.confirm(
          t(lang, "update-available", { version: update.version })
        );
        if (!ok) return;
        await update.downloadAndInstall();
        await relaunch();
      } catch (e) {
        console.warn("update check failed", e);
      }
    })();
    return () => { cancelled = true; };
  }, []);

  /** Rule findings turn stored rows into the design's CaseData shape. */
  const findingsByPid = new Map<number, FindingRow[]>();
  if (detail) {
    for (const f of detail.findings) {
      // A malfind region is evidence about its owning process, so it lands in
      // the same STATE column and details panel.
      if (f.kind === "net") continue;
      const list = findingsByPid.get(f.pid) ?? [];
      list.push(f);
      findingsByPid.set(f.pid, list);
    }
  }

  const attack: AttackCard[] = [];
  if (detail) {
    for (const f of detail.findings) {
      if (!f.attackId) continue;
      const card = attack.find((a) => a.id === f.attackId);
      const evidence = `${f.ruleId} · ${f.evidence}${f.sourcePlugin ? ` · src:${f.sourcePlugin}:${f.sourceLine ?? "-"}` : ""}`;
      if (card) {
        if (!card.evidence.includes(evidence) && card.evidence.length < 4) card.evidence.push(evidence);
      } else {
        attack.push({
          id: f.attackId,
          name: f.attackName ?? f.attackId,
          tactic: f.attackTactic ?? "—",
          tone: TONE_OF[f.tone] === "danger" ? "danger" : TONE_OF[f.tone] === "warn" ? "warn" : "info",
          status: "candidate",
          evidence: [evidence],
        });
      }
    }
  }

  const dangerousTargets = new Set(
    (detail?.findings ?? [])
      .filter((f) => f.kind === "net" && f.tone === "danger" && f.target)
      .map((f) => f.target as string),
  );

  const level = detail?.assessment?.level ?? null;
  const data: CaseData | null = detail
    ? {
        id: detail.record.id,
        image: detail.record.imageName,
        sizeBytes: detail.record.imageSize,
        sha256: detail.record.sha256,
        engine: detail.record.volVersion,
        score: detail.assessment?.score ?? null,
        scoreLevel: level ? t(lang, LEVEL_LABEL[level]) : null,
        matched: detail.assessment?.matched ?? null,
        rulesCount: detail.assessment?.rulesCount ?? null,
        findingsCount: detail.findings.length,
        pluginsRun: detail.runs.filter((r) => r.ok).map((r) => r.plugin),
        pluginsFailed: Array.from(new Set(detail.runs.filter((r) => !r.ok).map((r) => r.plugin))),
        procs: detail.procs.map((p) => ({
          pid: p.pid,
          ppid: p.ppid,
          name: p.name,
          path: p.path,
          cmd: p.cmd,
          depth: p.depth,
          created: p.createdUtc,
          sourcePlugin: p.sourcePlugin,
          sourceLine: p.sourceLine,
          ...(() => {
            const hits = findingsByPid.get(p.pid) ?? [];
            const worst = hits.some((f) => f.tone === "danger")
              ? "danger"
              : hits.some((f) => f.tone === "warn")
                ? "warn"
                : hits.length
                  ? "review"
                  : null;
            return {
              state: worst === "danger" ? "flagged" : worst ? "review" : null,
              stateTone: worst as "warn" | "danger" | "review" | null,
              evidence: hits.map((f) => `${f.ruleId} · ${f.evidence}${f.sourcePlugin ? ` · src:${f.sourcePlugin}:${f.sourceLine ?? "-"}` : ""}`),
            };
          })(),
        })),
        net: detail.net.map((n) => ({
          owner: n.owner,
          pid: n.pid,
          proto: n.proto,
          local: n.localAddr,
          localPort: n.localPort,
          foreign: n.foreignAddr,
          foreignPort: n.foreignPort,
          state: n.state,
          created: n.createdUtc,
          suspicious: dangerousTargets.has(`${n.foreignAddr}:${n.foreignPort}`),
          sourcePlugin: n.sourcePlugin,
          sourceLine: n.sourceLine,
        })),
        attack,
        timeline: detail.timeline.map((t) => ({
          time: t.utc.length >= 16 ? t.utc.slice(11, 16) : t.utc,
          label: `${t.kind === "exit" ? "■" : "▶"} ${t.label}`,
          source: t.source,
          tone: (t.tone === "warn" ? "warn" : "accent") as "accent" | "warn",
        })),
        selectedPid: null,
      }
    : null;

  const summaries: CaseSummary[] = cases.map((c) => ({
    id: c.id,
    image: c.imageName,
    system: c.osName ?? "—",
    date: c.createdUtc.slice(0, 10),
    score: c.score,
    level: (c.level ?? "pending") as CaseSummary["level"],
  }));

  const engineLabel = engine
    ? `Volatility ${engine.version}`
    : `Volatility — ${t(lang, "engine-not-checked")}`;

  return (
    <>
      <a href="#main-content" className="fs-skip-link">
        {lang === "ar" ? "تخطّ إلى المحتوى" : "Skip to content"}
      </a>
      <GlobalSearch />
      <TitleBar engine={engineLabel} />
      <div className="fs-shell">
        {route === "analysis" ? <Rail /> : <Sidebar engineVersion={engine?.version ?? null} />}
        <main id="main-content" className={`fs-main${route === "analysis" ? "" : " dotted"}`}>
          {route === "main" ? <MainPage /> : null}
          {route === "analysis" ? <AnalysisPage data={data} detail={detail} /> : null}
          {route === "questions" ? <QuestionsPage /> : null}
          {route === "archive" ? <ArchivePage cases={summaries} onOpen={openCase} /> : null}
          {route === "compare" ? <ComparePage /> : null}
          {route === "ioc" ? <IocPage /> : null}
          {route === "flags" ? <FlagsPage /> : null}
          {route === "plugins" ? <PluginsPage /> : null}
          {route === "reports" ? <ReportsPage data={data} /> : null}
          {route === "settings" ? <SettingsPage /> : null}
        </main>
      </div>
    </>
  );
}

export function App() {
  return (
    <CaseProvider>
      <Shell />
    </CaseProvider>
  );
}
