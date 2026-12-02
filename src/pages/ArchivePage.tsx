import { pick, t } from "../i18n";
import { useState } from "react";
import { useStore } from "../state/store";
import type { CaseSummary } from "../types";
import { EmptyState, FolderIcon } from "../components/Bits";
import * as ipc from "../lib/ipc";
import { useCases } from "../state/caseStore";

const KIND: Record<CaseSummary["level"], { ar: string; tint: string; pill: string }> = {
  high: { ar: "خطر عالٍ", tint: "#FF8C98", pill: "#351820" },
  sus: { ar: "مشبوه", tint: "#FFC76E", pill: "#2C2210" },
  clean: { ar: "لا مؤشرات", tint: "#3EF0C0", pill: "#0F2C29" },
  pending: { ar: "بانتظار المراجعة", tint: "#A9B7D9", pill: "#1A2443" },
};

export function ArchivePage({ cases, onOpen }: { cases: CaseSummary[]; onOpen: (id: string) => Promise<void> | void }) {
  const { lang, go } = useStore();
  const [filter, setFilter] = useState<"all" | CaseSummary["level"]>("all");
  const [q, setQ] = useState("");
  const { refreshCases } = useCases();
  const [space, setSpace] = useState<Record<string, ipc.CaseStorage>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [spaceError, setSpaceError] = useState<string | null>(null);

  const filters: { id: typeof filter; ar: string; en: string }[] = [
    { id: "all", ar: "الكل", en: "All" },
    { id: "high", ar: "خطر عالٍ", en: "High" },
    { id: "sus", ar: "مشبوه", en: "Suspicious" },
    { id: "clean", ar: "لا مؤشرات", en: "No indicators" },
  ];

  const needle = q.trim().toLowerCase();
  const shown = cases.filter(
    (c) => (filter === "all" || c.level === filter) && `${c.id} ${c.image}`.toLowerCase().includes(needle),
  );

  const count = (lvl: CaseSummary["level"]) => cases.filter((c) => c.level === lvl).length;

  const fmtBytes = (n: number) => {
    if (n < 1024) return `${n} B`;
    const units = ["KB", "MB", "GB"];
    let value = n / 1024;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit += 1;
    }
    return `${value.toFixed(1)} ${units[unit]}`;
  };

  const loadSpace = async (id: string) => {
    if (!ipc.isDesktop()) return;
    setBusyId(id);
    setSpaceError(null);
    try {
      const storage = await ipc.caseStorage(id);
      setSpace((prev) => ({ ...prev, [id]: storage }));
    } catch (e) {
      setSpaceError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const clearDumpFiles = async (id: string) => {
    if (!ipc.isDesktop()) return;
    setBusyId(id);
    setSpaceError(null);
    try {
      const storage = await ipc.clearDumps(id);
      setSpace((prev) => ({ ...prev, [id]: storage }));
      setConfirmId(null);
    } catch (e) {
      setSpaceError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  const removeCase = async (id: string, typed: string) => {
    if (!ipc.isDesktop()) return;
    if (typed.trim() !== id) {
      setSpaceError(t(lang, "type-the-exact-case-id-to-confirm"));
      return;
    }
    setBusyId(id);
    setSpaceError(null);
    try {
      await ipc.deleteCase(id, typed.trim());
      setConfirmId(null);
      setConfirmText("");
      setSpace((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      await refreshCases();
    } catch (e) {
      setSpaceError(String(e));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="fs-page">
      <header className="fs-between">
        <div>
          <h1 className="fs-h1">{t(lang, "case-archive")}</h1>
          <p className="fs-sub">{t(lang, "cases-stored-on-this-machine")}</p>
        </div>
        <button type="button" className="btn primary lg" onClick={() => go("main")}>
          {t(lang, "new-case")}
        </button>
      </header>

      {spaceError ? <div style={{ color: "#FF9DA8", fontSize: 12 }}>{spaceError}</div> : null}

      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 12 }}>
        {[
          { ar: "كل القضايا", en: "All cases", n: cases.length, bg: "var(--card)", border: "var(--line-2)", color: undefined },
          { ar: "خطر عالٍ", en: "High risk", n: count("high"), bg: "#1D111C", border: "#6B2C3E", color: "var(--danger-2)" },
          { ar: "مشبوه", en: "Suspicious", n: count("sus"), bg: "#211A0D", border: "#705421", color: "var(--amber-2)" },
          { ar: "لا مؤشرات", en: "No indicators", n: count("clean"), bg: "#0E2323", border: "#225E52", color: "var(--accent-text)" },
        ].map((s) => (
          <div key={s.en} style={{ padding: 16, borderRadius: 18, background: s.bg, border: `1px solid ${s.border}` }}>
            <div style={{ color: "var(--ink-3)", fontSize: 13 }}>{pick(lang, s)}</div>
            <div className="stat-value" style={{ color: s.color }}>
              {s.n}
            </div>
          </div>
        ))}
      </section>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
        <input
          type="search"
          value={q}
          onChange={(e) => setQ(e.currentTarget.value)}
          aria-label={t(lang, "search-cases")}
          placeholder={t(lang, "search-by-case-id-or-file-name")}
          style={{
            flex: "1 1 260px",
            minHeight: 48,
            padding: "0 16px",
            borderRadius: 14,
            border: "1px solid var(--line-3)",
            background: "var(--card)",
            color: "var(--ink)",
            fontSize: 15,
          }}
        />
        {filters.map((f) => {
          const on = filter === f.id;
          return (
            <button
              key={f.id}
              type="button"
              aria-pressed={on}
              onClick={() => setFilter(f.id)}
              style={{
                minHeight: 48,
                padding: "0 18px",
                borderRadius: 12,
                border: `1px solid ${on ? "var(--accent)" : "var(--line-3)"}`,
                background: on ? "var(--accent-soft)" : "var(--card)",
                color: "var(--ink)",
              }}
            >
              {pick(lang, f)}
            </button>
          );
        })}
      </div>

      {shown.length === 0 ? (
        <EmptyState title={cases.length ? (t(lang, "no-cases-match-the-search")) : t(lang, "no-cases-yet")} icon={<FolderIcon />}>
          {cases.length
            ? t(lang, "try-another-filter-or-clear-the-search")
            : t(lang, "start-from-new-case-choose-a-memory-image-then-r")}
        </EmptyState>
      ) : (
        <section className="grid-cards">
          {shown.map((c) => {
            const k = KIND[c.level];
            return (
              <article
                key={c.id}
                className="card plain"
                style={{ display: "flex", flexDirection: "column", gap: 12, animation: "rise .5s both" }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <strong dir="ltr" style={{ fontFamily: "var(--display)", fontSize: 19 }}>
                    {c.id}
                  </strong>
                  <span style={{ padding: "4px 12px", borderRadius: 99, background: k.pill, color: k.tint, fontSize: 13 }}>{k.ar}</span>
                </div>
                <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 13, color: "#C8D3EE", textAlign: "start" }}>
                  {c.image}
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 13, color: "var(--ink-3)" }}>
                  <span>{c.system}</span>
                  <span dir="ltr">{c.date}</span>
                </div>
                <div style={{ height: 7, borderRadius: 99, background: "#1D2748", overflow: "hidden" }}>
                  <div
                    style={{
                      height: "100%",
                      width: `${c.score ?? 0}%`,
                      borderRadius: 99,
                      background: k.tint,
                      transformOrigin: "right",
                      animation: "grow 1.2s ease-out",
                    }}
                  />
                </div>
                <div style={{ fontSize: 13, color: "var(--ink-3)" }}>
                  {t(lang, "risk-score-2")}
                  <span dir="ltr">
                    <b style={{ color: k.tint }}>{c.score ?? "—"}</b> / 100
                  </span>
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {space[c.id] ? (
                    <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--ink-4)", textAlign: "start" }}>
                      raw {fmtBytes(space[c.id].rawBytes)} · dump {fmtBytes(space[c.id].dumpBytes)} ({space[c.id].dumpFiles}) · reports {fmtBytes(space[c.id].reportsBytes)} · YARA {space[c.id].yaraMatches} · hashes {space[c.id].fileHashes}
                    </div>
                  ) : null}
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <button type="button" className="btn soft" disabled={busyId === c.id} onClick={() => void loadSpace(c.id)}>
                      {t(lang, "storage")}
                    </button>
                    <button type="button" className="btn soft" disabled={busyId === c.id} onClick={() => void clearDumpFiles(c.id)}>
                      {t(lang, "clear-dumps")}
                    </button>
                    {confirmId === c.id ? (
                      <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                        <input
                          value={confirmText}
                          onChange={(e) => setConfirmText(e.target.value)}
                          placeholder={c.id}
                          aria-label={t(lang, "type-the-case-id-to-confirm")}
                          dir="ltr"
                          style={{ padding: "6px 10px", borderRadius: 8, border: "1px solid #6B2C3E", background: "var(--well)", color: "var(--ink)", fontSize: 12, fontFamily: "var(--mono)", width: 190 }}
                        />
                        <button
                          type="button"
                          className="btn soft"
                          disabled={busyId === c.id || confirmText.trim() !== c.id}
                          onClick={() => void removeCase(c.id, confirmText)}
                          style={{ color: "#FF8C98", borderColor: "#6B2C3E" }}
                        >
                          {t(lang, "confirm-delete")}
                        </button>
                        <button
                          type="button"
                          className="btn soft"
                          onClick={() => {
                            setConfirmId(null);
                            setConfirmText("");
                          }}
                        >
                          {t(lang, "cancel")}
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        className="btn soft"
                        disabled={busyId === c.id}
                        onClick={() => {
                          setConfirmId(c.id);
                          setConfirmText("");
                        }}
                      >
                        {t(lang, "delete-case")}
                      </button>
                    )}
                  </div>
                </div>

                <div style={{ display: "flex", gap: 8 }}>
                  <button type="button" className="lift btn violet" style={{ flex: 1 }} onClick={() => void onOpen(c.id)}>
                    {t(lang, "open-case")}
                  </button>
                  <button type="button" className="lift btn" style={{ flex: 1 }} onClick={() => go("reports")}>
                    {t(lang, "report")}
                  </button>
                </div>
              </article>
            );
          })}
        </section>
      )}
    </div>
  );
}
