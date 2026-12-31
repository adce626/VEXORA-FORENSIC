import { t } from "../i18n";
import { useEffect, useRef, useState } from "react";
import { useStore } from "../state/store";
import { useCases } from "../state/caseStore";
import * as ipc from "../lib/ipc";

type Hit = ipc.SearchHit;

export function GlobalSearch() {
  const { lang } = useStore();
  const { openCase } = useCases();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<Hit[]>([]);
  const [loading, setLoading] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(true);
      }
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (open) {
      setTimeout(() => inputRef.current?.focus(), 10);
    } else {
      setQuery("");
      setResults([]);
    }
  }, [open]);

  useEffect(() => {
    if (!open || !ipc.isDesktop()) return;
    const q = query.trim();
    if (!q) {
      setResults([]);
      return;
    }
    let cancelled = false;
    setLoading(true);
    const t = setTimeout(() => {
      ipc
        .globalSearch(q, 40)
        .then((rows) => {
          if (!cancelled) setResults(rows);
        })
        .catch(() => {
          if (!cancelled) setResults([]);
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    }, 220);
    return () => {
      cancelled = true;
      clearTimeout(t);
    };
  }, [query, open]);

  if (!open) return null;

  const kindLabel: Record<string, string> = {
    case: t(lang, "kind-case"),
    process: t(lang, "kind-process"),
    network: t(lang, "kind-network"),
    note: t(lang, "kind-note"),
    finding: t(lang, "kind-finding"),
    yara: "YARA",
    file: t(lang, "kind-file"),
  };

  return (
    <div
      onClick={() => setOpen(false)}
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(5, 8, 18, 0.72)",
        zIndex: 1000,
        display: "flex",
        alignItems: "flex-start",
        justifyContent: "center",
        paddingTop: "12vh",
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "min(680px, 92vw)",
          background: "var(--card)",
          border: "1px solid var(--line-3)",
          borderRadius: 16,
          padding: 14,
          boxShadow: "var(--shadow-paper)",
        }}
      >
        <input
          ref={inputRef}
          value={query}
          onChange={(e) => setQuery(e.currentTarget.value)}
          placeholder={t(lang, "search-pid-process-ip-file-note")}
          style={{
            width: "100%",
            padding: "10px 12px",
            borderRadius: 10,
            border: "1px solid var(--line-3)",
            background: "var(--well)",
            color: "var(--ink)",
            fontSize: "var(--fs-md)",
          }}
        />
        <div style={{ marginTop: 10, maxHeight: "50vh", overflowY: "auto", display: "flex", flexDirection: "column", gap: 6 }}>
          {loading ? (
            <div style={{ color: "var(--ink-3)", fontSize: "var(--fs-sm)" }}>{t(lang, "searching")}</div>
          ) : results.length === 0 ? (
            <div style={{ color: "var(--ink-3)", fontSize: "var(--fs-sm)" }}>{query.trim() ? (t(lang, "no-results")) : (t(lang, "type-to-search"))}</div>
          ) : (
            results.map((r, i) => (
              <button
                key={`${r.caseId}-${r.kind}-${i}`}
                type="button"
                onClick={async () => {
                  await openCase(r.caseId);
                  setOpen(false);
                }}
                style={{
                  textAlign: "start",
                  padding: "8px 10px",
                  borderRadius: 10,
                  border: "1px solid var(--line-2)",
                  background: "#0C1222",
                  color: "var(--ink)",
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                  cursor: "pointer",
                }}
              >
                <div style={{ display: "flex", gap: 8, alignItems: "center", fontSize: "var(--fs-sm)" }}>
                  <span style={{ padding: "2px 8px", borderRadius: 99, background: "#1A2443", color: "var(--ink-2)" }}>
                    {kindLabel[r.kind] ?? r.kind}
                  </span>
                  <span dir="ltr" style={{ fontFamily: "var(--mono)", color: "var(--ink-3)" }}>
                    {r.caseId}
                  </span>
                  <b style={{ marginInlineStart: "auto" }}>{r.title}</b>
                </div>
                <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", overflowWrap: "anywhere" }}>
                  {r.detail}
                </div>
              </button>
            ))
          )}
        </div>
        <div style={{ marginTop: 8, fontSize: "var(--fs-xs)", color: "var(--ink-4)" }}>
          {t(lang, "ctrl-k-to-open-esc-to-close")}
        </div>
      </div>
    </div>
  );
}