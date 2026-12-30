import { t } from "../i18n";
import { useEffect, useMemo, useState } from "react";
import { useStore } from "../state/store";
import { formatBytes } from "../lib/fmt";
import { useCases } from "../state/caseStore";
import { PROFILES, shortPluginName, type ProfileId } from "../data/plugins";
import { pluginsFor, useProfileOverrides } from "../data/profileStore";
import { EmptyState, FolderIcon } from "../components/Bits";
import { isDesktop } from "../lib/ipc";
import { getCurrentWebview } from "@tauri-apps/api/webview";

export function MainPage() {
  const { lang, update } = useStore();
  const ar = lang === "ar";
  const [profile, setProfile] = useState<ProfileId>("malware");
  const [dropActive, setDropActive] = useState(false);
  const overrides = useProfileOverrides();

  const {
    image,
    sha256,
    hashPercent,
    osDetection,
    busy,
    error,
    detail,
    scan,
    cases,
    chooseImage,
    acceptPath,
    startAnalysis,
    openCase,
  } = useCases();

  /** Native drag-and-drop (Tauri emits real file paths, not browser files). */
  useEffect(() => {
    if (!isDesktop()) return;
    let unlisten: (() => void) | null = null;
    let cancelled = false;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        const payload = event.payload;
        if (payload.type === "enter" || payload.type === "over") setDropActive(true);
        if (payload.type === "leave") setDropActive(false);
        if (payload.type === "drop") {
          setDropActive(false);
          const first = payload.paths[0];
          if (first) void acceptPath(first);
        }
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
  }, [acceptPath]);

  const hashing = busy === "hash";
  const starting = busy === "case" || busy === "info" || busy === "scan";

  /** Decorative memory-map illustration (labelled as such, as in the design). */
  const cells = useMemo(
    () =>
      Array.from({ length: 128 }, (_, i) => {
        const color = [37, 38, 54].includes(i)
          ? "#FFB547"
          : i % 7 === 0
            ? "#7C6CFF"
            : i % 3 === 0
              ? "#2A9C86"
              : "#202C50";
        return {
          color,
          dur: `${2.4 + (i % 5) * 0.5}s`,
          delay: `${((i * 13) % 29) / 10}s`,
        };
      }),
    [],
  );

  return (
    <div className="fs-page wide">
      <div className="fs-between">
        <div>
          <h1 className="fs-h1 lg">{t(lang, "start-a-new-investigation")}</h1>
          <p className="fs-sub">
            {t(lang, "pick-a-memory-image-the-original-file-stays-read")}
          </p>
        </div>
        <div
          style={{
            display: "flex",
            gap: 4,
            padding: 4,
            borderRadius: 12,
            background: "var(--card)",
            border: "1px solid var(--line-2)",
          }}
        >
          <button
            type="button"
            onClick={() => update({ lang: "ar" })}
            aria-pressed={ar}
            style={{
              minHeight: 44,
              padding: "0 18px",
              border: 0,
              borderRadius: 9,
              background: "var(--ink)",
              color: "#080B14",
              fontWeight: ar ? 700 : 400,
            }}
          >
            العربية
          </button>
          <button
            type="button"
            onClick={() => update({ lang: "en" })}
            aria-pressed={!ar}
            style={{
              minHeight: 44,
              padding: "0 18px",
              border: 0,
              borderRadius: 9,
              background: !ar ? "var(--ink)" : "transparent",
              color: !ar ? "#080B14" : "var(--ink-2)",
              fontWeight: !ar ? 700 : 400,
            }}
          >
            English
          </button>
        </div>
      </div>

      <section
        aria-label={t(lang, "memory-image-selection")}
        style={{
          position: "relative",
          overflow: "hidden",
          borderRadius: 24,
          border: `1.5px dashed ${dropActive ? "var(--accent)" : "var(--accent-dash)"}`,
          background: dropActive ? "#101B33" : "#0D1426",
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          gap: 28,
          padding: "28px 34px",
          animation: "rise .6s both",
        }}
      >
        <div
          style={{
            position: "absolute",
            left: 0,
            right: 0,
            height: 2,
            background: "var(--accent)",
            boxShadow: "0 0 22px 5px var(--accent-scan)",
            opacity: 0.7,
            animation: "scan 6s ease-in-out infinite",
            pointerEvents: "none",
          }}
        />

        <div style={{ flex: "1 1 360px", display: "flex", flexDirection: "column", alignItems: "center", gap: 14, textAlign: "center" }}>
          <div style={{ position: "relative", width: 168, height: 168, animation: "float 5s ease-in-out infinite" }}>
            <svg
              width={168}
              height={168}
              viewBox="0 0 168 168"
              aria-hidden="true"
              style={{ position: "absolute", inset: 0, animation: "spin 16s linear infinite" }}
            >
              <circle cx="84" cy="84" r="80" fill="none" stroke="var(--accent)" strokeWidth="2" strokeDasharray="90 34 12 34" />
            </svg>
            <svg
              width={168}
              height={168}
              viewBox="0 0 168 168"
              aria-hidden="true"
              style={{ position: "absolute", inset: 0, animation: "spinr 11s linear infinite" }}
            >
              <circle cx="84" cy="84" r="64" fill="none" stroke="#7C6CFF" strokeWidth="2" strokeDasharray="4 10" />
            </svg>
            <svg width={168} height={168} viewBox="0 0 168 168" aria-hidden="true" style={{ position: "absolute", inset: 0 }}>
              <rect x="54" y="54" width="60" height="60" rx="14" fill="#16223F" stroke="var(--accent)" strokeWidth="2" />
              <path
                d="M84 100V70M72 82l12-12 12 12"
                fill="none"
                stroke="var(--accent)"
                strokeWidth="4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>

          <h2 style={{ margin: 0, fontSize: "var(--fs-xl)" }}>{t(lang, "drop-the-memory-image-here")}</h2>

          <button
            type="button"
            className="lift"
            onClick={() => void chooseImage()}
            disabled={hashing || starting}
            style={{
              display: "inline-flex",
              alignItems: "center",
              minHeight: 50,
              padding: "0 34px",
              border: 0,
              borderRadius: "var(--r-xl)",
              background: "var(--accent)",
              color: "var(--accent-ink)",
              fontWeight: 700,
              fontSize: "var(--fs-lg)",
              boxShadow: "0 8px 30px var(--accent-glow)",
              opacity: hashing || starting ? 0.6 : 1,
            }}
          >
            {t(lang, "browse-files")}
          </button>

          <div
            dir="ltr"
            style={{
              display: "flex",
              gap: 8,
              flexWrap: "wrap",
              justifyContent: "center",
              fontFamily: "var(--mono)",
              fontSize: "var(--fs-sm)",
              color: "var(--ink-2)",
            }}
          >
            {[".raw", ".mem", ".dmp", ".vmem", ".lime"].map((ext) => (
              <span key={ext} style={{ padding: "4px 10px", borderRadius: 8, background: "#172140" }}>
                {ext}
              </span>
            ))}
          </div>
        </div>

        <div
          style={{
            flex: "1 1 300px",
            display: "flex",
            flexDirection: "column",
            gap: 12,
            padding: 18,
            borderRadius: "var(--r-xl)",
            background: "var(--well)",
            border: "1px solid var(--line-2)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", gap: 10, fontSize: "var(--fs-md)" }}>
            <strong>{t(lang, "memory-map")}</strong>
            <span style={{ color: "var(--ink-3)" }}>{t(lang, "illustration-only")}</span>
          </div>
          <div
            dir="ltr"
            aria-hidden="true"
            style={{ display: "grid", gridTemplateColumns: "repeat(16, minmax(0, 1fr))", gap: 4 }}
          >
            {cells.map((c, i) => (
              <span
                key={i}
                style={{
                  height: 13,
                  borderRadius: 3,
                  background: c.color,
                  animation: `blink ${c.dur} ${c.delay} infinite`,
                }}
              />
            ))}
          </div>
          <div style={{ padding: "12px 14px", borderRadius: 12, background: "#121A30" }}>
            <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)" }}>{t(lang, "selected-file")}</div>
            <div dir="auto" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-md)", overflowWrap: "anywhere" }}>
              {image ? image.name : t(lang, "no-file-selected-yet")}
            </div>
            <div style={{ fontSize: "var(--fs-md)", color: "var(--accent-text)" }}>
              {image
                ? `${formatBytes(lang, image.size)} · ${t(lang, "read-only")}`
                : t(lang, "the-hash-is-computed-before-any-analysis")}
            </div>
            <div
              dir="ltr"
              style={{
                fontFamily: "var(--mono)",
                fontSize: "var(--fs-xs)",
                color: sha256 ? "var(--accent-text)" : "var(--ink-4)",
                marginTop: 6,
                textAlign: lang === "ar" ? "right" : "left",
                overflowWrap: "anywhere",
              }}
            >
              SHA-256: {sha256 ?? "—"}
            </div>
            {osDetection ? (
              <div style={{ fontSize: "var(--fs-md)", color: "var(--ink-3)", marginTop: 6 }}>
                OS: {osDetection.family} {osDetection.banner ? "- " + osDetection.banner : ""}
              </div>
            ) : null}
            {hashing ? (
              <div style={{ marginTop: 8 }}>
                <div style={{ height: 5, borderRadius: 99, background: "#1D2748", overflow: "hidden" }} dir="ltr">
                  <div
                    style={{
                      height: "100%",
                      width: `${Math.max(2, hashPercent)}%`,
                      borderRadius: 99,
                      background: "var(--accent)",
                      transition: "width .18s linear",
                    }}
                  />
                </div>
                <div style={{ fontSize: "var(--fs-xs)", color: "var(--ink-3)", marginTop: 4 }}>
                  {t(lang, "hashing")} {Math.round(hashPercent)}%
                </div>
              </div>
            ) : null}
            {error ? (
              <div role="alert" style={{ marginTop: 8, fontSize: "var(--fs-sm)", color: "var(--danger-2)", lineHeight: 1.6 }}>
                {error}
              </div>
            ) : null}
          </div>
        </div>
      </section>

      <section style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <h2 style={{ margin: 0, fontSize: "var(--fs-lg)" }}>{t(lang, "scan-profile")}</h2>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: 12 }}>
          {PROFILES.map((p) => {
            const on = profile === p.id;
            return (
              <button
                key={p.id}
                type="button"
                aria-pressed={on}
                onClick={() => setProfile(p.id)}
                style={{
                  textAlign: "start",
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                  padding: 16,
                  borderRadius: "var(--r-xl)",
                  border: `2px solid ${on ? p.tint : "var(--line-2)"}`,
                  background: on ? "#151E39" : "var(--card)",
                  color: "var(--ink)",
                }}
              >
                <span style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span
                    style={{
                      width: 42,
                      height: 42,
                      borderRadius: 12,
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      background: "#1A2443",
                    }}
                  >
                    <svg width={22} height={22} viewBox="0 0 24 24" fill="none" stroke={p.tint} strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                      <path d={p.icon} />
                    </svg>
                  </span>
                  <span style={{ fontSize: "var(--fs-sm)", color: p.tint }}>{on ? (t(lang, "selected")) : ""}</span>
                </span>
                <span style={{ fontSize: "var(--fs-lg)", fontWeight: 700 }}>{t(lang, p.key)}</span>
                <span style={{ fontSize: "var(--fs-md)", color: "var(--ink-2)" }}>{t(lang, p.descKey)}</span>
                <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", color: "var(--ink-4)", textAlign: "start" }}>
                  {pluginsFor(p.id, overrides).map(shortPluginName).join(" · ") || (t(lang, "no-plugins"))}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section
        aria-label={t(lang, "workflow")}
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: 16,
          alignItems: "center",
          justifyContent: "space-between",
          padding: "16px 20px",
          borderRadius: "var(--r-xl)",
          background: "var(--card)",
          border: "1px solid var(--line-2)",
        }}
      >
        <ol style={{ margin: 0, padding: 0, listStyle: "none", display: "flex", flexWrap: "wrap", gap: 18, fontSize: "var(--fs-md)" }}>
          {["step-hash", "step-info", "step-symbols", "step-plugins", "step-mitre", "step-report"]
            .map((key) => t(lang, key))
            .map((step, i) => {
            const done =
              (i === 0 && !!sha256) ||
              (i === 1 && !!detail?.info.length) ||
              (i === 3 && !!detail?.procs.length);
            const now = (i === 0 && hashing) || (i === 1 && busy === "info") || (i === 3 && busy === "scan");
            return (
              <li key={step} style={{ color: done ? "var(--accent-text)" : now ? "var(--amber-2)" : undefined }}>
                <b style={{ color: done ? "var(--accent-text)" : now ? "var(--amber-2)" : "var(--violet-3)" }}>
                  {["١", "٢", "٣", "٤", "٥", "٦"][i]}
                </b>{" "}
                {step}
              </li>
            );
          })}
        </ol>
        <button
          type="button"
          className="lift"
          disabled={!sha256 || busy !== null}
          title={sha256 ? undefined : t(lang, "choose-a-memory-image-first")}
          onClick={() => void startAnalysis(pluginsFor(profile, overrides))}
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 10,
            minHeight: 50,
            padding: "0 30px",
            border: 0,
            borderRadius: "var(--r-xl)",
            background: "var(--violet)",
            color: "#FFFFFF",
            fontWeight: 700,
            opacity: sha256 && busy === null ? 1 : 0.5,
            cursor: sha256 && busy === null ? "pointer" : "not-allowed",
          }}
        >
          {busy === "case"
            ? t(lang, "creating-case")
            : busy === "scan"
              ? `${t(lang, "scanning-2")}: ${scan ? shortPluginName(scan.plugin) : "…"} (${scan ? `${scan.done}/${scan.total}` : "0/0"})`
              : t(lang, "start-analysis")}
        </button>
      </section>

      <section style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <h2 style={{ margin: 0, fontSize: "var(--fs-lg)" }}>
          {t(lang, "recent-cases")}{" "}
          <span style={{ fontSize: "var(--fs-md)", fontWeight: 400, color: "var(--ink-3)" }}>{t(lang, "from-the-database")}</span>
        </h2>
        {cases.length === 0 ? (
          <EmptyState
            title={t(lang, "no-saved-cases-yet")}
            icon={<FolderIcon />}
            style={{ padding: "22px 20px" }}
          >
            {t(lang, "after-the-first-run-the-case-is-archived-with-th")}
          </EmptyState>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {cases.slice(0, 4).map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => void openCase(c.id)}
                style={{
                  display: "grid",
                  gridTemplateColumns: "minmax(120px, 1fr) minmax(140px, 1.4fr) minmax(90px, 0.8fr) minmax(130px, 0.9fr)",
                  gap: 12,
                  alignItems: "center",
                  minHeight: 54,
                  padding: "0 16px",
                  borderRadius: "var(--r-xl)",
                  background: "var(--card)",
                  border: "1px solid var(--line-2)",
                  color: "var(--ink)",
                  textAlign: "start",
                }}
              >
                <span dir="ltr" style={{ fontFamily: "var(--display)", fontWeight: 700 }}>
                  {c.id}
                </span>
                <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "#C8D3EE", overflowWrap: "anywhere" }}>
                  {c.imageName}
                </span>
                <span style={{ fontSize: "var(--fs-md)", color: "var(--ink-2)" }}>
                  {c.status === "scan_done"
                    ? t(lang, "scanned")
                    : c.status === "scan_partial"
                      ? t(lang, "partial")
                      : c.status === "scan_stopped"
                        ? t(lang, "stopped")
                        : c.status === "info_done"
                          ? t(lang, "identified")
                          : c.status === "run_failed"
                            ? t(lang, "run-failed")
                            : t(lang, "incomplete")}
                </span>
                <span dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
                  {c.createdUtc.slice(0, 16).replace("T", " ")}Z
                </span>
              </button>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
