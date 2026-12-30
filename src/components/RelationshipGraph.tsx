import { t } from "../i18n";
import { useEffect, useRef, useState, type MouseEvent as ReactMouseEvent } from "react";
import * as ipc from "../lib/ipc";

type Props = {
  caseId: string;
  ar: boolean;
};

const KIND_COLOR: Record<string, string> = {
  process: "#6CC4FF",
  connection: "#3EF0C0",
  file: "#FFB547",
  task: "#B4A9FF",
};

export function RelationshipGraph({ caseId, ar }: Props) {
  const lang = ar ? "ar" : "en";
  const [graph, setGraph] = useState<ipc.GraphData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [positions, setPositions] = useState<Record<string, { x: number; y: number }>>({});
  const [selected, setSelected] = useState<string | null>(null);
  const [transform, setTransform] = useState({ x: 0, y: 0, scale: 1 });
  const [dragging, setDragging] = useState<string | null>(null);
  const [panning, setPanning] = useState(false);
  const lastMouse = useRef<{ x: number; y: number } | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    if (!caseId) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    ipc
      .fetchGraph(caseId)
      .then((g) => {
        if (cancelled) return;
        setGraph(g);
        const pos: Record<string, { x: number; y: number }> = {};
        const n = Math.max(1, g.nodes.length);
        g.nodes.forEach((node, i) => {
          const angle = (2 * Math.PI * i) / n;
          const radius = 260;
          pos[node.id] = {
            x: 420 + radius * Math.cos(angle),
            y: 320 + radius * Math.sin(angle),
          };
        });
        setPositions(pos);
        setSelected(null);
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [caseId]);

  const onMouseDownNode = (e: ReactMouseEvent, id: string) => {
    e.stopPropagation();
    setDragging(id);
    lastMouse.current = { x: e.clientX, y: e.clientY };
  };

  const onMouseDownBg = (e: ReactMouseEvent) => {
    if (e.button !== 0) return;
    setPanning(true);
    lastMouse.current = { x: e.clientX, y: e.clientY };
  };

  const onMouseMove = (e: ReactMouseEvent) => {
    if (!lastMouse.current) return;
    const dx = e.clientX - lastMouse.current.x;
    const dy = e.clientY - lastMouse.current.y;
    lastMouse.current = { x: e.clientX, y: e.clientY };
    if (dragging) {
      setPositions((prev) => {
        const cur = prev[dragging];
        if (!cur) return prev;
        return { ...prev, [dragging]: { x: cur.x + dx / transform.scale, y: cur.y + dy / transform.scale } };
      });
    } else if (panning) {
      setTransform((t) => ({ ...t, x: t.x + dx, y: t.y + dy }));
    }
  };

  const onMouseUp = () => {
    setDragging(null);
    setPanning(false);
    lastMouse.current = null;
  };

  const onWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.1 : 0.9;
    setTransform((t) => ({ ...t, scale: Math.min(3, Math.max(0.3, t.scale * factor)) }));
  };

  const selectedNode = graph?.nodes.find((n) => n.id === selected) ?? null;
  const selectedEdges = graph?.edges.filter((e) => e.from === selected || e.to === selected) ?? [];

  return (
    <section className="card" style={{ padding: 14, marginTop: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <b>{t(lang, "relationship-graph-evidence-backed")}</b>
        <span style={{ fontSize: "var(--fs-sm)", color: "var(--ink-3)" }}>
          {t(lang, "solid-verified-dashed-candidate-needs-review")}
        </span>
      </div>

      {loading ? <div style={{ padding: 24, color: "var(--ink-3)" }}>{t(lang, "building")}</div> : null}
      {error ? <div style={{ padding: 12, color: "var(--danger-2)" }}>{error}</div> : null}
      {!loading && graph && graph.nodes.length === 0 ? (
        <div style={{ padding: 24, color: "var(--ink-3)" }}>{t(lang, "not-enough-data")}</div>
      ) : null}

      {graph && graph.nodes.length > 0 ? (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 280px", gap: 12, marginTop: 10 }}>
          <svg
            ref={svgRef}
            width="100%"
            height="520"
            style={{ background: "#0C1222", borderRadius: 12, cursor: panning ? "grabbing" : "grab", userSelect: "none" }}
            onMouseDown={onMouseDownBg}
            onMouseMove={onMouseMove}
            onMouseUp={onMouseUp}
            onMouseLeave={onMouseUp}
            onWheel={onWheel}
          >
            <defs>
              <marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#5A6B8F" />
              </marker>
            </defs>
            <g transform={`translate(${transform.x},${transform.y}) scale(${transform.scale})`}>
              {graph.edges.map((e, i) => {
                const a = positions[e.from];
                const b = positions[e.to];
                if (!a || !b) return null;
                return (
                  <line
                    key={`${e.from}-${e.to}-${i}`}
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke={e.verified ? "#3EF0C0" : "#FFB547"}
                    strokeWidth={e.verified ? 1.6 : 1.2}
                    strokeDasharray={e.verified ? "none" : "6 4"}
                    markerEnd="url(#arrow)"
                    opacity={0.7}
                  />
                );
              })}
              {graph.nodes.map((n) => {
                const p = positions[n.id];
                if (!p) return null;
                const color = KIND_COLOR[n.kind] ?? "#9AA8C7";
                const isSel = selected === n.id;
                return (
                  <g
                    key={n.id}
                    transform={`translate(${p.x},${p.y})`}
                    onMouseDown={(e) => onMouseDownNode(e, n.id)}
                    onClick={() => setSelected(n.id)}
                    style={{ cursor: "pointer" }}
                  >
                    <circle r={isSel ? 16 : 12} fill={color} stroke={isSel ? "#FFFFFF" : "none"} strokeWidth={2} />
                    <text y={-18} textAnchor="middle" fill="#C8D3EE" fontSize={10} style={{ pointerEvents: "none" }}>
                      {n.label.length > 26 ? n.label.slice(0, 26) + "…" : n.label}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          <div style={{ background: "var(--card-2)", border: "1px solid var(--line-3)", borderRadius: 12, padding: 12, maxHeight: 520, overflow: "auto" }}>
            <b style={{ fontSize: "var(--fs-md)" }}>{t(lang, "details")}</b>
            {selectedNode ? (
              <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 8, fontSize: "var(--fs-sm)" }}>
                <div><b>{selectedNode.label}</b></div>
                <div style={{ color: "var(--ink-3)" }}>{selectedNode.kind}</div>
                {selectedNode.detail ? <div dir="ltr" style={{ fontFamily: "var(--mono)", wordBreak: "break-all" }}>{selectedNode.detail}</div> : null}
                <div style={{ marginTop: 6, fontWeight: 600 }}>{t(lang, "edges")}</div>
                {selectedEdges.length === 0 ? <div style={{ color: "var(--ink-3)" }}>—</div> : null}
                {selectedEdges.map((e, i) => (
                  <div key={i} style={{ padding: 6, borderRadius: 8, background: "rgba(255,255,255,0.03)", border: "1px solid var(--line-2)" }}>
                    <div style={{ color: e.verified ? "#3EF0C0" : "#FFB547", fontWeight: 600 }}>
                      {e.verified ? (t(lang, "verified")) : (t(lang, "candidate"))} · {e.kind}
                    </div>
                    <div style={{ color: "var(--ink-3)", marginTop: 2 }}>{e.evidence}</div>
                    {e.sourcePlugin ? (
                      <div dir="ltr" style={{ fontFamily: "var(--mono)", fontSize: "var(--fs-xs)", marginTop: 2 }}>
                        {e.sourcePlugin}:{e.sourceLine ?? "—"}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ marginTop: 8, color: "var(--ink-3)", fontSize: "var(--fs-sm)" }}>
                {t(lang, "select-a-node-to-see-its-evidence")}
              </div>
            )}
            <div style={{ marginTop: 12, fontSize: "var(--fs-xs)", color: "var(--ink-3)" }}>
              {t(lang, "nodes")} {graph.nodes.length} · {t(lang, "edges-2")} {graph.edges.length}
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
}
