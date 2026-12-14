import type { CSSProperties, ReactNode } from "react";

export function EmptyState({
  title,
  children,
  icon,
  style,
  action,
}: {
  title: string;
  children?: ReactNode;
  icon?: ReactNode;
  style?: CSSProperties;
  /** One action per empty state; the shared shape stays the same everywhere. */
  action?: ReactNode;
}) {
  return (
    <div className="empty" style={style}>
      {icon ? <span className="empty-ico">{icon}</span> : null}
      <strong>{title}</strong>
      {children ? <span style={{ maxWidth: 460, lineHeight: 1.6 }}>{children}</span> : null}
      {action ? <div className="empty-action">{action}</div> : null}
    </div>
  );
}

export function FolderIcon({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="var(--ink-4)" strokeWidth="1.6" aria-hidden="true">
      <path d="M3 7h7l2 2h9v10H3z" />
    </svg>
  );
}

export function Toggle({
  on,
  onToggle,
  label,
}: {
  on: boolean;
  onToggle: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-pressed={on}
      aria-label={label}
      style={{
        flex: "none",
        width: 60,
        height: 44,
        padding: 0,
        border: 0,
        background: "transparent",
      }}
    >
      <span
        dir="ltr"
        style={{
          display: "flex",
          justifyContent: on ? "flex-end" : "flex-start",
          width: 60,
          height: 32,
          padding: 4,
          borderRadius: 99,
          background: on ? "var(--accent-track)" : "#3A4466",
          transition: "background .16s ease",
        }}
      >
        <span style={{ width: 24, height: 24, borderRadius: "50%", background: "#FFFFFF" }} />
      </span>
    </button>
  );
}

export function StatCard({
  label,
  value,
  note,
  noteColor,
  bg,
  border,
}: {
  label: string;
  value: string;
  note?: string;
  noteColor?: string;
  bg?: string;
  border?: string;
}) {
  return (
    <article className="stat" style={{ background: bg, borderColor: border }}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {note ? (
        <div className="stat-note" style={{ color: noteColor ?? "var(--ink-3)" }}>
          {note}
        </div>
      ) : null}
    </article>
  );
}

export function Card({
  children,
  style,
  className = "card",
}: {
  children: ReactNode;
  style?: CSSProperties;
  className?: string;
}) {
  return (
    <section className={className} style={style}>
      {children}
    </section>
  );
}
