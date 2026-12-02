export type IconName = "newCase" | "analysis" | "archive" | "plugins" | "reports" | "settings" | "logo";

const PATHS: Record<Exclude<IconName, "logo">, string> = {
  newCase: "M12 5v14M5 12h14",
  analysis: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  archive: "M3 7h7l2 2h9v10H3z",
  plugins: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
  reports: "M6 3h9l4 4v14H6zM9 12h7M9 16h7",
  settings: "M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2",
};

export function NavIcon({ name, size = 19 }: { name: IconName; size?: number }) {
  if (name === "logo") {
    return (
      <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" className="nav-ico">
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
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      aria-hidden="true"
      className="nav-ico"
    >
      {name === "settings" && <circle cx="12" cy="12" r="3" />}
      <path d={PATHS[name]} />
    </svg>
  );
}
