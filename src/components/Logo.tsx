type LogoProps = { size?: number; title?: string };

/** The design's 32x32 app mark: memory cells, a lens and one flagged block. */
export function Logo({ size = 30, title }: LogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      focusable="false"
    >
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
