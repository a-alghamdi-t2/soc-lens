// The soc-lens mark: a shield with a lens inside. Drawn in the current text colour.
export function Mark({ size = 24 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <g fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinejoin="round">
        <path d="M12 2.8 4.5 5.6v5.9c0 4.6 3.2 7.9 7.5 9.7 4.3-1.8 7.5-5.1 7.5-9.7V5.6L12 2.8z" />
        <circle cx="12" cy="11.6" r="3.4" />
      </g>
      <circle cx="13.2" cy="10.4" r="1" fill="currentColor" />
    </svg>
  );
}

export default function Logo({ size = 24 }) {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, color: 'var(--accent)' }}>
      <Mark size={size} />
      <span style={{ color: 'var(--text)', fontWeight: 600, fontSize: 15, letterSpacing: '-0.2px' }}>soc-lens</span>
    </span>
  );
}
