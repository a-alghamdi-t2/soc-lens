// The soc-lens mark: a viewfinder (four corners) with a dot in the middle, drawn in the current text colour.
const CORNERS = 'M4 9V6a2 2 0 0 1 2-2h3M15 4h3a2 2 0 0 1 2 2v3M20 15v3a2 2 0 0 1-2 2h-3M9 20H6a2 2 0 0 1-2-2v-3';

export function Mark({ size = 24 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path d={CORNERS} fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" />
      <circle cx="12" cy="12" r="2.6" fill="currentColor" />
    </svg>
  );
}

// The same mark while something loads: the corners close in on the dot and open again.
export function MarkSpinner({ size = 36 }) {
  return (
    <svg className="logo-spin" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path className="corners" d={CORNERS} fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" />
      <circle className="dot" cx="12" cy="12" r="2.6" fill="currentColor" />
    </svg>
  );
}

export default function Logo({ size = 24 }) {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, color: 'var(--accent-text)' }}>
      <Mark size={size} />
      <span style={{ color: 'var(--text)', fontWeight: 600, fontSize: 15 }}>soc-lens</span>
    </span>
  );
}
