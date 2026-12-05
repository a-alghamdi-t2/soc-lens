// The soc-lens mark while something loads: the shield stays, the lens turns.
export function LogoSpinner({ size = 36 }) {
  return (
    <svg className="logo-spin" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path className="shield" d="M12 2.8 4.5 5.6v5.9c0 4.6 3.2 7.9 7.5 9.7 4.3-1.8 7.5-5.1 7.5-9.7V5.6L12 2.8z"
        fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
      <circle className="lens" cx="12" cy="11.6" r="3.4" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" />
      <g className="glint"><circle cx="13.2" cy="10.4" r="1" fill="currentColor" /></g>
    </svg>
  );
}

// Shown while a page or panel loads.
export default function Loader({ text = 'Loading', size = 32, page = false }) {
  return (
    <div className={`loader${page ? ' page-loader' : ''}`} role="status" aria-live="polite">
      <LogoSpinner size={size} />
      {text ? <span className="loader-text">{text}</span> : <span className="sr-only">Loading</span>}
    </div>
  );
}

// A soft shimmering block in place of a number that is still loading.
export function Skeleton({ width = 28, height = 20 }) {
  return <span className="skeleton" style={{ width, height }} aria-hidden="true" />;
}
