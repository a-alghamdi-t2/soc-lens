import { MarkSpinner } from './Logo.jsx';

// Shown while a page or panel loads.
export default function Loader({ text = 'Loading', size = 32, page = false }) {
  return (
    <div className={`loader${page ? ' page-loader' : ''}`} role="status" aria-live="polite">
      <MarkSpinner size={size} />
      {text ? <span className="loader-text">{text}</span> : <span className="sr-only">Loading</span>}
    </div>
  );
}

// A soft shimmering block in place of a number that is still loading.
export function Skeleton({ width = 28, height = 20 }) {
  return <span className="skeleton" style={{ width, height }} aria-hidden="true" />;
}
