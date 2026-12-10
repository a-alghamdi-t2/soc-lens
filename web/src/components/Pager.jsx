import Icon from './Icon.jsx';

// Pages of 50 (12/10). Shows "51–100 of 863" and Previous / Next. With no total (a slow count on the
// Database page) it shows "51–100" and lets you go on while there are more rows.
export default function Pager({ page, size = 50, total, count, more, onPage }) {
  const from = count ? (page - 1) * size + 1 : 0;
  const to = (page - 1) * size + (count || 0);
  const pages = total != null ? Math.max(1, Math.ceil(total / size)) : null;
  const hasNext = pages != null ? page < pages : Boolean(more);
  if (page === 1 && !hasNext) return null;
  return (
    <nav className="pages-bar" aria-label="Pages">
      <span className="small faint">
        {from.toLocaleString('en-US')}–{to.toLocaleString('en-US')}{total != null && <> of {total.toLocaleString('en-US')}</>}
      </span>
      <div className="row" style={{ gap: 6 }}>
        <button type="button" className="btn sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          <Icon name="back" size={12} />Previous
        </button>
        {pages != null && <span className="small faint" style={{ minWidth: 80, textAlign: 'center' }}>Page {page} of {pages}</span>}
        <button type="button" className="btn sm" disabled={!hasNext} onClick={() => onPage(page + 1)}>
          Next<Icon name="chevron" size={12} />
        </button>
      </div>
    </nav>
  );
}
