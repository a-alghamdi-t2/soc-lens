import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api.js';
import { useData } from '../useData.js';
import { Empty, PageHead } from '../components/Bits.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import { toast } from '../components/Toast.jsx';

// The Database page (batch 1): the tables on the left, read-only SQL on the right.
// Queries run on the server in a read-only transaction; typed queries go to the Change log.

const count = (n) => (n >= 10000 ? `${Math.round(n / 1000)}k` : n.toLocaleString('en-US'));

function show(v) {
  if (v === null || v === undefined) return { text: 'null', cls: 'nul' };
  if (typeof v === 'boolean') return { text: v ? 'true' : 'false', cls: 'bool' };
  if (typeof v === 'number') return { text: String(v), cls: 'num' };
  if (typeof v === 'object') return { text: JSON.stringify(v), cls: 'json' };
  return { text: v, cls: '' };
}

function csv(result) {
  const esc = (v) => {
    const t = v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
    return /[",\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
  };
  return [result.columns.map(esc).join(','), ...result.rows.map((r) => r.map(esc).join(','))].join('\n');
}

function Results({ result, busy, error }) {
  const [open, setOpen] = useState(null); // a long value shown in full
  if (busy) return <Loader text="Running" />;
  if (error) return <div className="db-error"><Icon name="alert" size={15} />{error}</div>;
  if (!result) return <Empty text="Pick a table or run a query." />;
  if (!result.columns.length) return <Empty text="The query returned no columns." />;
  return (
    <>
      <div className="db-grid">
        <table className="table cols db-table">
          <thead><tr><th className="n">#</th>{result.columns.map((c, k) => <th key={k}>{c}</th>)}</tr></thead>
          <tbody>
            {result.rows.length === 0 && <tr><td colSpan={result.columns.length + 1} className="faint">No rows.</td></tr>}
            {result.rows.map((r, i) => (
              <tr key={i}>
                <td className="n">{i + 1}</td>
                {r.map((v, k) => {
                  const s = show(v);
                  const long = s.text.length > 80;
                  return (
                    <td key={k} className={s.cls} title={long ? 'Click to see all of it' : s.text}
                      onClick={long ? () => setOpen({ column: result.columns[k], text: s.text }) : undefined}
                      style={long ? { cursor: 'zoom-in' } : undefined}>{s.text}</td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {open && (
        <div className="db-full">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <span className="small faint">{open.column}</span>
            <button type="button" className="icon-btn" onClick={() => setOpen(null)} aria-label="Close"><Icon name="x" size={13} /></button>
          </div>
          <pre>{open.text}</pre>
        </div>
      )}
    </>
  );
}

export default function Database() {
  const { data, error: listError } = useData('/database/tables');
  const [filter, setFilter] = useState('');
  const [picked, setPicked] = useState(null); // { name, columns }
  const [sql, setSql] = useState('');
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const box = useRef(null);

  const tables = useMemo(() => (data?.items || []).filter((t) => t.name.includes(filter.trim().toLowerCase())), [data, filter]);

  async function openTable(name) {
    setBusy(true); setError('');
    try {
      const t = await api(`/database/tables/${encodeURIComponent(name)}`);
      setPicked({ name: t.name, columns: t.columns, sql: t.sql }); setSql(t.sql); setResult(t.preview);
    } catch (err) { setError(err.message); setResult(null); }
    finally { setBusy(false); }
  }

  async function run() {
    if (!sql.trim() || busy) return;
    if (picked && sql !== picked.sql) setPicked(null); // the column list belongs to the table that was clicked
    setBusy(true); setError('');
    try { setResult(await api('/database/query', { method: 'POST', body: { sql } })); }
    catch (err) { setError(err.message); setResult(null); }
    finally { setBusy(false); }
  }

  // Copy: the rows as JSON (one object per row). Download: a .csv file (with a BOM so Excel reads Arabic correctly).
  async function copyJson() {
    const rows = result.rows.map((r) => Object.fromEntries(result.columns.map((c, k) => [c, r[k]])));
    try { await navigator.clipboard.writeText(JSON.stringify(rows, null, 2)); toast('Copied as JSON', `${rows.length} rows`); }
    catch { toast.error('Could not copy', 'The browser did not allow it.'); }
  }

  function downloadCsv() {
    const d = new Date(); const two = (n) => String(n).padStart(2, '0');
    const stamp = `${d.getFullYear()}${two(d.getMonth() + 1)}${two(d.getDate())}-${two(d.getHours())}${two(d.getMinutes())}`; // local time
    const name = `soc-lens-${picked?.name || 'query'}-${stamp}.csv`;
    const url = URL.createObjectURL(new Blob(['\ufeff', csv(result)], { type: 'text/csv;charset=utf-8' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast('Downloaded', name);
  }

  useEffect(() => { box.current?.focus(); }, []);

  return (
    <>
      <PageHead title="Database" />
      <div className="db-layout">
        <section className="card db-tables">
          <div className="card-h"><h2><Icon name="database" size={15} color="var(--muted)" />Tables</h2>{data && <span className="small faint">{data.items.length}</span>}</div>
          <div className="db-filter">
            <div className="search"><Icon name="search" size={13} />
              <label htmlFor="dbf" className="sr-only">Filter tables</label>
              <input id="dbf" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter" />
            </div>
          </div>
          {!data && !listError && <Loader text="" />}
          {listError && <div className="notice error">{listError}</div>}
          <ul className="db-list">
            {tables.map((t) => (
              <li key={t.name}>
                <button type="button" className={picked?.name === t.name ? 'on' : ''} onClick={() => openTable(t.name)}>
                  <span className="ell">{t.name}</span><span className="c">{count(t.rows)}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>

        <div className="col gap12" style={{ minWidth: 0 }}>
          <section className="card">
            <div className="db-editor">
              <label htmlFor="sql" className="sr-only">SQL</label>
              <textarea id="sql" ref={box} className="input db-sql" spellCheck={false} rows={5} value={sql}
                placeholder="SELECT * FROM events ORDER BY id DESC LIMIT 20"
                onChange={(e) => setSql(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } }} />
            </div>
            <div className="card-f db-bar">
              <span className="db-lock"><Icon name="lock" size={12} />Read only · {data?.seconds ?? 10} s · up to {data?.max_rows ?? 500} rows</span>
              <span className="small faint">Ctrl + Enter</span>
              <button type="button" className="btn primary sm" onClick={run} disabled={busy || !sql.trim()}><Icon name="play" size={12} />Run</button>
            </div>
          </section>

          {picked && (
            <div className="db-cols">
              <span className="small faint">{picked.name}</span>
              {picked.columns.map((c) => (
                <span key={c.name} className="db-col" title={`${c.type}${c.nullable ? ', can be empty' : ''}${c.default ? `, default ${c.default}` : ''}`}>
                  {c.name}<em>{c.type.replace('timestamp with time zone', 'timestamptz').replace('character varying', 'varchar')}</em>
                </span>
              ))}
            </div>
          )}

          <section className="card">
            <div className="card-h">
              <h2>Result</h2>
              {result && !busy && !error && (
                <div className="row" style={{ gap: 12 }}>
                  <span className="small faint">{result.rows.length}{result.truncated ? '+' : ''} rows · {result.ms} ms</span>
                  {result.rows.length > 0 && <button type="button" className="btn sm" onClick={copyJson}><Icon name="copy" size={13} />Copy JSON</button>}
                  {result.rows.length > 0 && <button type="button" className="btn sm" onClick={downloadCsv}><Icon name="download" size={13} />Download CSV</button>}
                </div>
              )}
            </div>
            {result?.truncated && !busy && !error && <div className="notice warn" style={{ margin: '12px 20px 0' }}>Only the first {result.rows.length} rows are shown. Add a WHERE or LIMIT to narrow it.</div>}
            <Results result={result} busy={busy} error={error} />
          </section>
        </div>
      </div>
    </>
  );
}
