import { Fragment, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { actKey, ago, api, alrKey, incKey, initials, seesSettings, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Empty, PageHead } from '../components/Bits.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import { DAY, dayLabel } from '../components/Lists.jsx';

const KINDS = [['all', 'All'], ['settings', 'Settings'], ['users', 'Users'], ['incidents', 'Incidents'], ['alerts', 'Alerts'], ['event_types', 'Event types'], ['actions', 'Actions'], ['devices', 'Devices'], ['database', 'Database']];
const SETTING_NAMES = { incidents: 'Incident agent settings', health_checks: 'Health checks', agent: 'Agent settings', actions: 'Action settings', action_prefix: 'Template prefix', collection: 'Collection', notifications: 'Email settings' };

function describe(key, user, item = {}) {
  if (key.startsWith('user:')) return { icon: 'user', title: key.slice(5) };
  if (key.startsWith('incident:')) {
    const id = key.slice(9);
    return { icon: 'shield', title: user.pages.includes('incidents') ? <Link className="link accent" to={`/incidents?status=all&id=${id}`}>{incKey(id)}</Link> : incKey(id) };
  }
  if (key.startsWith('event_type:')) {
    const name = item.new_value?.name || item.old_value?.name || key.slice(11);
    return { icon: 'events', title: seesSettings(user) ? <Link className="link accent" to="/settings/event-types">Event type: {name}</Link> : `Event type: ${name}` };
  }
  if (key.startsWith('alert:')) {
    const id = key.slice(6);
    return { icon: 'alerts', title: user.pages.includes('alerts') ? <Link className="link accent" to={`/alerts?status=all&id=${id}`}>{alrKey(id)}</Link> : alrKey(id) };
  }
  if (key.startsWith('action:')) return { icon: 'actions', title: actKey(key.slice(7)) };
  if (key.startsWith('template:')) return { icon: 'actions', title: `Template: ${item.new_value?.template || item.old_value?.template || key.slice(9)}` };
  if (key === 'action_prefix') return { icon: 'actions', title: 'Template prefix' };
  if (key === 'database:query') return { icon: 'database', title: 'Database query' };
  if (key.startsWith('device:')) {
    const id = key.slice(7);
    const name = item.device_name || 'Device';
    return { icon: 'devices', title: user.pages.includes('devices') ? <Link className="link accent" to={`/devices/${encodeURIComponent(id)}`}>{name}</Link> : name };
  }
  return { icon: 'settings', title: SETTING_NAMES[key] || key };
}

// Every value, keyed by its path ("checks.recent_full_scan.weight").
function flatten(value, prefix = '', out = {}) {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    Object.entries(value).forEach(([k, v]) => flatten(v, prefix ? `${prefix}.${k}` : k, out));
  } else if (prefix) {
    out[prefix] = value;
  }
  return out;
}

const show = (v) => (v === undefined ? '–' : Array.isArray(v) ? (v.length ? v.join(', ') : 'none') : typeof v === 'boolean' ? (v ? 'yes' : 'no') : v === null ? '–' : String(v));
const nice = (path) => path.split('.').filter((p) => p !== 'checks' && p !== 'params').map((p) => p.replace(/_/g, ' ')).join(' › ');

function Changes({ item }) {
  if (item.key === 'database:query') {
    const v = item.new_value || {};
    return (
      <div className="col" style={{ gap: 4, minWidth: 0 }}>
        <code className="sql-line" title={v.sql}>{v.sql}</code>
        <span className={`small ${v.error ? 'crit-text' : 'faint'}`}>{v.error ? `Failed: ${v.error}` : `${v.rows} row${v.rows === 1 ? '' : 's'}`}</span>
      </div>
    );
  }
  const before = flatten(item.old_value ?? {});
  const after = flatten(item.new_value ?? {});
  // Only what the new value holds: a field missing from an older save is not a change.
  const paths = Object.keys(after).filter((p) => JSON.stringify(before[p]) !== JSON.stringify(after[p])
    && !(item.key.startsWith('event_type:') && p === 'name'));  // the type's name is in the title
  if (paths.length === 0) return <span className="small faint">Saved with no changes</span>;
  const shown = paths.slice(0, 8);
  return (
    <div className="chg-list">
      {shown.map((p) => (
        <span key={p} className="chg" title={`${nice(p)}: ${show(before[p])} to ${show(after[p])}`}>
          <span className="f">{nice(p)}</span>
          {item.old_value != null && p in before && <><span className="old">{show(before[p])}</span><Icon name="arrow" size={11} /></>}
          <span className="new">{show(after[p])}</span>
        </span>
      ))}
      {paths.length > shown.length && <span className="chg more">{paths.length - shown.length} more</span>}
    </div>
  );
}

function Who({ item }) {
  const by = item.changed_by;
  const system = by === '.env' || by === 'command line';
  const label = by === '.env' ? 'Setup (.env)' : by === 'agent' ? 'The agent' : by === 'command line' ? 'Command line' : (item.changed_by_name || by);
  return (
    <span className="row" style={{ gap: 8, minWidth: 0 }} title={by}>
      <span className="avatar sm">{system ? <Icon name="settings" size={11} /> : by === 'agent' ? <Icon name="spark" size={11} /> : initials({ name: item.changed_by_name, email: by })}</span>
      <span className="ell">{label}</span>
    </span>
  );
}

export default function ChangeLog() {
  const { user } = useAuth();
  const [kind, setKind] = useState('all');
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [items, setItems] = useState(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState('');

  async function load(append = false) {
    try {
      const before = append && items?.length ? `&before=${items[items.length - 1].id}` : '';
      const r = await api(`/changelog?kind=${kind}&q=${encodeURIComponent(query)}${before}`);
      setItems((old) => (append ? [...(old || []), ...r.items] : r.items)); setMore(r.more); setError('');
    } catch (err) { setError(err.message); }
  }
  useEffect(() => { setItems(null); load(); }, [kind, query]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <PageHead title="Change log" />
      <div className="toolbar">
        <div className="seg" role="group" aria-label="Show">
          {KINDS.map(([k, l]) => <button key={k} type="button" className={kind === k ? 'on' : ''} onClick={() => setKind(k)}>{l}</button>)}
        </div>
        <form className="search" style={{ width: 320 }} onSubmit={(e) => { e.preventDefault(); setQuery(q.trim()); }}>
          <Icon name="search" size={14} />
          <label htmlFor="cq" className="sr-only">Search the change log</label>
          <input id="cq" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search by person or item, e.g. alert:12" />
          {query && <button type="button" className="link" onClick={() => { setQ(''); setQuery(''); }}>Clear</button>}
        </form>
      </div>
      {error && <div className="notice error">{error}</div>}
      <section className="card">
        {!items && !error && <Loader text="Loading the change log" />}
        {items?.length === 0 && <Empty text="No changes recorded yet." />}
        {items?.length > 0 && (
          <table className="table">
            <colgroup><col style={{ width: 220 }} /><col /><col style={{ width: 200 }} /><col style={{ width: 130 }} /></colgroup>
            <thead><tr><th>Item</th><th>Change</th><th>Changed by</th><th className="right">When</th></tr></thead>
            <tbody>
              {items.map((it, k) => {
                const d = describe(it.key, user, it);
                const day = DAY(it.changed_at);
                const newDay = k === 0 || DAY(items[k - 1].changed_at) !== day;
                return (
                  <Fragment key={it.id}>
                    {newDay && <tr className="day-row"><td colSpan={4}>{dayLabel(day)}</td></tr>}
                    <tr>
                      <td><span className="row" style={{ gap: 9, minWidth: 0 }}><Icon name={d.icon} size={14} color="var(--faint)" /><span className="ell t1">{d.title}</span></span></td>
                      <td><Changes item={it} /></td>
                      <td><Who item={it} /></td>
                      <td className="when" title={when(it.changed_at)}>{ago(it.changed_at)}</td>
                    </tr>
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        )}
        {more && <div className="card-f" style={{ justifyContent: 'center' }}><button type="button" className="btn sm" onClick={() => load(true)}>Show older</button></div>}
      </section>
    </>
  );
}
