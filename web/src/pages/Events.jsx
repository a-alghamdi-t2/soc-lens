import { Fragment, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { BASE, KASPERSKY_COLOR, KASPERSKY_SEV, alrKey, incKey } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Device, Empty, KSev, PageHead } from '../components/Bits.jsx';
import { Fold } from '../components/Detail.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Pager from '../components/Pager.jsx';
import Popup from '../components/Popup.jsx';
import { useData } from '../useData.js';

// The Events page (batch 7, 12/13): every event soc-lens collected, also those that never became an alert.
// Times are when it happened on the device, in the display time zone (Settings → Agent, Asia/Riyadh).
const RANGES = [['1h', 'Last hour'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days'], ['custom', 'Custom']];
const SEVS = [4, 3, 2, 1];
const SEV_COLOR = (s) => (s ? KASPERSKY_COLOR[s] : 'var(--faint)');
const FILTER_KEYS = ['range', 'start', 'end', 'device', 'group', 'sev', 'type', 'in_alert', 'q'];

function fmt(iso, tz, opts) {
  if (!iso) return '–';
  return new Intl.DateTimeFormat('en-GB', { timeZone: tz, hourCycle: 'h23', ...opts }).format(new Date(iso));
}
const timeOf = (iso, tz) => fmt(iso, tz, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const fullTime = (iso, tz) => fmt(iso, tz, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dayKey = (iso, tz) => fmt(iso, tz, { year: 'numeric', month: '2-digit', day: '2-digit' });
const dayTitle = (iso, tz) => fmt(iso, tz, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });

// The API query for the filters in the address (the same names).
function filterQuery(params) {
  const q = new URLSearchParams();
  FILTER_KEYS.forEach((k) => (k === 'type' ? params.getAll('type').forEach((t) => q.append('type', t)) : params.get(k) && q.set(k, params.get(k))));
  return q.toString();
}

// Bars by hour or day, split by Kaspersky severity. A click filters to that hour or day.
function Chart({ s, onPick }) {
  const [hover, setHover] = useState(null);
  const L = 36; const R = 1000; const T = 12; const B = 150;
  const totals = s.buckets.map((b) => SEVS.reduce((n, k) => n + b[k], 0) + b['0']);
  const top = Math.max(4, ...totals);
  const max = Math.ceil(top * 1.1);
  const w = (R - L) / Math.max(1, s.buckets.length);
  const y = (n) => B - ((B - T) * n) / max;
  const label = (t) => (s.unit === 'hour' ? t.slice(11, 13) : `${t.slice(8, 10)}/${t.slice(5, 7)}`);
  const every = Math.ceil(s.buckets.length / 12);
  return (
    <svg viewBox="0 0 1000 175" className="ev-chart" role="img" aria-label={`Events by ${s.unit}`} onMouseLeave={() => setHover(null)}>
      <g className="chart-grid"><path d={`M${L} ${y(max / 2)}H${R}`} /><path d={`M${L} ${B}H${R}`} /></g>
      <text className="chart-label" x="0" y={y(max / 2) + 4}>{Math.round(max / 2).toLocaleString()}</text>
      {s.buckets.map((b, i) => {
        let base = B;
        const x = L + i * w + w * 0.12;
        return (
          <g key={b.t} onMouseEnter={() => setHover(i)} onClick={() => totals[i] && onPick(b.t)} style={{ cursor: totals[i] ? 'pointer' : 'default' }}>
            <rect x={L + i * w} y={T} width={w} height={B - T} fill="transparent" />
            {[...SEVS, 0].map((k) => {
              const n = b[String(k)];
              if (!n) return null;
              const h = ((B - T) * n) / max;
              base -= h;
              return <rect key={k} x={x} y={base} width={w * 0.76} height={Math.max(h, 1)} rx={Math.min(3, w / 6)} fill={SEV_COLOR(k)} opacity={hover == null || hover === i ? 1 : 0.55} />;
            })}
            {i % every === 0 && <text x={L + i * w + w / 2} y="170" textAnchor="middle" className={`chart-label${i === hover ? ' on' : ''}`}>{label(b.t)}</text>}
          </g>
        );
      })}
      {hover != null && (
        <g className="chart-tip" transform={`translate(${Math.min(R - 80, Math.max(L + 80, L + hover * w + w / 2))},${Math.max(T + 14, y(totals[hover]) - 18)})`}>
          <rect x="-80" y="-13" width="160" height="25" rx="8" />
          <text y="4" textAnchor="middle">{s.unit === 'hour' ? `${s.buckets[hover].t.slice(5, 10)} ${label(s.buckets[hover].t)}:00` : s.buckets[hover].t.slice(0, 10)} · {totals[hover].toLocaleString()}</text>
        </g>
      )}
    </svg>
  );
}

function Detail({ id, tz, onClose }) {
  const { user } = useAuth();
  const { data: e, error } = useData(id ? `/events/${id}` : null);
  if (error) return <Popup label="Event" onClose={onClose}><div className="pop-head"><div className="notice error">{error}</div></div></Popup>;
  if (!e) return <Popup label="Event" onClose={onClose}><Loader text="Loading the event" /></Popup>;
  const facts = [['Threat', e.threat_name], ['Object', e.object_name], ['SHA256', e.sha256], ['MD5', e.md5], ['User', e.user_name],
    ['Task', e.task_name], ['Product', e.product && `${e.product}${e.product_version ? ` ${e.product_version}` : ''}`],
    ['Reported by', e.reporter_device_name && e.reporter_device_name !== e.subject_device_name ? e.reporter_device_name : null],
    ['Group', e.group_name]].filter(([, v]) => v);
  const details = Object.entries(e.details || {});
  return (
    <Popup label={`Event ${e.id}: ${e.name}`} onClose={onClose}>
      <div className="pop-head">
        <div className="pop-chips">
          <span className="key">Event {e.id}</span>
          <KSev value={e.vendor_severity} />
          <code className="small faint">{e.event_type}</code>
        </div>
        <h2 className="d-title">{e.name || e.event_type}</h2>
        <div className="pop-meta">
          {e.subject_device_name && <Device name={e.subject_device_name} size={13} />}
          <span><Icon name="clock" size={13} />{fullTime(e.time, tz)}</span>
        </div>
      </div>
      <div className="pop-one">
        {e.alerts.length > 0 && (
          <div className="section">
            <h3><Icon name="alerts" size={14} color="var(--accent)" />In an alert</h3>
            {e.alerts.map((a) => (
              <div key={a.id} className="row" style={{ gap: 10, marginTop: 4 }}>
                {user.pages.includes('alerts') ? <Link className="key link" to={`/alerts?status=all&id=${a.id}`}>{alrKey(a.id)}</Link> : <span className="key">{alrKey(a.id)}</span>}
                <span className="grow ell">{a.title}</span>
                {a.incident_id && (user.pages.includes('incidents')
                  ? <Link className="tag-inc" to={`/incidents?status=all&id=${a.incident_id}`} title={a.incident_title}>{incKey(a.incident_id)}</Link>
                  : <span className="tag-inc">{incKey(a.incident_id)}</span>)}
              </div>
            ))}
          </div>
        )}
        {facts.length > 0 && (
          <div className="section">
            <h3><Icon name="events" size={14} color="var(--faint)" />What it was about</h3>
            <dl className="kv">{facts.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd className={k === 'SHA256' || k === 'MD5' ? 'mono' : ''}>{v}</dd></Fragment>)}</dl>
          </div>
        )}
        {(details.length > 0 || e.text) && (
          <div className="section">
            <h3><Icon name="inbox" size={14} color="var(--faint)" />Kaspersky's text</h3>
            {details.length > 0 && <dl className="kv">{details.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>}
            {e.text && <p className="small soft pre">{e.text}</p>}
          </div>
        )}
        <div className="section">
          <h3><Icon name="clock" size={14} color="var(--faint)" />Times ({tz})</h3>
          <dl className="kv">
            <dt>Happened</dt><dd>{fullTime(e.occurred_at, tz)}</dd>
            <dt>Registered by KSC</dt><dd>{fullTime(e.registered_at, tz)}</dd>
            <dt>Collected by soc-lens</dt><dd>{fullTime(e.collected_at, tz)}</dd>
          </dl>
        </div>
        <div className="section">
          <Fold label="The original KSC record"><pre className="raw">{JSON.stringify(e.raw, null, 2)}</pre></Fold>
        </div>
      </div>
    </Popup>
  );
}

export default function Events() {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const range = params.get('range') || '24h';
  const sev = (params.get('sev') || '').split(',').filter(Boolean);
  const types = params.getAll('type');
  const inAlert = params.get('in_alert') || 'any';
  const page = Number(params.get('page')) || 1;
  const id = params.get('id');
  const [q, setQ] = useState(params.get('q') || '');
  const [custom, setCustom] = useState({ start: params.get('start') || '', end: params.get('end') || '' });
  const fq = filterQuery(params);
  const options = useData('/events/options');
  const list = useData(`/events?${fq}&page=${page}`, 60);
  const summary = useData(`/events/summary?${fq}`, 60);
  const tz = options.data?.tz || list.data?.tz || 'Asia/Riyadh';
  useEffect(() => { setQ(params.get('q') || ''); }, [params.get('q')]); // eslint-disable-line react-hooks/exhaustive-deps

  const set = (changes) => {
    const next = new URLSearchParams(params);
    if (!('page' in changes) && !('id' in changes && Object.keys(changes).length === 1)) next.delete('page');
    Object.entries(changes).forEach(([k, v]) => {
      next.delete(k);
      if (Array.isArray(v)) v.forEach((x) => next.append(k, x));
      else if (v) next.set(k, v);
    });
    setParams(next, { replace: true });
  };
  const toggleSev = (k) => set({ sev: (sev.includes(String(k)) ? sev.filter((x) => x !== String(k)) : [...sev, String(k)]).join(',') });
  const addType = (k) => k && !types.includes(k) && set({ type: [...types, k] });
  const typeName = useMemo(() => Object.fromEntries((options.data?.types || []).map((t) => [t.key, t.name])), [options.data]);
  const pickBucket = (t) => {
    const s = summary.data;
    const start = t.slice(0, 16);
    const d = new Date(`${t}Z`);
    d.setUTCHours(d.getUTCHours() + (s.unit === 'hour' ? 1 : 24));
    const end = d.toISOString().slice(0, 16);
    setCustom({ start, end });
    set({ range: 'custom', start, end });
  };
  const filtered = FILTER_KEYS.some((k) => k !== 'range' && (k === 'type' ? types.length : params.get(k)));

  return (
    <>
      <PageHead title="Events" />
      <div className="toolbar">
        <div className="row wrap" style={{ gap: 8 }}>
          <div className="seg" role="group" aria-label="Time">
            {RANGES.map(([k, label]) => <button key={k} type="button" className={range === k ? 'on' : ''} onClick={() => (k === 'custom' ? set({ range: 'custom', start: custom.start || null, end: custom.end || null }) : set({ range: k === '24h' ? null : k, start: null, end: null }))}>{label}</button>)}
          </div>
          {range === 'custom' && (
            <form className="row" style={{ gap: 6 }} onSubmit={(ev) => { ev.preventDefault(); set({ range: 'custom', start: custom.start, end: custom.end }); }}>
              <label className="sr-only" htmlFor="ev-from">From</label>
              <input id="ev-from" type="datetime-local" className="input sm" value={custom.start} onChange={(ev) => setCustom({ ...custom, start: ev.target.value })} />
              <span className="faint">to</span>
              <label className="sr-only" htmlFor="ev-to">To</label>
              <input id="ev-to" type="datetime-local" className="input sm" value={custom.end} onChange={(ev) => setCustom({ ...custom, end: ev.target.value })} />
              <button className="btn sm" disabled={!custom.start}>Apply</button>
            </form>
          )}
          <span className="small faint">{tz} time</span>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <form className="search" style={{ width: 260 }} onSubmit={(ev) => { ev.preventDefault(); set({ q: q.trim() }); }}>
            <Icon name="search" size={14} />
            <label htmlFor="evq" className="sr-only">Search events</label>
            <input id="evq" value={q} onChange={(ev) => setQ(ev.target.value)} placeholder="Object, threat, user, hash or text" />
            {params.get('q') && <button type="button" className="link" onClick={() => { setQ(''); set({ q: null }); }}>Clear</button>}
          </form>
          <a className="btn sm" href={`${BASE}/api/events/export?${fq}`} download><Icon name="download" size={13} />Download CSV</a>
        </div>
      </div>

      <div className="toolbar" style={{ marginTop: -4 }}>
        <div className="row wrap" style={{ gap: 8 }}>
          <label className="sr-only" htmlFor="ev-dev">Device</label>
          <select id="ev-dev" className="input sm filter-select" value={params.get('device') || ''} onChange={(ev) => set({ device: ev.target.value })}>
            <option value="">All devices</option>
            {options.data?.devices.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
          </select>
          <label className="sr-only" htmlFor="ev-grp">Group</label>
          <select id="ev-grp" className="input sm filter-select" value={params.get('group') || ''} onChange={(ev) => set({ group: ev.target.value })}>
            <option value="">All groups</option>
            {options.data?.groups.map((g) => <option key={g} value={g}>{g}</option>)}
          </select>
          <label className="sr-only" htmlFor="ev-type">Add an event type</label>
          <select id="ev-type" className="input sm filter-select" value="" onChange={(ev) => addType(ev.target.value)}>
            <option value="">{types.length ? 'Add an event type' : 'All event types'}</option>
            {options.data?.types.filter((t) => !types.includes(t.key)).map((t) => <option key={t.key} value={t.key}>{t.name} ({t.count.toLocaleString()})</option>)}
          </select>
          <div className="seg" role="group" aria-label="In an alert">
            {[['any', 'Any'], ['yes', 'In an alert'], ['no', 'Not in one']].map(([k, label]) => <button key={k} type="button" className={inAlert === k ? 'on' : ''} onClick={() => set({ in_alert: k === 'any' ? null : k })}>{label}</button>)}
          </div>
        </div>
        <div className="row wrap" style={{ gap: 6 }}>
          {SEVS.map((k) => (
            <button key={k} type="button" className={`chip${sev.includes(String(k)) ? ' on' : ''}`} aria-pressed={sev.includes(String(k))} onClick={() => toggleSev(k)}>
              <i className="chip-dot" style={{ background: KASPERSKY_COLOR[k] }} />{KASPERSKY_SEV[k]}
              {summary.data && <span className="n">{summary.data.by_severity[String(k)].toLocaleString()}</span>}
            </button>
          ))}
        </div>
      </div>
      {(types.length > 0 || filtered) && (
        <div className="row wrap" style={{ gap: 6, margin: '-4px 0 12px' }}>
          {types.map((t) => (
            <span key={t} className="chip sm on">{typeName[t] || t.split('|').slice(1).join('|')}
              <button type="button" className="link" aria-label="Remove this type" onClick={() => set({ type: types.filter((x) => x !== t) })}><Icon name="x" size={11} /></button></span>
          ))}
          {filtered && <button type="button" className="link small" onClick={() => { setQ(''); setParams(range === '24h' ? {} : { range }, { replace: true }); }}>Clear all filters</button>}
        </div>
      )}

      <section className="card ev-summary" aria-label="Events over time">
        {!summary.data && !summary.error && <Loader text="Counting events" />}
        {summary.error && <div className="card-b"><div className="notice error">{summary.error}</div></div>}
        {summary.data && (
          <div className="ev-grid">
            <div className="ev-chart-box">
              <div className="card-h" style={{ padding: '0 0 8px' }}><h2><Icon name="events" size={15} color="var(--accent)" />{summary.data.total.toLocaleString()} events<span className="faint">by {summary.data.unit}</span></h2></div>
              {summary.data.total ? <Chart s={summary.data} onPick={pickBucket} /> : <Empty text="No events in this range." />}
            </div>
            <div className="ev-tops">
              <h3>Top event types</h3>
              {summary.data.top_types.map((t) => (
                <button key={t.key} type="button" className="ev-top" onClick={() => addType(t.key)} title={t.name}><span className="ell">{t.name}</span><b>{t.count.toLocaleString()}</b></button>
              ))}
              <h3>Top devices</h3>
              {summary.data.top_devices.map((d) => (
                <button key={d.id} type="button" className="ev-top" onClick={() => set({ device: d.id })}><span className="ell">{d.name}</span><b>{d.count.toLocaleString()}</b></button>
              ))}
              {!summary.data.top_devices.length && <span className="small faint">None</span>}
            </div>
          </div>
        )}
      </section>

      <section className="card" aria-label="Event list">
        {list.error && <div className="card-b"><div className="notice error">{list.error}</div></div>}
        {!list.data && !list.error && <Loader text="Loading events" />}
        {list.data && list.data.items.length === 0 && <Empty text="No events match." />}
        {list.data && list.data.items.length > 0 && (
          <table className="table ev-table">
            <colgroup><col style={{ width: 92 }} /><col style={{ width: 160 }} /><col /><col style={{ width: 104 }} /><col style={{ width: 86 }} /></colgroup>
            <thead><tr><th>Time</th><th>Device</th><th>Event</th><th>Kaspersky</th><th>Alert</th></tr></thead>
            <tbody>
              {list.data.items.map((e, k) => (
                <Fragment key={e.id}>
                  {(k === 0 || dayKey(list.data.items[k - 1].time, tz) !== dayKey(e.time, tz)) && (
                    <tr className="day-row"><td colSpan={5}>{dayTitle(e.time, tz)}</td></tr>
                  )}
                  <tr className={`click${String(e.id) === id ? ' sel' : ''}`} tabIndex={0} onClick={() => set({ id: String(e.id) })} onKeyDown={(ev) => { if (ev.key === 'Enter') set({ id: String(e.id) }); }}>
                    <td className="mono small">{timeOf(e.time, tz)}</td>
                    <td><Device name={e.subject_device_name || e.reporter_device_name || '–'} /></td>
                    <td>
                      <div className="t1 ell" title={e.name}>{e.name || e.event_type}</div>
                      <div className="t2 ell">{[e.threat_name, e.object_name, e.task_name, e.user_name].filter(Boolean).join(' · ') || <span className="faint">{e.event_type}</span>}</div>
                    </td>
                    <td><KSev value={e.vendor_severity} /></td>
                    <td>{e.alert_id ? (user.pages.includes('alerts')
                      ? <Link className="key link" to={`/alerts?status=all&id=${e.alert_id}`} onClick={(ev) => ev.stopPropagation()}>{alrKey(e.alert_id)}</Link>
                      : <span className="key">{alrKey(e.alert_id)}</span>) : <span className="faint">–</span>}</td>
                  </tr>
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
        {list.data && <Pager page={list.data.page} size={list.data.size} total={list.data.total} count={list.data.items.length} onPage={(n) => { set({ page: String(n) }); window.scrollTo({ top: 0 }); }} />}
      </section>
      {list.data && list.data.total >= 10000 && <p className="hint">Download CSV takes the newest 10,000 events of this filter.</p>}
      {id && <Detail id={id} tz={tz} onClose={() => set({ id: null })} />}
    </>
  );
}

