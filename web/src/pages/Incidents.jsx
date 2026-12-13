import { Fragment, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { LEVEL_COLOR, ago, alrKey, api, hasAbility, incKey, plural, refreshCounts, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Device, Empty, Level, PageHead } from '../components/Bits.jsx';
import { Clamp, Fold } from '../components/Detail.jsx';
import Confirm from '../components/Confirm.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Pager from '../components/Pager.jsx';
import Popup from '../components/Popup.jsx';
import { toast } from '../components/Toast.jsx';
import { useData } from '../useData.js';

// Incidents (batch 6, 12/13): the real security problems. The incident agent opens them from its alert
// reviews (or suggests them, in "suggest" mode); an analyst can also move an alert into one.
const STATUSES = [['open', 'Open'], ['closed', 'Closed'], ['all', 'All']];
const who = (by) => (by === 'agent' ? 'the incident agent' : by);

// The agent's suggestions, waiting for a person ("suggest" mode).
export function SuggestionCard({ s, levels, canManage, onDone }) {
  const [busy, setBusy] = useState(false);
  async function decide(accept) {
    setBusy(true);
    try {
      const r = await api(`/incidents/suggestions/${s.id}/${accept ? 'accept' : 'dismiss'}`, { method: 'POST' });
      refreshCounts();
      if (accept) toast('Incident updated', `${alrKey(s.alert_id)} is in ${incKey(r.incident_id)}.`);
      else toast.info('Suggestion dismissed', `${alrKey(s.alert_id)} stays an alert.`);
      onDone();
    } catch (err) { toast.error("Couldn't save that", err.message); } finally { setBusy(false); }
  }
  return (
    <div className="sug-card">
      <span className="q-icon" style={{ '--c': LEVEL_COLOR[s.level] }}><Icon name="spark" size={15} /></span>
      <div className="col grow" style={{ gap: 3, minWidth: 0 }}>
        <span className="small faint">The agent suggests {s.incident_id ? <>adding it to <b>{incKey(s.incident_id)}</b> {s.incident_title}</> : 'a new incident'}</span>
        <b className="ell">{s.incident_id ? s.alert_title : s.title}</b>
        <span className="small muted"><Link className="link accent" to={`/alerts?status=all&id=${s.alert_id}`}>{alrKey(s.alert_id)}</Link> · {(s.device_names || []).join(', ')} · {ago(s.created_at)}</span>
        <span className="small soft">{s.reason}</span>
      </div>
      <Level value={s.level} names={levels} />
      {canManage && (
        <span className="row" style={{ gap: 6, flex: 'none' }}>
          <button type="button" className="btn sm primary" disabled={busy} onClick={() => decide(true)}><Icon name="check" size={14} />Accept</button>
          <button type="button" className="btn sm quiet" disabled={busy} onClick={() => decide(false)}>Dismiss</button>
        </span>
      )}
    </div>
  );
}

function Detail({ id, onChanged, onClose }) {
  const { user } = useAuth();
  const { data: i, error, setData, reload } = useData(id ? `/incidents/${id}` : null);
  const [closing, setClosing] = useState(null); // { note, alerts }
  const [editing, setEditing] = useState(null); // title being edited
  const [removing, setRemoving] = useState(null);
  useEffect(() => { setClosing(null); setEditing(null); setRemoving(null); }, [id]);
  const canManage = hasAbility(user, 'manage_incidents');
  const canCloseAlerts = hasAbility(user, 'close_alerts');

  async function call(path, body, done, method = 'POST') {
    try {
      const r = await api(`/incidents/${id}${path}`, { method, body: body || {} });
      setData(r); onChanged(); refreshCounts(); if (done) toast(...done);
      return true;
    } catch (err) { toast.error("Couldn't change the incident", err.message); return false; }
  }

  if (error) return <Popup label="Incident" onClose={onClose}><div className="pop-head"><div className="notice error">{error}</div></div></Popup>;
  if (!i) return <Popup label="Incident" onClose={onClose}><Loader text="Loading the incident" /></Popup>;
  const isOpen = i.status === 'open';
  const range = i.first_seen && i.last_seen && when(i.first_seen) !== when(i.last_seen) ? `${when(i.first_seen)} → ${when(i.last_seen)}` : when(i.last_seen || i.created_at);
  const openAlerts = i.alerts.filter((a) => a.status === 'open').length;
  const reviewOf = Object.fromEntries(i.reviews.map((r) => [r.alert_id, r]));

  return (
    <Popup label={`${incKey(i.id)}: ${i.title}`} onClose={onClose}>
      <div className="pop-head">
        <div className="pop-chips">
          <span className="key">{incKey(i.id)}</span>
          {isOpen ? <span className="badge accent"><span className="dot" />Open</span> : <span className="badge ok"><span className="dot" />Closed</span>}
          {canManage ? (
            <select className="input sm level-select" aria-label="Level" value={i.level} style={{ '--c': LEVEL_COLOR[i.level] }}
              onChange={(e) => call('', { level: Number(e.target.value) }, ['Level changed', `${incKey(i.id)} is now ${i.levels[Number(e.target.value) - 1].name}.`], 'PATCH')}>
              {i.levels.map((lv) => <option key={lv.n} value={lv.n}>{lv.name}</option>)}
            </select>
          ) : <Level value={i.level} names={i.levels} />}
          <span className="small faint">level set by {who(i.level_by)}</span>
        </div>
        {editing !== null ? (
          <form className="row" style={{ gap: 8, marginTop: 6 }} onSubmit={async (e) => { e.preventDefault(); if (await call('', { title: editing }, null, 'PATCH')) setEditing(null); }}>
            <input className="input grow" autoFocus value={editing} maxLength={300} onChange={(e) => setEditing(e.target.value)} aria-label="Title" />
            <button className="btn sm primary">Save</button>
            <button type="button" className="btn sm quiet" onClick={() => setEditing(null)}>Cancel</button>
          </form>
        ) : (
          <h2 className="d-title">{i.title}{canManage && <button type="button" className="icon-btn" style={{ marginLeft: 6 }} aria-label="Edit the title" onClick={() => setEditing(i.title)}><Icon name="edit" size={14} /></button>}</h2>
        )}
        <div className="pop-meta">
          {i.device_names.length > 0 && <Device name={i.device_names.join(', ')} size={13} />}
          <span><Icon name="clock" size={13} />{range}</span>
          <span><Icon name="alerts" size={13} />{plural(i.alert_count, 'alert')}</span>
          <span><Icon name={i.created_by === 'agent' ? 'spark' : 'user'} size={13} />Opened by {who(i.created_by)}, {ago(i.created_at)}</span>
        </div>
      </div>

      <div className="pop-one">
        {!isOpen && <div className="section"><div className="notice ok">Closed by {i.closed_by || 'someone'}, {when(i.closed_at)}{i.close_note ? `: ${i.close_note}` : '.'}</div></div>}
        {i.reason && (
          <div className="section">
            <h3><Icon name="spark" size={14} color="var(--accent)" />Why it is an incident</h3>
            <Clamp text={i.reason} />
          </div>
        )}
        {i.suggestions.length > 0 && (
          <div className="section">
            <h3><Icon name="inbox" size={14} color="var(--accent)" />Suggested by the agent<span className="faint">{i.suggestions.length}</span></h3>
            {i.suggestions.map((s) => <SuggestionCard key={s.id} s={s} levels={i.levels} canManage={canManage} onDone={reload} />)}
          </div>
        )}
        <div className="section">
          <h3><Icon name="alerts" size={14} color="var(--faint)" />Its alerts<span className="faint">{i.alerts.length}</span></h3>
          {i.alerts.length === 0 ? <Empty text="No alerts left in this incident." /> : (
            <div className="inc-alerts">
              {i.alerts.map((a) => (
                <div key={a.id} className={`inc-alert${a.status === 'closed' ? ' closed' : ''}`}>
                  <div className="row" style={{ gap: 10, alignItems: 'flex-start' }}>
                    <Link className="key link" to={`/alerts?status=all&id=${a.id}`}>{alrKey(a.id)}</Link>
                    <div className="col grow" style={{ gap: 3, minWidth: 0 }}>
                      <Link className="t1 ell link-plain" to={`/alerts?status=all&id=${a.id}`} title={a.title}>{a.title}</Link>
                      <span className="small faint">{a.device_names.join(', ')} · {plural(a.event_count, 'event')} · {a.status} · added by {who(a.added_by)}, {ago(a.added_at)}</span>
                      {a.added_reason && <span className="small soft">{a.added_reason}</span>}
                      {reviewOf[a.id] && <Fold label="The agent's review" count={null}><p className="small soft" style={{ margin: 0 }}>{reviewOf[a.id].summary}</p></Fold>}
                    </div>
                    {canManage && <button type="button" className="btn sm quiet" onClick={() => setRemoving(a)} title="Take this alert out of the incident"><Icon name="minus" size={13} />Take out</button>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {canManage && (
        <div className="pop-foot">
          {closing ? (
            <form className="close-form" onSubmit={async (e) => { e.preventDefault(); if (await call('/close', { note: closing.note, close_alerts: closing.alerts }, ['Incident closed', `${incKey(i.id)}: ${i.title}`])) setClosing(null); }}>
              <input className="input" autoFocus value={closing.note} onChange={(e) => setClosing({ ...closing, note: e.target.value })} aria-label="Why is it closed? (optional)"
                placeholder="Why is it closed? Optional, kept in the change log" />
              {openAlerts > 0 && canCloseAlerts && (
                <label className="radio-row small" style={{ whiteSpace: 'nowrap' }}><input type="checkbox" checked={closing.alerts} onChange={(e) => setClosing({ ...closing, alerts: e.target.checked })} />Close its {plural(openAlerts, 'open alert')}</label>
              )}
              <button className="btn danger"><Icon name="check" size={14} />Close</button>
              <button type="button" className="btn quiet" onClick={() => setClosing(null)}>Cancel</button>
            </form>
          ) : (
            <>
              <span className="small faint grow">{isOpen ? 'Dealt with? Close it; new events on its alerts can bring it back.' : 'Closed incidents stay here for the record.'}</span>
              {isOpen
                ? <button type="button" className="btn danger" onClick={() => setClosing({ note: '', alerts: false })}><Icon name="check" size={14} />Close incident</button>
                : <button type="button" className="btn" onClick={() => call('/reopen', {}, ['Incident reopened', `${incKey(i.id)} is open again.`])}><Icon name="refresh" size={14} />Reopen</button>}
            </>
          )}
        </div>
      )}
      {removing && (
        <Confirm title="Take the alert out?" yes="Take it out"
          text={`${alrKey(removing.id)} stays an alert; it is no longer part of ${incKey(i.id)}.`}
          onYes={async () => { if (await call(`/remove/${removing.id}`, {}, ['Alert taken out', `${alrKey(removing.id)} left ${incKey(i.id)}.`])) setRemoving(null); }}
          onNo={() => setRemoving(null)} />
      )}
    </Popup>
  );
}

function IncidentTable({ items, levels, selected, onPick, empty }) {
  if (!items.length) return <Empty text={empty} />;
  return (
    <table className="table closed-rows">
      <colgroup><col style={{ width: 82 }} /><col /><col style={{ width: 170 }} /><col style={{ width: 100 }} /><col style={{ width: 90 }} /><col style={{ width: 128 }} /></colgroup>
      <thead><tr><th>Key</th><th>Incident</th><th>Devices</th><th>Level</th><th className="right">Alerts</th><th className="right">Updated</th></tr></thead>
      <tbody>
        {items.map((i) => (
          <Fragment key={i.id}>
            <tr className={`click${String(i.id) === String(selected) ? ' sel' : ''}${i.status === 'closed' ? ' closed' : ''}`} tabIndex={0}
              onClick={() => onPick(i)} onKeyDown={(e) => { if (e.key === 'Enter') onPick(i); }}>
              <td className="key">{incKey(i.id)}</td>
              <td>
                <div className="t1 ell" title={i.title}>{i.title}</div>
                <div className="t2">
                  <span className="src"><Icon name={i.created_by === 'agent' ? 'spark' : 'user'} size={13} color="var(--faint)" />{i.created_by === 'agent' ? 'Incident agent' : i.created_by}</span>
                  {i.status === 'closed' && <span className="status"><i style={{ background: 'var(--ok)' }} />Closed</span>}
                </div>
              </td>
              <td><Device name={i.device_names.join(', ') || '–'} /></td>
              <td><Level value={i.level} names={levels} /></td>
              <td className="right">{i.alert_count}</td>
              <td className="when" title={i.last_seen}>{ago(i.last_seen || i.created_at)}</td>
            </tr>
          </Fragment>
        ))}
      </tbody>
    </table>
  );
}

export default function Incidents() {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const status = params.get('status') || 'open';
  const id = params.get('id');
  const level = params.get('level') || '';
  const device = params.get('device') || '';
  const page = Number(params.get('page')) || 1;
  const showSuggestions = params.get('view') === 'suggested';
  const [q, setQ] = useState(params.get('q') || '');
  const path = `/incidents?status=${status}&level=${level}&device=${encodeURIComponent(device)}&q=${encodeURIComponent(params.get('q') || '')}&page=${page}`;
  const { data, error, reload } = useData(path, 60);
  const sugg = useData(showSuggestions ? '/incidents/suggestions' : null, 60);
  useEffect(() => { if (data) refreshCounts(); }, [data]);
  const set = (changes) => {
    const next = new URLSearchParams(params);
    if (!('page' in changes) && !('id' in changes && Object.keys(changes).length === 1)) next.delete('page');
    Object.entries(changes).forEach(([k, v]) => (v ? next.set(k, v) : next.delete(k)));
    setParams(next, { replace: true });
  };
  const levels = data?.levels;
  const canManage = hasAbility(user, 'manage_incidents');
  const total = data ? Object.values(data.by_level).reduce((a, b) => a + b, 0) : null;

  return (
    <>
      <PageHead title="Incidents" />
      <div className="toolbar">
        <div className="row wrap" style={{ gap: 8 }}>
          <div className="seg" role="group" aria-label="Status">
            {STATUSES.map(([k, label]) => <button key={k} type="button" className={status === k && !showSuggestions ? 'on' : ''} onClick={() => set({ status: k, id: null, view: null })}>{label}</button>)}
          </div>
          {!showSuggestions && <button type="button" className={`chip${!level ? ' on' : ''}`} onClick={() => set({ level: null })}>All levels{total != null && <span className="n">{total}</span>}</button>}
          {!showSuggestions && levels && [4, 3, 2, 1].map((n) => (
            <button key={n} type="button" className={`chip${level === String(n) ? ' on' : ''}`} aria-pressed={level === String(n)} onClick={() => set({ level: level === String(n) ? null : String(n) })}>
              <i className="chip-dot" style={{ background: LEVEL_COLOR[n] }} />{levels[n - 1].name}<span className="n">{data.by_level[String(n)]}</span>
            </button>
          ))}
          {(data?.suggestions > 0 || showSuggestions) && (
            <button type="button" className={`chip${showSuggestions ? ' on' : ''}`} aria-pressed={showSuggestions} onClick={() => set({ view: showSuggestions ? null : 'suggested', id: null })}>
              <Icon name="spark" size={13} color="var(--accent)" />Suggested by the agent<span className="n">{data?.suggestions ?? ''}</span>
            </button>
          )}
        </div>
        {!showSuggestions && (
          <div className="row" style={{ gap: 8 }}>
            <label htmlFor="idev" className="sr-only">Device</label>
            <select id="idev" className="input sm filter-select" value={device} onChange={(e) => set({ device: e.target.value, id: null })}>
              <option value="">All devices</option>
              {data?.devices.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.count})</option>)}
            </select>
            <form className="search" style={{ width: 240 }} onSubmit={(e) => { e.preventDefault(); set({ q: q.trim(), id: null }); }}>
              <Icon name="search" size={14} />
              <label htmlFor="iq" className="sr-only">Search incidents</label>
              <input id="iq" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, device or key" />
              {params.get('q') && <button type="button" className="link" onClick={() => { setQ(''); set({ q: null, id: null }); }}>Clear</button>}
            </form>
          </div>
        )}
      </div>

      {showSuggestions ? (
        <section className="card" aria-label="Suggested by the agent">
          <div className="card-b col" style={{ gap: 8 }}>
            <p className="hint" style={{ margin: 0 }}>The incident agent is in "suggest" mode (Settings → Incident agent): what it would open waits here for a person.</p>
            {!sugg.data && <Loader text="Loading suggestions" />}
            {sugg.data?.items.length === 0 && <Empty text="Nothing waiting." />}
            {sugg.data?.items.map((s) => <SuggestionCard key={s.id} s={s} levels={levels} canManage={canManage} onDone={() => { sugg.reload(); reload(); }} />)}
          </div>
        </section>
      ) : (
        <section className="card" aria-label="Incident list">
          {error && <div className="card-b"><div className="notice error">{error}</div></div>}
          {!data && !error && <Loader text="Loading incidents" />}
          {data && <IncidentTable items={data.items} levels={levels} selected={id} onPick={(r) => set({ id: String(r.id) })}
            empty={status === 'open' ? 'No open incidents. The incident agent opens one when an alert is a real problem.' : 'Nothing found.'} />}
          {data && <Pager page={data.page} size={data.size} total={data.total} count={data.items.length} onPage={(n) => { set({ page: String(n) }); window.scrollTo({ top: 0 }); }} />}
        </section>
      )}
      {id && <Detail id={id} onChanged={reload} onClose={() => set({ id: null })} />}
    </>
  );
}

