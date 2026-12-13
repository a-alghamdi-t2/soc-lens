import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ago, api, alrKey, hasAbility, incKey, plural, refreshCounts, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Device, KSev, Level, PageHead, TypeTag } from '../components/Bits.jsx';
import { SuggestionCard } from './Incidents.jsx';
import Confirm from '../components/Confirm.jsx';
import { EventTimeline, AlertTable } from '../components/Lists.jsx';
import { Clamp, Fold, Rec, Steps } from '../components/Detail.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Popup from '../components/Popup.jsx';
import SuggestedActions from '../components/Suggested.jsx';
import { useData } from '../useData.js';
import Pager from '../components/Pager.jsx';
import { toast } from '../components/Toast.jsx';

const STATUSES = [['open', 'Open'], ['closed', 'Closed'], ['all', 'All']];

// The alert's incident (batch 6): where it is, what the agent decided, and "Move to incident".
function IncidentPart({ alert, canManage, onChanged }) {
  const inc = alert.incident;
  const [moving, setMoving] = useState(null); // { target: 'new' | id, title, level, reason }
  if (!inc) return null;
  const d = inc.decision;
  const levels = inc.levels;
  async function move() {
    try {
      const body = moving.target === 'new' ? { title: moving.title, level: Number(moving.level), reason: moving.reason }
        : { incident_id: Number(moving.target), reason: moving.reason };
      const r = await api(`/alerts/${alert.id}/incident`, { method: 'POST', body });
      setMoving(null); onChanged(); refreshCounts();
      toast('Moved to an incident', `${alrKey(alert.id)} is in ${incKey(r.id)}: ${r.title}.`);
    } catch (err) { toast.error("Couldn't move it", err.message); }
  }
  const choices = inc.choices.filter((c) => c.id !== inc.current?.id);
  return (
    <div className="section">
      <h3><Icon name="shield" size={14} color="var(--accent)" />Incident</h3>
      {inc.current ? (
        <div className="row" style={{ gap: 10 }}>
          <Link className="key link" to={`/incidents?status=all&id=${inc.current.id}`}>{incKey(inc.current.id)}</Link>
          <Link className="grow ell link-plain" to={`/incidents?status=all&id=${inc.current.id}`}>{inc.current.title}</Link>
          <Level value={inc.current.level} names={levels} />
          {inc.current.status === 'closed' && <span className="status"><i style={{ background: 'var(--ok)' }} />Closed</span>}
        </div>
      ) : <p className="hint" style={{ margin: 0 }}>Not part of an incident.</p>}
      {d && (
        <p className="small soft" style={{ margin: '8px 0 0' }}>
          <b>The agent:</b> {d.is_incident ? `an incident${d.level ? ` (${levels[d.level - 1]?.name})` : ''}` : 'not an incident'}. {d.reason}
        </p>
      )}
      {inc.suggestion && <div style={{ marginTop: 8 }}><SuggestionCard s={inc.suggestion} levels={levels} canManage={canManage} onDone={onChanged} /></div>}
      {canManage && (
        <div style={{ marginTop: 10 }}>
          <button type="button" className="btn sm" onClick={() => setMoving({ target: choices.length ? String(choices[0].id) : 'new', title: alert.title, level: d?.level || 2, reason: '' })}>
            <Icon name="shield" size={13} />{inc.current ? 'Move to another incident' : 'Move to incident'}
          </button>
        </div>
      )}
      {moving && (
        <Confirm title="Move to incident" yes={moving.target === 'new' ? 'Open the incident' : 'Move it'} onYes={move} onNo={() => setMoving(null)}
          text={`${alrKey(alert.id)} becomes part of ${moving.target === 'new' ? 'a new incident' : incKey(moving.target)}. The change is in the change log.`}>
          <div className="col" style={{ gap: 8 }}>
            <label className="sr-only" htmlFor="mv-target">Incident</label>
            <select id="mv-target" className="input" value={moving.target} onChange={(e) => setMoving({ ...moving, target: e.target.value })}>
              <option value="new">A new incident</option>
              {choices.map((c) => <option key={c.id} value={c.id}>{incKey(c.id)} · {levels[c.level - 1]?.name} · {c.title}</option>)}
            </select>
            {moving.target === 'new' && (
              <div className="row" style={{ gap: 8 }}>
                <input className="input grow" value={moving.title} maxLength={300} aria-label="Title" placeholder="Title" onChange={(e) => setMoving({ ...moving, title: e.target.value })} />
                <select className="input" style={{ width: 130 }} aria-label="Level" value={moving.level} onChange={(e) => setMoving({ ...moving, level: e.target.value })}>
                  {levels.map((lv) => <option key={lv.n} value={lv.n}>{lv.name}</option>)}
                </select>
              </div>
            )}
            <input className="input" value={moving.reason} maxLength={2000} aria-label="Why (optional)" placeholder="Why? Optional, shown on the incident" onChange={(e) => setMoving({ ...moving, reason: e.target.value })} />
          </div>
        </Confirm>
      )}
    </div>
  );
}

function Detail({ id, onChanged, onClose }) {
  const { user } = useAuth();
  const { data: i, error, setData, reload } = useData(id ? `/alerts/${id}` : null);
  const [note, setNote] = useState('');
  const [closing, setClosing] = useState(false);
  const [msg, setMsg] = useState('');
  useEffect(() => { setNote(''); setClosing(false); setMsg(''); setIgnoring(null); }, [id]);

  async function ignore() {
    try {
      const r = await api(`/alerts/${id}/ignore`, { method: 'POST', body: { everywhere: ignoring.everywhere, close_open: ignoring.close } });
      setIgnoring(null); reload(); onChanged(); refreshCounts();
      toast(ignoring.everywhere ? 'Type turned off' : 'Ignored on this device',
        `${i.type_name}${r.closed ? `: ${plural(r.closed, 'open alert')} closed` : ''}. Change it back in Settings, Event types.`);
    } catch (err) { toast.error("Couldn't ignore it", err.message); }
  }
  const canClose = user.is_admin || user.abilities.includes('close_alerts');
  const canTypes = hasAbility(user, 'settings_event_types');
  const [ignoring, setIgnoring] = useState(null); // { everywhere, close }

  async function change(action) {
    setMsg('');
    try {
      const r = await api(`/alerts/${id}/${action}`, { method: 'POST', body: action === 'close' ? { note } : {} });
      setData(r); setClosing(false); setNote(''); onChanged(); refreshCounts();
      if (action === 'close') toast('Alert closed', `${alrKey(id)}: ${r.title}`);
      else toast.info('Alert reopened', `${alrKey(id)} is open again.`);
    } catch (err) { setMsg(err.message); toast.error("Couldn't change the alert", err.message); }
  }

  async function decide(accept) {
    setMsg('');
    try {
      const r = await api(`/alerts/${id}/resolve/${i.resolve.id}/${accept ? 'accept' : 'dismiss'}`, { method: 'POST' });
      setData(r); onChanged(); refreshCounts();
      if (accept) toast('Closed as resolved', `${alrKey(id)}: the agent was right.`);
      else toast.info('Suggestion dismissed', `${alrKey(id)} stays open.`);
    } catch (err) { setMsg(err.message); toast.error("Couldn't save that", err.message); }
  }

  if (error) return <Popup label="Alert" onClose={onClose}><div className="pop-head"><div className="notice error">{error}</div></div></Popup>;
  if (!i) return <Popup label="Alert" onClose={onClose}><Loader text="Loading the alert" /></Popup>;
  const reviews = i.verdicts;
  const v = reviews[0];
  const isOpen = i.status === 'open';

  const range = i.first_seen && i.last_seen && when(i.first_seen) !== when(i.last_seen) ? `${when(i.first_seen)} → ${when(i.last_seen)}` : when(i.last_seen);
  return (
    <Popup label={`${alrKey(i.id)}: ${i.title}`} onClose={onClose}>
      <div className="pop-head">
        <div className="pop-chips">
          <span className="key">{alrKey(i.id)}</span>
          {isOpen ? <span className="badge accent"><span className="dot" />Open</span> : <span className="badge ok"><span className="dot" />Closed</span>}
          <KSev value={i.vendor_severity} />
        </div>
        <h2 className="d-title">{i.title}</h2>
        <div className="pop-meta">
          <TypeTag rule={i.rule_id} name={i.type_name} />
          {i.device_names.length > 0 && <Device name={i.device_names.join(', ')} size={13} />}
          <span><Icon name="clock" size={13} />{range}</span>
          <span><Icon name="events" size={13} />{plural(i.event_count, 'event')}</span>
          {user.pages.includes('events') && i.device_ids.length === 1 && i.type_key && (
            <Link className="link accent" to={`/events?device=${encodeURIComponent(i.device_ids[0])}&type=${encodeURIComponent(i.type_key)}&range=30d`}>See these events</Link>
          )}
        </div>
      </div>

      <div className="pop-one">
      {!isOpen && (
        <div className="section"><div className="notice ok">Closed by {i.closed_by || 'someone'}, {when(i.closed_at)}{i.close_note ? `: ${i.close_note}` : '.'}</div></div>
      )}
      {i.resolve && (
        <div className="section">
          <div className="resolved-banner">
            <span className="q-icon" style={{ '--c': 'var(--ok)' }}><Icon name="check" size={16} /></span>
            <div className="col grow" style={{ gap: 2 }}>
              <b>The agent thinks this is resolved</b>
              <span className="small muted">{i.resolve.reason}</span>
            </div>
            {canClose && (
              <span className="row" style={{ gap: 6, flex: 'none' }}>
                <button type="button" className="btn sm" onClick={() => decide(true)}><Icon name="check" size={14} />Close it</button>
                <button type="button" className="btn sm quiet" onClick={() => decide(false)}>Dismiss</button>
              </span>
            )}
          </div>
        </div>
      )}

      {v && (
        <div className="section">
          <h3><Icon name="spark" size={14} color="var(--accent)" />Agent review<span className="faint">{ago(v.created_at)}{reviews.length > 1 ? ` · ${plural(reviews.length, 'review')}` : ''}</span></h3>
          <Clamp text={v.summary} />
          {(v.recommended_action && v.recommended_action !== 'none') && <div><Rec value={v.recommended_action} /></div>}
          {v.timeline?.length > 0 && <Fold label="Timeline" count={v.timeline.length}><Steps timeline={v.timeline} /></Fold>}
          {v.links?.length > 0 && (
            <Fold label="Related alerts" count={v.links.length}>
              <div className="mini-list">
                {v.links.map((l) => (
                  <Link key={l.alert_id} to={`/alerts?status=all&id=${l.alert_id}`} className="mini-item">
                    <span className="key">{alrKey(l.alert_id)}</span><span className="grow muted">{l.reason}</span><Icon name="chevron" size={13} color="var(--faint)" />
                  </Link>
                ))}
              </div>
            </Fold>
          )}
        </div>
      )}
      {!v && <div className="section"><p className="hint">The agent hasn't reviewed this alert yet.</p></div>}

      <IncidentPart alert={i} canManage={hasAbility(user, 'manage_incidents')} onChanged={() => { reload(); onChanged(); }} />

      {i.actions.length > 0 && (
        <div className="section">
          <h3><Icon name="actions" size={14} color="var(--accent)" />Actions<span className="faint">{i.actions.length}</span></h3>
          <SuggestedActions items={i.actions} onChanged={reload} />
        </div>
      )}

      <div className="section">
        <h3><Icon name="events" size={14} color="var(--faint)" />Events<span className="faint">{i.events.length}</span></h3>
        {i.events.length > 5 ? (
          <>
            <EventTimeline events={i.events.slice(0, 5)} showDevice={i.device_names.length > 1} />
            <Fold label="Show all events" count={i.events.length}><EventTimeline events={i.events.slice(5)} showDevice={i.device_names.length > 1} /></Fold>
          </>
        ) : <EventTimeline events={i.events} showDevice={i.device_names.length > 1} empty="No events." />}
      </div>
      </div>

      {canClose && (
        <div className="pop-foot">
          {closing ? (
            <form className="close-form" onSubmit={(e) => { e.preventDefault(); change('close'); }}>
              <input className="input" autoFocus value={note} onChange={(e) => setNote(e.target.value)} aria-label="Why is it closed? (optional)"
                placeholder="Why is it closed? Optional, kept in the change log" />
              <button className="btn danger"><Icon name="check" size={14} />Close alert</button>
              <button type="button" className="btn quiet" onClick={() => setClosing(false)}>Cancel</button>
            </form>
          ) : (
            <>
              <span className="small faint grow">{isOpen ? 'Done with it? Close it so it leaves the open list.' : 'Closed alerts stay here for the record.'}</span>
              {i.ignore && (canTypes || i.ignore.one_device) && (i.ignore.shown && !i.ignore.ignored_on_device) && (
                <button type="button" className="btn quiet" onClick={() => setIgnoring({ everywhere: !i.ignore.one_device, close: false })}
                  title="Stop alerts of this type, everywhere or on this device"><Icon name="eye" size={14} />Always ignore</button>
              )}
              {isOpen
                ? <button type="button" className="btn danger" onClick={() => setClosing(true)}><Icon name="check" size={14} />Close alert</button>
                : <button type="button" className="btn" onClick={() => change('reopen')}><Icon name="refresh" size={14} />Reopen</button>}
            </>
          )}
          {msg && <div className="notice error" style={{ flexBasis: '100%' }}>{msg}</div>}
        </div>
      )}
      {ignoring && (
        <Confirm title="Always ignore this type?" yes={ignoring.everywhere ? 'Turn the type off' : 'Ignore on this device'}
          text={`New "${i.type_name}" events will not make alerts${ignoring.everywhere ? ' on any device' : ` on ${i.device_names[0]}`}. The events are still collected, and the change is in the change log.`}
          onYes={ignore} onNo={() => setIgnoring(null)}>
          <div className="col" style={{ gap: 6 }}>
            {i.ignore.one_device && (
              <label className="radio-row"><input type="radio" name="ign" checked={!ignoring.everywhere} onChange={() => setIgnoring({ ...ignoring, everywhere: false })} />
                <span>Only on {i.device_names[0]}</span></label>
            )}
            <label className={`radio-row${canTypes ? '' : ' off'}`} title={canTypes ? undefined : 'Needs the "Change event types" ability'}>
              <input type="radio" name="ign" disabled={!canTypes} checked={ignoring.everywhere} onChange={() => setIgnoring({ ...ignoring, everywhere: true })} />
              <span>Everywhere (turns "Show in Alerts" off for the type)</span></label>
            {(ignoring.everywhere ? i.ignore.open_everywhere : i.ignore.open_on_device) > 0 && canClose && (
              <label className="radio-row" style={{ marginTop: 4 }}><input type="checkbox" checked={ignoring.close} onChange={(e) => setIgnoring({ ...ignoring, close: e.target.checked })} />
                <span>Also close the {plural(ignoring.everywhere ? i.ignore.open_everywhere : i.ignore.open_on_device, 'open alert')} of this type{ignoring.everywhere ? '' : ' on this device'}</span></label>
            )}
          </div>
        </Confirm>
      )}
    </Popup>
  );
}

// The type dashboard (12/13): which event types the alerts are, by share of alerts, with their events.
// The 7 biggest show; the rest fold into "Other". A click filters the list by that type.
const TOP_TYPES = 7;
function TypeBoard({ types, picked, onPick }) {
  const [more, setMore] = useState(false);
  if (!types?.length) return null;
  const total = types.reduce((n, t) => n + t.alerts, 0);
  const pickedIndex = types.findIndex((t) => t.key === picked);
  const showAll = more || pickedIndex >= TOP_TYPES;
  const shown = showAll ? types : types.slice(0, TOP_TYPES);
  const rest = types.slice(TOP_TYPES);
  const row = (key, name, alerts, events, threat, onClick, on) => (
    <button key={key} type="button" className={`type-row${on ? ' on' : ''}`} onClick={onClick} aria-pressed={on} style={{ '--c': threat ? 'var(--crit)' : 'var(--accent)' }}>
      <span className="type-name ell" title={name}>{threat && <Icon name="shield" size={13} color="var(--crit)" />}{name}</span>
      <span className="type-track"><span style={{ width: `${Math.max(2, (alerts / total) * 100)}%` }} /></span>
      <span className="type-pct">{Math.round((alerts / total) * 100)}%</span>
      <span className="type-n">{plural(alerts, 'alert')} · {plural(events, 'event')}</span>
    </button>
  );
  return (
    <section className="card" aria-label="Alerts by event type">
      <div className="card-h"><h2><Icon name="events" size={15} color="var(--accent)" />By event type<span className="faint">{plural(types.length, 'type')}</span></h2>
        {picked && <button type="button" className="link" onClick={() => onPick(null)}>Show all types</button>}</div>
      <div className="type-board">
        {shown.map((t) => row(t.key, t.threat ? `Threat: ${t.name}` : t.name, t.alerts, t.events, t.threat,
          () => onPick(picked === t.key ? null : t.key), picked === t.key))}
        {!showAll && rest.length > 0 && row('other', `Other (${plural(rest.length, 'type')})`, rest.reduce((n, t) => n + t.alerts, 0),
          rest.reduce((n, t) => n + t.events, 0), false, () => setMore(true), false)}
        {showAll && rest.length > 0 && pickedIndex < TOP_TYPES && <button type="button" className="link small" style={{ justifySelf: 'start', marginTop: 4 }} onClick={() => setMore(false)}>Show fewer</button>}
      </div>
    </section>
  );
}

export default function Alerts() {
  const [params, setParams] = useSearchParams();
  const status = params.get('status') || 'open';
  const id = params.get('id');
  const [q, setQ] = useState(params.get('q') || '');
  const resolved = params.get('resolved') === '1';
  const page = Number(params.get('page')) || 1;
  const type = params.get('type') || '';
  const device = params.get('device') || '';
  const path = `/alerts?status=${status}&q=${encodeURIComponent(params.get('q') || '')}${resolved ? '&resolved=1' : ''}`
    + `&page=${page}&type=${encodeURIComponent(type)}&device=${encodeURIComponent(device)}`;
  const { data, error, reload } = useData(path, 60);
  useEffect(() => { if (data) refreshCounts(); }, [data]); // the menu number follows what this page just loaded

  // Any change of filter goes back to page 1; turning the page keeps the filters.
  const set = (changes) => {
    const next = new URLSearchParams(params);
    if (!('page' in changes) && !('id' in changes && Object.keys(changes).length === 1)) next.delete('page');
    Object.entries(changes).forEach(([k, v]) => (v ? next.set(k, v) : next.delete(k)));
    setParams(next, { replace: true });
  };

  const counts = data?.counts;
  const typeName = data?.types.find((t) => t.key === type)?.name || type.split('|').slice(1).join('|') || type;
  return (
    <>
      <PageHead title="Alerts" />
      <div className="toolbar">
        <div className="row wrap" style={{ gap: 8 }}>
          <div className="seg" role="group" aria-label="Status">
            {STATUSES.map(([k, label]) => <button key={k} type="button" className={status === k ? 'on' : ''} onClick={() => set({ status: k, id: null, resolved: k === 'closed' ? null : params.get('resolved') })}>{label}</button>)}
          </div>
          {status !== 'closed' && (counts?.resolved > 0 || resolved) && (
            <button type="button" className={`chip resolved-chip${resolved ? ' on' : ''}`} aria-pressed={resolved} onClick={() => set({ resolved: resolved ? null : '1', id: null })}
              title="Open alerts the agent thinks are resolved">
              <Icon name="check" size={13} color="var(--ok)" />Looks resolved{counts && <span className="n">{counts.resolved}</span>}
            </button>
          )}
        </div>
        <div className="row" style={{ gap: 8 }}>
          <label htmlFor="ftype" className="sr-only">Event type</label>
          <select id="ftype" className="input sm filter-select" value={type} onChange={(e) => set({ type: e.target.value, id: null })}>
            <option value="">All event types</option>
            {type && !data?.types.some((t) => t.key === type) && <option value={type}>{typeName}</option>}
            {data?.types.map((t) => <option key={t.key} value={t.key}>{t.name} ({t.alerts})</option>)}
          </select>
          <label htmlFor="fdev" className="sr-only">Device</label>
          <select id="fdev" className="input sm filter-select" value={device} onChange={(e) => set({ device: e.target.value, id: null })}>
            <option value="">All devices</option>
            {device && !data?.devices.some((d) => d.id === device) && <option value={device}>{device}</option>}
            {data?.devices.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.count})</option>)}
          </select>
        <form className="search" style={{ width: 260 }} onSubmit={(e) => { e.preventDefault(); set({ q: q.trim(), id: null }); }}>
          <Icon name="search" size={14} />
          <label htmlFor="q" className="sr-only">Search alerts</label>
          <input id="q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, device or key" />
          {params.get('q') && <button type="button" className="link" onClick={() => { setQ(''); set({ q: null, id: null }); }}>Clear</button>}
        </form>
        </div>
      </div>

      {data && <TypeBoard types={data.types} picked={type} onPick={(k) => set({ type: k, id: null })} />}

      <section className="card" aria-label="Alert list">
        {error && <div className="card-b"><div className="notice error">{error}</div></div>}
        {!data && !error && <Loader text="Loading alerts" />}
        {data && (
          <AlertTable items={data.items} byDay selected={id} onPick={(r) => set({ id: String(r.id) })}
            empty={resolved ? 'No open alerts look resolved.' : status === 'open' ? 'No open alerts here.' : 'Nothing found.'} />
        )}
        {data && <Pager page={data.page} size={data.size} total={data.total} count={data.items.length} onPage={(n) => { set({ page: String(n) }); window.scrollTo({ top: 0 }); }} />}
      </section>
      {id && <Detail id={id} onChanged={reload} onClose={() => set({ id: null })} />}
    </>
  );
}
