import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { TAB_INFO, ago, api, incKey, plural, refreshCounts, runKey, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { ASev, Device, KSev, PageHead, Source } from '../components/Bits.jsx';
import { EventTimeline, IncidentTable } from '../components/Lists.jsx';
import { Clamp, FindingCard, Fold, Rec, Steps } from '../components/Detail.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Popup from '../components/Popup.jsx';
import SuggestedActions from '../components/Suggested.jsx';
import { useData } from '../useData.js';
import Pager from '../components/Pager.jsx';
import { toast } from '../components/Toast.jsx';

const STATUSES = [['open', 'Open'], ['closed', 'Closed'], ['all', 'All']];

function Detail({ id, onChanged, onClose }) {
  const { user } = useAuth();
  const { data: i, error, setData, reload } = useData(id ? `/incidents/${id}` : null);
  const [note, setNote] = useState('');
  const [closing, setClosing] = useState(false);
  const [msg, setMsg] = useState('');
  useEffect(() => { setNote(''); setClosing(false); setMsg(''); }, [id]);
  const canClose = user.is_admin || user.abilities.includes('close_incidents');

  async function change(action) {
    setMsg('');
    try {
      const r = await api(`/incidents/${id}/${action}`, { method: 'POST', body: action === 'close' ? { note } : {} });
      setData(r); setClosing(false); setNote(''); onChanged(); refreshCounts();
      if (action === 'close') toast('Incident closed', `${incKey(id)}: ${r.title}`);
      else toast.info('Incident reopened', `${incKey(id)} is open again.`);
    } catch (err) { setMsg(err.message); toast.error("Couldn't change the incident", err.message); }
  }

  async function decide(accept) {
    setMsg('');
    try {
      const r = await api(`/incidents/${id}/resolve/${i.resolve.id}/${accept ? 'accept' : 'dismiss'}`, { method: 'POST' });
      setData(r); onChanged(); refreshCounts();
      if (accept) toast('Closed as resolved', `${incKey(id)}: the agent was right.`);
      else toast.info('Suggestion dismissed', `${incKey(id)} stays open.`);
    } catch (err) { setMsg(err.message); toast.error("Couldn't save that", err.message); }
  }

  if (error) return <Popup label="Incident" onClose={onClose}><div className="pop-head"><div className="notice error">{error}</div></div></Popup>;
  if (!i) return <Popup label="Incident" onClose={onClose}><Loader text="Loading the incident" /></Popup>;
  // reviews of the incident itself; copies of sweep findings are shown as findings instead
  const reviews = i.verdicts.filter((x) => !x.from_sweep);
  const v = reviews[0];
  const isOpen = i.status === 'open';

  const range = i.first_seen && i.last_seen && when(i.first_seen) !== when(i.last_seen) ? `${when(i.first_seen)} → ${when(i.last_seen)}` : when(i.last_seen);
  return (
    <Popup label={`${incKey(i.id)}: ${i.title}`} onClose={onClose}>
      <div className="pop-head">
        <div className="pop-chips">
          <span className="key">{incKey(i.id)}</span>
          {isOpen ? <span className="badge accent"><span className="dot" />Open</span> : <span className="badge ok"><span className="dot" />Closed</span>}
          <KSev value={i.vendor_severity} />
          <ASev value={i.agent_severity} short />
        </div>
        <h2 className="d-title">{i.title}</h2>
        <div className="pop-meta">
          <Source tab={i.tab} />
          {i.device_names.length > 0 && <Device name={i.device_names.join(', ')} size={13} />}
          <span><Icon name="clock" size={13} />{range}</span>
          <span><Icon name="events" size={13} />{plural(i.event_count, 'event')}</span>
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
            <Fold label="Related incidents" count={v.links.length}>
              <div className="mini-list">
                {v.links.map((l) => (
                  <Link key={l.incident_id} to={`/incidents?status=all&id=${l.incident_id}`} className="mini-item">
                    <span className="key">{incKey(l.incident_id)}</span><span className="grow muted">{l.reason}</span><Icon name="chevron" size={13} color="var(--faint)" />
                  </Link>
                ))}
              </div>
            </Fold>
          )}
        </div>
      )}
      {i.findings.length > 0 && (
        <div className="section">
          <h3><Icon name="spark" size={14} color="var(--accent)" />Agent findings<span className="faint">{i.findings.length}</span></h3>
          {i.findings.map((f) => (
            <FindingCard key={f.id} f={f} meta={<Link className="link" to={`/sweeps?id=${f.run_id}`}>{runKey(f.run_id)} · {ago(f.started_at)}</Link>} />
          ))}
        </div>
      )}
      {!v && i.findings.length === 0 && <div className="section"><p className="hint">The agent hasn't reviewed this incident yet.</p></div>}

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
        ) : <EventTimeline events={i.events} showDevice={i.device_names.length > 1} empty="No events. The agent's sweep found this." />}
      </div>
      </div>

      {canClose && (
        <div className="pop-foot">
          {closing ? (
            <form className="close-form" onSubmit={(e) => { e.preventDefault(); change('close'); }}>
              <input className="input" autoFocus value={note} onChange={(e) => setNote(e.target.value)} aria-label="Why is it closed? (optional)"
                placeholder="Why is it closed? Optional, kept in the change log" />
              <button className="btn danger"><Icon name="check" size={14} />Close incident</button>
              <button type="button" className="btn quiet" onClick={() => setClosing(false)}>Cancel</button>
            </form>
          ) : (
            <>
              <span className="small faint grow">{isOpen ? 'Done with it? Close it so it leaves the open list.' : 'Closed incidents stay here for the record.'}</span>
              {isOpen
                ? <button type="button" className="btn danger" onClick={() => setClosing(true)}><Icon name="check" size={14} />Close incident</button>
                : <button type="button" className="btn" onClick={() => change('reopen')}><Icon name="refresh" size={14} />Reopen</button>}
            </>
          )}
          {msg && <div className="notice error" style={{ flexBasis: '100%' }}>{msg}</div>}
        </div>
      )}
    </Popup>
  );
}

export default function Incidents() {
  const [params, setParams] = useSearchParams();
  const tab = params.get('tab') || 'all';
  const status = params.get('status') || 'open';
  const id = params.get('id');
  const [q, setQ] = useState(params.get('q') || '');
  const resolved = params.get('resolved') === '1';
  const page = Number(params.get('page')) || 1;
  const type = params.get('type') || '';
  const device = params.get('device') || '';
  const path = `/incidents?tab=${tab}&status=${status}&q=${encodeURIComponent(params.get('q') || '')}${resolved ? '&resolved=1' : ''}`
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
  const all = counts ? counts.rules + counts.kaspersky + counts.agent : null;
  return (
    <>
      <PageHead title="Incidents" />
      <div className="toolbar">
        <div className="row wrap" style={{ gap: 8 }}>
          <div className="seg" role="group" aria-label="Status">
            {STATUSES.map(([k, label]) => <button key={k} type="button" className={status === k ? 'on' : ''} onClick={() => set({ status: k, id: null, resolved: k === 'closed' ? null : params.get('resolved') })}>{label}</button>)}
          </div>
          <button type="button" className={`chip${tab === 'all' ? ' on' : ''}`} onClick={() => set({ tab: null, id: null })}>All sources{all != null && <span className="n">{all}</span>}</button>
          {['kaspersky', 'rules', 'agent'].filter((k) => k !== 'rules' || counts?.rules > 0 || tab === 'rules').map((k) => (
            <button key={k} type="button" className={`chip${tab === k ? ' on' : ''}`} aria-pressed={tab === k} onClick={() => set({ tab: tab === k ? null : k, id: null })}>
              <Icon name={TAB_INFO[k].icon} size={13} color={TAB_INFO[k].color} />{TAB_INFO[k].plural}{counts && <span className="n">{counts[k]}</span>}
            </button>
          ))}
          {status !== 'closed' && (counts?.resolved > 0 || resolved) && (
            <button type="button" className={`chip resolved-chip${resolved ? ' on' : ''}`} aria-pressed={resolved} onClick={() => set({ resolved: resolved ? null : '1', id: null })}
              title="Open incidents the agent thinks are resolved">
              <Icon name="check" size={13} color="var(--ok)" />Looks resolved{counts && <span className="n">{counts.resolved}</span>}
            </button>
          )}
        </div>
        <div className="row" style={{ gap: 8 }}>
          <label htmlFor="ftype" className="sr-only">Event type</label>
          <select id="ftype" className="input sm filter-select" value={type} onChange={(e) => set({ type: e.target.value, id: null })}>
            <option value="">All event types</option>
            {type && !data?.types.some((t) => t.name === type) && <option value={type}>{type}</option>}
            {data?.types.map((t) => <option key={t.name} value={t.name}>{t.name} ({t.count})</option>)}
          </select>
          <label htmlFor="fdev" className="sr-only">Device</label>
          <select id="fdev" className="input sm filter-select" value={device} onChange={(e) => set({ device: e.target.value, id: null })}>
            <option value="">All devices</option>
            {device && !data?.devices.some((d) => d.id === device) && <option value={device}>{device}</option>}
            {data?.devices.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.count})</option>)}
          </select>
        <form className="search" style={{ width: 260 }} onSubmit={(e) => { e.preventDefault(); set({ q: q.trim(), id: null }); }}>
          <Icon name="search" size={14} />
          <label htmlFor="q" className="sr-only">Search incidents</label>
          <input id="q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, device or key" />
          {params.get('q') && <button type="button" className="link" onClick={() => { setQ(''); set({ q: null, id: null }); }}>Clear</button>}
        </form>
        </div>
      </div>

      <section className="card" aria-label="Incident list">
        {error && <div className="card-b"><div className="notice error">{error}</div></div>}
        {!data && !error && <Loader text="Loading incidents" />}
        {data && (
          <IncidentTable items={data.items} byDay selected={id} onPick={(r) => set({ id: String(r.id) })}
            empty={resolved ? 'No open incidents look resolved.' : status === 'open' ? 'No open incidents here.' : 'Nothing found.'} />
        )}
        {data && <Pager page={data.page} size={data.size} total={data.total} count={data.items.length} onPage={(n) => { set({ page: String(n) }); window.scrollTo({ top: 0 }); }} />}
      </section>
      {id && <Detail id={id} onChanged={reload} onClose={() => set({ id: null })} />}
    </>
  );
}
