import { Fragment } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { incKey, plural, runKey, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { ASev, Device, Empty, PageHead } from '../components/Bits.jsx';
import { Clamp, FindingCard } from '../components/Detail.jsx';
import Icon from '../components/Icon.jsx';
import Loader, { Skeleton } from '../components/Loader.jsx';
import { DAY, dayLabel } from '../components/Lists.jsx';
import Memory from '../components/Memory.jsx';
import Popup from '../components/Popup.jsx';
import SuggestedActions from '../components/Suggested.jsx';
import { useData } from '../useData.js';
import Pager from '../components/Pager.jsx';

const STATUS = { ok: null, running: 'Still running', failed: 'Failed', skipped: 'Skipped' };

function Detail({ id, s, error, onChanged, onClose }) {
  const { user } = useAuth();
  if (error) return <Popup label="Sweep" onClose={onClose}><div className="pop-head"><div className="notice error">{error}</div></div></Popup>;
  if (!s) return <Popup label="Sweep" onClose={onClose}><Loader text="Loading the sweep" /></Popup>;
  return (
    <Popup label={`${runKey(s.id)}: sweep of ${s.device_name}`} onClose={onClose}>
      <div className="pop-head">
        <div className="pop-chips">
          <span className="key">{runKey(s.id)}</span>
          {s.findings.length ? <span className="badge warn"><span className="dot" />{plural(s.findings.length, 'finding')}</span> : <span className="badge ok"><span className="dot" />Nothing notable</span>}
          {s.status !== 'ok' && <span className="badge crit"><span className="dot" />{STATUS[s.status] || s.status}</span>}
        </div>
        <h2 className="d-title"><Device name={s.device_name} size={17} /></h2>
        <div className="pop-meta">
          <span><Icon name="clock" size={13} />{when(s.started_at)}</span>
          <span><Icon name="events" size={13} />{plural(s.event_count, 'event')} read</span>
          <span><Icon name="search" size={13} />{plural(s.tool_calls, 'lookup')}</span>
        </div>
      </div>
      <div className="pop-one">
      {s.status !== 'ok' && s.error && <div className="section"><div className="notice warn">{s.error}</div></div>}
      {s.summary && (
        <div className="section"><h3><Icon name="spark" size={14} color="var(--accent)" />Summary</h3><Clamp text={s.summary} /></div>
      )}
      {s.findings.length > 0 && (
        <div className="section">
          <h3><Icon name="spark" size={14} color="var(--accent)" />Findings<span className="faint">{s.findings.length}</span></h3>
          {s.findings.map((f) => (
            <FindingCard key={f.id} f={f} hideRec={f.actions?.length > 0}
              meta={f.incident_id && (user.pages.includes('incidents')
                ? <Link to={`/incidents?status=all&id=${f.incident_id}`} className="link accent">Open {incKey(f.incident_id)}<Icon name="chevron" size={13} /></Link>
                : <span className="small muted">Opened {incKey(f.incident_id)}</span>)}>
              <SuggestedActions items={f.actions} onChanged={onChanged} />
              {f.note && <p className="hint">{f.note.replace(/incident #(\d+)/, 'INC-$1')}</p>}
            </FindingCard>
          ))}
        </div>
      )}
      {s.resolves.length > 0 && (
        <div className="section">
          <h3><Icon name="check" size={14} color="var(--ok)" />Looks resolved<span className="faint">{s.resolves.length}</span></h3>
          <div className="mini-list">
            {s.resolves.map((r) => (
              <Link key={r.incident_id} to={`/incidents?status=all&id=${r.incident_id}`} className="mini-item" style={{ alignItems: 'flex-start' }}>
                <span className="key">{incKey(r.incident_id)}</span>
                <span className="col grow" style={{ gap: 2 }}><span>{r.title}</span><span className="small muted">{r.reason}</span></span>
                <span className={`badge${r.status === 'open' ? ' warn' : r.status === 'accepted' ? ' ok' : ''}`}>{r.status === 'open' ? 'Waiting' : r.status === 'accepted' ? 'Closed' : 'Dismissed'}</span>
              </Link>
            ))}
          </div>
        </div>
      )}
      <div className="section">
        <h3><Icon name="note" size={14} color="var(--faint)" />Memory<span className="faint">{s.device_name}</span></h3>
        <Memory memory={s.memory} onChanged={onChanged} />
      </div>
      </div>
    </Popup>
  );
}

const clockTime = (iso) => new Date(iso).toLocaleTimeString('en-GB', { timeZone: 'Asia/Riyadh', hour: '2-digit', minute: '2-digit' });

const SHOW = [['all', 'All'], ['findings', 'With findings'], ['memory', 'Memory to review']];

// Memory the sweep suggested: red = waiting for a person, green = saved (12/05).
function MemoryCell({ r }) {
  if (!r.memory_waiting && !r.memory_saved) return <span className="faint">–</span>;
  return (
    <span className="row" style={{ gap: 6, justifyContent: 'center' }}>
      {r.memory_waiting > 0 && <span className="badge crit" title="Memory suggestions waiting for a person"><span className="dot" />{r.memory_waiting} to review</span>}
      {r.memory_saved > 0 && <span className="badge ok" title="Memory saved from this sweep">+{r.memory_saved}</span>}
    </span>
  );
}

export default function Sweeps() {
  const [params, setParams] = useSearchParams();
  const id = params.get('id');
  const show = params.get('show') || 'all';
  const device = params.get('device') || '';
  const page = Number(params.get('page')) || 1;
  const { data, error } = useData(`/sweeps?show=${show}&device=${encodeURIComponent(device)}&page=${page}`, 60);
  const { data: detail, error: detailError, reload } = useData(id ? `/sweeps/${id}` : null);
  const shown = detail && String(detail.id) === id ? detail : null;
  const set = (change) => {
    const next = new URLSearchParams(params);
    if (!('page' in change) && !('id' in change && Object.keys(change).length === 1)) next.delete('page'); // a new filter starts at page 1
    Object.entries(change).forEach(([k, v]) => (v ? next.set(k, v) : next.delete(k)));
    setParams(next, { replace: true });
  };
  const open = (runId) => set({ id: runId ? String(runId) : null });

  const t = data?.today;
  const kpis = [['Sweeps today', t?.runs], ['Findings today', t?.findings], ['Incidents opened today', t?.incidents], ['Events read today', t?.events]];
  const items = data?.items || [];
  return (
    <>
      <PageHead title="Sweeps" />
      <section className="kpis">
        {kpis.map(([label, value]) => (
          <div key={label} className="card kpi"><span className="label">{label}</span><span className="num">{value != null ? value.toLocaleString() : <Skeleton width={40} height={30} />}</span></div>
        ))}
      </section>
      <div className="toolbar">
        <div className="row wrap" style={{ gap: 8 }}>
          <div className="seg" role="group" aria-label="Show">
            {SHOW.map(([k, label]) => <button key={k} type="button" className={show === k ? 'on' : ''} onClick={() => set({ show: k === 'all' ? null : k })}>{label}</button>)}
          </div>
          <select className="input" style={{ width: 200, height: 36 }} value={device} aria-label="Device" onChange={(e) => set({ device: e.target.value })}>
            <option value="">All devices</option>
            {(data?.devices || []).map((d) => <option key={d.device_id} value={d.device_id}>{d.name}</option>)}
          </select>
        </div>
      </div>
      <section className="card" aria-label="Sweep runs">
          {error && <div className="card-b"><div className="notice error">{error}</div></div>}
          {!data && !error && <Loader text="Loading sweeps" />}
          {data && items.length === 0 && <Empty text={show === 'all' && !device ? 'No sweeps yet. They run when the collector starts with the agent turned on.' : 'No sweeps match.'} />}
          {items.length > 0 && (
            <table className="table cols">
              <colgroup><col style={{ width: 96 }} /><col /><col style={{ width: 130 }} /><col style={{ width: 120 }} /><col style={{ width: 130 }} /><col style={{ width: 170 }} /><col style={{ width: 120 }} /></colgroup>
              <thead><tr><th>Run</th><th>Device</th><th className="c">Events read</th><th className="c">Findings</th><th className="c">Agent</th><th className="c">Memory</th><th className="c">Started</th></tr></thead>
              <tbody>
                {items.map((r, k) => (
                  <Fragment key={r.id}>
                    {(k === 0 || DAY(items[k - 1].started_at) !== DAY(r.started_at)) && (
                      <tr className="day-row"><td colSpan={7}>{dayLabel(DAY(r.started_at))}</td></tr>
                    )}
                    <tr className={`click${String(r.id) === id ? ' sel' : ''}${r.findings ? '' : ' quiet-row'}`} tabIndex={0}
                      onClick={() => open(r.id)} onKeyDown={(e) => { if (e.key === 'Enter') open(r.id); }}>
                      <td className="key">{runKey(r.id)}</td>
                      <td><div className="t1"><Device name={r.device_name} /></div>{r.status !== 'ok' && <div className="t2">{STATUS[r.status] || r.status}</div>}</td>
                      <td className="c num-tab">{r.event_count}</td>
                      <td className="c num-tab">{r.findings ? <b className="count-num">{r.findings}</b> : <span className="faint">0</span>}</td>
                      <td className="c">{r.findings ? <ASev value={r.max_severity} short /> : <span className="faint">–</span>}</td>
                      <td className="c"><MemoryCell r={r} /></td>
                      <td className="c when-c">{clockTime(r.started_at)}</td>
                    </tr>
                  </Fragment>
                ))}
              </tbody>
            </table>
          )}
          {data && <Pager page={data.page} size={data.size} total={data.total} count={items.length} onPage={(n) => { set({ page: String(n) }); window.scrollTo({ top: 0 }); }} />}
      </section>
      {id && <Detail id={id} s={shown} error={detailError} onChanged={reload} onClose={() => open(null)} />}
    </>
  );
}
