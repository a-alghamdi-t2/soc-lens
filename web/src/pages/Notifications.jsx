import { Fragment, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ago, api, ntfKey, plural, refreshCounts, when } from '../api.js';
import { Device, Empty, KSev, PageHead } from '../components/Bits.jsx';
import { DAY, EventTimeline, dayLabel } from '../components/Lists.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Popup from '../components/Popup.jsx';
import { useData } from '../useData.js';
import Pager from '../components/Pager.jsx';
import { toast } from '../components/Toast.jsx';

// What soc-lens's own rules find (e.g. failed updates). No agent review, no emails: someone marks them handled.
const STATUSES = [['new', 'New'], ['handled', 'Handled'], ['all', 'All']];
const RULE = { update_failed: 'Update failed' };

function Status({ value }) {
  return value === 'new'
    ? <span className="status"><i style={{ background: 'var(--warn)' }} />New</span>
    : <span className="status muted"><i style={{ background: 'var(--ok)' }} />Handled</span>;
}

function Detail({ id, onChanged, onClose }) {
  const { data: n, error, setData } = useData(id ? `/notifications/${id}` : null);
  const [msg, setMsg] = useState('');
  useEffect(() => setMsg(''), [id]);
  if (error) return <Popup label="Notification" onClose={onClose}><div className="pop-head"><div className="notice error">{error}</div></div></Popup>;
  if (!n) return <Popup label="Notification" onClose={onClose}><Loader text="Loading the notification" /></Popup>;
  async function mark(handled) {
    setMsg('');
    try {
      setData(await api(`/notifications/${id}/${handled ? 'handled' : 'new'}`, { method: 'POST' })); onChanged(); refreshCounts();
      if (handled) toast('Marked handled', `${ntfKey(id)} is done.`); else toast.info('Marked new again', `${ntfKey(id)} is back in the new list.`);
    } catch (err) { setMsg(err.message); toast.error("Couldn't change it", err.message); }
  }
  return (
    <Popup label={`${ntfKey(n.id)}: ${n.title}`} onClose={onClose}>
      <div className="pop-head">
        <div className="pop-chips">
          <span className="key">{ntfKey(n.id)}</span>
          {n.status === 'new' ? <span className="badge warn"><span className="dot" />New</span> : <span className="badge ok"><span className="dot" />Handled</span>}
          <KSev value={n.vendor_severity} />
        </div>
        <h2 className="d-title">{n.title}</h2>
        <div className="pop-meta">
          <span><Icon name="rules" size={13} />{RULE[n.rule_id] || n.rule_id}</span>
          {n.device_names.length > 0 && <Device name={n.device_names.join(', ')} size={13} />}
          <span><Icon name="clock" size={13} />{when(n.first_seen) === when(n.last_seen) ? when(n.last_seen) : `${when(n.first_seen)} → ${when(n.last_seen)}`}</span>
          <span><Icon name="events" size={13} />{plural(n.event_count, 'event')}</span>
        </div>
      </div>
      <div className="pop-one">
        {n.status === 'handled' && <div className="section"><div className="notice ok">Handled by {n.handled_by}, {when(n.handled_at)}.</div></div>}
        <div className="section">
          <h3><Icon name="events" size={14} color="var(--faint)" />Events<span className="faint">{n.events.length}</span></h3>
          <EventTimeline events={n.events} showDevice={n.device_names.length > 1} />
        </div>
      </div>
      <div className="pop-foot">
        <span className="small faint grow">{n.status === 'new' ? 'Checked it? Mark it handled so it leaves the new list.' : 'Handled notifications stay here for the record.'}</span>
        {n.status === 'new'
          ? <button type="button" className="btn primary" onClick={() => mark(true)}><Icon name="check" size={14} />Mark handled</button>
          : <button type="button" className="btn" onClick={() => mark(false)}>Mark as new</button>}
        {msg && <div className="notice error" style={{ flexBasis: '100%' }}>{msg}</div>}
      </div>
    </Popup>
  );
}

export default function Notifications() {
  const [params, setParams] = useSearchParams();
  const status = params.get('status') || 'new';
  const id = params.get('id');
  const [q, setQ] = useState(params.get('q') || '');
  const page = Number(params.get('page')) || 1;
  const { data, error, reload } = useData(`/notifications?status=${status}&q=${encodeURIComponent(params.get('q') || '')}&page=${page}`, 60);
  useEffect(() => { if (data) refreshCounts(); }, [data]); // the menu number follows what this page just loaded

  const set = (changes) => {
    const next = new URLSearchParams(params);
    if (!('page' in changes) && !('id' in changes && Object.keys(changes).length === 1)) next.delete('page'); // a new filter starts at page 1
    Object.entries(changes).forEach(([k, v]) => (v ? next.set(k, v) : next.delete(k)));
    setParams(next, { replace: true });
  };
  const pick = (n) => set({ id: String(n.id) });

  return (
    <>
      <PageHead title="Notifications" />
      <div className="toolbar">
        <div className="seg" role="group" aria-label="Status">
          {STATUSES.map(([k, label]) => (
            <button key={k} type="button" className={status === k ? 'on' : ''} onClick={() => set({ status: k, id: null })}>
              {label}{data && k !== 'all' && <span className="n">{data.counts[k]}</span>}
            </button>
          ))}
        </div>
        <form className="search" style={{ width: 280 }} onSubmit={(e) => { e.preventDefault(); set({ q: q.trim(), id: null }); }}>
          <Icon name="search" size={14} />
          <label htmlFor="nq" className="sr-only">Search notifications</label>
          <input id="nq" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, device or key" />
          {params.get('q') && <button type="button" className="link" onClick={() => { setQ(''); set({ q: null, id: null }); }}>Clear</button>}
        </form>
      </div>
      <section className="card" aria-label="Notification list">
          {error && <div className="card-b"><div className="notice error">{error}</div></div>}
          {!data && !error && <Loader text="Loading notifications" />}
          {data?.items.length === 0 && <Empty text={status === 'new' ? 'Nothing new.' : 'Nothing here.'} />}
          {data?.items.length > 0 && (
            <table className="table">
              <colgroup><col style={{ width: 82 }} /><col /><col style={{ width: 98 }} /><col style={{ width: 100 }} /><col style={{ width: 128 }} /></colgroup>
              <thead><tr><th>Key</th><th>Notification</th><th>Kaspersky</th><th>Status</th><th className="right">Last seen</th></tr></thead>
              <tbody>
                {data.items.map((n, k) => (
                  <Fragment key={n.id}>
                  {(k === 0 || DAY(data.items[k - 1].last_seen) !== DAY(n.last_seen)) && (
                    <tr className="day-row"><td colSpan={5}>{dayLabel(DAY(n.last_seen))}</td></tr>
                  )}
                  <tr className={`click${String(n.id) === id ? ' sel' : ''}`} tabIndex={0}
                    onClick={() => pick(n)} onKeyDown={(e) => { if (e.key === 'Enter') pick(n); }}>
                    <td className="key">{ntfKey(n.id)}</td>
                    <td>
                      <div className="t1 ell" title={n.title} style={n.status === 'handled' ? { color: 'var(--muted)' } : undefined}>{n.title}</div>
                      <div className="t2">{n.device_names.length > 0 && <Device name={n.device_names.join(', ')} size={13} />}<span>{plural(n.event_count, 'event')}</span></div>
                    </td>
                    <td><KSev value={n.vendor_severity} /></td>
                    <td><Status value={n.status} /></td>
                    <td className="when">{ago(n.last_seen)}</td>
                  </tr>
                  </Fragment>
                ))}
              </tbody>
            </table>
          )}
          {data && <Pager page={data.page} size={data.size} total={data.total} count={data.items.length} onPage={(n) => { set({ page: String(n) }); window.scrollTo({ top: 0 }); }} />}
      </section>
      {id && <Detail id={id} onChanged={reload} onClose={() => set({ id: null })} />}
    </>
  );
}
