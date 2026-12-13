import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ago, api, hasAbility, plural, refreshCounts, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { KSev } from '../components/Bits.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Switch from '../components/Switch.jsx';
import { toast } from '../components/Toast.jsx';
import { useData } from '../useData.js';

// Settings → Event types (12/13). Every event type soc-lens has seen, with two switches:
// "Show in Alerts" (its events make or join an alert) and "Send to agent" (the agent reviews those alerts).
// A change saves at once and applies to new events; open alerts stay as they are.
const FILTERS = [['all', 'All'], ['new', 'New'], ['shown', 'In Alerts'], ['sent', 'Sent to agent'], ['off', 'Off']];

export default function EventTypes() {
  const { user } = useAuth();
  const { data, error, setData, reload } = useData('/settings/event-types');
  const [filter, setFilter] = useState('all');
  const [q, setQ] = useState('');
  const [busy, setBusy] = useState(null);
  const can = hasAbility(user, 'settings_event_types');

  const items = useMemo(() => {
    if (!data) return [];
    const words = q.trim().toLowerCase();
    return data.items.filter((t) => (filter === 'all' || (filter === 'new' && !t.seen) || (filter === 'shown' && t.show_alert)
      || (filter === 'sent' && t.send_agent) || (filter === 'off' && !t.show_alert))
      && (!words || `${t.name} ${t.event_type}`.toLowerCase().includes(words)));
  }, [data, filter, q]);

  if (error) return <div className="notice error">{error}</div>;
  if (!data) return <Loader text="Loading event types" />;

  const replace = (row) => setData((d) => {
    const list = d.items.map((t) => (t.type_key === row.type_key ? { ...t, ...row } : t));
    return { ...d, items: list, new: list.filter((t) => !t.seen).length, shown: list.filter((t) => t.show_alert).length,
      sent: list.filter((t) => t.send_agent).length };
  });

  async function change(t, body, done) {
    setBusy(t.type_key);
    try {
      replace(await api('/settings/event-types', { method: 'POST', body: { key: t.type_key, ...body } }));
      refreshCounts();
      if (done) toast(...done);
    } catch (err) { toast.error("Couldn't save that", err.message); } finally { setBusy(null); }
  }

  async function allSeen() {
    try { const r = await api('/settings/event-types/seen', { method: 'POST' }); reload(); refreshCounts(); toast('Marked as seen', plural(r.marked, 'event type')); }
    catch (err) { toast.error("Couldn't save that", err.message); }
  }

  async function unignore(t, d) {
    try {
      await api('/settings/event-types/unignore', { method: 'POST', body: { key: t.type_key, device_id: d.device_id } });
      reload(); toast('No longer ignored', `${t.name} on ${d.device_name || d.device_id} makes alerts again.`);
    } catch (err) { toast.error("Couldn't save that", err.message); }
  }

  const count = { all: data.items.length, new: data.new, shown: data.shown, sent: data.sent, off: data.items.length - data.shown };
  return (
    <>
      <p className="hint">Every type of event soc-lens has collected. <b>Show in Alerts</b>: its events open an alert per device (or join the open one). <b>Send to agent</b>: the agent reviews those alerts. A change counts from the next events; open alerts stay. A type seen for the first time is marked New: Info types start off, Warning and above start on.</p>
      <div className="toolbar">
        <div className="row wrap" style={{ gap: 8 }}>
          {FILTERS.map(([k, label]) => (
            <button key={k} type="button" className={`chip${filter === k ? ' on' : ''}`} aria-pressed={filter === k} onClick={() => setFilter(k)}>
              {label}<span className="n">{count[k]}</span>
            </button>
          ))}
        </div>
        <div className="row" style={{ gap: 8 }}>
          {can && data.new > 0 && <button type="button" className="btn sm" onClick={allSeen}><Icon name="check" size={13} />Mark all seen</button>}
          <div className="search" style={{ width: 240 }}>
            <Icon name="search" size={14} />
            <label htmlFor="etq" className="sr-only">Search event types</label>
            <input id="etq" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name or code" />
          </div>
        </div>
      </div>

      <section className="card" aria-label="Event types">
        <div className="et-head"><span>Event type</span><span>Kaspersky</span><span className="right">Events</span><span className="center">Alerts</span><span className="center">Agent</span></div>
        {items.length === 0 && <p className="empty">{data.items.length ? 'No event types match.' : 'No events collected yet.'}</p>}
        {items.map((t) => (
          <div key={t.type_key} className={`et-row${t.show_alert ? '' : ' off'}`}>
            <div style={{ minWidth: 0 }}>
              <div className="et-name">
                <span className="ell" title={t.name}>{t.name}</span>
                {!t.seen && <span className="new-word">New</span>}
                {!t.seen && can && <button type="button" className="btn xs quiet" onClick={() => change(t, { seen: true })}>Mark seen</button>}
              </div>
              <div className="et-sub">
                <span>Code {t.event_type}, last seen {ago(t.last_seen)}.</span>
                {t.open_alerts > 0 && <> <Link className="link accent" to={`/alerts?type=${encodeURIComponent(t.type_key)}`}>{plural(t.open_alerts, 'open alert')}</Link>.</>}
                {t.updated_by && <> Changed by {t.updated_by}, {when(t.updated_at)}.</>}
              </div>
              {t.sample_text && <div className="et-sample" title={t.sample_text}>{t.sample_device ? `${t.sample_device}, ${when(t.sample_time)}: ` : ''}{t.sample_text}</div>}
              {t.ignored_on.length > 0 && (
                <div className="et-ignored">
                  <span className="small muted">Ignored on</span>
                  {t.ignored_on.map((d) => (
                    <span key={d.device_id} className="chip sm" title={`By ${d.by}, ${when(d.at)}`}>
                      {d.device_name || d.device_id}
                      {can && <button type="button" className="link" aria-label={`Stop ignoring on ${d.device_name}`} onClick={() => unignore(t, d)}><Icon name="x" size={11} /></button>}
                    </span>
                  ))}
                </div>
              )}
            </div>
            <span><KSev value={t.ksc_severity} /></span>
            <span className="et-n">{t.event_count.toLocaleString('en-US')}</span>
            <span className="et-sw"><Switch on={t.show_alert} label={`Show ${t.name} in Alerts`} disabled={!can || busy === t.type_key}
              onChange={(x) => change(t, { show: x }, [x ? 'Shown in Alerts' : 'Off', `${t.name}${x ? '' : ': no new alerts, not sent to the agent'}`])} /></span>
            <span className="et-sw"><Switch on={t.send_agent} label={`Send ${t.name} to the agent`} disabled={!can || busy === t.type_key}
              onChange={(x) => change(t, { send: x }, [x ? 'Sent to the agent' : 'Not sent to the agent', `${t.name}${x ? ' (shown in Alerts too)' : ''}`])} /></span>
          </div>
        ))}
      </section>
    </>
  );
}
