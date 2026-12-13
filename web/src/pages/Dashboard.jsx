import { useState } from 'react';
import { Link } from 'react-router-dom';
import { KASPERSKY_SEV, LEVEL_NAMES, actKey, ago, api, alrKey, plural, refreshCounts, seesSettings } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Empty, scoreColor } from '../components/Bits.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import { toast } from '../components/Toast.jsx';
import { useData } from '../useData.js';

// The Overview (batch 8 look): four numbers, what needs a person, what the agent did today, the week's events
// (by day or by time of day) and the weakest devices.

function greeting() {
  const h = Number(new Date().toLocaleString('en-GB', { timeZone: 'Asia/Riyadh', hour: '2-digit', hour12: false }));
  return h < 5 ? 'Good evening' : h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : 'Good evening';
}

function Hello({ user }) {
  const name = (user.name || user.email.split('@')[0]).split(/\s+/)[0];
  return <div className="head"><h1>{greeting()}, {name}</h1></div>;
}

// "1 High, 1 Medium" from counts by level or severity, highest first.
function breakdown(counts, names) {
  const parts = ['4', '3', '2', '1'].filter((k) => counts[k]).map((k) => [counts[k], names[Number(k) - 1]]);
  if (!parts.length) return null;
  return parts.map(([n, name], i) => <span key={name}>{i > 0 && ', '}{i === 0 ? <b>{n} {name}</b> : `${n} ${name}`}</span>);
}

function Stat({ label, to, value, small, note }) {
  const body = (
    <>
      <div className="label">{label}</div>
      <div className="value">{value}{small && <small>{small}</small>}</div>
      <div className="note">{note}</div>
    </>
  );
  return to ? <Link to={to}>{body}</Link> : <div>{body}</div>;
}

// Everything waiting for a person, each with its button right there.
function NeedsYou({ user, can }) {
  const canApprove = user.is_admin || user.abilities.includes('approve_actions');
  const acts = useData(can('actions') && canApprove ? '/actions?group=waiting' : null, 30);
  const resolved = useData(can('alerts') ? '/alerts?resolved=1' : null, 60);
  const counts = useData(seesSettings(user) || can('incidents') ? '/counts' : null, 60);
  const incidents = useData(can('incidents') ? '/incidents?status=open' : null, 60);
  const [busy, setBusy] = useState(null);
  const loading = [[can('actions') && canApprove, acts], [can('alerts'), resolved]].some(([on, x]) => on && !x.data && !x.error);

  async function approve(a) {
    setBusy(a.id);
    try {
      await api(`/actions/${a.id}/approve`, { method: 'POST', body: { note: '' } });
      toast('Action approved', `${actKey(a.id)} ${a.template_name} starts in KSC within a minute.`);
      refreshCounts(); acts.reload();
    } catch (err) { toast.error("Couldn't approve it", err.message); } finally { setBusy(null); }
  }

  const levelName = (n) => incidents.data?.levels?.[n - 1]?.name || LEVEL_NAMES[n - 1];
  const rows = [
    ...(acts.data?.items || []).map((a) => ({
      key: `a${a.id}`, kind: 'Approval', title: `${a.template_name} on ${a.device_names.join(', ')}`,
      sub: `${a.requested_by === 'agent' ? 'Suggested by the agent' : `Asked by ${a.requested_by}`}${a.alert_id ? ` for ${alrKey(a.alert_id)}` : ''}, ${ago(a.requested_at)}`,
      acts: <>
        <button type="button" className="btn primary sm" disabled={busy === a.id} onClick={() => approve(a)}>Approve</button>
        <Link className="btn sm" to={`/actions?group=waiting#${actKey(a.id)}`}>Review</Link>
      </>,
    })),
    ...(incidents.data?.items || []).filter((i) => i.level >= 3).slice(0, 3).map((i) => ({
      key: `i${i.id}`, kind: 'Incident', title: i.title,
      sub: `${levelName(i.level)}, opened by ${i.created_by === 'agent' ? 'the incident agent' : i.created_by} ${ago(i.created_at)}`,
      acts: <Link className="btn sm" to={`/incidents?id=${i.id}`}>Open</Link>,
    })),
    ...(resolved.data?.items || []).map((i) => ({
      key: `r${i.id}`, kind: 'Looks resolved', title: i.title, sub: `The agent thinks ${alrKey(i.id)} is over`,
      acts: <Link className="btn sm" to={`/alerts?resolved=1&id=${i.id}`}>Review</Link>,
    })),
    ...(counts.data?.incident_suggestions > 0 ? [{
      key: 'sugg', kind: 'Suggestions', title: `${plural(counts.data.incident_suggestions, 'incident')} suggested by the agent`,
      sub: 'Accept or dismiss what the incident agent would open', acts: <Link className="btn sm" to="/incidents?view=suggested">Review</Link>,
    }] : []),
    ...(counts.data?.new_types > 0 ? [{
      key: 'types', kind: 'Event types', title: plural(counts.data.new_types, 'new event type'),
      sub: 'Decide if they show in Alerts and go to the agent', acts: <Link className="btn sm" to="/settings/event-types">Review</Link>,
    }] : []),
  ];

  return (
    <section className="card fit" aria-label="Needs you">
      <div className="card-h"><h2>Needs you{rows.length > 0 && <span className="faint">{rows.length} waiting</span>}</h2></div>
      <div className="fit-b">
        {loading && !rows.length && <Loader text="Loading" />}
        {!loading && rows.length === 0 && <Empty text="Nothing is waiting for you." />}
        {rows.map((r) => (
          <div key={r.key} className="q-row">
            <span className="kind">{r.kind}</span>
            <div style={{ minWidth: 0 }}><div className="t ell">{r.title}</div><div className="s ell">{r.sub}</div></div>
            <div className="acts">{r.acts}</div>
          </div>
        ))}
      </div>
    </section>
  );
}

// What the agent did since midnight, and what waits for a person. Each row links to where it is.
function AgentToday({ t, can }) {
  const rows = [
    ['Alert reviews', t.reviews, null, null],
    ['Incidents opened', t.incidents_opened, null, can('incidents') ? '/incidents' : null],
    ['Looks resolved', t.looks_resolved, 'Waiting for a person', can('alerts') ? '/alerts?resolved=1' : null],
    ['Memory to review', t.memory_waiting, t.memory_devices ? `On ${plural(t.memory_devices, 'device')}` : null, can('devices') ? '/devices?tab=memory' : null],
    ['Failed reviews', t.failed, null, null],
  ];
  return (
    <section className="card" aria-label="The agent today">
      <div className="card-h" style={{ borderBottom: 0, paddingBottom: 4 }}><h2>The agent today</h2></div>
      <div className="dlist">
        {rows.map(([label, n, note, to]) => {
          const body = <><span>{label}{note && <small>{note}</small>}</span><b style={n ? undefined : { color: 'var(--muted)' }}>{n.toLocaleString('en-US')}</b></>;
          return to ? <Link key={label} to={to} className="r">{body}</Link> : <div key={label} className="r">{body}</div>;
        })}
      </div>
    </section>
  );
}

// The week's events: by day (bars, today highlighted) or by time of day (the heatmap), in one panel.
function Activity({ week, heat }) {
  const [view, setView] = useState('day');
  const max = Math.max(1, ...week.days.map((d) => d.count));
  const hmax = Math.max(1, ...heat.counts.flat());
  return (
    <section className="card" aria-label="Events this week">
      <div className="card-h" style={{ borderBottom: 0 }}>
        <h2>Events this week<span className="faint">{week.total.toLocaleString()}</span></h2>
        <div className="seg" role="group" aria-label="View">
          <button type="button" className={view === 'day' ? 'on' : ''} onClick={() => setView('day')}>By day</button>
          <button type="button" className={view === 'time' ? 'on' : ''} onClick={() => setView('time')}>By time of day</button>
        </div>
      </div>
      {view === 'day' ? (
        <div className="week">
          {week.days.map((d, i) => (
            <div key={d.date} className={`wk${i === week.days.length - 1 ? ' today' : ''}`} title={`${d.label}: ${plural(d.count, 'event')}`}>
              <span className="n">{d.count ? d.count.toLocaleString() : ''}</span>
              <span className="b" style={{ height: `${Math.max(d.count ? 3 : 0, (d.count / max) * 100)}%` }} />
              <span className="d">{d.label}</span>
            </div>
          ))}
        </div>
      ) : (
        <div className="heat2">
          {heat.blocks.map((b, r) => (
            <div key={b} className="hrow">
              <span className="hl">{b}:00</span>
              {heat.counts[r].map((n, c) => (
                <span key={c} className="hc" title={`${heat.days[c]} ${b}:00 to ${String(+b + 4).padStart(2, '0')}:00: ${plural(n, 'event')}`}
                  style={n ? { background: `color-mix(in srgb, var(--accent) ${Math.round(15 + 70 * (n / hmax))}%, transparent)` } : undefined} />
              ))}
            </div>
          ))}
          <div className="hrow"><span />{heat.days.map((d, i) => <span key={i} className="hd">{d}</span>)}</div>
        </div>
      )}
    </section>
  );
}

function Weakest({ devices, can }) {
  return (
    <section className="card fit" aria-label="Weakest devices">
      <div className="card-h" style={{ borderBottom: 0, paddingBottom: 4 }}>
        <h2>Weakest devices</h2>{can('devices') && <Link to="/devices" className="link accent">All devices</Link>}
      </div>
      <div className="fit-b">
      {devices.length === 0 && <Empty text="No devices yet." />}
      <table className="table weak"><tbody>
        {devices.slice(0, 10).map((x) => (
          <tr key={x.device_id}>
            <td>
              {can('devices') ? <Link className="t1 ell" style={{ display: 'block' }} to={`/devices/${encodeURIComponent(x.device_id)}`}>{x.name}</Link> : <div className="t1 ell">{x.name}</div>}
              <div className="small muted ell">{x.failed.length ? x.failed.join(', ') : 'All checks pass'}</div>
            </td>
            <td style={{ width: 150 }}>
              <div className="hbar"><span>{Math.round(x.score)}%</span><span className="track"><i style={{ width: `${x.score}%`, '--c': scoreColor(x.score, x.critical) }} /></span></div>
            </td>
          </tr>
        ))}
      </tbody></table>
      </div>
    </section>
  );
}

export default function Dashboard() {
  const { user } = useAuth();
  const { data: d, error } = useData('/dashboard', 60);
  const can = (page) => user.pages.includes(page);
  const link = (page, to) => (can(page) ? to : null);

  if (error) return <><Hello user={user} /><div className="notice error">{error}</div></>;
  if (!d) return <><Hello user={user} /><Loader text="Loading the overview" page /></>;
  const dv = d.devices;

  return (
    <>
      <Hello user={user} />

      <section className="card stat-strip" aria-label="Summary">
        <Stat label="Open incidents" to={link('incidents', '/incidents')} value={d.incidents.open}
          note={breakdown(d.incidents.by_level, LEVEL_NAMES) || 'Nothing open'} />
        <Stat label="Open alerts" to={link('alerts', '/alerts')} value={d.alerts.open.toLocaleString()}
          note={breakdown(d.alerts.by_vendor, [1, 2, 3, 4].map((k) => KASPERSKY_SEV[k])) || 'Nothing open'} />
        <Stat label="Devices in a bad state" to={link('devices', '/devices')} value={dv.critical} small={` of ${dv.total}`}
          note={dv.not_reporting ? `${plural(dv.not_reporting, 'device')} not reporting to KSC` : 'All reporting to KSC'} />
        <Stat label="Average health" to={link('devices', '/devices')} value={dv.avg_health ?? '–'} small={dv.avg_health != null ? '%' : null}
          note={`Across ${plural(dv.total, 'device')}`} />
      </section>

      <div className="ov-two">
        <NeedsYou user={user} can={can} />
        <AgentToday t={d.agent_today} can={can} />
      </div>

      <div className="ov-two">
        <Activity week={d.events_week} heat={d.heat} />
        <Weakest devices={d.device_list} can={can} />
      </div>
    </>
  );
}
