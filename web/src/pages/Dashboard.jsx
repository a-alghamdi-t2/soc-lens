import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { TAB_INFO, actKey, ago, api, incKey, ntfKey, plural, refreshCounts } from '../api.js';
import { useAuth } from '../auth.jsx';
import { ASev, Device, Empty, HealthBar, scoreColor } from '../components/Bits.jsx';
import { IncidentTable } from '../components/Lists.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import { toast } from '../components/Toast.jsx';
import { useData } from '../useData.js';

function Kpi({ label, to, children, foot, color }) {
  const body = (
    <>
      <span className="label">{label}{to && <Icon name="chevron" size={14} color="var(--faint)" />}</span>
      {children}
      <div className="foot">{foot}</div>
    </>
  );
  const style = color ? { '--kc': color } : undefined;  // the soft glow in the corner
  return to ? <Link to={to} className="card kpi" style={style}>{body}</Link> : <div className="card kpi" style={style}>{body}</div>;
}

// A smooth line through the points that never goes above or below its neighbours (monotone cubic,
// Fritsch–Carlson). The old curve overshot: a day with 0 events dipped below zero (12/10).
function smooth(points) {
  const n = points.length;
  if (n < 2) return `M${points[0][0]},${points[0][1]}`;
  const dx = []; const slope = [];
  for (let i = 0; i < n - 1; i++) { dx.push(points[i + 1][0] - points[i][0]); slope.push((points[i + 1][1] - points[i][1]) / dx[i]); }
  const m = [slope[0]];
  for (let i = 1; i < n - 1; i++) m.push(slope[i - 1] * slope[i] <= 0 ? 0 : (slope[i - 1] + slope[i]) / 2);
  m.push(slope[n - 2]);
  for (let i = 0; i < n - 1; i++) {
    if (slope[i] === 0) { m[i] = 0; m[i + 1] = 0; continue; }
    const a = m[i] / slope[i]; const b = m[i + 1] / slope[i]; const h = a * a + b * b;
    if (h > 9) { const t = 3 / Math.sqrt(h); m[i] = t * a * slope[i]; m[i + 1] = t * b * slope[i]; }
  }
  let d = `M${points[0][0]},${points[0][1]}`;
  for (let i = 0; i < n - 1; i++) {
    const [x0, y0] = points[i]; const [x1, y1] = points[i + 1]; const h = dx[i] / 3;
    d += ` C${x0 + h},${y0 + m[i] * h} ${x1 - h},${y1 - m[i + 1] * h} ${x1},${y1}`;
  }
  return d;
}

const short = (n) => (n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1).replace(/\.0$/, '')}k` : String(n));

// Events per day for the last 7 days: a calm line with an area under it. Hover a day to see its count.
function EventsChart({ week }) {
  const L = 40; const R = 738; const T = 16; const B = 150;
  const top = Math.max(4, ...week.days.map((d) => d.count));
  const step = 10 ** Math.floor(Math.log10(top)) / 2;
  const max = Math.ceil((top * 1.1) / step) * step;
  const x = (i) => L + ((R - L) * i) / (week.days.length - 1);
  const y = (n) => B - ((B - T) * n) / max;
  const pts = week.days.map((d, i) => [x(i), y(d.count)]);
  const line = smooth(pts);
  const [hover, setHover] = useState(null);
  const ticks = [max / 2, max];
  return (
    <svg viewBox="0 0 760 180" role="img" aria-label={`Events per day: ${week.days.map((d) => `${d.label} ${d.count}`).join(', ')}`} onMouseLeave={() => setHover(null)}>
      <defs><linearGradient id="evFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" className="chart-stop-a" /><stop offset="1" className="chart-stop-b" /></linearGradient></defs>
      <g className="chart-grid">{[0, ...ticks].map((t) => <path key={t} d={`M${L} ${y(t)}H${R}`} />)}</g>
      <g>{ticks.map((t) => <text key={t} className="chart-label" x="0" y={y(t) + 4}>{short(t)}</text>)}</g>
      <path d={`${line} L${R},${B} L${L},${B}Z`} fill="url(#evFill)" />
      <path d={line} fill="none" className="chart-line" strokeWidth="2.2" strokeLinecap="round" />
      {hover != null && (
        <g>
          <path d={`M${pts[hover][0]} ${T}V${B}`} className="chart-grid" strokeDasharray="3 3" />
          <circle cx={pts[hover][0]} cy={pts[hover][1]} r="5" className="chart-dot" strokeWidth="2.4" />
          <g className="chart-tip" transform={`translate(${Math.min(R - 46, Math.max(L + 46, pts[hover][0]))},${Math.max(T + 8, pts[hover][1] - 22)})`}>
            <rect x="-46" y="-13" width="92" height="25" rx="8" />
            <text y="4" textAnchor="middle">{week.days[hover].count.toLocaleString()} events</text>
          </g>
        </g>
      )}
      {week.days.map((d, i) => (
        <g key={d.date}>
          <text x={pts[i][0]} y="174" textAnchor="middle" className={`chart-label${i === hover ? ' on' : ''}`}>{d.label}</text>
          <rect x={pts[i][0] - (R - L) / 12} y="0" width={(R - L) / 6} height="180" fill="transparent" onMouseEnter={() => setHover(i)} />
        </g>
      ))}
    </svg>
  );
}

function Heatmap({ heat }) {
  const max = Math.max(1, ...heat.counts.flat());
  const shade = (n) => (n ? `color-mix(in srgb, var(--accent) ${Math.round(18 + 72 * (n / max))}%, transparent)` : undefined);
  const total = Math.max(1, heat.parts.night + heat.parts.work + heat.parts.evening);
  const pct = (n) => `${Math.round((n / total) * 100)}%`;
  return (
    <>
      <div className="heat">
        {heat.blocks.map((b, r) => (
          <div key={b} className="heat-row">
            <span className="heat-label">{b}</span>
            {heat.counts[r].map((n, c) => <span key={c} className="heat-cell" style={n ? { background: shade(n) } : undefined} title={`${heat.days[c]} ${b}:00 to ${String(+b + 4).padStart(2, '0')}:00: ${plural(n, 'event')}`} />)}
          </div>
        ))}
        <div className="heat-row"><span />{heat.days.map((d, i) => <span key={i} className="heat-day">{d}</span>)}</div>
      </div>
      <div className="heat-parts">
        <div><b>{pct(heat.parts.night)}</b>Night, 00 to 08</div>
        <div><b>{pct(heat.parts.work)}</b>Day, 08 to 16</div>
        <div><b>{pct(heat.parts.evening)}</b>Evening, 16 to 24</div>
      </div>
    </>
  );
}


// Good morning / afternoon / evening, in Riyadh time.
function greeting() {
  const h = Number(new Date().toLocaleString('en-GB', { timeZone: 'Asia/Riyadh', hour: '2-digit', hour12: false }));
  return h < 5 ? 'Good evening' : h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : 'Good evening';
}

function Hello({ user }) {
  const name = (user.name || user.email.split('@')[0]).split(/\s+/)[0];
  return (
    <header className="hello">
      <div className="col">
        <h1>{greeting()}, <span className="grad">{name}</span></h1>
      </div>
    </header>
  );
}

function QItem({ it, leaving }) {
  return (
    <div className={`q-item${leaving ? ' leaving' : ''}`}>
      <span className="q-icon" style={{ '--c': it.c }}><Icon name={it.icon} size={17} /></span>
      <div className="q-text">
        <span className="q-kind" style={{ '--c': it.c }}>{it.kind}</span>
        <b className="ell">{it.title}</b>
        <span className="ell">{it.sub}</span>
      </div>
      <div className="q-acts">{it.acts}</div>
    </div>
  );
}

// Everything waiting for a person, in one list, with its button right there (12/05).
function NeedsYou({ user, can }) {
  const canApprove = user.is_admin || user.abilities.includes('approve_actions');
  const acts = useData(can('actions') && canApprove ? '/actions?group=waiting' : null, 30);
  const resolved = useData(can('incidents') ? '/incidents?resolved=1' : null, 60);
  const notes = useData(can('notifications') ? '/notifications?status=new' : null, 60);
  const [leaving, setLeaving] = useState(new Set());
  const wanted = [[can('actions') && canApprove, acts], [can('incidents'), resolved], [can('notifications'), notes]];
  const loading = wanted.some(([on, x]) => on && !x.data && !x.error);

  async function run(key, call, done, reload) {
    try {
      await call();
      setLeaving((s) => new Set(s).add(key));
      toast(...done); refreshCounts();
      window.setTimeout(() => { reload(); setLeaving((s) => { const n = new Set(s); n.delete(key); return n; }); }, 380);
    } catch (err) { toast.error("Couldn't do that", err.message); }
  }

  const items = [
    ...(acts.data?.items || []).map((a) => ({
      key: `a${a.id}`, kind: 'Waiting for approval', c: 'var(--warn)', icon: 'actions',
      title: `${a.template_name} on ${a.device_names.join(', ')}`,
      sub: `${actKey(a.id)} · ${a.requested_by === 'agent' ? 'Suggested by the agent' : `Asked by ${a.requested_by}`} · ${ago(a.requested_at)}`,
      acts: <>
        <button type="button" className="btn primary sm" onClick={() => run(`a${a.id}`, () => api(`/actions/${a.id}/approve`, { method: 'POST', body: { note: '' } }),
          ['Action approved', `${actKey(a.id)} ${a.template_name} starts in KSC within a minute.`], acts.reload)}><Icon name="check" size={14} />Approve</button>
        <Link className="btn sm" to={`/actions?group=waiting#${actKey(a.id)}`}>Review</Link>
      </>,
    })),
    ...(resolved.data?.items || []).map((i) => ({
      key: `r${i.id}`, kind: 'Looks resolved', c: 'var(--ok)', icon: 'check',
      title: i.title, sub: `${incKey(i.id)} · the agent thinks it's over · ${ago(i.last_seen)}`,
      acts: <Link className="btn sm" to={`/incidents?resolved=1&id=${i.id}`}>Review</Link>,
    })),
    ...(notes.data?.items || []).map((n) => ({
      key: `n${n.id}`, kind: 'New notification', c: 'var(--accent)', icon: 'bell',
      title: n.title, sub: `${ntfKey(n.id)} · ${n.device_names.join(', ')} · ${ago(n.last_seen)}`,
      acts: <>
        <button type="button" className="btn sm" onClick={() => run(`n${n.id}`, () => api(`/notifications/${n.id}/handled`, { method: 'POST' }),
          ['Marked handled', `${ntfKey(n.id)} is done.`], notes.reload)}><Icon name="check" size={14} />Handled</button>
        <Link className="btn sm quiet" to={`/notifications?id=${n.id}`}>Open</Link>
      </>,
    })),
  ];

  return (
    <section className="card" aria-label="Needs you">
      <div className="card-h">
        <h2><Icon name="inbox" size={16} color="var(--accent)" />Needs you{items.length > 0 && <span className="badge accent">{items.length}</span>}</h2>
      </div>
      {loading && !items.length ? (
        <div className="queue">{[0, 1].map((k) => <div key={k} className="q-item"><span className="skeleton" style={{ width: 36, height: 36, borderRadius: 11 }} /><span className="col gap8"><span className="skeleton" style={{ width: '40%', height: 10 }} /><span className="skeleton" style={{ width: '70%', height: 12 }} /></span><span /></div>)}</div>
      ) : items.length === 0 ? (
        <div className="all-clear"><span className="ring"><Icon name="check" size={24} width={2.4} /></span><b>You're all caught up</b><span>Nothing is waiting for you right now.</span></div>
      ) : (
        <div className="queue">{items.slice(0, 8).map((it) => <QItem key={it.key} it={it} leaving={leaving.has(it.key)} />)}</div>
      )}
    </section>
  );
}

// The agent's latest sweep findings, one at a time (or the latest sweep summary when there are none).
function Insight({ findings, sweep, today, can }) {
  const slides = findings.length ? findings : sweep ? [{ ...sweep, summaryOnly: true }] : [];
  const [at, setAt] = useState(0);
  const [hold, setHold] = useState(false);
  useEffect(() => {
    if (slides.length < 2 || hold) return undefined;
    const t = setInterval(() => setAt((x) => (x + 1) % slides.length), 9000);
    return () => clearInterval(t);
  }, [slides.length, hold]);
  const go = (d) => setAt((x) => (x + d + slides.length) % slides.length);
  const f = slides[Math.min(at, slides.length - 1)];
  return (
    <div className="card insight" onMouseEnter={() => setHold(true)} onMouseLeave={() => setHold(false)}>
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <span className="row" style={{ gap: 8, fontWeight: 600 }}><Icon name="spark" size={15} color="var(--accent)" />{f?.summaryOnly ? 'Latest sweep' : 'Agent findings'}</span>
        {slides.length > 1 && (
          <span className="pager">{at + 1} of {slides.length}
            <button type="button" className="icon-btn" aria-label="Previous finding" onClick={() => go(-1)}><Icon name="back" size={14} /></button>
            <button type="button" className="icon-btn" aria-label="Next finding" onClick={() => go(1)}><Icon name="chevron" size={14} /></button>
          </span>
        )}
      </div>
      {!f ? <p className="text">No sweep findings yet. They appear once the collector runs with the agent turned on.</p> : (
        <div key={f.id} className="slide">
          <div className="title">{f.summaryOnly ? (f.device_name || 'Sweep') : f.title}</div>
          {!f.summaryOnly && (
            <div className="row wrap small muted" style={{ gap: 14 }}>
              <ASev value={f.severity} />{f.device_name && <Device name={f.device_name} size={13} />}<span>{ago(f.started_at)}</span>
            </div>
          )}
          <p className="text">{f.summary}</p>
          <div className="row wrap" style={{ gap: 8 }}>
            {!f.summaryOnly && f.incident_id && can('incidents') && <Link to={`/incidents?status=all&id=${f.incident_id}`} className="btn sm">Open incident</Link>}
            {can('sweeps') && <Link to={`/sweeps?id=${f.summaryOnly ? f.id : f.run_id}`} className="btn sm">View sweep</Link>}
          </div>
        </div>
      )}
      {today && <span className="small faint">Today: {plural(today.runs, 'sweep')}, {plural(today.findings, 'finding')}</span>}
    </div>
  );
}

function SourceBar({ counts }) {
  const keys = ['kaspersky', 'rules', 'agent'].filter((k) => k !== 'rules' || counts.rules > 0);  // our rules make notifications now
  const total = keys.reduce((s, k) => s + counts[k], 0);
  return (
    <div className="col gap8" style={{ width: '100%' }}>
      {total > 0 && <div className="stack-bar">{keys.filter((k) => counts[k]).map((k) => <span key={k} style={{ flex: counts[k], background: TAB_INFO[k].color }} />)}</div>}
      <div className="legend">{keys.map((k) => <span key={k}><i style={{ background: TAB_INFO[k].color }} />{TAB_INFO[k].plural} {counts[k]}</span>)}</div>
    </div>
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
  const health = dv.avg_health;

  return (
    <>
      <Hello user={user} />

      <section className="kpis" aria-label="Summary">
        <Kpi label="Open incidents" to={link('incidents', '/incidents')} foot={<SourceBar counts={d.incidents.by_entry} />}>
          <span className="num">{d.incidents.open}</span>
        </Kpi>
        <Kpi label="Critical devices" color="var(--crit)" to={link('devices', '/devices')}
          foot={dv.not_reporting ? <span style={{ color: 'var(--warn)' }}>{plural(dv.not_reporting, 'device')} not reporting to KSC</span> : <span>All devices reporting to KSC</span>}>
          <span className="num" style={{ color: dv.critical ? 'var(--crit)' : undefined }}>{dv.critical}<small> of {dv.total}</small></span>
        </Kpi>
        <Kpi label="Average health" color={health != null ? scoreColor(health) : undefined} to={link('devices', '/devices')}
          foot={<div className="col gap8" style={{ width: '100%' }}>{health != null && <HealthBar score={health} />}<span>Average of {plural(dv.total, 'device')}</span></div>}>
          <span className="num" style={{ color: health != null ? scoreColor(health) : undefined }}>{health ?? '–'}{health != null && <small>%</small>}</span>
        </Kpi>
        <Kpi label="Awaiting approval" color="var(--warn)" to={link('actions', '/actions')}
          foot={<span>{d.actions_pending ? 'Needs a decision' : 'No actions waiting'}</span>}>
          <span className="num" style={{ color: d.actions_pending ? 'var(--warn)' : undefined }}>{d.actions_pending}</span>
        </Kpi>
      </section>

      <div className="grid-main">
        <div className="stack">
          <NeedsYou user={user} can={can} />
          <section className="card" aria-label="Open incidents">
            <div className="card-h"><h2>Open incidents</h2>{can('incidents') && <Link to="/incidents" className="link">All incidents<Icon name="chevron" size={13} /></Link>}</div>
            <IncidentTable items={d.recent_incidents} compact href={can('incidents') ? (i) => `/incidents?id=${i.id}` : null} empty="No open incidents." />
          </section>
        </div>
        <div className="stack">
          <Insight findings={d.findings} sweep={d.insight} today={d.sweeps_today} can={can} />
          <section className="card" aria-label="Device health">
            <div className="card-h"><h2>Device health</h2>{can('devices') && <Link to="/devices" className="link">Devices<Icon name="chevron" size={13} /></Link>}</div>
            {d.device_list.length === 0 && <Empty text="No devices yet." />}
            {d.device_list.slice(0, 5).map((x) => {
              const inner = (
                <>
                  <span className="col" style={{ gap: 3 }}>
                    <span className="row" style={{ gap: 8 }}><span className="ell" style={{ fontWeight: 550 }}>{x.name}</span>{x.critical && <span className="badge crit"><span className="dot" />Critical</span>}</span>
                    <span className="small muted ell">{x.failed.length ? `Failing: ${x.failed.join(', ')}` : 'All checks pass'}</span>
                  </span>
                  <span className="right num-tab" style={{ fontWeight: 600, color: scoreColor(x.score, x.critical) }}>{Math.round(x.score)}%</span>
                  <HealthBar score={x.score} critical={x.critical} />
                </>
              );
              return can('devices')
                ? <Link key={x.device_id} to={`/devices/${encodeURIComponent(x.device_id)}`} className="health-row">{inner}</Link>
                : <div key={x.device_id} className="health-row">{inner}</div>;
            })}
          </section>
        </div>
      </div>

      <div className="grid-main">
        <section className="card" aria-label="Events collected">
          <div className="card-h"><h2>Events collected</h2><span className="small muted">{d.events_week.total.toLocaleString()} in the last 7 days</span></div>
          <div className="chart-wrap"><EventsChart week={d.events_week} /></div>
        </section>
        <section className="card" aria-label="Events by time of day">
          <div className="card-h"><h2>Events by time of day</h2></div>
          <Heatmap heat={d.heat} />
        </section>
      </div>
    </>
  );
}
