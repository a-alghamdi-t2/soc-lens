import { useState } from 'react';
import { Link } from 'react-router-dom';
import { LEVEL_NAMES, plural } from '../api.js';
import { useAuth } from '../auth.jsx';
import Loader from '../components/Loader.jsx';
import { useData } from '../useData.js';

// The Overview (12/17): an executive view. How many devices and how healthy they are, open incidents, what the
// agent did this week, and the week's events. Decisions (approve, dismiss, review) are made in their own pages;
// the left bar shows how many wait on each.

function greeting() {
  const h = Number(new Date().toLocaleString('en-GB', { timeZone: 'Asia/Riyadh', hour: '2-digit', hour12: false }));
  return h < 5 ? 'Good evening' : h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : 'Good evening';
}

function Hello({ user }) {
  const name = (user.name || user.email.split('@')[0]).split(/\s+/)[0];
  return <div className="head"><h1>{greeting()}, {name}</h1></div>;
}

// The checks in equal rows: up to 4 in one row; 5 = 3 + 2, 6 = 3 + 3, 7 = 4 + 3, 8 = 4 + 4. Each row fills the width.
function rowsOf(items) {
  if (items.length <= 4) return [items];
  const top = Math.ceil(items.length / 2);
  return [items.slice(0, top), items.slice(top)];
}

function Devices({ dv, bands, checks, to, settingsTo }) {
  const BANDS = [['good', '80–100%', 'var(--ok)'], ['fair', '60–79%', 'var(--warn)'], ['poor', 'Under 60%', 'var(--crit)']];
  const head = (
    <div className="ex-dev-head">
      <div><div className="label">Devices</div><div className="big">{dv.total.toLocaleString()}</div></div>
      <div><div className="label">Average health</div><div className="big">{dv.avg_health ?? '–'}{dv.avg_health != null && <small>%</small>}</div></div>
    </div>
  );
  return (
    <section className="card ex-dev" aria-label="Devices">
      {to ? <Link to={to} className="plain">{head}</Link> : head}
      {rowsOf(checks).map((row, r) => (
        <div key={r} className="ex-checks">
          {row.map((c) => {
            const p = c.total ? Math.round((c.passing / c.total) * 100) : 0;
            const failing = c.total - c.passing;
            return (
              <div key={c.id} title={`${c.passing} of ${c.total} devices pass`}>
                <div className="label ell">{c.label}</div>
                <div className="mid">{p}<small>%</small></div>
                <div className="small muted">{failing ? `${plural(failing, 'device')} failing` : 'All pass'}</div>
              </div>
            );
          })}
        </div>
      ))}
      {checks.length === 0 && settingsTo && <div className="ex-none small muted">No checks chosen for the Overview. <Link to={settingsTo} className="link accent">Choose them</Link></div>}
      <div className="ex-bands">
        <div className="label">Health</div>
        <div className="hline" role="img" aria-label={BANDS.map(([k, l]) => `${l}: ${plural(bands[k], 'device')}`).join(', ')}>
          {BANDS.map(([k, l, c]) => bands[k] > 0 && <i key={k} style={{ flex: bands[k], background: c }} title={`${l}: ${plural(bands[k], 'device')}`} />)}
        </div>
        <div className="legend">
          {BANDS.map(([k, l, c]) => <span key={k}><b style={{ background: c }} />{l}<em>{plural(bands[k], 'device')}</em></span>)}
        </div>
      </div>
    </section>
  );
}

function Incidents({ inc, to }) {
  const colors = { 4: 'var(--crit)', 3: 'var(--err)', 2: 'var(--warn)', 1: 'var(--info)' };
  return (
    <section className="card ex-card" aria-label="Incidents">
      <div className="card-h" style={{ borderBottom: 0 }}><h2>Incidents</h2>{to && <Link to={to} className="link accent">See incidents</Link>}</div>
      <div className="ex-body">
        <div><div className="label">Open</div><div className="big">{inc.open}</div></div>
        <div className="ex-levels">
          {[4, 3, 2, 1].map((k) => (
            <div key={k}><span className="sq" style={{ background: colors[k] }} />{LEVEL_NAMES[k - 1]}<b>{inc.by_level[String(k)]}</b></div>
          ))}
        </div>
      </div>
      <div className="ex-foot">
        <div><span className="label">Opened this week</span><b>{inc.opened_week}</b></div>
        <div><span className="label">Closed this week</span><b>{inc.closed_week}</b></div>
      </div>
    </section>
  );
}

function Agent({ a }) {
  return (
    <section className="card ex-card" aria-label="The agent this week">
      <div className="card-h" style={{ borderBottom: 0 }}><h2>The agent this week</h2></div>
      <div className="ex-three">
        <div><div className="label">Alerts reviewed</div><div className="big">{a.reviews.toLocaleString()}</div></div>
        <div><div className="label">Incidents {a.incidents_word}</div><div className="big">{a.incidents}</div></div>
        <div><div className="label">Actions suggested</div><div className="big">{a.actions_suggested}</div></div>
      </div>
    </section>
  );
}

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

      <Devices dv={d.devices} bands={d.health_bands} checks={d.checks} to={link('devices', '/devices')}
        settingsTo={user.is_admin || user.abilities.includes('settings_health') ? '/settings/health' : null} />
      <div className="ov-two ex-row">
        <Incidents inc={d.incidents} to={link('incidents', '/incidents')} />
        <Agent a={d.agent_week} />
      </div>
      <Activity week={d.events_week} heat={d.heat} />
    </>
  );
}
