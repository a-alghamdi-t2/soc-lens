import { Fragment } from 'react';
import { useNavigate } from 'react-router-dom';
import { KASPERSKY_COLOR, ago, alrKey, incKey, plural } from '../api.js';
import { Device, Empty, KSev, TypeTag } from './Bits.jsx';
import Icon from './Icon.jsx';

// ---------- alerts ----------

// The alert table used on Overview, Alerts and a device's page.
// `href(i)` makes each row open that address; `onPick(i)` is called instead when given.
// `compact` puts the device under the title instead of in its own column.
// `byDay` puts a Today / Yesterday / … heading above each day's rows (by last update).
export function AlertTable({ items, selected, href, onPick, compact = false, showDevice = true, byDay = false, empty = 'No alerts.' }) {
  const navigate = useNavigate();
  if (!items.length) return <Empty text={empty} />;
  const open = (i) => (onPick ? onPick(i) : href && href(i) ? navigate(href(i)) : null);
  const clickable = Boolean(onPick || href);
  const deviceCol = showDevice && !compact;
  return (
    <table className="table closed-rows">
      <colgroup>
        <col style={{ width: 82 }} /><col />{deviceCol && <col style={{ width: 140 }} />}
        <col style={{ width: 98 }} /><col style={{ width: 82 }} /><col style={{ width: 128 }} />
      </colgroup>
      <thead>
        <tr><th>Key</th><th>Alert</th>{deviceCol && <th>Device</th>}<th>Kaspersky</th><th>Incident</th><th className="right">Updated</th></tr>
      </thead>
      <tbody>
        {items.map((i, k) => (
          <Fragment key={i.id}>
          {byDay && (k === 0 || DAY(items[k - 1].last_seen) !== DAY(i.last_seen)) && (
            <tr className="day-row"><td colSpan={deviceCol ? 6 : 5}>{dayLabel(DAY(i.last_seen))}</td></tr>
          )}
          <tr className={`${clickable ? 'click' : ''}${String(i.id) === String(selected) ? ' sel' : ''}${i.status === 'closed' ? ' closed' : ''}${i.looks_resolved ? ' resolved' : ''}`}
            onClick={clickable ? () => open(i) : undefined}
            onKeyDown={clickable ? (e) => { if (e.key === 'Enter') open(i); } : undefined}
            tabIndex={clickable ? 0 : undefined} aria-selected={String(i.id) === String(selected) || undefined}>
            <td className="key">{alrKey(i.id)}</td>
            <td>
              <div className="t1 ell" title={i.title}>{i.title}</div>
              <div className="t2">
                {/* the second line adds what the title doesn't say: the type, or how many events */}
                {i.rule_id !== 'threat' && i.type_name && i.title.startsWith(i.type_name.split(': ').pop())
                  ? <span className="src">{plural(i.event_count, 'event')}</span>
                  : <TypeTag rule={i.rule_id} name={i.type_name} />}
                {compact && showDevice && i.device_names.length > 0 && <Device name={i.device_names.join(', ')} size={13} />}
                {i.status === 'closed' && <span className="status"><i style={{ background: 'var(--ok)' }} />Closed</span>}
                {i.looks_resolved && <span className="tag-ok" title="The agent thinks this is resolved. Open it to close or dismiss."><Icon name="check" size={12} />Looks resolved</span>}
              </div>
            </td>
            {deviceCol && <td><Device name={i.device_names.join(', ') || '–'} /></td>}
            <td><KSev value={i.vendor_severity} /></td>
            <td>{i.incident_id ? <span className="tag-inc" title="Part of this incident">{incKey(i.incident_id)}</span> : <span className="faint">–</span>}</td>
            <td className="when" title={i.last_seen}>{ago(i.last_seen)}</td>
          </tr>
          </Fragment>
        ))}
      </tbody>
    </table>
  );
}

// ---------- events ----------

const DAY = (d) => new Date(d).toLocaleDateString('en-CA', { timeZone: 'Asia/Riyadh' });
const TIME = (d) => new Date(d).toLocaleTimeString('en-GB', { timeZone: 'Asia/Riyadh', hour: '2-digit', minute: '2-digit', second: '2-digit' });

export function dayLabel(day) {
  if (day === DAY(Date.now())) return 'Today';
  if (day === DAY(Date.now() - 86400000)) return 'Yesterday';
  return new Date(`${day}T12:00:00`).toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long' });
}
export { DAY };

// Events of one task run (Running → 25% → 50% → Completed) become one row.
function group(events) {
  const out = [];
  for (const e of events) {
    const last = out[out.length - 1];
    const sameRun = last && e.task_name && last.task_name === e.task_name && last.device === (e.subject_device_name || '')
      && Math.abs(new Date(last.items[last.items.length - 1].time) - new Date(e.time)) < 15 * 60 * 1000;
    if (sameRun) last.items.push(e);
    else out.push({ task_name: e.task_name, device: e.subject_device_name || '', items: [e] });
  }
  return out;
}

const short = (name) => (name || '').replace(/^Running \((\d+%)\)$/, '$1').replace('Completed successfully', 'Completed');

// KSC writes an event's details as "Label: value" lines. Show them as tidy rows (12/10); the line that only
// repeats the event's name ("Event type: …") is left out. Text without labels stays as text.
export function Described({ text, name }) {
  const rows = [];
  const rest = [];
  for (const line of String(text).split(/\r?\n/)) {
    const at = line.indexOf(': ');
    if (at > 0 && at < 40) rows.push([line.slice(0, at).trim(), line.slice(at + 2).trim()]);
    else if (line.trim()) rest.push(line.trim());
  }
  const shown = rows.filter(([k, v]) => !(k === 'Event type' && v === (name || '').trim()));
  if (!shown.length) return <span className="tl-desc">{text}</span>;
  return (
    <>
      <dl className="kv">{shown.map(([k, v], i) => <Fragment key={i}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>
      {rest.length > 0 && <span className="tl-desc">{rest.join(' ')}</span>}
    </>
  );
}

export function EventTimeline({ events, showDevice = false, empty = 'No events.' }) {
  if (!events.length) return <Empty text={empty} />;
  const sorted = [...events].sort((a, b) => new Date(b.time) - new Date(a.time) || b.id - a.id);
  const groups = group(sorted);
  const rows = [];
  let lastDay = null;
  for (const g of groups) {
    const day = DAY(g.items[0].time);
    if (day !== lastDay) { rows.push(<div key={`d${day}`} className="tl-day">{dayLabel(day)}</div>); lastDay = day; }
    const first = g.items[0];
    const color = KASPERSKY_COLOR[Math.max(...g.items.map((x) => x.vendor_severity || 0))] || '#7C8CFF';
    const steps = [...g.items].reverse();
    rows.push(
      <div key={first.id} className="tl-row">
        <span className="tl-time">{TIME(first.time)}</span>
        <span className="tl-dot" style={{ background: color }} />
        <div className="tl-body">
          {g.items.length > 1 ? (
            <>
              <span className="tl-title">{g.task_name}</span>
              <span className="tl-steps">{steps.map((x, k) => (
                <span key={x.id} className="row" style={{ gap: 3 }}>{k > 0 && <Icon name="chevron" size={11} />}{short(x.event_name || x.event_type)}</span>
              ))}</span>
              <span className="tl-meta">
                <span>{TIME(steps[0].time)} to {TIME(first.time)}</span>
                <span>{plural(g.items.length, 'event')}</span>
                {showDevice && g.device && <span>{g.device}</span>}
              </span>
            </>
          ) : (
            <>
              <span className="tl-title">{first.event_name || first.event_type}</span>
              {(first.threat_name || first.task_name) && <span className="tl-sub">{first.threat_name || first.task_name}</span>}
              {first.object_name && <span className="mono ell" title={first.object_name}>{first.object_name}</span>}
              {first.description && first.description !== first.event_name && <Described text={first.description} name={first.event_name} />}
              <span className="tl-meta">
                {showDevice && first.subject_device_name && <span>{first.subject_device_name}</span>}
                <span>Event {first.id}</span>
              </span>
            </>
          )}
        </div>
      </div>,
    );
  }
  return <div className="timeline">{rows}</div>;
}

export function ShowMore({ total, shown, onMore }) {
  if (total <= shown) return null;
  return <div className="card-f" style={{ justifyContent: 'center' }}><button type="button" className="btn sm" onClick={onMore}>Show {Math.min(20, total - shown)} more</button></div>;
}
