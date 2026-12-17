import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ago, plural, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Empty, HealthBar, HealthRing, KSC_STATUS, KscStatus, PageHead, scoreColor } from '../components/Bits.jsx';
import Pager from '../components/Pager.jsx';
import { EventTimeline, AlertTable } from '../components/Lists.jsx';
import Icon from '../components/Icon.jsx';
import Select from '../components/Select.jsx';
import Loader from '../components/Loader.jsx';
import Memory from '../components/Memory.jsx';
import { toast } from '../components/Toast.jsx';
import { saveCsv } from '../csv.js';
import { useData } from '../useData.js';

function DeviceDetail({ id }) {
  const { user } = useAuth();
  const navigate = useNavigate();
  const { data: d, error, reload } = useData(`/devices/${encodeURIComponent(id)}`, 60);
  const [params] = useSearchParams();
  const [tab, setTab] = useState(params.get('tab') === 'memory' ? 'memory' : 'alerts');
  const back = <Link to="/devices" className="back"><Icon name="back" size={14} />Devices</Link>;
  if (error) return <><PageHead title="Device" back={back} /><div className="notice error">{error}</div></>;
  if (!d) return <Loader text="Loading the device" page />;
  const can = (p) => user.pages.includes(p);
  const open = d.alerts.filter((i) => i.status === 'open').length;
  const tabs = [
    ['alerts', 'Alerts', open ? `${open} open` : d.alerts.length],
    ['events', 'Latest events', d.events.length],
    ['memory', 'What soc-lens remembers', d.proposals.length ? `${d.facts.length}, ${d.proposals.length} waiting` : d.facts.length],
  ];
  const about = [['Group', d.group_path || d.group], ['Operating system', d.os], ['IP address', d.ip], ['Domain', d.domain],
    ['Kaspersky', d.protection_version], ['Network Agent', d.agent_version], ['Last KSC contact', d.last_agent_contact ? ago(d.last_agent_contact) : 'Never'],
    ['Databases from', when(d.bases_time)], ['Last full scan', when(d.last_full_scan)], ['Restart pending', d.reboot_required ? 'Yes' : 'No'],
    ['Serial number', d.serial_number], ['Manufacturer', d.manufacturer], ['CPU', d.cpu],
    ['Memory', d.memory_mb ? `${Math.round(d.memory_mb / 1024)} GB` : null], ['Disk', d.disk_gb ? `${d.disk_gb} GB` : null]];
  return (
    <>
      <PageHead title={d.name} back={back} />

      <div className="pair">
        <section className="card" aria-label="Device">
          <div className="dev-sum">
            <HealthRing score={d.score} critical={d.critical} />
            <div className="dev-state">
              <div><span className="k">Health</span>
                {d.critical ? <span style={{ color: 'var(--crit)' }}>Critical</span> : d.failed.length ? 'Failing' : 'Healthy'}
                <span className="muted">, {d.failed.length ? `${plural(d.failed.length, 'check')} failing` : 'all checks pass'}</span></div>
              <div><span className="k">KSC says</span><KscStatus value={d.ksc_status} reasons={d.ksc_reasons} /></div>
              {d.ksc_reasons.length > 0 && <div className="small muted">{d.ksc_reasons.join('. ')}</div>}
              {d.not_reporting && <div style={{ color: 'var(--warn)' }}>Not reporting to KSC</div>}
            </div>
          </div>
          <div className="props" style={{ borderBottom: 0, gridTemplateColumns: '150px minmax(0, 1fr)' }}>
            {about.map(([k, v]) => <Fragment key={k}><span className="k">{k}</span><span>{v || '–'}</span></Fragment>)}
          </div>
        </section>
        <section className="card" aria-label="Checks">
          <div className="card-h"><h2>Checks</h2><span className="small faint">Weight</span></div>
          {d.checks.map((c) => (
            <div key={c.id} className="check-row">
              <span className={`check-mark ${c.passed ? 'ok' : 'bad'}`}><Icon name={c.passed ? 'check' : 'x'} size={14} width={2.2} /></span>
              <span style={{ minWidth: 0 }}>{c.label}{c.critical && <span className="small" style={{ color: 'var(--crit)', marginLeft: 8 }}>Critical</span>}
                {(!c.passed || c.reason !== c.label) && <span className="why">{c.reason}</span>}</span>
              <span className="small faint num-tab">{c.weight}%</span>
            </div>
          ))}
        </section>
      </div>

      <section className="card">
        <div className="tabs" role="tablist" aria-label="Device details">
          {tabs.map(([k, label, n]) => (
            <button key={k} type="button" role="tab" aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>
              {label}<span className="n">{n}</span>
            </button>
          ))}
        </div>
        {tab === 'alerts' && (
          <AlertTable items={d.alerts} compact showDevice={false} href={can('alerts') ? (i) => `/alerts?status=all&id=${i.id}` : null} empty="No alerts for this device." />
        )}
        {tab === 'events' && (
          <div className="card-b">
            {can('events') && <div style={{ marginBottom: 10 }}><Link className="btn sm" to={`/events?device=${encodeURIComponent(id)}&range=7d`}><Icon name="events" size={13} />See all its events</Link></div>}
            <EventTimeline events={d.events} empty="No events stored for this device." />
          </div>
        )}
        {tab === 'memory' && (
          <Memory memory={d} onChanged={reload} />
        )}
      </section>
    </>
  );
}

const FILTERS = [['all', 'All'], ['critical', 'Critical'], ['failing', 'Failing a check'], ['silent', 'Not reporting']];
const PAGE = 50;
const passColor = (p) => (p == null ? 'var(--faint)' : p >= 90 ? 'var(--ok)' : p >= 70 ? 'var(--warn)' : 'var(--crit)');

export default function Devices() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data, error } = useData(id ? null : '/devices', 60);
  const [sp] = useSearchParams();
  const [q, setQ] = useState(sp.get('q') || '');
  const [group, setGroup] = useState('');
  const [only, setOnly] = useState('all');
  const [ksc, setKsc] = useState('');          // ok | warning | critical: from a KSC ring
  const [fails, setFails] = useState([]);      // check ids: devices failing all of them (from the check rings)
  const [memory, setMemory] = useState(false); // only devices with memory changes waiting for a person
  const [page, setPage] = useState(1);
  const list = useRef(null);
  const s = data?.summary;
  const labelOf = Object.fromEntries((s?.checks || []).map((c) => [c.id, c.label]));
  const ringFilter = Boolean(ksc || fails.length);

  const items = useMemo(() => {
    const out = (data?.items || []).filter((d) =>
      (!q || d.name.toLowerCase().includes(q.toLowerCase()) || (d.ip || '').includes(q)
        || (d.serial_number || '').toLowerCase().includes(q.trim().toLowerCase()))
      && (!group || d.group === group)
      && (only === 'all' || (only === 'critical' && d.critical) || (only === 'failing' && d.failed.length) || (only === 'silent' && d.not_reporting))
      && (!ksc || d.ksc_status === ksc)
      && fails.every((f) => d.failed_ids.includes(f))
      && (!memory || d.memory_waiting > 0));
    // From a ring: the weakest devices first.
    return ringFilter ? [...out].sort((a, b) => a.score - b.score || a.name.localeCompare(b.name)) : out;
  }, [data, q, group, only, ksc, fails, ringFilter, memory]);
  useEffect(() => { setPage(1); }, [q, group, only, ksc, fails, memory]);
  const shown = items.slice((page - 1) * PAGE, page * PAGE);

  // Download CSV (12/17): exactly the devices the current filters show, all pages.
  function downloadCsv() {
    const state = (d) => [d.critical ? 'Critical' : d.failed.length ? 'Failing' : 'Healthy', d.not_reporting ? 'Not reporting' : ''].filter(Boolean).join(', ');
    const name = saveCsv('soc-lens-devices', ['Device', 'IP address', 'Serial number', 'Group', 'State', 'KSC status', 'Health %',
      'Failing checks', 'Open alerts', 'Last KSC contact'], items.map((d) => [d.name, d.ip, d.serial_number, d.group, state(d),
      d.ksc_status ? KSC_STATUS[d.ksc_status]?.[0] || d.ksc_status : '', Math.round(d.score), d.failed.join('; '), d.open_alerts,
      d.last_agent_contact ? new Date(d.last_agent_contact).toLocaleDateString('en-CA', { timeZone: 'Asia/Riyadh' }) : '']));
    toast('Downloaded', `${name}, ${plural(items.length, 'device')}`);
  }

  // A ring click opens the list below with a short slide, and brings it into view.
  const pick = (fn) => {
    fn();
    requestAnimationFrame(() => list.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
  };
  const toggleKsc = (k) => pick(() => setKsc((v) => (v === k ? '' : k)));
  const toggleFail = (c) => pick(() => setFails((v) => (v.includes(c) ? v.filter((x) => x !== c) : [...v, c])));

  if (id) return <DeviceDetail id={decodeURIComponent(id)} />;
  const open = (d) => navigate(`/devices/${encodeURIComponent(d.device_id)}${memory && d.memory_waiting ? '?tab=memory' : ''}`);
  const n = s?.devices || 0;
  return (
    <>
      <PageHead title="Devices">
        {data && <button type="button" className="btn" onClick={downloadCsv} disabled={!items.length}><Icon name="download" size={15} />Download CSV</button>}
      </PageHead>

      {s && (
        <>
          <section className="card stat-strip" aria-label="Summary">
            <div><div className="label">Devices</div><div className="value">{n.toLocaleString('en-US')}</div>
              <div className="note">{s.ksc.unknown > 0 ? `${s.ksc.unknown} without a KSC status` : 'All known to KSC'}</div></div>
            <div><div className="label">Average health</div><div className="value">{s.average_health ?? '–'}{s.average_health != null && <small>%</small>}</div>
              <div className="note">From soc-lens's checks</div></div>
            <div><div className="label">KSC status</div><div className="value">{s.ksc.critical}<small> Critical</small></div>
              <div className="note">{s.ksc.warning} Warning, {s.ksc.ok} OK</div></div>
            <div><div className="label">Not reporting</div><div className="value">{(data.items || []).filter((d) => d.not_reporting).length}</div>
              <div className="note">No contact with KSC lately</div></div>
          </section>
          <section className="card" aria-label="Checks">
            <div className="card-h" style={{ borderBottom: 0, paddingBottom: 6 }}>
              <h2>Checks<span className="faint">share of devices that pass; click one to list the devices failing it</span></h2>
              {ringFilter && <button type="button" className="link" onClick={() => { setKsc(''); setFails([]); }}>Clear</button>}
            </div>
            <div className="types2">
              {s.checks.map((c) => (
                <button key={c.id} type="button" className={`type2${fails.includes(c.id) ? ' on' : ''}`} aria-pressed={fails.includes(c.id)}
                  disabled={!c.failing} onClick={() => toggleFail(c.id)} title={c.failing ? `${c.failing} failing` : 'All pass'}>
                  <span className="nm">{c.label}</span>
                  <span className="bar"><i style={{ width: `${c.percent ?? 0}%`, background: passColor(c.percent) }} /></span>
                  <span className="ct">{c.percent == null ? '–' : `${Math.round(c.percent)}%`}</span>
                </button>
              ))}
            </div>
          </section>
        </>
      )}

      <div className="bar-tools" ref={list} style={{ scrollMarginTop: 16 }}>
        <div className="search" style={{ width: 280 }}>
          <Icon name="search" size={15} />
          <label htmlFor="dq" className="sr-only">Search devices</label>
          <input id="dq" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name, IP or serial" />
        </div>
        <Select label="Show" value={only} onChange={setOnly} search={false} options={FILTERS.map(([k, l]) => ({ value: k, label: l }))} />
        <Select label="Group" value={group} onChange={setGroup}
          options={[{ value: '', label: 'All' }, ...(data?.groups || []).map((g) => ({ value: g, label: g }))]} />
        <Select label="KSC" value={ksc} onChange={setKsc} search={false}
          options={[{ value: '', label: 'Any' }, ...['critical', 'warning', 'ok'].map((k) => ({ value: k, label: KSC_STATUS[k][0], count: s?.ksc[k] }))]} />
        {(s?.memory_waiting > 0 || memory) && (
          <button type="button" className={`toggle-chip${memory ? ' on' : ''}`} aria-pressed={memory} onClick={() => setMemory((v) => !v)}
            title="The agent suggested memory changes for these devices; a person approves or rejects them">
            Memory to review<b style={{ color: 'var(--accent-text)' }}>{s?.memory_waiting ?? 0}</b>
          </button>
        )}
        {fails.map((f) => <button key={f} type="button" className="toggle-chip on" onClick={() => toggleFail(f)}>Failing: {labelOf[f] || f}<Icon name="x" size={13} /></button>)}
      </div>
      {error && <div className="notice error">{error}</div>}
      <section className="card list-in" key={`${ksc}|${fails.join(',')}`}>
        {!data && !error && <Loader text="Loading devices" />}
        {data && items.length === 0 && <Empty text="No devices match." />}
        {items.length > 0 && (
          <table className="table">
            <colgroup><col style={{ width: '22%' }} /><col style={{ width: 130 }} /><col style={{ width: 100 }} /><col style={{ width: 150 }} /><col /><col style={{ width: 100 }} /><col style={{ width: 130 }} /></colgroup>
            <thead><tr><th>Device</th><th>State</th><th>KSC</th><th>Health</th><th>Failing checks</th><th className="right">Open alerts</th><th className="right">Last KSC contact</th></tr></thead>
            <tbody>
              {shown.map((d) => (
                <tr key={d.device_id} className="click" tabIndex={0} onClick={() => open(d)} onKeyDown={(e) => { if (e.key === 'Enter') open(d); }}>
                  <td>
                    <div className="t1 wrap-name">{d.name}</div>
                    <div className="t2"><span className="ell">{d.ip || d.group || 'No group'}</span></div>
                  </td>
                  <td>
                    <div className="state-cell">
                      {d.critical ? <span className="st crit">Critical</span> : d.failed.length ? <span className="st">Failing</span> : <span className="st ok">Healthy</span>}
                      {d.not_reporting && <span className="st muted">Not reporting</span>}
                      {d.memory_waiting > 0 && <span className="st accent" title="Memory changes waiting for a person">{d.memory_waiting} to review</span>}
                    </div>
                  </td>
                  <td><KscStatus value={d.ksc_status} reasons={d.ksc_reasons} /></td>
                  <td><div className="hbar" style={{ justifyContent: 'flex-start' }}><span style={{ width: 36 }}>{Math.round(d.score)}%</span><span className="track"><i style={{ width: `${d.score}%`, '--c': scoreColor(d.score, d.critical) }} /></span></div></td>
                  <td>{d.failed.length ? (
                    <div className="small soft ell" title={d.failed.join(', ')}>{d.failed.slice(0, 2).join(', ')}{d.failed.length > 2 && <span className="faint"> and {d.failed.length - 2} more</span>}</div>
                  ) : <span className="small faint">None</span>}</td>
                  <td className="right num-tab">{d.open_alerts ? d.open_alerts : <span className="faint">0</span>}</td>
                  <td className="when">{ago(d.last_agent_contact)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {items.length > 0 && <Pager page={page} size={PAGE} total={items.length} count={shown.length} onPage={(x) => { setPage(x); list.current?.scrollIntoView({ block: 'start' }); }} />}
      </section>
    </>
  );
}
