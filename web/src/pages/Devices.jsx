import { Fragment, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ago, plural, runKey, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Empty, HealthBar, HealthRing, PageHead } from '../components/Bits.jsx';
import { EventTimeline, IncidentTable } from '../components/Lists.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Memory from '../components/Memory.jsx';
import { useData } from '../useData.js';

function DeviceDetail({ id }) {
  const { user } = useAuth();
  const navigate = useNavigate();
  const { data: d, error, reload } = useData(`/devices/${encodeURIComponent(id)}`, 60);
  const [tab, setTab] = useState('incidents');
  const back = <Link to="/devices" className="back"><Icon name="back" size={14} />Devices</Link>;
  if (error) return <><PageHead title="Device" back={back} /><div className="notice error">{error}</div></>;
  if (!d) return <Loader text="Loading the device" page />;
  const can = (p) => user.pages.includes(p);
  const open = d.incidents.filter((i) => i.status === 'open').length;
  const tabs = [
    ['incidents', 'Incidents', open ? `${open} open` : d.incidents.length],
    ['events', 'Latest events', d.events.length],
    ['memory', 'What soc-lens remembers', d.proposals.length ? `${d.facts.length}, ${d.proposals.length} waiting` : d.facts.length],
    ['sweeps', 'Sweeps', d.sweeps.length],
  ];
  const about = [['Group', d.group_path || d.group], ['Operating system', d.os], ['IP address', d.ip], ['Domain', d.domain],
    ['Kaspersky', d.protection_version], ['Network Agent', d.agent_version], ['Last KSC contact', d.last_agent_contact ? ago(d.last_agent_contact) : 'Never'],
    ['Databases from', when(d.bases_time)], ['Last full scan', when(d.last_full_scan)], ['Restart pending', d.reboot_required ? 'Yes' : 'No']];
  return (
    <>
      <PageHead title={d.name} back={back} />

      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(220px, 260px) minmax(0, 1fr) minmax(0, 1fr)', gap: 16, alignItems: 'start' }} className="dev-top">
        <section className="card">
          <div className="score">
            <span className="small muted">Health</span>
            <HealthRing score={d.score} critical={d.critical} />
            <div className="row wrap" style={{ gap: 6 }}>
              {d.critical && <span className="badge crit"><span className="dot" />Critical</span>}
              {d.not_reporting && <span className="badge warn"><span className="dot" />Not reporting</span>}
              <span className="badge">{d.failed.length ? `${plural(d.failed.length, 'check')} failing` : 'All checks pass'}</span>
            </div>
          </div>
        </section>
        <section className="card">
          <div className="card-h"><h2>Checks</h2></div>
          {d.checks.map((c) => (
            <div key={c.id} className="check-row">
              <span className={`check-mark ${c.passed ? 'ok' : 'bad'}`}><Icon name={c.passed ? 'check' : 'x'} size={12} width={2.6} /></span>
              <span style={{ minWidth: 0 }}>{c.label}{c.critical && <span className="badge crit" style={{ height: 18, marginLeft: 8, fontSize: 11 }}>Critical</span>}
                {(!c.passed || c.reason !== c.label) && <span className="why">{c.reason}</span>}</span>
              <span className="small faint num-tab">{c.weight}%</span>
            </div>
          ))}
        </section>
        <section className="card">
          <div className="card-h"><h2>About</h2></div>
          <div className="props" style={{ borderBottom: 0, gridTemplateColumns: '130px minmax(0, 1fr)' }}>
            {about.map(([k, v]) => <Fragment key={k}><span className="k">{k}</span><span>{v || '–'}</span></Fragment>)}
          </div>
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
        {tab === 'incidents' && (
          <IncidentTable items={d.incidents} compact showDevice={false} href={can('incidents') ? (i) => `/incidents?status=all&id=${i.id}` : null} empty="No incidents for this device." />
        )}
        {tab === 'events' && <div className="card-b"><EventTimeline events={d.events} empty="No events stored for this device." /></div>}
        {tab === 'memory' && (
          <Memory memory={d} onChanged={reload} />
        )}
        {tab === 'sweeps' && (
          d.sweeps.length === 0 ? <Empty text="No sweeps of this device yet." /> : (
            <table className="table">
              <colgroup><col style={{ width: 88 }} /><col /><col style={{ width: 110 }} /><col style={{ width: 120 }} /><col style={{ width: 124 }} /></colgroup>
              <thead><tr><th>Run</th><th>Summary</th><th>Events read</th><th>Findings</th><th className="right">Started</th></tr></thead>
              <tbody>
                {d.sweeps.map((s) => (
                  <tr key={s.id} className={can('sweeps') ? 'click' : ''} onClick={can('sweeps') ? () => navigate(`/sweeps?id=${s.id}`) : undefined}>
                    <td className="key">{runKey(s.id)}</td>
                    <td><div className="ell" title={s.summary || ''}>{s.summary || s.status}</div></td>
                    <td className="num-tab">{s.event_count}</td>
                    <td>{s.findings ? plural(s.findings, 'finding') : <span className="faint">None</span>}</td>
                    <td className="when">{ago(s.started_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        )}
      </section>
    </>
  );
}

const FILTERS = [['all', 'All'], ['critical', 'Critical'], ['failing', 'Failing a check'], ['silent', 'Not reporting']];

export default function Devices() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data, error } = useData(id ? null : '/devices', 60);
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('');
  const [only, setOnly] = useState('all');
  const items = useMemo(() => (data?.items || []).filter((d) =>
    (!q || d.name.toLowerCase().includes(q.toLowerCase()) || (d.ip || '').includes(q))
    && (!group || d.group === group)
    && (only === 'all' || (only === 'critical' && d.critical) || (only === 'failing' && d.failed.length) || (only === 'silent' && d.not_reporting))), [data, q, group, only]);

  if (id) return <DeviceDetail id={decodeURIComponent(id)} />;
  const open = (d) => navigate(`/devices/${encodeURIComponent(d.device_id)}`);
  return (
    <>
      <PageHead title="Devices" />
      <div className="toolbar">
        <div className="row wrap" style={{ gap: 8 }}>
          <div className="seg" role="group" aria-label="Show">
            {FILTERS.map(([k, l]) => <button key={k} type="button" className={only === k ? 'on' : ''} onClick={() => setOnly(k)}>{l}</button>)}
          </div>
          <label htmlFor="grp" className="sr-only">Group</label>
          <select id="grp" className="input" style={{ width: 200, height: 32 }} value={group} onChange={(e) => setGroup(e.target.value)}>
            <option value="">All groups</option>
            {(data?.groups || []).map((g) => <option key={g} value={g}>{g}</option>)}
          </select>
        </div>
        <div className="search" style={{ width: 260 }}>
          <Icon name="search" size={14} />
          <label htmlFor="dq" className="sr-only">Search devices</label>
          <input id="dq" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name or IP" />
        </div>
      </div>
      {error && <div className="notice error">{error}</div>}
      <section className="card">
        {!data && !error && <Loader text="Loading devices" />}
        {data && items.length === 0 && <Empty text="No devices match." />}
        {items.length > 0 && (
          <table className="table">
            <colgroup><col /><col style={{ width: 200 }} /><col style={{ width: '30%' }} /><col style={{ width: 120 }} /><col style={{ width: 150 }} /></colgroup>
            <thead><tr><th>Device</th><th>Health</th><th>Failing checks</th><th>Open incidents</th><th className="right">Last KSC contact</th></tr></thead>
            <tbody>
              {items.map((d) => (
                <tr key={d.device_id} className="click" tabIndex={0} onClick={() => open(d)} onKeyDown={(e) => { if (e.key === 'Enter') open(d); }}>
                  <td>
                    <div className="row" style={{ gap: 8 }}><span className="t1 ell">{d.name}</span>
                      {d.critical && <span className="badge crit"><span className="dot" />Critical</span>}{d.not_reporting && <span className="badge warn"><span className="dot" />Not reporting</span>}</div>
                    <div className="t2"><span className="ell">{d.group || 'No group'}</span>{d.ip && <span className="mono" style={{ color: 'var(--faint)' }}>{d.ip}</span>}</div>
                  </td>
                  <td><div className="health-cell"><HealthBar score={d.score} critical={d.critical} /><b>{Math.round(d.score)}%</b></div></td>
                  <td>{d.failed.length ? (
                    <div className="fails" title={d.failed.join(', ')}>
                      {d.failed.slice(0, 2).map((f) => <span key={f} className="fail">{f}</span>)}
                      {d.failed.length > 2 && <span className="fail more">+{d.failed.length - 2}</span>}
                    </div>
                  ) : <span className="small" style={{ color: 'var(--ok)' }}>All pass</span>}</td>
                  <td className="num-tab">{d.open_incidents ? <span style={{ color: 'var(--text)' }}>{d.open_incidents}</span> : <span className="faint">0</span>}</td>
                  <td className="when">{ago(d.last_agent_contact)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
