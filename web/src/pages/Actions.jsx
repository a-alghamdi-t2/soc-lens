import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { actKey, ago, api, hasAbility, alrKey, plural, refreshCounts, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Empty, PageHead } from '../components/Bits.jsx';
import Icon from '../components/Icon.jsx';
import Select from '../components/Select.jsx';
import { Said } from '../components/Detail.jsx';
import Loader from '../components/Loader.jsx';
import Confirm from '../components/Confirm.jsx';
import { useData } from '../useData.js';
import { toast } from '../components/Toast.jsx';

const STATUS = {
  pending: { label: 'Waiting for approval', color: 'var(--warn)' },
  approved: { label: 'Approved', note: 'Starts on the next collector cycle', color: 'var(--accent)' },
  in_progress: { label: 'Running in KSC', color: 'var(--accent)' },
  done: { label: 'Done', color: 'var(--ok)' },
  failed: { label: 'Failed', color: 'var(--crit)' },
  rejected: { label: 'Rejected', color: 'var(--faint)' },
};
const DEVICE_STATE = { finished: 'var(--ok)', 'finished with warning': 'var(--warn)', failed: 'var(--crit)', running: 'var(--accent)' };
const GROUPS = [['waiting', 'Waiting'], ['running', 'Running'], ['finished', 'Finished'], ['all', 'All']];

// The prefix decides which KSC tasks are templates. Changing it asks first, in a pop-up (components/Confirm.jsx).

function Templates({ data, canEdit, onSaved }) {
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState('');
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState('');

  async function save() {
    setAsking(false); setError('');
    try {
      onSaved(await api('/actions/templates/prefix', { method: 'PUT', body: { prefix: value } })); setEditing(false);
      toast('Template prefix changed', value.trim() ? `Showing KSC tasks starting with "${value.trim()}".` : 'Showing every KSC task.');
    } catch (err) { setError(err.message); toast.error("Couldn't change the prefix", err.message); }
  }

  const next = value.trim();
  return (
    <section className="card tpl-bar">
      <span className="q-icon"><Icon name="rules" size={16} /></span>
      <div className="col grow" style={{ gap: 6 }}>
        {!editing && (
          <div className="tpl-line" title="KSC tasks whose name starts with this show as templates, within a minute.">
            <b>Prefix</b>
            {data.prefix ? <code>{data.prefix}</code> : <span className="muted">none, every KSC task</span>}
            <span className="tpl-count">{data.items.length} of {data.ksc_tasks} KSC tasks</span>
          </div>
        )}
        {editing && (
          <form className="row wrap" style={{ gap: 10 }} onSubmit={(e) => { e.preventDefault(); if (next !== data.prefix) setAsking(true); else setEditing(false); }}>
            <label htmlFor="prefix" className="tpl-line"><b>Prefix</b></label>
            <input id="prefix" className="input" style={{ flex: '0 1 240px', height: 32 }} autoFocus value={value} maxLength={100}
              onChange={(e) => setValue(e.target.value)} placeholder="Empty: every KSC task" />
            <button className="btn primary sm">Save</button>
            <button type="button" className="btn sm quiet" onClick={() => { setEditing(false); setError(''); }}>Cancel</button>
          </form>
        )}
        {error && <div className="notice error" style={{ marginTop: 6 }}>{error}</div>}
      </div>
      {canEdit && !editing && <button type="button" className="btn sm" onClick={() => { setValue(data.prefix); setEditing(true); }}><Icon name="edit" size={13} />Change</button>}
      {asking && (
        <Confirm title="Change the template prefix?" yes="Change prefix" onYes={save} onNo={() => setAsking(false)}
          text={next ? `From now on, only KSC tasks whose name starts with "${next}" will show as templates. Waiting requests for other templates can't be approved.`
            : 'From now on, every KSC task will show as a template, including tasks like uninstalling or installing applications.'} />
      )}
    </section>
  );
}

const SHOW = [['all', 'All'], ['critical', 'Critical'], ['failing', 'Failing a check'], ['silent', 'Not reporting']];
const KSC_OPTS = [['', 'Any'], ['critical', 'Critical'], ['warning', 'Warning'], ['ok', 'OK']];

// New request (12/17): the same filters as the Devices page to choose devices quickly, full device names,
// and one step for someone who may approve actions: their note is the reason, and it runs.
function NewRequest({ templates, canApprove, onDone, onCancel }) {
  const { data } = useData('/actions/devices');
  const [template, setTemplate] = useState(templates[0]?.task_id || '');
  const [chosen, setChosen] = useState(new Set());
  const [reason, setReason] = useState('');
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('');
  const [show, setShow] = useState('all');
  const [ksc, setKsc] = useState('');
  const [fails, setFails] = useState([]); // check ids: devices failing all of them, as on the Devices page
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const all = data?.items || [];
  const groups = useMemo(() => [...new Set(all.map((d) => d.group).filter(Boolean))].sort(), [all]);
  const devices = useMemo(() => {
    const t = q.trim().toLowerCase();
    return all.filter((d) => (!t || d.name.toLowerCase().includes(t) || (d.ip || '').includes(t) || (d.serial_number || '').toLowerCase().includes(t))
      && (!group || d.group === group) && (!ksc || d.ksc_status === ksc)
      && fails.every((f) => (d.failed_ids || []).includes(f))
      && (show === 'all' || (show === 'critical' && d.critical) || (show === 'failing' && d.failing) || (show === 'silent' && d.not_reporting)));
  }, [all, q, group, show, ksc, fails]);
  const shownChosen = devices.filter((d) => chosen.has(d.device_id)).length;

  function toggle(id) { setChosen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; }); }
  function chooseShown() { setChosen((s) => new Set([...s, ...devices.map((d) => d.device_id)])); }
  function clearAll() { setChosen(new Set()); }

  async function submit(e) {
    e.preventDefault();
    setBusy(true); setError('');
    try {
      const r = await api('/actions', { method: 'POST', body: { template_id: template, device_ids: [...chosen], reason } });
      onDone(r.id, r.status, r.left_out || []);
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }

  return (
    <form className="card" onSubmit={submit}>
      <div className="card-h"><h2>New request</h2><button type="button" className="icon-btn" onClick={onCancel} aria-label="Cancel"><Icon name="x" size={14} /></button></div>
      <div className="card-b">
        <div className="field">
          <span className="field-label">What to run</span>
          {templates.length === 0 ? <Empty text="No templates yet." /> : (
            <div className="template-pick" role="radiogroup" aria-label="What to run">
              {templates.map((t) => (
                <button key={t.task_id} type="button" role="radio" aria-checked={template === t.task_id} className={template === t.task_id ? 'on' : ''} onClick={() => setTemplate(t.task_id)}>
                  {t.name}
                </button>
              ))}
            </div>
          )}
        </div>
        <div className="field">
          <span className="field-label">Devices <span className="faint">{chosen.size} chosen</span></span>
          <div className="bar-tools pick-tools">
            <div className="search" style={{ width: 260 }}><Icon name="search" size={14} /><label htmlFor="devq" className="sr-only">Search devices</label>
              <input id="devq" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name, IP or serial" /></div>
            <Select label="Group" value={group} onChange={setGroup} options={[{ value: '', label: 'All' }, ...groups.map((g) => ({ value: g, label: g }))]} />
            <Select label="Show" value={show} onChange={setShow} search={false} options={SHOW.map(([value, label]) => ({ value, label }))} />
            <Select label="KSC" value={ksc} onChange={setKsc} search={false} options={KSC_OPTS.map(([value, label]) => ({ value, label }))} />
            <Select label="Failing" multi value={fails} onChange={setFails} placeholder="Any check"
              options={(data?.checks || []).map((c) => ({ value: c.id, label: c.label, count: all.filter((d) => (d.failed_ids || []).includes(c.id)).length }))} />
            <span className="grow" />
            <button type="button" className="btn sm" onClick={chooseShown} disabled={!devices.length || shownChosen === devices.length}>
              Select all shown{devices.length ? ` (${devices.length})` : ''}</button>
            <button type="button" className="btn sm quiet" onClick={clearAll} disabled={!chosen.size}>Clear</button>
          </div>
          <div className="device-pick2">
            {devices.map((d) => (
              <label key={d.device_id} className={chosen.has(d.device_id) ? 'on' : ''}>
                <input type="checkbox" checked={chosen.has(d.device_id)} onChange={() => toggle(d.device_id)} />
                <span className="dp-name">{d.name}</span>
                <span className="dp-meta">{d.group || 'No group'}{d.critical ? <em className="crit">Critical</em> : d.not_reporting ? <em className="warn">Not reporting</em> : null}</span>
              </label>
            ))}
            {data && devices.length === 0 && <Empty text="No devices match." />}
          </div>
        </div>
        <div className="field">
          <label htmlFor="reason">Note</label>
          <input id="reason" className="input" required value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why should this run?" />
        </div>
        {error && <div className="notice error">{error}</div>}
      </div>
      <div className="card-f">
        <button className="btn primary" disabled={busy || chosen.size === 0 || !template}>
          {busy ? 'Sending' : canApprove ? <><Icon name="play" size={14} />Run on {plural(chosen.size, 'device')}</> : 'Send request'}</button>
        <button type="button" className="btn quiet" onClick={onCancel}>Cancel</button>
        <span className="hint">{canApprove ? 'Starts in KSC within a minute. You are recorded as the approver.' : 'Someone who can approve actions decides; then it starts in KSC.'}</span>
      </div>
    </form>
  );
}

function ActionCard({ a, canApprove, onChanged }) {
  const [mode, setMode] = useState(null);
  const [note, setNote] = useState('');
  const [error, setError] = useState('');
  const st = STATUS[a.status] || { label: a.status, color: 'var(--faint)' };
  const results = Object.entries(a.results || {});

  async function decide(approve) {
    setError('');
    try {
      await api(`/actions/${a.id}/${approve ? 'approve' : 'reject'}`, { method: 'POST', body: { note } }); setMode(null); onChanged(); refreshCounts();
      if (approve) toast('Action approved', `${actKey(a.id)} ${a.template_name} starts in KSC within a minute.`);
      else toast.info('Action rejected', `${actKey(a.id)} won't run.`);
    } catch (err) { setError(err.message); toast.error("Couldn't save the decision", err.message); }
  }

  return (
    <article id={actKey(a.id)} className={`card action${a.status === 'pending' ? ' waiting' : ''}`}>
      <div className="action-top">
        <div className="col">
          <div className="action-title">
            <span className="key">{actKey(a.id)}</span>{a.template_name}
            <span className="status" style={{ fontWeight: 400, fontSize: 12.5 }}><i style={{ background: st.color }} />{st.label}</span>
          </div>
          <div className="small" style={{ marginTop: 2, color: 'var(--soft)' }}>{a.device_names.join(', ')}</div>
          <div style={{ marginTop: 10 }}><Said by={a.requested_by}><p className="small soft">{a.reason}</p></Said></div>
          <div className="action-meta">
            <span><span className="k">Asked</span>{ago(a.requested_at)}</span>
            {a.alert_id && <span><span className="k">Alert</span><Link className="link accent" to={`/alerts?status=all&id=${a.alert_id}`}>{alrKey(a.alert_id)}</Link></span>}
            {a.decided_by && <span><span className="k">{a.status === 'rejected' ? 'Rejected by' : 'Approved by'}</span>{a.decided_by}, {when(a.decided_at)}</span>}
            {a.decision_note && a.decision_note !== a.reason && <span><span className="k">Note</span>{a.decision_note}</span>}
            {st.note && <span><span className="k">Next</span>{st.note}</span>}
          </div>
          {a.error && <div className="notice error" style={{ marginTop: 10 }}>{a.error}</div>}
        </div>
        {a.status === 'pending' && canApprove && !mode && (
          <div className="row" style={{ gap: 8 }}>
            <button type="button" className="btn primary sm" onClick={() => setMode('approve')}><Icon name="check" size={14} />Approve</button>
            <button type="button" className="btn sm" onClick={() => setMode('reject')}>Reject</button>
          </div>
        )}
      </div>
      {mode && (
        <form className="decide" onSubmit={(e) => { e.preventDefault(); decide(mode === 'approve'); }}>
          <input className="input" autoFocus required={mode === 'reject'} value={note} onChange={(e) => setNote(e.target.value)}
            placeholder={mode === 'approve' ? 'Note (optional)' : 'Why not? (needed)'} aria-label={mode === 'approve' ? 'Approval note' : 'Reason for rejecting'} />
          <button className={`btn sm${mode === 'reject' ? ' danger' : ' primary'}`}>{mode === 'approve' ? 'Approve' : 'Reject'}</button>
          <button type="button" className="btn sm quiet" onClick={() => { setMode(null); setNote(''); }}>Cancel</button>
        </form>
      )}
      {error && <div style={{ padding: '0 18px 14px' }}><div className="notice error">{error}</div></div>}
      {results.length > 0 && (
        <div className="results">
          <table className="table">
            <colgroup><col /><col style={{ width: 200 }} /><col style={{ width: '38%' }} /><col style={{ width: 150 }} /></colgroup>
            <thead><tr><th>Device</th><th>Result</th><th>Details</th><th className="right">Finished</th></tr></thead>
            <tbody>
              {results.map(([id, r]) => (
                <tr key={id}>
                  <td><span className="t1 wrap-name">{r.name || id}</span></td>
                  <td>
                    <span className="status"><i style={{ background: DEVICE_STATE[r.state] || 'var(--faint)' }} />{r.state}{r.percent != null && r.state === 'running' ? `, ${r.percent}%` : ''}</span>
                    {r.state === 'running' && r.percent != null && <div className="bar" style={{ marginTop: 6 }}><div style={{ width: `${r.percent}%`, background: 'var(--accent)' }} /></div>}
                  </td>
                  <td><span className="small muted">{r.text || '–'}</span></td>
                  <td className="when">{r.finish ? when(r.finish) : '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}

export default function Actions() {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const group = params.get('group') || 'waiting';
  const { data, error, reload } = useData(`/actions?group=${group}`, 30);
  const { data: tpl, setData: setTpl } = useData('/actions/templates', 60);
  const [creating, setCreating] = useState(params.get('new') === '1');
  const canApprove = user.is_admin || user.abilities.includes('approve_actions');
  const canEdit = hasAbility(user, 'settings_actions');
  const canRequest = hasAbility(user, 'request_actions');
  useEffect(() => { if (params.get('new') === '1') setCreating(true); }, [params]);
  useEffect(() => { // a link from an alert: show that action
    if (data && window.location.hash) document.getElementById(window.location.hash.slice(1))?.scrollIntoView({ block: 'center' });
  }, [data]);

  function done(id, status, leftOut) {
    setCreating(false);
    const extra = leftOut.length ? ` Left out, already requested: ${leftOut.join(', ')}.` : '';
    if (status === 'approved') toast('Action approved', `${actKey(id)} starts in KSC within a minute.${extra}`);
    else toast('Request sent', `${actKey(id)} is waiting for approval.${extra}`);
    setParams({ group: status === 'approved' ? 'running' : 'waiting' }, { replace: true }); reload(); refreshCounts();
  }

  return (
    <>
      <PageHead title="Actions">
        {!creating && canRequest && <button type="button" className="btn primary" onClick={() => setCreating(true)}><Icon name="plus" size={15} />New request</button>}
      </PageHead>
      {tpl && <Templates data={tpl} canEdit={canEdit} onSaved={setTpl} />}
      {creating && canRequest && tpl && <NewRequest templates={tpl.items} canApprove={canApprove} onDone={done} onCancel={() => { setCreating(false); setParams({ group }, { replace: true }); }} />}
      <div className="seg" role="group" aria-label="Show" style={{ alignSelf: 'flex-start' }}>
        {GROUPS.map(([k, l]) => (
          <button key={k} type="button" className={group === k ? 'on' : ''} onClick={() => setParams({ group: k }, { replace: true })}>
            {l}{data && k !== 'all' && <span className="n">{data.counts[k]}</span>}
          </button>
        ))}
      </div>
      {error && <div className="notice error">{error}</div>}
      {!data && !error && <Loader text="Loading actions" />}
      {data?.items.length === 0 && <div className="card"><Empty text={group === 'waiting' ? 'Nothing is waiting for approval.' : 'No actions here yet.'} /></div>}
      <div className="col gap12">
        {data?.items.map((a) => <ActionCard key={a.id} a={a} canApprove={canApprove} onChanged={reload} />)}
      </div>
    </>
  );
}
