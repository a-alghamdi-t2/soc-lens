import { useEffect, useState } from 'react';
import { api, when } from '../api.js';
import Icon from '../components/Icon.jsx';
import NumberField from '../components/NumberField.jsx';
import Switch from '../components/Switch.jsx';
import Select from '../components/Select.jsx';
import { useData } from '../useData.js';
import Loader from '../components/Loader.jsx';
import { toast } from '../components/Toast.jsx';

// Each threshold reads as a sentence: [before] [number] [after].
const PARAM_TEXT = {
  bases_max_age_days: ['Fails when the databases are older than', 'days'],
  full_scan_max_age_days: ['Fails when the last full scan is older than', 'days'],
  agent_contact_max_age_days: ['Fails when KSC has not heard from it for', 'days'],
  max_silent_days: ['Fails when it stays silent for', 'days while visible'],
  approved_versions: ['Approved Kaspersky versions', ''],
};
const CHECK_TEXT = {
  antivirus_installed: 'The Kaspersky app (with real-time protection) is installed on the device.',
  agent_installed: 'Network Agent, which lets KSC talk to the device, is installed.',
  protection_running: 'Real-time protection is on and running.',
  databases_up_to_date: 'Antivirus databases are fresh.',
  recent_full_scan: 'A full scan finished recently.',
  agent_in_contact: 'Network Agent talks to KSC regularly.',
  no_threats_left: 'No detected threats were left untreated.',
  in_managed_group: 'The device sits in a managed KSC group.',
  no_restart_pending: 'No restart is waiting after an update.',
  agent_responding_when_visible: 'Network Agent answers while the device is on the network.',
  version_approved: 'The Kaspersky version is on your approved list.',
};

function Tags({ value, onChange }) {
  const [text, setText] = useState('');
  const add = () => { const t = text.trim(); if (t && !value.includes(t)) onChange([...value, t]); setText(''); };
  return (
    <div className="tags">
      {value.map((v) => <span key={v} className="tag">{v}<button type="button" aria-label={`Remove ${v}`} onClick={() => onChange(value.filter((x) => x !== v))}><Icon name="x" size={11} /></button></span>)}
      <input value={text} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); add(); } }}
        onBlur={add} placeholder={value.length ? 'Add another…' : 'Type, then press Enter'} aria-label="Add a value" />
    </div>
  );
}

// Appears at the bottom of the page while there are unsaved changes (or right after saving).
function SaveBar({ dirty, busy, msg, onSave, onUndo, children }) {
  if (!dirty && !msg) return null;
  return (
    <div className="save-bar" role="region" aria-label="Save changes">
      {children}
      <span className="msg">{msg ? <span className={msg.ok ? 'ok-text' : 'err-text'} role="status">{msg.text}</span> : 'You have unsaved changes.'}</span>
      <button type="button" className="btn sm quiet" disabled={!dirty || busy} onClick={onUndo}>Undo</button>
      <button type="button" className="btn sm primary" disabled={!dirty || busy} onClick={onSave}>{busy ? 'Saving' : 'Save changes'}</button>
    </div>
  );
}

function useEditor(data, key) {
  const [draft, setDraft] = useState(null);
  const [saved, setSaved] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  useEffect(() => { if (data) { setDraft(structuredClone(data[key].value)); setSaved(data[key].value); } }, [data, key]);
  const dirty = draft && saved && JSON.stringify(draft) !== JSON.stringify(saved);
  async function save(body) {
    setBusy(true); setMsg(null);
    try {
      const r = await api(`/settings/${key}`, { method: 'PUT', body: body ?? draft });
      setSaved(r[key].value); setDraft(structuredClone(r[key].value));
      setMsg({ ok: true, text: 'Saved. The collector uses it from its next cycle.' });
      toast('Settings saved', 'The collector uses them from its next cycle.');
      setTimeout(() => setMsg((m) => (m?.ok ? null : m)), 5000);
    } catch (err) { setMsg({ ok: false, text: err.message }); toast.error("Couldn't save the settings", err.message); } finally { setBusy(false); }
  }
  return { draft, setDraft, dirty, busy, msg, save, undo: () => { setDraft(structuredClone(saved)); setMsg(null); } };
}

export function HealthSettings() {
  const { data, error } = useData('/settings');
  const e = useEditor(data, 'health');
  if (error) return <div className="notice error">{error}</div>;
  if (!e.draft) return <Loader text="Loading settings" />;
  const checks = data.health.checks;
  const set = (id, change) => e.setDraft((d) => ({ checks: { ...d.checks, [id]: { ...d.checks[id], ...change } } }));
  const setParam = (id, k, v) => set(id, { params: { ...e.draft.checks[id].params, [k]: v } });
  const on = checks.filter((c) => e.draft.checks[c.id]?.enabled);
  const total = Math.round(on.reduce((s, c) => s + Number(e.draft.checks[c.id].weight || 0), 0) * 100) / 100;
  const good = Math.abs(total - 100) < 0.01;
  const maxShown = data.health.overview_max || 8;
  const shown = on.filter((c) => e.draft.checks[c.id].overview).length;

  function shareEqually() {
    const share = Math.round((100 / on.length) * 100) / 100;
    e.setDraft((d) => {
      const out = {};
      Object.entries(d.checks).forEach(([id, c]) => {
        const i = on.findIndex((x) => x.id === id);
        out[id] = { ...c, weight: i < 0 ? 0 : i === on.length - 1 ? Math.round((100 - share * (on.length - 1)) * 100) / 100 : share };
      });
      return { checks: out };
    });
  }

  return (
    <>
      <section className="card">
        <div className="card-h">
          <h2>Health checks</h2>
          <div className="row" style={{ gap: 6 }}>
            <button type="button" className="btn sm" onClick={shareEqually} disabled={!on.length}>Share equally</button>
            <button type="button" className="btn sm" onClick={() => e.setDraft(structuredClone(data.health.defaults))}>Use defaults</button>
          </div>
        </div>
        <div className="card-b">
          <p className="hint">A device's health is the sum of the weights of the checks it passes. If a check marked Critical fails, the device is Critical whatever its score.</p>
          <div className="weight-bar" aria-label={`Weights add up to ${total}%`}>
            {on.map((c, k) => <span key={c.id} title={`${c.label}: ${e.draft.checks[c.id].weight}%`}
              style={{ flex: Number(e.draft.checks[c.id].weight) || 0, background: k % 2 ? 'var(--accent-text)' : 'var(--accent)' }} />)}
            {total < 100 && <span style={{ flex: 100 - total, background: 'transparent' }} />}
          </div>
          <span className={`total ${good ? 'good' : 'bad'}`} style={{ alignSelf: 'flex-start' }}>{good ? 'Weights add up to 100%' : `Weights add up to ${total}%. They must make 100%.`}</span>
        </div>
      </section>

      <section className="card">
        <div className="cl-head"><span>On</span><span>Check</span><span>Weight</span><span>Critical</span>
          <span title={`Shown on the Overview, at most ${maxShown}`}>Overview <span className="faint">{shown}/{maxShown}</span></span><span>When it fails</span></div>
        {checks.map((c) => {
          const v = e.draft.checks[c.id];
          const params = Object.entries(v.params);
          return (
            <div key={c.id} className={`cl-row${v.enabled ? '' : ' off'}`}>
              <Switch on={v.enabled} label={`${c.label}: on`} onChange={(x) => set(c.id, { enabled: x })} />
              <span className="cl-name"><b>{c.label}</b><span className="muted">{CHECK_TEXT[c.id] || ''}</span></span>
              {v.enabled ? (
                <>
                  <span className="cl-weight">
                    <input type="range" min="0" max="100" step="0.5" value={v.weight} aria-label={`${c.label} weight`}
                      style={{ '--fill': `${v.weight}%` }} onChange={(ev) => set(c.id, { weight: Number(ev.target.value) })} />
                    <NumberField value={v.weight} min={0} max={100} step={0.5} suffix="%" width={100} label={`${c.label} weight`} onChange={(x) => set(c.id, { weight: x })} />
                  </span>
                  <span className="cl-crit"><Switch on={v.critical} label={`${c.label}: critical (failing it makes the device Critical)`} onChange={(x) => set(c.id, { critical: x })} /></span>
                  <span className="cl-crit" title={!v.overview && shown >= maxShown ? `At most ${maxShown} checks show on the Overview` : undefined}>
                    <Switch on={!!v.overview} disabled={!v.overview && shown >= maxShown} label={`${c.label}: show on the Overview`} onChange={(x) => set(c.id, { overview: x })} />
                  </span>
                  <span className="cl-params">
                    {params.length === 0 && <span className="faint">Pass or fail, no threshold</span>}
                    {params.map(([k, val]) => {
                      const [before, after] = PARAM_TEXT[k] || [k, ''];
                      return Array.isArray(val)
                        ? <span key={k} style={{ flex: 1 }}><Tags value={val} onChange={(x) => setParam(c.id, k, x)} /></span>
                        : <span key={k} className="row wrap" style={{ gap: 8 }}>{before.replace('Fails when ', 'When ')}<NumberField value={val} min={0.5} max={365} step={0.5} width={96} label={before} onChange={(x) => setParam(c.id, k, x)} />{after}</span>;
                    })}
                  </span>
                </>
              ) : <span className="cl-off small faint">Off, not counted</span>}
            </div>
          );
        })}
      </section>
      <SaveBar dirty={e.dirty} busy={e.busy} msg={e.msg} onSave={() => e.save()} onUndo={e.undo}>
        <span className={`total ${good ? 'good' : 'bad'}`}>Total {total}%</span>
      </SaveBar>
    </>
  );
}

const AGENT_FIELDS = [
  ['Limits', [
    ['max_runs_per_cycle', 'Alert reviews per collector cycle', 'Keeps Groq use bounded.'],
    ['max_tool_calls', 'Tool calls per run', 'How many lookups the agent may make while reviewing.'],
    ['chat_max_tool_calls', 'Tool calls per Ask question', 'For the Ask soc-lens bar and the terminal chat.'],
    ['retry_minutes', 'Retry a failed review after (minutes)', ''],
    ['max_tries', 'Tries before leaving it for a person', ''],
  ]],
  ['Memory', [
    ['facts_need_approval', "The agent's memory changes need approval", 'Facts the agent adds, changes or retires wait on the device page until someone who can edit device memory approves them.', 'bool'],
    ['fact_recent_days', 'Recent facts last (days)', 'How long the agent remembers short-lived facts about a device.'],
    ['similar_cases_top', 'Similar past cases shown', 'How many earlier reviews the agent sees for comparison.'],
  ]],
];

export function AgentSettings() {
  const { data, error } = useData('/settings');
  const e = useEditor(data, 'agent');
  if (error) return <div className="notice error">{error}</div>;
  if (!e.draft) return <Loader text="Loading settings" />;
  const schema = data.agent.schema;
  const set = (k, v) => e.setDraft((d) => ({ ...d, [k]: v }));
  return (
    <>
      <p className="hint">How the agent reviews alerts. Times are shown in {e.draft.display_timezone}.</p>
      {AGENT_FIELDS.map(([group, fields]) => (
        <section key={group} className="card">
          <div className="card-h"><h2>{group}</h2></div>
          <div className="form-rows">
            {fields.map(([k, label, hint, kind]) => (
              <div key={k} className="form-row">
                <label htmlFor={k}><span>{label}</span>{hint && <span className="muted">{hint}</span>}</label>
                {Array.isArray(kind) ? (
                  <Select id={k} ariaLabel={label} value={String(e.draft[k])} onChange={(v) => set(k, Number(v))}
                    options={kind.map((n) => ({ value: String(n), label: `${n} of 4` }))} />
                ) : kind === 'bool' ? (
                  <Switch on={e.draft[k]} label={label} onChange={(x) => set(k, x)} />
                ) : kind === 'list' ? (
                  <div style={{ width: 300 }}><Tags value={e.draft[k]} onChange={(x) => set(k, x)} /></div>
                ) : (
                  <NumberField id={k} value={e.draft[k]} min={schema[k]?.minimum ?? 0} max={schema[k]?.maximum ?? 100000} label={label} onChange={(x) => set(k, x)} />
                )}
              </div>
            ))}
          </div>
        </section>
      ))}
      <SaveBar dirty={e.dirty} busy={e.busy} msg={e.msg} onSave={() => e.save()} onUndo={e.undo} />
    </>
  );
}

// What the agent may suggest: each template on offer, with "when to use it" in the analysts' words.
function AgentTemplates() {
  const { data, error, setData } = useData('/settings/templates');
  const [draft, setDraft] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const pick = (items) => Object.fromEntries(items.map((t) => [t.task_id, { agent_can_suggest: t.agent_can_suggest, when_to_use: t.when_to_use }]));
  useEffect(() => { if (data) setDraft(pick(data.items)); }, [data]);
  if (error) return <div className="notice error">{error}</div>;
  if (!draft) return <Loader text="Loading templates" />;
  const saved = pick(data.items);
  const changed = Object.keys(draft).filter((id) => saved[id] && JSON.stringify(draft[id]) !== JSON.stringify(saved[id]));
  const set = (id, v) => setDraft((d) => ({ ...d, [id]: { ...d[id], ...v } }));

  async function save() {
    setBusy(true); setMsg(null);
    try {
      let r = data;
      for (const id of changed) r = await api(`/actions/templates/${encodeURIComponent(id)}`, { method: 'PUT', body: draft[id] });
      setData(r); setMsg({ ok: true, text: 'Saved. The agent sees it from its next review.' });
      toast('Templates saved', 'The agent sees the change from its next review.');
    } catch (err) { setMsg({ ok: false, text: err.message }); } finally { setBusy(false); }
  }

  return (
    <>
      <section className="card">
        <div className="card-h"><h2>What the agent may suggest</h2></div>
        <div className="card-b" style={{ paddingBottom: 12 }}>
          <p className="hint" style={{ margin: 0 }}>The agent sees the ticked templates with their "when to use" text. What it suggests waits for a person to approve, on the alert or the Actions page. Templates are KSC tasks whose name starts with {data.prefix ? <code>{data.prefix}</code> : 'anything (no prefix)'}; the prefix is changed on the Actions page.</p>
        </div>
        {data.items.length === 0 ? <p className="empty">No templates yet. Create a task in the KSC console{data.prefix ? <> named <code>{data.prefix} …</code></> : null}.</p> : (
          <>
            <div className="tpl-row tpl-head"><span>Agent</span><span>Template</span><span>When to use it</span></div>
            {data.items.map((t) => {
              const v = draft[t.task_id] || { agent_can_suggest: t.agent_can_suggest, when_to_use: t.when_to_use };
              return (
                <div key={t.task_id} className={`tpl-row${v.agent_can_suggest ? '' : ' off'}`}>
                  <Switch on={v.agent_can_suggest} label={`The agent may suggest ${t.name}`} onChange={(x) => set(t.task_id, { agent_can_suggest: x })} />
                  <span className="tpl-name">{t.name}</span>
                  <input className="input" value={v.when_to_use} maxLength={500} disabled={!v.agent_can_suggest}
                    aria-label={`When to use ${t.name}`} placeholder="When should the agent suggest it?"
                    onChange={(e) => set(t.task_id, { when_to_use: e.target.value })} />
                </div>
              );
            })}
          </>
        )}
      </section>
      <SaveBar dirty={changed.length > 0} busy={busy} msg={msg} onSave={save} onUndo={() => { setDraft(saved); setMsg(null); }} />
    </>
  );
}

// Collection (12/06): the day events are collected from. Days are Riyadh days (UTC+3, no daylight saving).
// Only today or later can be picked: soc-lens never goes back for older events.
const DAY = 864e5;
const riyadhDay = (ms) => new Date(ms + 3 * 3600e3).toISOString().slice(0, 10);
const toDay = (iso) => (iso ? riyadhDay(new Date(iso).getTime()) : '');
const fromDay = (d) => (d ? `${d}T00:00:00+03:00` : null);
const addDays = (d, n) => new Date(Date.parse(`${d}T00:00:00Z`) + n * DAY).toISOString().slice(0, 10);
const dayText = (d, opts) => new Date(`${d}T00:00:00Z`).toLocaleDateString('en-GB', { timeZone: 'UTC', ...opts });

export function CollectionSettings() {
  const { data, error } = useData('/settings');
  const e = useEditor(data, 'collection');
  if (error) return <div className="notice error">{error}</div>;
  if (!e.draft) return <Loader text="Loading settings" />;
  const today = riyadhDay(Date.now());
  const day = toDay(e.draft.events_from);
  const set = (d) => e.setDraft({ events_from: fromDay(d) });
  const wait = day && day > today ? Math.round((Date.parse(day) - Date.parse(today)) / DAY) : 0;
  const picks = [['Today', today], ['Tomorrow', addDays(today, 1)], ['In a week', addDays(today, 7)]];
  return (
    <>
      <section className="card coll">
        <div className="coll-hero">
          <span className="coll-icon"><Icon name="calendar" size={24} /></span>
          <div className="col grow" style={{ gap: 4 }}>
            <span className="small muted">Collecting events from</span>
            <span className="coll-date">{day ? dayText(day, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }) : 'The day soc-lens first runs'}</span>
            <span className="row wrap" style={{ gap: 8, marginTop: 2 }}>
              {!day && <span className="badge accent"><span className="dot" />Default</span>}
              {day && !wait && <span className="badge ok"><span className="dot" />Collecting</span>}
              {wait > 0 && <span className="badge warn"><span className="dot" />Starts in {wait} day{wait > 1 ? 's' : ''}: nothing is saved until then</span>}
            </span>
          </div>
        </div>

        <div className="coll-line" aria-hidden="true">
          <span className="past" /><i className="mark" /><span className="future" />
          <span className="lbl">Ignored</span>
          <span className="lbl mid">{day ? dayText(day, { day: 'numeric', month: 'short' }) : 'First run'}</span>
          <span className="lbl end">Collected</span>
        </div>

        <div className="coll-pick">
          <div className="seg" role="group" aria-label="Quick picks">
            {picks.map(([label, d]) => <button key={label} type="button" className={day === d ? 'on' : ''} onClick={() => set(d)}>{label}</button>)}
          </div>
          <label className="sr-only" htmlFor="events-from">Collect events from</label>
          <input id="events-from" type="date" className="input" style={{ width: 180 }} min={today} value={day}
            onChange={(ev) => set(ev.target.value && ev.target.value < today ? today : ev.target.value)} />
          {day && <button type="button" className="btn sm quiet" onClick={() => set('')}><Icon name="refresh" size={13} />Default</button>}
        </div>
        <p className="hint coll-hint">Only today or a later day: soc-lens never goes back for older events. Events already saved stay. Default: a new installation collects from the day it first runs; a running one carries on where it is.</p>
      </section>
      <SaveBar dirty={e.dirty} busy={e.busy} msg={e.msg} onSave={() => e.save()} onUndo={e.undo} />
    </>
  );
}

export function ActionSettings() {
  const { data, error } = useData('/settings');
  const e = useEditor(data, 'actions');
  if (error) return <div className="notice error">{error}</div>;
  if (!e.draft) return <Loader text="Loading settings" />;
  const set = (k, v) => e.setDraft((d) => ({ ...d, [k]: v }));
  return (
    <>
      <AgentTemplates />
      <section className="card">
        <div className="card-h"><h2>Action runner</h2></div>
        <div className="card-b" style={{ paddingBottom: 4 }}>
          <p className="hint">The collector reads the templates from KSC, starts approved actions and follows them (python -m source_kaspersky.collect --actions).</p>
        </div>
        <div className="form-rows">
          {[['timeout_hours', 'Stop waiting after (hours)', 'Devices that never ran it, for example because they were switched off, are marked as not run.'],
            ['cleanup_wait_minutes', 'Delete the KSC task copy after at most (minutes)', 'Used only when KSC gave no event number for the run.']].map(([k, label, hint]) => (
            <div key={k} className="form-row">
              <label htmlFor={k}><span>{label}</span><span className="muted">{hint}</span></label>
              <NumberField id={k} value={e.draft[k]} min={0.5} max={1000} step={0.5} label={label} onChange={(x) => set(k, x)} />
            </div>
          ))}
        </div>
      </section>
      <SaveBar dirty={e.dirty} busy={e.busy} msg={e.msg} onSave={() => e.save()} onUndo={e.undo} />
    </>
  );
}

const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];

const STATUS_COLOR = { sent: 'var(--ok)', failed: 'var(--crit)' };

function Recent() {
  const { data } = useData('/emails', 60);
  if (!data) return null;
  return (
    <section className="card">
      <div className="card-h"><h2>Latest emails</h2></div>
      {data.items.length === 0 ? <p className="empty">None sent yet.</p> : (
        <table className="table">
          <colgroup><col style={{ width: 150 }} /><col /><col style={{ width: '30%' }} /><col style={{ width: 150 }} /></colgroup>
          <thead><tr><th>Status</th><th>Subject</th><th>To</th><th className="right">When</th></tr></thead>
          <tbody>
            {data.items.slice(0, 10).map((n) => (
              <tr key={n.id}>
                <td><span className="status"><i style={{ background: STATUS_COLOR[n.status] || 'var(--faint)' }} />{n.status === 'no_recipients' ? 'Nobody to send to' : n.status === 'sent' ? 'Sent' : n.status === 'failed' ? 'Failed' : n.status}</span></td>
                <td><div className="ell" title={n.subject}>{n.subject}</div>{n.error && <div className="small err-text ell" title={n.error}>{n.error}</div>}</td>
                <td><div className="ell small muted" title={n.recipients.join(', ')}>{n.recipients.join(', ') || '–'}</div></td>
                <td className="when">{when(n.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

// Settings → Incident agent (batch 6, 12/13): what counts as an incident, the 4 levels, and the mode.
export function IncidentSettings() {
  const { data, error } = useData('/settings');
  const e = useEditor(data, 'incidents');
  if (error) return <div className="notice error">{error}</div>;
  if (!e.draft) return <Loader text="Loading settings" />;
  const v = e.draft;
  const set = (k, x) => e.setDraft((d) => ({ ...d, [k]: x }));
  const setLevel = (n, k, x) => set('levels', v.levels.map((lv, i) => (i === n ? { ...lv, [k]: x } : lv)));
  const defaults = data.incidents.defaults;
  return (
    <>
      <p className="hint">The incident agent is the alert review: for every alert it reviews, it also decides whether it is an incident, how serious, and whether it belongs to an open incident (the same threat on several devices is one incident). What you write here goes into its instructions as written.</p>
      <section className="card">
        <div className="card-h"><h2>Mode</h2></div>
        <div className="form-rows">
          {[['open', 'The agent opens incidents', 'It opens and adds to incidents itself; people can change or close them.'],
            ['suggest', 'The agent suggests, an analyst confirms', 'What it would do waits on the Incidents page under "Suggested by the agent".']].map(([k, l, d]) => (
            <label key={k} className="choice-row">
              <input type="radio" name="mode" checked={v.mode === k} onChange={() => set('mode', k)} />
              <span><span className="t">{l}</span><span className="muted">{d}</span></span>
            </label>
          ))}
        </div>
      </section>
      <section className="card">
        <div className="card-h"><h2>What counts as an incident</h2>
          {v.definition !== defaults.definition && <button type="button" className="link small" onClick={() => set('definition', defaults.definition)}>Use the default text</button>}</div>
        <div className="card-b">
          <label htmlFor="inc-def" className="sr-only">What counts as an incident</label>
          <textarea id="inc-def" className="input" rows={6} maxLength={4000} value={v.definition} onChange={(ev) => set('definition', ev.target.value)} />
          <p className="hint" style={{ marginBottom: 0 }}>Say what makes something an incident for your team, with examples, and what stays an alert. Keep it general (not about one device or person).</p>
        </div>
      </section>
      <section className="card">
        <div className="card-h"><h2>Levels</h2></div>
        <div className="form-rows">
          {v.levels.map((lv, n) => (
            <div key={n} className="level-row">
              <span className="level-n" style={{ '--c': ['var(--accent)', 'var(--warn)', 'var(--err)', 'var(--crit)'][n] }}>{n + 1}</span>
              <input className="input" style={{ width: 150 }} maxLength={40} value={lv.name} aria-label={`Level ${n + 1} name`} onChange={(ev) => setLevel(n, 'name', ev.target.value)} />
              <input className="input grow" maxLength={600} value={lv.description} aria-label={`Level ${n + 1} description`} placeholder="When to use this level" onChange={(ev) => setLevel(n, 'description', ev.target.value)} />
            </div>
          ))}
        </div>
      </section>
      <SaveBar dirty={e.dirty} busy={e.busy} msg={e.msg} onSave={() => e.save()} onUndo={e.undo} />
    </>
  );
}

export function NotificationSettings() {
  const { data, error } = useData('/settings');
  const e = useEditor(data, 'notifications');
  const [test, setTest] = useState(null);
  if (error) return <div className="notice error">{error}</div>;
  if (!e.draft) return <Loader text="Loading settings" />;
  const v = e.draft;
  const set = (k, x) => e.setDraft((d) => ({ ...d, [k]: x }));
  const people = data.notifications.recipients;
  const names = (list) => (list.length ? list.map((p) => p.name || p.email).join(', ') : 'nobody yet');
  async function sendTest(kind) {
    setTest({ busy: kind });
    try { const r = await api('/emails/test', { method: 'POST', body: { kind } }); setTest({ ok: true, text: `Example sent to ${r.to}.` }); toast('Example email sent', `Check the inbox of ${r.to}.`); }
    catch (err) { setTest({ ok: false, text: err.message }); }
  }
  return (
    <>
      <p className="hint">Sent by the web app (python -m soc_web must be running) through the mail server in .env. People get them if they are admins or can get emails, and haven't turned them off on their account page.</p>

      {/* Since batch 6 (12/13): emails are for incidents only, never for alerts. */}
      <section className="card">
        <div className="form-row">
          <div className="lbl"><b style={{ fontWeight: 600 }}>Incident emails</b>
            <span className="muted">To {names(people.incident)}. Alerts are never emailed.{v.incidents_on && v.incidents_since ? ` On since ${when(v.incidents_since)}.` : ''}</span></div>
          <Switch on={v.incidents_on} label="Incident emails" onChange={(x) => set('incidents_on', x)} />
        </div>
        {v.incidents_on && (
          <div className="form-rows" style={{ borderTop: '1px solid var(--line)' }}>
            <div className="form-row"><label htmlFor="ml"><span>From this level</span><span className="muted">Incidents at this level or above send an email.</span></label>
              <Select id="ml" ariaLabel="From this level" align="right" value={String(v.min_level)} onChange={(x) => set('min_level', Number(x))}
                options={(data.incidents?.value.levels || []).map((lv, n) => ({ value: String(n + 1), label: n === 3 ? `${lv.name} only` : `${lv.name} or higher` }))} /></div>
            <div className="form-row"><label htmlFor="gap"><span>At most one email every (minutes)</span><span className="muted">Incidents opened meanwhile go into the next email.</span></label>
              <NumberField id="gap" value={v.min_minutes_between} min={0} max={1440} onChange={(x) => set('min_minutes_between', x)} /></div>
            <div className="form-row"><label htmlFor="mx"><span>Incidents per email</span><span className="muted">The rest wait for the next email.</span></label>
              <NumberField id="mx" value={v.max_per_email} min={1} max={50} onChange={(x) => set('max_per_email', x)} /></div>
          </div>
        )}
      </section>

      <section className="card">
        <div className="form-row">
          <div className="lbl"><b style={{ fontWeight: 600 }}>Weekly report</b><span className="muted">To {names(people.weekly)}</span></div>
          <Switch on={v.weekly_on} label="Weekly report" onChange={(x) => set('weekly_on', x)} />
        </div>
        {v.weekly_on && (
          <div className="form-row" style={{ borderTop: '1px solid var(--line)' }}><div className="lbl"><span>Send it every</span><span className="muted">Asia/Riyadh time. It covers the 7 days before.</span></div>
            <div className="row" style={{ gap: 8 }}>
              <Select ariaLabel="Day" align="right" value={String(v.weekly_day)} onChange={(x) => set('weekly_day', Number(x))}
                options={DAYS.map((d, i) => ({ value: String(i), label: d }))} />
              <Select ariaLabel="Hour" align="right" search={false} value={String(v.weekly_hour)} onChange={(x) => set('weekly_hour', Number(x))}
                options={Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, '0')}:00` }))} />
            </div></div>
        )}
      </section>

      <section className="card">
        <div className="card-f" style={{ borderTop: 0 }}>
          <span className="small muted grow">Send an example to yourself</span>
          {test?.text && <span className={test.ok ? 'ok-text' : 'err-text'}>{test.text}</span>}
          <button type="button" className="btn sm" disabled={Boolean(test?.busy)} onClick={() => sendTest('incident')}><Icon name="mail" size={13} />Incident email</button>
          <button type="button" className="btn sm" disabled={Boolean(test?.busy)} onClick={() => sendTest('weekly')}><Icon name="mail" size={13} />Weekly report</button>
        </div>
      </section>
      <Recent />
      <SaveBar dirty={e.dirty} busy={e.busy} msg={e.msg} onSave={() => e.save()} onUndo={e.undo} />
    </>
  );
}
