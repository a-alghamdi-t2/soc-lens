import { useState } from 'react';
import { ago, api, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import Icon from './Icon.jsx';
import { toast } from './Toast.jsx';

// A device's memory, on the device page and beside a sweep's findings:
// the agent's suggested changes (approve, edit then approve, reject) and the saved facts (edit, lock, delete).
// Changing anything needs "Change settings".

const CHANGE = { add: 'Add a fact', change: 'Change a fact', retire: 'Retire a fact' };
const DECIDED = { approved: 'Approved', rejected: 'Rejected', waiting: 'Waiting' };

function Suggestion({ p, canEdit, onChanged }) {
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(p.text || '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const waiting = (p.status || 'waiting') === 'waiting';

  async function decide(approve) {
    setBusy(true); setError('');
    try {
      await api(`/memory/${p.id}/${approve ? 'approve' : 'reject'}`, { method: 'POST', body: { note: '', text: approve && editing ? text : null } });
      setEditing(false); onChanged();
      if (approve) toast('Saved to memory', 'The agent will use this fact from its next review.'); else toast.info('Suggestion rejected', "The fact wasn't saved.");
    } catch (err) { setError(err.message); toast.error("Couldn't save that", err.message); } finally { setBusy(false); }
  }

  return (
    <div className="fact" style={{ gridTemplateColumns: '18px minmax(0, 1fr)' }}>
      <Icon name="spark" size={14} color="var(--accent)" />
      <div className="col gap8">
        <span className="row" style={{ justifyContent: 'space-between', gap: 8 }}>
          <span className="small" style={{ color: 'var(--accent)', fontWeight: 500 }}>{CHANGE[p.action]}</span>
          {!waiting && <span className="badge">{DECIDED[p.status]}{p.decided_by ? ` by ${p.decided_by}` : ''}</span>}
        </span>
        {editing ? (
          <textarea className="input" rows={2} value={text} onChange={(e) => setText(e.target.value)} aria-label="Fact wording" />
        ) : (
          <span>{p.action === 'retire' ? p.fact_text : p.text}</span>
        )}
        {p.action === 'change' && p.fact_text && <span className="small faint" style={{ textDecoration: 'line-through' }}>{p.fact_text}</span>}
        <span className="fact-meta" style={{ flexWrap: 'wrap' }}>
          <span>Why: {p.reason}</span>
          {p.source_event_ids.length > 0 && <span>{p.source_event_ids.length === 1 ? 'Event' : 'Events'} {p.source_event_ids.join(', ')}</span>}
          <span>{ago(p.created_at)}</span>
        </span>
        {waiting && canEdit && (
          <span className="row wrap" style={{ gap: 6 }}>
            <button type="button" className="btn primary sm" disabled={busy || (editing && !text.trim())} onClick={() => decide(true)}>
              <Icon name="check" size={13} />{editing ? 'Approve with this wording' : 'Approve'}
            </button>
            {p.action !== 'retire' && !editing && <button type="button" className="btn sm" disabled={busy} onClick={() => setEditing(true)}><Icon name="edit" size={13} />Edit</button>}
            {editing && <button type="button" className="btn sm quiet" onClick={() => { setEditing(false); setText(p.text || ''); }}>Cancel</button>}
            {!editing && <button type="button" className="btn sm" disabled={busy} onClick={() => decide(false)}>Reject</button>}
          </span>
        )}
        {error && <div className="notice error">{error}</div>}
      </div>
    </div>
  );
}

function SavedFact({ f, canEdit, onChanged }) {
  const [mode, setMode] = useState(null); // null | 'edit' | 'delete'
  const [text, setText] = useState(f.text);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function run(fn, done) {
    setBusy(true); setError('');
    try { await fn(); setMode(null); onChanged(); toast(...done); }
    catch (err) { setError(err.message); toast.error("Couldn't change the memory", err.message); } finally { setBusy(false); }
  }
  const save = () => run(() => api(`/facts/${f.id}`, { method: 'PATCH', body: { text } }), ['Memory updated', 'The agent sees the new wording.']);
  const lock = () => run(() => api(`/facts/${f.id}`, { method: 'PATCH', body: { locked: !f.locked } }),
    f.locked ? ['Unlocked', 'The agent may suggest changes to it again.', 'info'] : ['Locked', 'Kept as it is: the agent will not change it.']);
  const remove = () => run(() => api(`/facts/${f.id}`, { method: 'DELETE' }), ['Memory deleted', 'The agent no longer sees this fact.', 'info']);

  return (
    <div className="fact" style={{ gridTemplateColumns: '18px minmax(0, 1fr) auto' }}>
      <Icon name={f.locked ? 'lock' : 'note'} size={14} color={f.locked ? 'var(--soft)' : undefined} />
      <div className="col gap8">
        {mode === 'edit' ? (
          <>
            <textarea className="input" rows={2} value={text} onChange={(e) => setText(e.target.value)} aria-label="Fact wording" />
            <span className="row" style={{ gap: 6 }}>
              <button type="button" className="btn primary sm" disabled={busy || !text.trim()} onClick={save}>Save</button>
              <button type="button" className="btn sm quiet" onClick={() => { setMode(null); setText(f.text); }}>Cancel</button>
            </span>
          </>
        ) : <span>{f.text}</span>}
        <span className="fact-meta" style={{ flexWrap: 'wrap' }}>
          <span>{f.kind === 'lasting' ? 'Kept until removed' : `Kept until ${when(f.expires_at)}`}</span>
          <span>Added by {f.added_by === 'agent' ? 'the agent' : f.added_by}</span>
          {f.locked && <span>Locked, the agent can't change it</span>}
        </span>
        {mode === 'delete' && (
          <span className="row wrap" style={{ gap: 6 }}>
            <span className="small" style={{ color: 'var(--soft)' }}>Delete this fact? Its history is kept.</span>
            <button type="button" className="btn danger sm" disabled={busy} onClick={remove}>Delete</button>
            <button type="button" className="btn sm quiet" onClick={() => setMode(null)}>Cancel</button>
          </span>
        )}
        {error && <div className="notice error">{error}</div>}
      </div>
      {canEdit && !mode && (
        <span className="row" style={{ gap: 4 }}>
          <button type="button" className="icon-btn" title="Edit" aria-label="Edit fact" onClick={() => setMode('edit')}><Icon name="edit" size={13} /></button>
          <button type="button" className="icon-btn" title={f.locked ? 'Unlock' : 'Lock'} aria-label={f.locked ? 'Unlock fact' : 'Lock fact'} disabled={busy} onClick={lock}>
            <Icon name={f.locked ? 'unlock' : 'lock'} size={13} />
          </button>
          <button type="button" className="icon-btn" title="Delete" aria-label="Delete fact" onClick={() => setMode('delete')}><Icon name="trash" size={13} /></button>
        </span>
      )}
    </div>
  );
}

// `memory`: { facts, proposals, suggested? }. With `suggested` (a sweep), the first part is what that sweep suggested.
export default function Memory({ memory, onChanged }) {
  const { user } = useAuth();
  const canEdit = user.is_admin || user.abilities.includes('change_settings');
  const sweep = Array.isArray(memory.suggested);
  const first = sweep ? memory.suggested : memory.proposals;
  return (
    <div className="facts">
      {(first.length > 0 || sweep) && (
        <>
          <div className="sub-head">{sweep ? 'Suggested by this sweep' : 'Waiting for approval'}</div>
          {first.length === 0 && <p className="hint" style={{ padding: '10px 18px' }}>This sweep suggested no memory changes.</p>}
          {first.map((p) => <Suggestion key={p.id} p={p} canEdit={canEdit} onChanged={onChanged} />)}
        </>
      )}
      <div className="sub-head">Saved for this device</div>
      {memory.facts.length === 0 && <p className="hint" style={{ padding: '10px 18px' }}>Nothing saved about this device yet.</p>}
      {memory.facts.map((f) => <SavedFact key={`${f.id}-${f.updated_at}`} f={f} canEdit={canEdit} onChanged={onChanged} />)}
      {!canEdit && (first.some((p) => (p.status || 'waiting') === 'waiting') || memory.facts.length > 0) && (
        <p className="hint" style={{ padding: '10px 18px' }}>Changing memory needs the "Change settings" permission.</p>
      )}
    </div>
  );
}
