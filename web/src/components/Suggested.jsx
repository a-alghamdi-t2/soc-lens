import { useState } from 'react';
import { Link } from 'react-router-dom';
import { actKey, ago, api, refreshCounts } from '../api.js';
import { useAuth } from '../auth.jsx';
import Icon from './Icon.jsx';
import { toast } from './Toast.jsx';

// Actions shown where the agent suggested them (a sweep finding, an incident). A waiting one can be approved
// or rejected right here; it is the same request as on the Actions page.

export const ACTION_STATUS = {
  pending: ['Waiting for approval', 'var(--warn)'], approved: ['Approved, starts soon', 'var(--accent)'],
  in_progress: ['Running in KSC', 'var(--accent)'], done: ['Done', 'var(--ok)'], failed: ['Failed', 'var(--crit)'],
  rejected: ['Rejected', 'var(--faint)'],
};

function Item({ a, canDecide, onChanged }) {
  const [mode, setMode] = useState(null);
  const [note, setNote] = useState('');
  const [error, setError] = useState('');
  const [label, color] = ACTION_STATUS[a.status] || [a.status, 'var(--faint)'];

  async function decide(approve) {
    setError('');
    try {
      await api(`/actions/${a.id}/${approve ? 'approve' : 'reject'}`, { method: 'POST', body: { note } });
      setMode(null); setNote(''); onChanged(); refreshCounts();
      if (approve) toast('Action approved', `${actKey(a.id)} ${a.template_name} starts in KSC within a minute.`);
      else toast.info('Action rejected', `${actKey(a.id)} won't run.`);
    } catch (err) { setError(err.message); toast.error("Couldn't save the decision", err.message); }
  }

  return (
    <div className="suggested">
      <div className="row" style={{ gap: 10, alignItems: 'flex-start' }}>
        <Icon name="actions" size={15} color="var(--accent)" />
        <div className="col grow" style={{ gap: 3, minWidth: 0 }}>
          <span className="row wrap" style={{ gap: 8 }}>
            <Link className="key" to={`/actions?group=all#${actKey(a.id)}`}>{actKey(a.id)}</Link>
            <b style={{ fontWeight: 500 }}>{a.template_name}</b>
            <span className="small muted">on {a.device_names.join(', ')}</span>
          </span>
          <span className="row wrap small" style={{ gap: 12 }}>
            <span className="status"><i style={{ background: color }} />{label}</span>
            <span className="muted">{a.requested_by === 'agent' ? 'Suggested by the agent' : `Asked by ${a.requested_by}`}, {ago(a.requested_at)}</span>
            {a.decided_by && <span className="muted">{a.status === 'rejected' ? 'Rejected' : 'Approved'} by {a.decided_by}</span>}
          </span>
          {a.decision_note && <span className="small muted">Note: {a.decision_note}</span>}
          {a.error && <span className="small" style={{ color: 'var(--crit)' }}>{a.error}</span>}
          {a.status === 'pending' && canDecide && !mode && (
            <span className="row" style={{ gap: 6, marginTop: 6 }}>
              <button type="button" className="btn primary sm" onClick={() => setMode('approve')}><Icon name="check" size={14} />Approve</button>
              <button type="button" className="btn sm" onClick={() => setMode('reject')}>Reject</button>
            </span>
          )}
          {mode && (
            <form className="row wrap" style={{ gap: 8, marginTop: 6 }} onSubmit={(e) => { e.preventDefault(); decide(mode === 'approve'); }}>
              <input className="input" style={{ flex: '1 1 200px', height: 32 }} autoFocus required={mode === 'reject'} value={note}
                onChange={(e) => setNote(e.target.value)} placeholder={mode === 'approve' ? 'Note (optional)' : 'Why not? (needed)'}
                aria-label={mode === 'approve' ? 'Approval note' : 'Reason for rejecting'} />
              <span className="row" style={{ gap: 6 }}>
                <button className={`btn sm ${mode === 'reject' ? 'danger' : 'primary'}`}>{mode === 'approve' ? 'Approve and run' : 'Reject'}</button>
                <button type="button" className="btn sm quiet" onClick={() => { setMode(null); setNote(''); }}>Cancel</button>
              </span>
            </form>
          )}
          {error && <div className="notice error" style={{ marginTop: 6 }}>{error}</div>}
        </div>
      </div>
    </div>
  );
}

export default function SuggestedActions({ items, onChanged }) {
  const { user } = useAuth();
  if (!items?.length) return null;
  // approving needs the ability and the Actions page (the same check as on the server)
  const canDecide = user.is_admin || (user.abilities.includes('approve_actions') && user.pages.includes('actions'));
  return <div className="col gap8">{items.map((a) => <Item key={a.id} a={a} canDecide={canDecide} onChanged={onChanged} />)}</div>;
}
