import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import { useState } from 'react';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import { PageHead } from '../components/Bits.jsx';
import Icon from '../components/Icon.jsx';
import { ActionSettings, AgentSettings, CollectionSettings, HealthSettings, NotificationSettings } from './SettingsForms.jsx';
import Users from './Users.jsx';
import { toast } from '../components/Toast.jsx';

function Mail() {
  const { mailReady, user } = useAuth();
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  async function test() {
    setBusy(true); setResult(null);
    try { const r = await api('/mail/test', { method: 'POST' }); setResult({ ok: true, text: `Test email sent to ${r.to}.` }); toast('Test email sent', `Check the inbox of ${r.to}.`); }
    catch (err) { setResult({ ok: false, text: err.message }); }
    finally { setBusy(false); }
  }
  return (
    <section className="card">
      <div className="card-h"><h2><Icon name="mail" size={15} color="var(--muted)" />Mail server</h2>
        {mailReady ? <span className="badge ok"><span className="dot" style={{ background: 'var(--ok)' }} />Set up</span> : <span className="badge warn"><span className="dot" style={{ background: 'var(--warn)' }} />Not set up</span>}</div>
      <div className="card-b">
        <p className="hint">{mailReady
          ? 'soc-lens sends invites, password resets and notifications through the mail server in .env (SMTP_HOST, SMTP_FROM and the rest).'
          : 'Invite links are shown on the Users tab for you to copy. To send them by email, add SMTP_HOST and SMTP_FROM to .env and restart soc-lens.'}</p>
        <p className="hint">The mail server address and password stay in .env on the server and never appear on this page.</p>
        {result && <div className={`notice ${result.ok ? 'ok' : 'error'}`}>{result.text}</div>}
      </div>
      <div className="card-f">
        <button type="button" className="btn" onClick={test} disabled={busy || !mailReady}><Icon name="send" size={14} />{busy ? 'Sending' : 'Send me a test email'}</button>
        <span className="hint">It goes to {user.email}.</span>
      </div>
    </section>
  );
}

export default function Settings() {
  const { user } = useAuth();
  const editor = user.is_admin || user.abilities.includes('change_settings');
  const tab = ({ isActive }) => (isActive ? 'active' : '');
  const first = user.is_admin ? '/settings/users' : '/settings/health';
  return (
    <>
      <div className="col gap16">
        <PageHead title="Settings" />
        <nav className="tabs" aria-label="Settings sections">
          {user.is_admin && <NavLink to="/settings/users" className={tab}>Users</NavLink>}
          {editor && <NavLink to="/settings/collection" className={tab}>Collection</NavLink>}
          {editor && <NavLink to="/settings/health" className={tab}>Health checks</NavLink>}
          {editor && <NavLink to="/settings/agent" className={tab}>Agent</NavLink>}
          {editor && <NavLink to="/settings/actions" className={tab}>Actions</NavLink>}
          {editor && <NavLink to="/settings/emails" className={tab}>Emails</NavLink>}
          {user.is_admin && <NavLink to="/settings/mail" className={tab}>Mail server</NavLink>}
        </nav>
      </div>
      <Routes>
        {user.is_admin && <Route path="users" element={<Users />} />}
        {user.is_admin && <Route path="mail" element={<Mail />} />}
        {editor && <Route path="collection" element={<CollectionSettings />} />}
        {editor && <Route path="health" element={<HealthSettings />} />}
        {editor && <Route path="agent" element={<AgentSettings />} />}
        {editor && <Route path="actions" element={<ActionSettings />} />}
        {editor && <Route path="emails" element={<NotificationSettings />} />}
        <Route path="notifications" element={<Navigate to="/settings/emails" replace />} />
        <Route path="*" element={<Navigate to={first} replace />} />
      </Routes>
    </>
  );
}
