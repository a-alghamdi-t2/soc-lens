import { useState } from 'react';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import { PageHead } from '../components/Bits.jsx';
import Icon from '../components/Icon.jsx';
import Switch from '../components/Switch.jsx';
import { toast } from '../components/Toast.jsx';

export default function Account() {
  const { user, setUser, signOut } = useAuth();
  const [name, setName] = useState(user.name);
  const [nameMsg, setNameMsg] = useState(null);
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [pwMsg, setPwMsg] = useState(null);

  const mayEmail = user.is_admin || user.abilities.includes('incident_emails');
  const [emailMsg, setEmailMsg] = useState(null);
  async function setEmail(change) {
    try { setUser((await api('/me', { method: 'PATCH', body: change })).user); setEmailMsg(null); toast('Email choice saved'); }
    catch (err) { setEmailMsg(err.message); }
  }

  async function saveName(e) {
    e.preventDefault();
    try { setUser((await api('/me', { method: 'PATCH', body: { name } })).user); setNameMsg(null); toast('Name saved', `You show as ${name.trim() || 'your email'}.`); }
    catch (err) { setNameMsg({ ok: false, text: err.message }); }
  }

  async function savePassword(e) {
    e.preventDefault();
    if (next !== again) { setPwMsg({ ok: false, text: 'The two new passwords are not the same.' }); return; }
    try {
      await api('/me/password', { method: 'POST', body: { current, new: next } });
      setCurrent(''); setNext(''); setAgain('');
      setPwMsg(null); toast('Password changed', 'Other browsers were signed out.');
    } catch (err) { setPwMsg({ ok: false, text: err.message }); }
  }

  return (
    <>
      <PageHead title="Your account">
        <button type="button" className="btn" onClick={signOut}><Icon name="out" size={14} />Sign out</button>
      </PageHead>
      <section className="card">
        <div className="card-h"><h2>Emails</h2></div>
        {mayEmail ? (
          <div className="form-rows">
            <div className="form-row"><div className="lbl"><span>New incidents</span><span className="muted">Paused for now: alerts are not emailed. Incident emails come back with the incident agent.</span></div>
              <Switch on={user.email_incidents} label="Email me new incidents" onChange={(x) => setEmail({ email_incidents: x })} /></div>
            <div className="form-row"><div className="lbl"><span>Weekly report</span><span className="muted">A summary of the week, once a week.</span></div>
              <Switch on={user.email_weekly} label="Email me the weekly report" onChange={(x) => setEmail({ email_weekly: x })} /></div>
            {emailMsg && <div style={{ padding: '0 18px 14px' }}><div className="notice error">{emailMsg}</div></div>}
          </div>
        ) : <div className="card-b"><p className="hint">Ask your admin to let you get emails, to receive alert emails and the weekly report.</p></div>}
      </section>
      <div className="grid-2">
        <form className="card" onSubmit={saveName}>
          <div className="card-h"><h2>Name</h2></div>
          <div className="card-b">
            <div className="field"><label htmlFor="name">Shown to others</label>
              <input id="name" className="input" value={name} onChange={(e) => setName(e.target.value)} /></div>
            {nameMsg && <div className={`notice ${nameMsg.ok ? 'ok' : 'error'}`}>{nameMsg.text}</div>}
          </div>
          <div className="card-f"><button className="btn primary sm">Save name</button></div>
        </form>
        <form className="card" onSubmit={savePassword}>
          <div className="card-h"><h2>Password</h2></div>
          <div className="card-b">
            <input type="email" autoComplete="username" value={user.email} readOnly hidden />
            <div className="field"><label htmlFor="cur">Current password</label>
              <input id="cur" className="input" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} /></div>
            <div className="field"><label htmlFor="new">New password</label>
              <input id="new" className="input" type="password" autoComplete="new-password" required minLength={12} value={next} onChange={(e) => setNext(e.target.value)} />
              <p className="hint">At least 12 characters.</p></div>
            <div className="field"><label htmlFor="again">New password again</label>
              <input id="again" className="input" type="password" autoComplete="new-password" required value={again} onChange={(e) => setAgain(e.target.value)} /></div>
            {pwMsg && <div className={`notice ${pwMsg.ok ? 'ok' : 'error'}`}>{pwMsg.text}</div>}
          </div>
          <div className="card-f"><button className="btn primary sm">Change password</button></div>
        </form>
      </div>
    </>
  );
}
