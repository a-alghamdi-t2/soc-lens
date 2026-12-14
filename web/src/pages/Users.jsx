import { useEffect, useState } from 'react';
import { ABILITY_GROUPS, MENU, ago, api, initials, when } from '../api.js';
import { useAuth } from '../auth.jsx';
import Confirm from '../components/Confirm.jsx';
import Icon from '../components/Icon.jsx';
import Loader from '../components/Loader.jsx';
import Switch from '../components/Switch.jsx';
import { toast } from '../components/Toast.jsx';

// Shown when an email could not be sent: the admin copies the link and passes it on.
function LinkBox({ result, onClose }) {
  const [copied, setCopied] = useState(false);
  if (!result) return null;
  if (result.sent) {
    return <div className="notice ok" role="status"><span className="grow">Email sent to {result.invite.email}.</span><button type="button" className="link" onClick={onClose}>Close</button></div>;
  }
  return (
    <div className="notice warn" role="status" style={{ flexDirection: 'column' }}>
      <span>{result.reason} Copy this link and send it to {result.invite.email} yourself. It works once.</span>
      <div className="copy">
        <input className="input" readOnly value={result.link} onFocus={(e) => e.target.select()} aria-label="Link" />
        <button type="button" className="btn" onClick={async () => { await navigator.clipboard.writeText(result.link); setCopied(true); }}>
          <Icon name="copy" size={14} />{copied ? 'Copied' : 'Copy'}
        </button>
        <button type="button" className="btn quiet" onClick={onClose}>Close</button>
      </div>
    </div>
  );
}

function UserCard({ u, me, onSaved, onLink, onDeleted }) {
  const [error, setError] = useState('');
  const [deleting, setDeleting] = useState(false);
  const [busy, setBusy] = useState(false);
  const self = u.id === me.id;

  async function patch(change) {
    setError('');
    try {
      const data = await api(`/users/${u.id}`, { method: 'PATCH', body: change });
      onSaved(data.user);
      toast('Access updated', `${data.user.name || data.user.email} has the new access now.`);
    } catch (err) {
      setError(err.message); toast.error("Couldn't change the access", err.message);
    }
  }
  const togglePage = (key, on) => patch({ pages: on ? [...u.pages, key] : u.pages.filter((p) => p !== key) });
  const toggleAbility = (key, on) => patch({ abilities: on ? [...u.abilities, key] : u.abilities.filter((a) => a !== key) });

  async function reset() {
    setError('');
    try { onLink(await api(`/users/${u.id}/reset`, { method: 'POST' })); toast('Reset link made', `For ${u.name || u.email}.`); } catch (err) { setError(err.message); toast.error("Couldn't make the link", err.message); }
  }

  async function remove() {
    setBusy(true);
    try {
      await api(`/users/${u.id}`, { method: 'DELETE' });
      toast('User deleted', `${u.name || u.email} can no longer sign in.`);
      onDeleted();
    } catch (err) { setError(err.message); toast.error("Couldn't delete the user", err.message); } finally { setBusy(false); setDeleting(false); }
  }

  return (
    <article className="card" style={{ opacity: u.disabled ? 0.7 : 1 }}>
      {deleting && (
        <Confirm title={`Delete ${u.name || u.email}?`} danger yes="Delete" busy={busy} onYes={remove} onNo={() => setDeleting(false)}
          text="They are signed out and can't sign in again. What they did stays in the history under their name." />
      )}
      <div className="user-row">
        <span className="avatar lg">{initials(u)}</span>
        <div className="col" style={{ gap: 2 }}>
          <span className="name">
            {u.name || u.email}
            <span className="small muted">{u.is_admin ? 'Admin' : 'Analyst'}{self ? ', you' : ''}</span>
            {u.disabled && <span className="small" style={{ color: 'var(--crit)' }}>Turned off</span>}
          </span>
          <span className="small muted">{u.email}</span>
        </div>
        <div className="row" style={{ gap: 16 }}>
          <span className="col right hide-sm" style={{ gap: 1 }}>
            <span className="small faint">Last sign-in</span>
            <span className="small" title={u.last_login_at ? when(u.last_login_at) : ''}>{u.last_login_at ? ago(u.last_login_at) : 'Never'}</span>
          </span>
          {!self && <button type="button" className="btn sm" onClick={reset}><Icon name="key" size={13} />Reset password</button>}
          {!self && <button type="button" className="btn sm quiet" onClick={() => setDeleting(true)} title="Delete this user"><Icon name="trash" size={13} />Delete</button>}
        </div>
      </div>
      {error && <div style={{ padding: '0 18px 14px' }}><div className="notice error" role="alert">{error}</div></div>}
      {self ? (
        <div className="card-f"><Icon name="lock" size={13} color="var(--faint)" /><span className="hint">{u.is_admin ? 'You can open every page and manage users. Another admin can change your own access.' : 'Another admin manages your access.'}</span></div>
      ) : (
        <div className="access">
          <div>
            <span className="label">Account</span>
            <div className="toggle-row"><span>Active</span><Switch on={!u.disabled} label={`Account active for ${u.email}`} onChange={(on) => patch({ disabled: !on })} /></div>
            <div className="toggle-row"><span>Admin</span><Switch on={u.is_admin} label={`Admin for ${u.email}`} onChange={(on) => patch({ is_admin: on })} /></div>
          </div>
          {u.is_admin ? (
            <div style={{ gridColumn: 'span 3' }}>
              <span className="label">Access</span>
              <span className="hint">Admins open every page and can do everything, including managing users. Turn Admin off to choose pages one by one.</span>
            </div>
          ) : (
            <>
              <div>
                <span className="label">Pages</span>
                <div className="toggles">
                  {MENU.map((m) => (
                    <div key={m.key} className="toggle-row"><span>{m.label}</span>
                      <Switch on={u.pages.includes(m.key)} label={`${m.label} page for ${u.email}`} onChange={(on) => togglePage(m.key, on)} />
                    </div>
                  ))}
                </div>
              </div>
              {ABILITY_GROUPS.map((g) => (
                <div key={g.title}>
                  <span className="label">{g.title}</span>
                  <div className="toggles one">
                    {g.items.map(([key, label]) => (
                      <div key={key} className="toggle-row"><span>{label}</span>
                        <Switch on={u.abilities.includes(key)} label={`${label} for ${u.email}`} onChange={(on) => toggleAbility(key, on)} />
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </>
          )}
        </div>
      )}
    </article>
  );
}

export default function Users() {
  const { user: me } = useAuth();
  const [data, setData] = useState(null);
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [linkResult, setLinkResult] = useState(null);

  const load = () => api('/users').then(setData).catch((err) => setError(err.message));
  useEffect(() => { load(); }, []);

  async function invite(e) {
    e.preventDefault();
    setBusy(true); setError(''); setLinkResult(null);
    try {
      setLinkResult(await api('/users/invite', { method: 'POST', body: { email } }));
      toast('Invitation ready', `For ${email}.`);
      setEmail('');
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function cancel(id) {
    try { await api(`/invites/${id}`, { method: 'DELETE' }); load(); toast.info('Invitation cancelled', 'The link no longer works.'); } catch (err) { setError(err.message); toast.error("Couldn't cancel it", err.message); }
  }

  const saved = (u) => setData((d) => ({ ...d, users: d.users.map((x) => (x.id === u.id ? u : x)) }));

  return (
    <>
      <form className="card" onSubmit={invite}>
        <div className="card-h"><h2>Invite someone</h2></div>
        <div className="card-b">
          <div className="row wrap" style={{ alignItems: 'flex-end' }}>
            <div className="field grow" style={{ minWidth: 260 }}>
              <label htmlFor="invite">Email</label>
              <input id="invite" className="input" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="name@company.com" />
            </div>
            <button className="btn primary" style={{ height: 36 }} disabled={busy}><Icon name="send" size={14} />{busy ? 'Sending' : 'Send invite'}</button>
          </div>
          <p className="hint">They get an email with a link to set their password. The link works once and expires after 48 hours. New people start with Overview and Alerts only.</p>
          {error && <div className="notice error" role="alert">{error}</div>}
          <LinkBox result={linkResult} onClose={() => setLinkResult(null)} />
        </div>
      </form>

      {data?.pending?.length > 0 && (
        <section className="card">
          <div className="card-h"><h2>Waiting for a password</h2><span className="small muted">{data.pending.length}</span></div>
          <table className="table">
            <colgroup><col /><col style={{ width: 150 }} /><col style={{ width: 170 }} /><col style={{ width: 130 }} /></colgroup>
            <thead><tr><th>Email</th><th>Link</th><th>Expires</th><th /></tr></thead>
            <tbody>
              {data.pending.map((p) => (
                <tr key={p.id}>
                  <td><span className="row" style={{ gap: 8 }}><Icon name="mail" size={14} color="var(--faint)" /><span className="ell">{p.email}</span></span></td>
                  <td className="muted">{p.kind === 'invite' ? 'Invite' : 'Password reset'}</td>
                  <td className="muted">{when(p.expires_at)}</td>
                  <td className="right"><button type="button" className="btn sm quiet" onClick={() => cancel(p.id)}>Cancel link</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {!data && !error && <Loader text="Loading people" />}
      {data?.users.map((u) => <UserCard key={u.id} u={u} me={me} onSaved={saved} onDeleted={load} onLink={(r) => { setLinkResult(r); load(); window.scrollTo({ top: 0, behavior: 'smooth' }); }} />)}
    </>
  );
}
