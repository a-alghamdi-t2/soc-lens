import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import { AuthFrame } from './SignIn.jsx';
import Loader from '../components/Loader.jsx';

// Opened from an invite or password-reset email: /invite/<secret>.
export default function SetPassword() {
  const { secret } = useParams();
  const { refresh } = useAuth();
  const navigate = useNavigate();
  const [link, setLink] = useState(undefined);
  const [problem, setProblem] = useState('');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [again, setAgain] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api(`/links/${encodeURIComponent(secret)}`).then(setLink).catch((err) => { setLink(null); setProblem(err.message); });
  }, [secret]);

  async function submit(e) {
    e.preventDefault();
    if (password !== again) { setError('The two passwords are not the same.'); return; }
    setBusy(true); setError('');
    try {
      await api(`/links/${encodeURIComponent(secret)}`, { method: 'POST', body: { password, name } });
      await refresh();
      navigate('/', { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const title = link === null ? 'This link is not working' : link?.kind === 'invite' ? 'Welcome to soc-lens' : link ? 'Choose a new password' : 'Checking your link';
  return (
    <AuthFrame title={title} lead={link ? `For ${link.email}` : null}>
      {link === undefined && <Loader text="" />}
      {link === null && (
        <div className="col gap16">
          <div className="notice error">{problem}</div>
          <Link className="btn block" to="/signin">Go to sign in</Link>
        </div>
      )}
      {link && (
        <form onSubmit={submit} className="col gap16">
          {error && <div className="notice error" role="alert">{error}</div>}
          {link.kind === 'invite' && (
            <div className="field">
              <label htmlFor="name">Your name</label>
              <input id="name" className="input lg" autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} placeholder="How others will see you" />
            </div>
          )}
          <input type="email" autoComplete="username" value={link.email} readOnly hidden />
          <div className="field">
            <label htmlFor="pw">Password</label>
            <input id="pw" className="input lg" type="password" autoComplete="new-password" required minLength={12}
              value={password} onChange={(e) => setPassword(e.target.value)} />
            <p className="hint">At least 12 characters. A short sentence is easy to remember.</p>
          </div>
          <div className="field">
            <label htmlFor="pw2">Password again</label>
            <input id="pw2" className="input lg" type="password" autoComplete="new-password" required value={again} onChange={(e) => setAgain(e.target.value)} />
          </div>
          <button className="btn primary lg block" disabled={busy}>{busy ? 'Saving' : link.kind === 'invite' ? 'Create my account' : 'Save new password'}</button>
        </form>
      )}
    </AuthFrame>
  );
}
