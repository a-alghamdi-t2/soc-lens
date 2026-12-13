import { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import Icon from '../components/Icon.jsx';
import { Mark } from '../components/Logo.jsx';

// The frame of the sign-in and set-password pages: the mark, a title, and the form in one card.
export function AuthFrame({ title, lead, children }) {
  return (
    <div className="auth">
      <header className="auth-top"><span className="mark"><Mark size={20} /></span>soc-lens</header>
      <main className="auth-mid">
        <div className="auth-card">
          <div className="head-block">
            <span className="mark-tile"><Mark size={44} /></span>
            <div><h1>{title}</h1>{lead && <p className="lead">{lead}</p>}</div>
          </div>
          <div className="card auth-form">{children}</div>
        </div>
      </main>
      <footer className="auth-legal"><span>Kaspersky events, soc-lens rules and agent reviews in one place.</span><span>Invite only</span></footer>
    </div>
  );
}

export default function SignIn() {
  const { user, refresh, expired } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [forgot, setForgot] = useState(false);
  const [show, setShow] = useState(false);
  const next = new URLSearchParams(location.search).get('next') || '/';

  if (user) return <Navigate to={next.startsWith('/') ? next : '/'} replace />;

  async function submit(e) {
    e.preventDefault();
    setBusy(true); setError('');
    try {
      await api('/auth/login', { method: 'POST', body: { email, password } });
      await refresh();
      navigate(next.startsWith('/') && !next.startsWith('//') ? next : '/', { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthFrame title="Sign in to soc-lens" lead="Use the email you were invited with.">
      <form onSubmit={submit} className="col gap16">
        {expired && !error && <div className="notice info" role="status">Your sign-in ended after 12 hours. Sign in again to go back to the page you were on.</div>}
        {error && <div className="notice error" role="alert">{error}</div>}
        <div className="field">
          <label htmlFor="email">Email</label>
          <div className="input-wrap">
            <Icon name="mail" size={15} />
            <input id="email" className="input lg" type="email" autoComplete="username" required value={email}
              onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" />
          </div>
        </div>
        <div className="field">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <label htmlFor="password" className="field-label">Password</label>
            <button type="button" className="link" onClick={() => setForgot(!forgot)}>Forgot password?</button>
          </div>
          <div className="input-wrap">
            <Icon name="lock" size={15} />
            <input id="password" className="input lg" type={show ? 'text' : 'password'} autoComplete="current-password" required value={password}
              onChange={(e) => setPassword(e.target.value)} placeholder="Your password" />
            <button type="button" className="input-eye" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'}>
              <Icon name={show ? 'eyeOff' : 'eye'} size={15} />
            </button>
          </div>
        </div>
        {forgot && <div className="notice info">Ask your admin to send you a password-reset email. The link works once and lasts 2 hours.</div>}
        <button className="btn primary lg block" disabled={busy}>{busy ? 'Signing in' : 'Sign in'}</button>
        <p className="auth-foot">Invited? Open the link in your email to set a password. Links work once and expire after 48 hours.</p>
      </form>
    </AuthFrame>
  );
}
