import { useCallback, useEffect, useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { MENU, ago, initials, seesSettings } from '../api.js';
import { useAuth } from '../auth.jsx';
import { useData } from '../useData.js';
import AskPanel from './Ask.jsx';
import Icon from './Icon.jsx';
import { Mark } from './Logo.jsx';
import LoadingLine from './LoadingLine.jsx';
import { savedTheme, setTheme } from '../theme.js';

function readFolded() {
  try { return localStorage.getItem('soc-lens:menu') === 'closed'; } catch { return false; }
}

// Light / dark: the moon turns into the sun.
function ThemeButton() {
  const [theme, set] = useState(savedTheme);
  const flip = () => { const t = theme === 'dark' ? 'light' : 'dark'; set(t); setTheme(t); };
  const label = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
  return (
    <button type="button" className="theme-btn" onClick={flip} aria-label={label} title={label}>
      <span className="moon"><Icon name="moon" size={16} /></span>
      <span className="sun"><Icon name="sun" size={17} /></span>
    </button>
  );
}

// The KSC badge: the instance name, and a dot that shows when soc-lens last saved a new event.
function Env({ instance, saved }) {
  if (!instance) return null;
  const mins = saved ? (Date.now() - new Date(saved).getTime()) / 60000 : null;
  const state = mins == null ? '' : mins < 30 ? 'fresh' : 'quiet';
  const title = saved ? `Kaspersky Security Center "${instance}". Last new event saved ${ago(saved)}.` : `Kaspersky Security Center "${instance}". No events saved yet.`;
  return <span className="env" title={title}><span className={`dot ${state}`} /><span>KSC {instance}</span></span>;
}

// Every signed-in page: the menu on the left, a top bar, the page below it.
export default function Shell() {
  const { user, signOut, instance } = useAuth();
  const [folded, setFolded] = useState(readFolded);
  const [asking, setAsking] = useState(false);
  const [askState, setAskState] = useState({ thread: [], conversation: null });
  const { data: counts, reload: reloadCounts } = useData('/counts', 60);
  useEffect(() => {
    window.addEventListener('soc-lens:counts', reloadCounts);
    return () => window.removeEventListener('soc-lens:counts', reloadCounts);
  }, [reloadCounts]);
  useEffect(() => { try { localStorage.setItem('soc-lens:menu', folded ? 'closed' : 'open'); } catch { /* private mode */ } }, [folded]);
  const canAsk = user.pages.includes('dashboard');
  const canSettings = seesSettings(user);
  const close = useCallback(() => setAsking(false), []);

  useEffect(() => {
    if (!canAsk) return undefined;
    const key = (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setAsking((x) => !x); } };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [canAsk]);

  // Each page's number is what waits for a person there (12/17: decisions are made in their own page).
  const count = {
    incidents: [counts?.incident_suggestions, 'incident suggestions from the agent to accept or dismiss'],
    alerts: [counts?.looks_resolved, 'alerts the agent thinks are over, to close or keep open'],
    devices: [counts?.memory_waiting, 'device memory changes to approve or reject'],
    actions: [counts?.actions_waiting, 'actions waiting for approval'],
  };
  const groups = [...new Set(MENU.map((m) => m.group))];
  const nav = ({ isActive }) => `nav${isActive ? ' active' : ''}`;
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const on = () => setScrolled(window.scrollY > 4);
    window.addEventListener('scroll', on, { passive: true });
    return () => window.removeEventListener('scroll', on);
  }, []);

  return (
    <div className={`app${folded ? ' folded' : ''}`}>
      <LoadingLine />
      <nav className="side" aria-label="Main">
        <button type="button" className="brand" onClick={() => setFolded(!folded)} title={folded ? 'Open the menu' : 'Fold the menu'}
          aria-label={folded ? 'Open the menu' : 'Fold the menu'}>
          <span className="mark"><Mark size={22} /></span>
          <span className="name">soc-lens</span>
          <span className="fold"><Icon name="panel" size={15} /></span>
        </button>
        {groups.map((g) => {
          const items = MENU.filter((m) => m.group === g && user.pages.includes(m.key));
          if (!items.length) return null;
          return (
            <div key={g} className="col" style={{ gap: 1 }}>
              <div className="group">{g}</div><div className="group-gap" />
              {items.map((m) => (
                <NavLink key={m.key} to={m.path} className={nav} title={folded ? m.label : undefined}>
                  <Icon name={m.icon} /><span className="text">{m.label}</span>
                  {count[m.key]?.[0] > 0 && <span className="count" title={`${count[m.key][0]} ${count[m.key][1]}`}>{count[m.key][0]}</span>}
                </NavLink>
              ))}
            </div>
          );
        })}
        <div className="spacer" />
        {canSettings && (
          <NavLink to="/settings" className={nav} title={folded ? 'Settings' : undefined}><Icon name="settings" /><span className="text">Settings</span>
            {counts?.new_types > 0 && <span className="count" title={`${counts.new_types} new event types to look at`}>{counts.new_types}</span>}
          </NavLink>
        )}
        <div className="me-row">
          <NavLink to="/account" className={({ isActive }) => `me${isActive ? ' active' : ''}`} title="Your account">
            <span className="avatar">{initials(user)}</span>
            <span className="who"><b>{user.name || user.email}</b><span>{user.is_admin ? 'Admin' : 'Analyst'}</span></span>
          </NavLink>
          <button type="button" className="signout" onClick={signOut} aria-label="Sign out" title="Sign out"><Icon name="out" size={16} /></button>
        </div>
      </nav>

      <div className="main">
        <header className={`top${scrolled ? ' scrolled' : ''}`}>
          {canAsk && (
            <button type="button" className="ask-open" onClick={() => setAsking(true)}>
              <Icon name="search" size={15} /><span className="ell">Ask soc-lens about devices, alerts or events</span><span className="kbd hide-sm">Ctrl K</span>
            </button>
          )}
          <span className="spacer" />
          <Env instance={instance} saved={counts?.last_event_saved} />
          <ThemeButton />
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
      {canAsk && <AskPanel open={asking} onClose={close} state={askState} setState={setAskState} />}
    </div>
  );
}
