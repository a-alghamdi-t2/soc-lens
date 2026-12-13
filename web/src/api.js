// Where the app lives: "" at the root of the domain, "/soclens" behind a reverse proxy.
// The server puts it in the page (<meta name="soc-base">); `npm run dev` has none.
export const BASE = (document.querySelector('meta[name="soc-base"]')?.getAttribute('content') || '').replace(/\/+$/, '');

// Calls to the soc-lens API. The session cookie goes along automatically; the header proves
// the request comes from our own pages (the server refuses changes without it).
export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// How many API calls are running now; the loading line at the top listens for changes.
export let loadingCalls = 0;
const setLoading = (d) => { loadingCalls += d; window.dispatchEvent(new Event('soc-lens:loading')); };

// `quiet: true` (background refreshes) does not show the line.
export async function api(path, opts = {}) {
  if (opts.quiet) return call(path, opts);
  setLoading(1);
  try { return await call(path, opts); } finally { setLoading(-1); }
}

async function call(path, { method = 'GET', body } = {}) {
  const res = await fetch(`${BASE}/api${path}`, {
    method,
    credentials: 'same-origin',
    headers: { 'X-Requested-With': 'soc-lens', ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (res.status === 401 && path !== '/me') {
    // The sign-in ended (12 hours, password changed, account turned off): the app goes to the sign-in page.
    window.dispatchEvent(new Event('soc-lens:signed-out'));
  }
  if (!res.ok) {
    const detail = data && typeof data.detail === 'string' ? data.detail : 'Something went wrong. Try again.';
    throw new ApiError(res.status, detail);
  }
  return data;
}

// The menu, in two groups. `key` is also the page name used for access.
export const MENU = [
  { key: 'dashboard', label: 'Overview', path: '/dashboard', icon: 'dashboard', group: 'Monitor' },
  { key: 'incidents', label: 'Incidents', path: '/incidents', icon: 'shield', group: 'Monitor' },
  { key: 'alerts', label: 'Alerts', path: '/alerts', icon: 'alerts', group: 'Monitor' },
  { key: 'events', label: 'Events', path: '/events', icon: 'events', group: 'Monitor' },
  { key: 'devices', label: 'Devices', path: '/devices', icon: 'devices', group: 'Monitor' },
  { key: 'actions', label: 'Actions', path: '/actions', icon: 'actions', group: 'Respond' },
  { key: 'changelog', label: 'Change log', path: '/changelog', icon: 'changelog', group: 'Respond' },
  { key: 'database', label: 'Database', path: '/database', icon: 'database', group: 'Respond' },
];

// What a non-admin may do, in groups (Settings → Users). Changing a settings section includes seeing settings.
export const ABILITY_GROUPS = [
  { title: 'Settings', items: [
    ['view_settings', 'View settings'],
    ['settings_collection', 'Change collection'],
    ['settings_event_types', 'Change event types'],
    ['settings_incidents', 'Change incident agent'],
    ['settings_health', 'Change health checks'],
    ['settings_agent', 'Change agent'],
    ['settings_actions', 'Change actions'],
    ['settings_notifications', 'Change emails'],
  ] },
  { title: 'Work', items: [
    ['request_actions', 'Request actions'],
    ['approve_actions', 'Approve actions'],
    ['close_alerts', 'Close alerts'],
    ['manage_incidents', 'Manage incidents'],
    ['device_memory', 'Edit device memory'],
    ['incident_emails', 'Get emails'],
  ] },
];
export const ABILITY_LABELS = Object.fromEntries(ABILITY_GROUPS.flatMap((g) => g.items));

// Settings sections and the ability that changes each one (same as SETTINGS_ABILITIES on the server).
export const SECTION_ABILITY = { collection: 'settings_collection', 'event-types': 'settings_event_types', incidents: 'settings_incidents', health: 'settings_health', agent: 'settings_agent', actions: 'settings_actions', emails: 'settings_notifications' };
export const hasAbility = (user, ability) => Boolean(user?.is_admin || user?.abilities.includes(ability));
export const seesSettings = (user) => Boolean(user?.is_admin || user?.abilities.some((a) => a === 'view_settings' || a.startsWith('settings_')));

export function initials(user) {
  const base = (user.name || user.email || '?').trim();
  const parts = base.split(/[\s@._-]+/).filter(Boolean);
  return ((parts[0]?.[0] || '?') + (parts[1]?.[0] || '')).toUpperCase();
}

export function when(iso) {
  if (!iso) return 'never';
  return new Date(iso).toLocaleString('en-GB', { timeZone: 'Asia/Riyadh', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
}

// Short keys shown in lists: ALR-23, ACT-4.
export const alrKey = (id) => `ALR-${id}`;
export const actKey = (id) => `ACT-${id}`;
export const incKey = (id) => `INC-${id}`;
// Incident levels (batch 6): 1 Low .. 4 Critical; the names come from Settings → Incident agent.
export const LEVEL_COLOR = { 1: 'var(--accent)', 2: 'var(--warn)', 3: 'var(--err)', 4: 'var(--crit)' };
export const LEVEL_NAMES = ['Low', 'Medium', 'High', 'Critical'];

// The menu's numbers update right after a change (not only every minute).
export const refreshCounts = () => window.dispatchEvent(new Event('soc-lens:counts'));

export const KASPERSKY_SEV = { 1: 'Info', 2: 'Warning', 3: 'Error', 4: 'Critical' };
// Colours are theme tokens (styles.css), so they follow light and dark mode.
export const KASPERSKY_COLOR = { 1: 'var(--info)', 2: 'var(--warn)', 3: 'var(--err)', 4: 'var(--crit)' };
export const ACTION_LABEL = {
  none: 'No action needed', full_scan: 'Run a full scan', update_databases: 'Update the databases',
  contact_user: 'Contact the user', check_with_it: 'Check with IT',
};

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export function ago(iso) {
  if (!iso) return 'never';
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return `${plural(Math.floor(s / 60), 'minute')} ago`;
  if (s < 86400) return `${plural(Math.floor(s / 3600), 'hour')} ago`;
  if (s < 86400 * 2) return 'yesterday';
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} days ago`;
  return when(iso);
}

export function clock(iso) {
  if (!iso) return '';
  return new Date(iso).toLocaleString('en-GB', { timeZone: 'Asia/Riyadh', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export { plural };
