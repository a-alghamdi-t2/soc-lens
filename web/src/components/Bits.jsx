import { KASPERSKY_COLOR, KASPERSKY_SEV, LEVEL_COLOR, LEVEL_NAMES } from '../api.js';
import { Link } from 'react-router-dom';
import Icon from './Icon.jsx';

// Small shared pieces: severities, the source of an alert, a device name, empty states and page headers.

// Every "how bad" is the same soft chip (12/05), coloured through --c.
// Kaspersky's severity: a glowing dot and the word.
export function KSev({ value }) {
  if (!value) return <span className="sev none" title="Kaspersky gave no severity">–</span>;
  return <span className="sev" style={{ '--c': KASPERSKY_COLOR[value] }} title={`Kaspersky severity ${value} of 4`}><i />{KASPERSKY_SEV[value]}</span>;
}

// The agent's severity: four bars, filled up to the value, then "3/4".
// An incident's level (batch 6): a coloured badge with the team's name for it.
export function Level({ value, names }) {
  if (!value) return <span className="sev none">–</span>;
  const name = (names && names[value - 1]?.name) || LEVEL_NAMES[value - 1];
  return <span className="sev" style={{ '--c': LEVEL_COLOR[value] }} title={`Incident level ${value} of 4`}><i />{name}</span>;
}

// An alert's event type (12/13): a threat, or the KSC event type it groups.
export function TypeTag({ rule, name, size = 13 }) {
  const threat = rule === 'threat';
  return (
    <span className="src" title={threat ? `Threat (${name})` : name}>
      <Icon name={threat ? 'shield' : 'events'} size={size} color={threat ? 'var(--crit)' : 'var(--faint)'} />
      <span className="ell">{threat ? 'Threat' : name || 'Event'}</span>
    </span>
  );
}

export function Device({ name, size = 14 }) {
  return <span className="dev"><Icon name="devices" size={size} /><span className="ell">{name}</span></span>;
}

export function Empty({ text }) {
  return <p className="empty">{text}</p>;
}

// A page's title. No line of text under it (12/05): the page itself says what it is.
export function PageHead({ title, back, children }) {
  return (
    <header className="head">
      <div className="col">
        {back}
        <h1>{title}</h1>
      </div>
      {children && <div className="row wrap">{children}</div>}
    </header>
  );
}

// A health score from 0 to 100 as a thin bar, coloured by how good it is.
export function scoreColor(score, critical) {
  if (critical || score < 50) return 'var(--crit)';
  if (score < 80) return 'var(--err)';
  return 'var(--ok)';
}

export function HealthBar({ score, critical }) {
  return <div className="bar"><div style={{ width: `${Math.max(2, Math.min(100, score))}%`, background: scoreColor(score, critical) }} /></div>;
}

// Any percentage as a ring that fills up when it appears (12/10): the Devices page's rings.
export function Ring({ value, color, size = 96, label }) {
  const r = 52; const len = 2 * Math.PI * r;
  const v = value == null ? 0 : Math.max(0, Math.min(100, value));
  return (
    <div className="ring-wrap" style={{ width: size, height: size, '--c': color, margin: 0 }}>
      <svg viewBox="0 0 120 120" width={size} height={size} role="img" aria-label={`${label || ''} ${Math.round(v)}%`}>
        <circle cx="60" cy="60" r={r} className="ring-track" />
        <circle cx="60" cy="60" r={r} className="ring-value" strokeDasharray={len} style={{ '--off': len * (1 - v / 100), '--len': len }} />
      </svg>
      <span className="ring-num" style={{ fontSize: Math.round(size * 0.26) }}>{value == null ? '–' : Math.round(v)}<small style={{ fontSize: Math.round(size * 0.12) }}>%</small></span>
    </div>
  );
}

// KSC's own verdict on a device (12/10): OK, Warning or Critical, with KSC's reasons on hover.
export const KSC_STATUS = { ok: ['OK', 'var(--ok)'], warning: ['Warning', 'var(--warn)'], critical: ['Critical', 'var(--crit)'] };
export function KscStatus({ value, reasons = [] }) {
  if (!value) return <span className="faint">–</span>;
  const [label, color] = KSC_STATUS[value];
  return <span className="sev" style={{ '--c': color }} title={reasons.length ? reasons.join('\n') : label}><i />{label}</span>;
}

// A health score as a ring that fills up when the page opens (12/05).
export function HealthRing({ score, critical, size = 132 }) {
  const r = 52; const len = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(100, score));
  const color = scoreColor(score, critical);
  return (
    <div className="ring-wrap" style={{ width: size, height: size, '--c': color }}>
      <svg viewBox="0 0 120 120" width={size} height={size} role="img" aria-label={`Health ${Math.round(v)}%`}>
        <circle cx="60" cy="60" r={r} className="ring-track" />
        <circle cx="60" cy="60" r={r} className="ring-value" strokeDasharray={len} style={{ '--off': len * (1 - v / 100), '--len': len }} />
      </svg>
      <span className="ring-num">{Math.round(v)}<small>%</small></span>
    </div>
  );
}

// Answers from Ask soc-lens: paragraphs, bullet lists, **bold**, *italic*, `code` and simple tables. No HTML is trusted.
// ALR-12 and INC-3 become links when `alertHref(key)` gives an address (only for people who can open that page).
// A <br> the model writes becomes a real line break (12/06); any other HTML stays plain text.
function inline(text, key, alertHref, onLink) {
  const pieces = text.split(/<br\s*\/?>/i);
  if (pieces.length > 1) return pieces.flatMap((t, n) => (n ? [<br key={`${key}-br${n}`} />] : []).concat(inlineParts(t, `${key}-${n}`, alertHref, onLink)));
  return inlineParts(text, key, alertHref, onLink);
}

function inlineParts(text, key, alertHref, onLink) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\b(?:ALR|INC)-\d+\b|(?<![\w*])\*[^*\s][^*]*\*(?![\w*]))/g);
  return parts.map((p, i) => {
    const k = `${key}-${i}`;
    if (p.startsWith('**') && p.endsWith('**') && p.length > 4) return <b key={k}>{p.slice(2, -2)}</b>;
    if (p.startsWith('`') && p.endsWith('`') && p.length > 2) return <code key={k}>{p.slice(1, -1)}</code>;
    if (/^(ALR|INC)-\d+$/.test(p)) {
      const to = alertHref?.(p);
      return to ? <Link key={k} className="link accent" style={{ fontSize: 'inherit' }} to={to} onClick={onLink}>{p}</Link> : p;
    }
    if (p.length > 2 && p.startsWith('*') && p.endsWith('*')) return <i key={k}>{p.slice(1, -1)}</i>;
    return p;
  });
}

export function Answer({ text, alertHref, onLink }) {
  // Tidy what the model may add anyway (12/06): source marks like 【search_events】 are dropped.
  const clean = text.replace(/【[^】]*】/g, '');
  const lines = clean.split('\n');
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^\s*\|.*\|\s*$/.test(line)) {
      const rows = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) {
        if (!/^\s*\|[\s:|-]+\|\s*$/.test(lines[i])) rows.push(lines[i].trim().slice(1, -1).split('|').map((c) => c.trim()));
        i++;
      }
      blocks.push(
        <div key={`t${i}`} className="answer-table"><table><thead><tr>{rows[0].map((c, j) => <th key={j}>{inline(c, `h${j}`, alertHref, onLink)}</th>)}</tr></thead>
          <tbody>{rows.slice(1).map((r, k) => <tr key={k}>{r.map((c, j) => <td key={j}>{inline(c, `c${k}${j}`, alertHref, onLink)}</td>)}</tr>)}</tbody></table></div>,
      );
      continue;
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) { items.push(lines[i].replace(/^\s*([-*]|\d+\.)\s+/, '')); i++; }
      blocks.push(<ul key={`l${i}`}>{items.map((t, k) => <li key={k}>{inline(t, `li${k}`, alertHref, onLink)}</li>)}</ul>);
      continue;
    }
    if (line.trim()) {
      const h = line.match(/^#{1,4}\s+(.*)$/);
      blocks.push(h ? <p key={`p${i}`}><b>{h[1]}</b></p> : <p key={`p${i}`}>{inline(line, `p${i}`, alertHref, onLink)}</p>);
    }
    i++;
  }
  return <div className="answer">{blocks}</div>;
}
