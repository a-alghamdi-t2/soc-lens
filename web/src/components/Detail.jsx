import { useLayoutEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ACTION_LABEL } from '../api.js';
import Icon from './Icon.jsx';

// Calm pieces for the pop-ups (12/05): long parts are folded until asked for.

const hhmm = (t) => (String(t).match(/\d{2}:\d{2}/) || [t])[0];

// A part that opens and closes, with an optional count next to its label.
export function Fold({ label, count, open: start = false, children }) {
  const [open, setOpen] = useState(start);
  return (
    <div className="fold">
      <button type="button" className={`fold-btn${open ? ' on' : ''}`} aria-expanded={open} onClick={() => setOpen(!open)}>
        <Icon name="chevron" size={13} />{label}{count != null && <span className="faint">{count}</span>}
      </button>
      {open && <div className="fold-body">{children}</div>}
    </div>
  );
}

// Text cut to two lines. "More" shows only when the text is really cut (measured, not guessed from its length).
export function Clamp({ text }) {
  const [open, setOpen] = useState(false);
  const [cut, setCut] = useState(false);
  const ref = useRef(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || open) return undefined;
    const check = () => setCut(el.scrollHeight > el.clientHeight + 1);
    check();
    const ro = new ResizeObserver(check);
    ro.observe(el);
    return () => ro.disconnect();
  }, [text, open]);
  return (
    <div className="clamp-wrap">
      <p ref={ref} className={`prose${open ? '' : ' clamp'}`}>{text}</p>
      {(cut || open) && <button type="button" className="more" onClick={() => setOpen(!open)}>{open ? 'Less' : 'More'}</button>}
    </div>
  );
}

// Who wrote or sent something: "agent", "ksc", or a person's name.
export function By({ who }) {
  if (who === 'agent') return <span className="by agent"><Icon name="spark" size={12} />The agent</span>;
  if (who === 'ksc') return <span className="by ksc">KSC</span>;
  return <span className="by person"><Icon name="user" size={12} />{who || 'Someone'}</span>;
}

// Text someone wrote, with who wrote it. The agent's words always have the accent line on the left.
export function Said({ by, title, children }) {
  const kind = by === 'agent' ? 'agent' : by === 'ksc' ? 'ksc' : 'person';
  return (
    <div className={`said ${kind}`}>
      <div className="said-h">{title && <span className="said-t">{title}</span>}<By who={by} /></div>
      {children}
    </div>
  );
}

// A list of device names: the first few, then "Show all" with every name (and a search when there are many).
export function DeviceNames({ names, first = 3 }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  if (!names?.length) return <span className="faint">No device</span>;
  const sorted = [...names].sort((a, b) => a.localeCompare(b));
  const shown = sorted.filter((n) => n.toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <div className="dev-names">
      <div className="dev-names-line">
        <span>{names.length === 1 ? sorted[0] : `${names.length} devices: ${sorted.slice(0, first).join(', ')}${names.length > first ? ` and ${names.length - first} more` : ''}`}</span>
        {names.length > first && <button type="button" className="link" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show all'}</button>}
      </div>
      {open && (
        <div className="dev-names-all">
          {names.length > 12 && <input className="input sm" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find a device" aria-label="Find a device" autoFocus />}
          <div className="dev-names-grid">
            {shown.map((n) => <Link key={n} to={`/devices?q=${encodeURIComponent(n)}`} className="link-plain">{n}</Link>)}
            {shown.length === 0 && <span className="faint">No match.</span>}
          </div>
        </div>
      )}
    </div>
  );
}

export function Steps({ timeline }) {
  return <div className="steps">{timeline.map((t, k) => <div key={k}><span className="t">{hhmm(t.time)}</span><span>{t.what}</span></div>)}</div>;
}

// What the agent recommends, as one small chip.
export function Rec({ value }) {
  if (!value || value === 'none') return null;
  return <span className="rec-chip"><Icon name="arrow" size={12} />{ACTION_LABEL[value] || value}</span>;
}
