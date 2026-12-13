import { useState } from 'react';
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

// Text cut to two lines, with "More" when it's longer.
export function Clamp({ text }) {
  const [open, setOpen] = useState(false);
  const long = text && text.length > 170;
  return (
    <p className={`prose${long && !open ? ' clamp' : ''}`}>
      {text}
      {long && <button type="button" className="more" onClick={() => setOpen(!open)}>{open ? 'Less' : 'More'}</button>}
    </p>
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
