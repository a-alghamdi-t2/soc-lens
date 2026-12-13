import { useEffect, useId, useMemo, useRef, useState } from 'react';
import Icon from './Icon.jsx';

// The dropdown (batch 8): replaces the browser's <select>. A button that shows the field and its value
// ("Device  All"), a list under it, a search box when the list is long, counts on the right, keyboard support
// (arrows, Enter, Escape, type to find). options: [{ value, label, count? }].
const SEARCH_FROM = 8;

export default function Select({ label, value, options, onChange, placeholder = 'All', block = false, align = 'left',
  search = options.length > SEARCH_FROM, id, ariaLabel }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [hi, setHi] = useState(0);
  const box = useRef(null);
  const list = useRef(null);
  const auto = useId();
  const current = options.find((o) => String(o.value) === String(value));
  const shown = useMemo(() => {
    const words = q.trim().toLowerCase();
    return words ? options.filter((o) => String(o.label).toLowerCase().includes(words)) : options;
  }, [options, q]);

  useEffect(() => {
    if (!open) return undefined;
    const close = (e) => { if (box.current && !box.current.contains(e.target)) setOpen(false); };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [open]);
  useEffect(() => {
    if (open) {
      setQ('');
      setHi(Math.max(0, options.findIndex((o) => String(o.value) === String(value))));
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { list.current?.querySelector('.sel-opt.hi')?.scrollIntoView({ block: 'nearest' }); }, [hi, open]);

  const pick = (o) => { setOpen(false); if (String(o.value) !== String(value)) onChange(o.value); };
  const keys = (e) => {
    if (!open && (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); setOpen(true); return; }
    if (!open) return;
    if (e.key === 'Escape') { e.preventDefault(); setOpen(false); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); setHi((h) => Math.min(shown.length - 1, h + 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setHi((h) => Math.max(0, h - 1)); }
    else if (e.key === 'Enter') { e.preventDefault(); if (shown[hi]) pick(shown[hi]); }
  };

  return (
    <div className={`sel${block ? ' block' : ''}`} ref={box} onKeyDown={keys}>
      <button type="button" id={id} className="sel-btn" aria-haspopup="listbox" aria-expanded={open} aria-controls={`${auto}-list`}
        aria-label={ariaLabel || label} onClick={() => setOpen(!open)}>
        {label && <span className="lbl">{label}</span>}
        <span className="val">{current ? current.label : placeholder}</span>
        <Icon name="down" size={15} />
      </button>
      {open && (
        <div className={`sel-menu${align === 'right' ? ' right' : ''}`}>
          {search && (
            <label className="sel-find">
              <Icon name="search" size={14} />
              <input autoFocus value={q} placeholder={`Find ${label ? label.toLowerCase() : 'an option'}`}
                onChange={(e) => { setQ(e.target.value); setHi(0); }} aria-label={`Find ${label || 'an option'}`} />
            </label>
          )}
          <div className="sel-list" role="listbox" id={`${auto}-list`} ref={list} tabIndex={-1}>
            {shown.map((o, i) => (
              <button key={String(o.value)} type="button" role="option" aria-selected={String(o.value) === String(value)}
                className={`sel-opt${i === hi ? ' hi' : ''}${String(o.value) === String(value) ? ' on' : ''}`}
                onMouseEnter={() => setHi(i)} onClick={() => pick(o)}>
                <span className="ell">{o.label}</span>
                {o.count != null && <small>{Number(o.count).toLocaleString()}</small>}
              </button>
            ))}
            {!shown.length && <div className="sel-empty">Nothing matches.</div>}
          </div>
        </div>
      )}
    </div>
  );
}
