import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import Icon from './Icon.jsx';

// The confirmation after every change (12/05): a small card in the corner with a drawn check mark, a ring and a burst
// of sparks, then it slides away. Errors shake instead. Hovering keeps it on screen.
//   toast('Action approved', 'ACT-4 will start in a minute')
//   toast.error('Could not save', err.message)

const EVENT = 'soc-lens:toast';
let next = 1;

export function toast(title, detail = '', kind = 'ok') {
  window.dispatchEvent(new CustomEvent(EVENT, { detail: { id: next++, title, detail, kind } }));
}
toast.info = (title, detail) => toast(title, detail, 'info');
toast.error = (title, detail) => toast(title, detail, 'error');
toast.warn = (title, detail) => toast(title, detail, 'warn');

const ICON = { ok: 'check', info: 'spark', error: 'x', warn: 'alert' };
const LIFE = { ok: 4500, info: 4500, warn: 6000, error: 7000 };

function Toast({ t, onGone }) {
  const [out, setOut] = useState(false);
  const timer = useRef(null);
  const left = useRef(LIFE[t.kind]);
  const started = useRef(Date.now());

  const leave = () => { setOut(true); window.setTimeout(() => onGone(t.id), 330); };
  const start = () => { started.current = Date.now(); timer.current = window.setTimeout(leave, left.current); };
  const pause = () => { window.clearTimeout(timer.current); left.current -= Date.now() - started.current; };
  useEffect(() => { start(); return () => window.clearTimeout(timer.current); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className={`toast ${t.kind}${out ? ' out' : ''}`} role={t.kind === 'error' ? 'alert' : 'status'}
      style={{ '--life': `${LIFE[t.kind]}ms` }} onMouseEnter={pause} onMouseLeave={start}>
      <span className="toast-icon" aria-hidden="true">
        <Icon name={ICON[t.kind]} size={19} width={2.4} />
        {t.kind === 'ok' && [0, 45, 90, 135, 180, 225, 270, 315].map((a) => <i key={a} className="spark" style={{ '--a': `${a}deg` }} />)}
      </span>
      <span className="toast-text"><b>{t.title}</b>{t.detail && <span>{t.detail}</span>}</span>
      <button type="button" className="toast-x" onClick={leave} aria-label="Dismiss"><Icon name="x" size={13} /></button>
      <span className="toast-time" aria-hidden="true" />
    </div>
  );
}

export default function Toaster() {
  const [items, setItems] = useState([]);
  useEffect(() => {
    const add = (e) => setItems((xs) => [...xs.slice(-3), e.detail]);  // at most four on screen
    window.addEventListener(EVENT, add);
    return () => window.removeEventListener(EVENT, add);
  }, []);
  const gone = (id) => setItems((xs) => xs.filter((x) => x.id !== id));
  return createPortal(
    <div className="toasts" aria-live="polite">{items.map((t) => <Toast key={t.id} t={t} onGone={gone} />)}</div>,
    document.body,
  );
}
