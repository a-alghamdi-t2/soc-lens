import { useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import Icon from './Icon.jsx';

// A small "are you sure?" pop-up in the middle of the screen. Drawn on <body> (a portal), so a card
// with a blur or a transform around it can't clip it (the Actions prefix bar did, 12/10).
export default function Confirm({ title, text, yes, onYes, onNo, danger = false, children = null, busy = false }) {
  const first = useRef(null);
  useEffect(() => {
    first.current?.focus();
    const key = (e) => { if (e.key === 'Escape') onNo(); };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return createPortal(
    <div className="modal-back" onClick={onNo}>
      <div className="modal" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-text" onClick={(e) => e.stopPropagation()}>
        <h2 id="confirm-title" className="row" style={{ gap: 8 }}><Icon name="alert" size={16} color="var(--warn)" />{title}</h2>
        <p id="confirm-text" className="prose">{text}</p>
        {children}
        <div className="row" style={{ gap: 8, justifyContent: 'flex-end' }}>
          <button type="button" className="btn quiet" onClick={onNo}>Cancel</button>
          <button ref={first} type="button" className={`btn ${danger ? 'danger' : 'primary'}`} onClick={onYes} disabled={busy}>{yes}</button>
        </div>
      </div>
    </div>,
    document.body,
  );
}
