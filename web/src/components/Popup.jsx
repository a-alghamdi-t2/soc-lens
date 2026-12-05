import { useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import Icon from './Icon.jsx';

// A centered window over the page, for one incident, notification or sweep (12/05).
// Closes with the X, the Esc key, or a click on the dimmed page around it.
// The page keeps the open item in its address (?id=…), so the link still opens it directly.
export default function Popup({ label, onClose, children }) {
  const box = useRef(null);
  const close = useRef(onClose);
  close.current = onClose;

  useEffect(() => {
    const before = document.activeElement;
    box.current?.focus();
    const key = (e) => { if (e.key === 'Escape' && !document.querySelector('.modal-back')) close.current(); };
    window.addEventListener('keydown', key);
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden'; // the page behind doesn't scroll
    return () => { window.removeEventListener('keydown', key); document.body.style.overflow = overflow; before?.focus?.(); };
  }, []);

  return createPortal(
    <div className="pop-back" onMouseDown={(e) => { if (e.target === e.currentTarget) close.current(); }}>
      <div className="pop" role="dialog" aria-modal="true" aria-label={label} tabIndex={-1} ref={box}>
        <button type="button" className="icon-btn pop-x" onClick={() => close.current()} aria-label="Close"><Icon name="x" size={16} /></button>
        {children}
      </div>
    </div>,
    document.body,
  );
}
