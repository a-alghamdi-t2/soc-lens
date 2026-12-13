import { useEffect, useState } from 'react';
import { loadingCalls } from '../api.js';

// A thin line at the top of the page while data loads. It appears only when a load takes
// longer than 150 ms, so quick pages don't flicker.
export default function LoadingLine() {
  const [on, setOn] = useState(false);
  useEffect(() => {
    let timer = null;
    const update = () => {
      clearTimeout(timer);
      if (loadingCalls > 0) timer = setTimeout(() => setOn(loadingCalls > 0), 150);
      else setOn(false);
    };
    window.addEventListener('soc-lens:loading', update);
    return () => { clearTimeout(timer); window.removeEventListener('soc-lens:loading', update); };
  }, []);
  return <div className={`load-line${on ? ' on' : ''}`} role="progressbar" aria-hidden={!on} aria-label="Loading" />;
}
