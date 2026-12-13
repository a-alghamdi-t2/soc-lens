import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from './api.js';

// Load JSON from the API; `every` (seconds) refreshes it quietly, only while the browser tab is visible
// (so a page left open in the background does not keep the database awake).
export function useData(path, every = 0) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const alive = useRef(true);
  const load = useCallback(async (quiet = false) => {
    if (!path) return;
    try {
      const d = await api(path, { quiet: quiet === true });
      if (alive.current) { setData(d); setError(''); }
    } catch (err) {
      if (alive.current) setError(err.message);
    }
  }, [path]);
  useEffect(() => {
    alive.current = true;
    setData(null);
    load();
    const t = every ? setInterval(() => { if (document.visibilityState === 'visible') load(true); }, every * 1000) : null;
    return () => { alive.current = false; if (t) clearInterval(t); };
  }, [load, every]);
  return { data, error, reload: load, setData };
}
