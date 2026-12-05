import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api } from './api.js';

// Who is signed in. `user` is undefined while loading, null when signed out.
const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(undefined);
  const [mailReady, setMailReady] = useState(false);
  const [instance, setInstance] = useState(null);
  const [expired, setExpired] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const data = await api('/me');
      setUser(data.user);
      setMailReady(data.mail_ready);
      setInstance(data.instance || null);
      setExpired(false);
    } catch {
      setUser(null);
    }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  useEffect(() => {
    const ended = () => { setUser((u) => { if (u) setExpired(true); return null; }); };
    window.addEventListener('soc-lens:signed-out', ended);
    return () => window.removeEventListener('soc-lens:signed-out', ended);
  }, []);

  const signOut = useCallback(async () => {
    try { await api('/auth/logout', { method: 'POST' }); } finally { setUser(null); }
  }, []);

  return (
    <AuthContext.Provider value={{ user, setUser, mailReady, instance, refresh, signOut, expired }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
