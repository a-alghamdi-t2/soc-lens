import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { MENU, seesSettings } from './api.js';
import { useAuth } from './auth.jsx';
import Loader from './components/Loader.jsx';
import Shell from './components/Shell.jsx';
import Account from './pages/Account.jsx';
import Actions from './pages/Actions.jsx';
import ChangeLog from './pages/ChangeLog.jsx';
import Database from './pages/Database.jsx';
import Dashboard from './pages/Dashboard.jsx';
import Devices from './pages/Devices.jsx';
import Incidents from './pages/Incidents.jsx';
import Notifications from './pages/Notifications.jsx';
import Sweeps from './pages/Sweeps.jsx';
import Placeholder, { NoAccess } from './pages/Placeholder.jsx';
import SetPassword from './pages/SetPassword.jsx';
import Settings from './pages/Settings.jsx';
import SignIn from './pages/SignIn.jsx';

const PAGES = { dashboard: Dashboard, incidents: Incidents, notifications: Notifications, sweeps: Sweeps, devices: Devices, actions: Actions, changelog: ChangeLog, database: Database };

function RequireUser({ children }) {
  const { user } = useAuth();
  const location = useLocation();
  if (user === undefined) return <div className="boot"><Loader text="" size={40} /></div>; // still checking the cookie
  if (!user) return <Navigate to={`/signin?next=${encodeURIComponent(location.pathname + location.search)}`} replace />;
  return children;
}

function Home() {
  const { user } = useAuth();
  const first = MENU.find((m) => user.pages.includes(m.key));
  return <Navigate to={first ? first.path : '/account'} replace />;
}

export default function App() {
  const { user } = useAuth();
  return (
    <Routes>
      <Route path="/signin" element={user === undefined ? <div className="boot"><Loader text="" size={40} /></div> : <SignIn />} />
      <Route path="/invite/:secret" element={<SetPassword />} />
      <Route element={<RequireUser><Shell /></RequireUser>}>
        <Route index element={<Home />} />
        {MENU.map((m) => {
          const Page = PAGES[m.key];
          const element = !user?.pages.includes(m.key) ? <NoAccess />
            : Page ? <Page /> : <Placeholder title={m.label} />;
          return <Route key={m.key} path={m.path} element={element} />;
        })}
        <Route path="/devices/:id" element={user?.pages.includes('devices') ? <Devices /> : <NoAccess />} />
        <Route path="/settings/*" element={seesSettings(user) ? <Settings /> : <NoAccess />} />
        <Route path="/account" element={<Account />} />
        <Route path="*" element={<Home />} />
      </Route>
    </Routes>
  );
}
