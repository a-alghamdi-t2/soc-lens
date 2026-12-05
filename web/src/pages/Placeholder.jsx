import Icon from '../components/Icon.jsx';

export function NoAccess() {
  return (
    <section className="card" style={{ alignItems: 'center', textAlign: 'center', padding: '56px 24px', display: 'flex', flexDirection: 'column', gap: 10 }}>
      <span className="action-icon" style={{ width: 40, height: 40 }}><Icon name="lock" size={18} /></span>
      <h1 style={{ margin: 0, fontSize: 18, fontWeight: 600 }}>No access to this page</h1>
      <p className="hint">Ask your admin to turn it on for you.</p>
    </section>
  );
}

export default function Placeholder({ title }) {
  return <section className="card"><p className="empty">{title} is not built yet.</p></section>;
}
