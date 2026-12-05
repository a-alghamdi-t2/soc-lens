import Icon from './Icon.jsx';

// A number box with − and + buttons (instead of the browser's small arrows).
export default function NumberField({ id, value, onChange, min = 0, max = 100000, step = 1, label, suffix, width = 128 }) {
  const n = value === '' || value == null ? '' : Number(value);
  const clamp = (x) => Math.min(max, Math.max(min, Math.round(x / step) * step));
  const bump = (d) => onChange(clamp((n === '' ? min : n) + d * step));
  return (
    <span className="stepper" style={{ width }}>
      <button type="button" aria-label={`Less${label ? ` ${label}` : ''}`} onClick={() => bump(-1)} disabled={n !== '' && n <= min}><Icon name="minus" size={14} /></button>
      <input id={id} inputMode="decimal" aria-label={label} value={n}
        onChange={(e) => { const t = e.target.value.replace(',', '.'); onChange(t === '' ? '' : Number.isNaN(Number(t)) ? n : Number(t)); }}
        onBlur={() => n !== '' && onChange(clamp(n))} />
      {suffix && <span className="stepper-suffix">{suffix}</span>}
      <button type="button" aria-label={`More${label ? ` ${label}` : ''}`} onClick={() => bump(1)} disabled={n !== '' && n >= max}><Icon name="plus" size={14} /></button>
    </span>
  );
}
