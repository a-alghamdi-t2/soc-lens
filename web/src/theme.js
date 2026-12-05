// Light or dark (12/05). The first visit follows the computer's setting; a choice is remembered in this browser.
const KEY = 'soc-lens:theme';

export function savedTheme() {
  try { const t = localStorage.getItem(KEY); if (t === 'light' || t === 'dark') return t; } catch { /* private mode */ }
  return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

export function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', theme);
}

export function setTheme(theme) {
  try { localStorage.setItem(KEY, theme); } catch { /* private mode */ }
  // a short cross-fade so the whole page changes together
  document.documentElement.classList.add('theme-fade');
  applyTheme(theme);
  window.setTimeout(() => document.documentElement.classList.remove('theme-fade'), 350);
}
