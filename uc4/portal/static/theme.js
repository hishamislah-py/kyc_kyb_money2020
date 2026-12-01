const KEY = 'ds-theme';

export function getPreference() {                       // 'light' | 'dark' (default)
  try { if (localStorage.getItem(KEY) === 'light') return 'light'; } catch {}
  return 'dark';
}

function apply(theme) {
  const root = document.documentElement;
  if (root.getAttribute('data-theme') === theme) return;
  root.classList.add('ds-theme-switching');            // swap every component at once
  root.setAttribute('data-theme', theme);
  requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('ds-theme-switching')));
}

export function setPreference(pref) {                  // 'light' | 'dark'
  const theme = pref === 'light' ? 'light' : 'dark';
  try { localStorage.setItem(KEY, theme); } catch {}
  apply(theme);
}

export function initTheme() {
  apply(getPreference());
  addEventListener('storage', (e) => { if (e.key === KEY) apply(getPreference()); });   // other tabs
}
