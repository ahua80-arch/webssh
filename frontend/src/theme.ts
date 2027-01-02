// Theme preference: follow system by default, manual dark/light override.
// Only the preference string is kept in localStorage — never any vault
// data. CSS does the actual coloring: :root defaults to dark, a
// prefers-color-scheme media query supplies light when no explicit
// data-theme is set, and data-theme="light"|"dark" forces a side.

export type ThemePref = 'system' | 'dark' | 'light' | 'eye';
export type ResolvedTheme = 'dark' | 'light' | 'eye';

const STORAGE_KEY = 'webssh-theme';
const media = typeof matchMedia !== 'undefined'
  ? matchMedia('(prefers-color-scheme: light)')
  : null;

let pref: ThemePref = readPref();

function readPref(): ThemePref {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === 'dark' || v === 'light' || v === 'eye' || v === 'system') return v;
  } catch { /* storage unavailable */ }
  return 'system';
}

export function themePref(): ThemePref {
  return pref;
}

export function resolvedTheme(): ResolvedTheme {
  if (pref !== 'system') return pref;
  return media?.matches ? 'light' : 'dark';
}

function apply(): void {
  const root = document.documentElement;
  if (pref === 'system') root.removeAttribute('data-theme');
  else root.dataset.theme = pref;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute('content', resolvedTheme() === 'light' ? 'light' : 'dark');
  window.dispatchEvent(new CustomEvent<ResolvedTheme>('webssh-theme-change', { detail: resolvedTheme() }));
}

export function setThemePref(next: ThemePref): void {
  pref = next;
  try { localStorage.setItem(STORAGE_KEY, next); } catch { /* ignore */ }
  apply();
}

/** Quick toggle cycles light -> eye -> dark (settings can restore system). */
export function toggleTheme(): void {
  const cur = resolvedTheme();
  setThemePref(cur === 'light' ? 'eye' : cur === 'eye' ? 'dark' : 'light');
}

export function onThemeChange(cb: (theme: ResolvedTheme) => void): void {
  window.addEventListener('webssh-theme-change', (ev) => {
    cb((ev as CustomEvent<ResolvedTheme>).detail);
  });
}

export function initTheme(): void {
  apply();
  media?.addEventListener('change', () => { if (pref === 'system') apply(); });
  // Keep tabs in sync when the preference changes in another tab.
  window.addEventListener('storage', (ev) => {
    if (ev.key !== STORAGE_KEY) return;
    pref = readPref();
    apply();
  });
}
