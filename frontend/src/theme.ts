// Theme preference: follow system by default, manual dark/light override.
// Only the preference string is kept in localStorage — never any vault
// data. CSS does the actual coloring: :root defaults to dark, a
// prefers-color-scheme media query supplies light when no explicit
// data-theme is set, and data-theme="light"|"dark" forces a side.

export type ThemePref = 'system' | 'dark' | 'light';
export type ResolvedTheme = 'dark' | 'light';

const STORAGE_KEY = 'webssh-theme';
const media = typeof matchMedia !== 'undefined'
  ? matchMedia('(prefers-color-scheme: light)')
  : null;

let pref: ThemePref = readPref();

function readPref(): ThemePref {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === 'dark' || v === 'light' || v === 'system') return v;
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
  if (meta) meta.setAttribute('content', resolvedTheme());
  window.dispatchEvent(new CustomEvent<ResolvedTheme>('webssh-theme-change', { detail: resolvedTheme() }));
}

export function setThemePref(next: ThemePref): void {
  pref = next;
  try { localStorage.setItem(STORAGE_KEY, next); } catch { /* ignore */ }
  apply();
}

/** Quick toggle between explicit dark and light (settings can restore system). */
export function toggleTheme(): void {
  setThemePref(resolvedTheme() === 'dark' ? 'light' : 'dark');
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
