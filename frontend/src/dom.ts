// Small DOM helpers. All user data goes through textContent, never innerHTML.

export type Child = Node | string | null | undefined | false;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | boolean | undefined> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (k === 'class') node.className = String(v);
    else if (k === 'text') node.textContent = String(v);
    else if (v === true) node.setAttribute(k, '');
    else node.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(c));
  }
  return node;
}

export function btn(label: string, cls: string, onClick: (ev: MouseEvent) => void): HTMLButtonElement {
  const b = el('button', { class: cls, type: 'button' }, label);
  b.addEventListener('click', onClick);
  return b;
}

export function field(label: string, input: HTMLElement, hint?: string): HTMLElement {
  const wrap = el('label', { class: 'field' }, el('span', { class: 'field-label' }, label), input);
  if (hint) wrap.append(el('span', { class: 'field-hint' }, hint));
  return wrap;
}

export function textInput(attrs: Record<string, string | boolean | undefined> = {}): HTMLInputElement {
  return el('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', ...attrs });
}

export function passwordInput(autocomplete = 'current-password'): HTMLInputElement {
  return el('input', { type: 'password', autocomplete, spellcheck: 'false' });
}

/** Password input with a show/hide toggle. Masked by default. */
export function secretField(label: string, input: HTMLInputElement, hint?: string): HTMLElement {
  const toggle = btn('显示', 'btn btn-ghost btn-small', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.textContent = show ? '隐藏' : '显示';
  });
  toggle.tabIndex = -1;
  return field(label, el('span', { class: 'secret-row' }, input, toggle), hint);
}

/** File picker row: only the button opens the chooser, the name is text. */
export function fileField(label: string, input: HTMLInputElement): HTMLElement {
  input.classList.add('hidden');
  const name = el('span', { class: 'file-name' }, '未选择文件');
  input.addEventListener('change', () => {
    name.textContent = input.files?.[0]?.name ?? '未选择文件';
  });
  const pick = btn('选择文件', 'btn btn-small file-pick', () => input.click());
  // Not a <label>: label clicks would forward to the hidden input and open
  // the chooser from anywhere on the row.
  return el('div', { class: 'field' },
    el('span', { class: 'field-label' }, label),
    el('span', { class: 'file-row' }, pick, name, input));
}

export function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '-';
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

export function fmtTime(sec: number): string {
  if (!sec) return '-';
  const d = new Date(sec * 1000);
  const p = (x: number) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function permString(mode: number, kind: string): string {
  const t = kind === 'directory' ? 'd' : kind === 'symlink' ? 'l' : kind === 'file' ? '-' : '?';
  const bits = 'rwxrwxrwx';
  let s = t;
  for (let i = 0; i < 9; i++) s += (mode & (1 << (8 - i))) ? bits[i] : '-';
  return s;
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
