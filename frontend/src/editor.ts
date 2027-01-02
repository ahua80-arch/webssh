// CodeMirror 6 editor drawer. Language picked by file extension.

import { basicSetup } from 'codemirror';
import { EditorView, keymap } from '@codemirror/view';
import { Compartment, EditorState, type Extension } from '@codemirror/state';
import { oneDark } from '@codemirror/theme-one-dark';
import { StreamLanguage } from '@codemirror/language';
import { yaml } from '@codemirror/lang-yaml';
import { json } from '@codemirror/lang-json';
import { markdown } from '@codemirror/lang-markdown';
import { javascript } from '@codemirror/lang-javascript';
import { shell } from '@codemirror/legacy-modes/mode/shell';
import { nginx } from '@codemirror/legacy-modes/mode/nginx';
import { dockerFile } from '@codemirror/legacy-modes/mode/dockerfile';
import { python } from '@codemirror/legacy-modes/mode/python';
import { toml } from '@codemirror/legacy-modes/mode/toml';
import { properties } from '@codemirror/legacy-modes/mode/properties';
import { css } from '@codemirror/legacy-modes/mode/css';
import { xml } from '@codemirror/legacy-modes/mode/xml';
import { go } from '@codemirror/legacy-modes/mode/go';
import { rust } from '@codemirror/legacy-modes/mode/rust';
import { el, btn } from './dom';
import { resolvedTheme, type ResolvedTheme } from './theme';

// Light theme: CodeMirror's default (light) highlighting plus a plain
// surface; dark uses oneDark. Swapped live through a compartment.
const lightTheme = EditorView.theme({
  '&': { backgroundColor: '#ffffff', color: '#1c2735' },
  '.cm-gutters': { backgroundColor: '#f4f6fa', color: '#5b6b80', borderRight: '1px solid #d3dae4' },
  '.cm-activeLine': { backgroundColor: '#eef1f6' },
  '.cm-activeLineGutter': { backgroundColor: '#e2e8f0' },
  '.cm-selectionBackground, &.cm-focused .cm-selectionBackground': { backgroundColor: '#bfdbfe' },
  '.cm-cursor': { borderLeftColor: '#1c2735' },
}, { dark: false });

const eyeTheme = EditorView.theme({
  '&': { backgroundColor: '#272b26', color: '#d9d6c7' },
  '.cm-gutters': { backgroundColor: '#2e332d', color: '#8a917f', borderRight: '1px solid #3d443c' },
  '.cm-activeLine': { backgroundColor: '#30362f' },
  '.cm-activeLineGutter': { backgroundColor: '#363d35' },
  '.cm-selectionBackground, &.cm-focused .cm-selectionBackground': { backgroundColor: '#3d4a3a' },
  '.cm-cursor': { borderLeftColor: '#d9d6c7' },
}, { dark: true });

function themeExtension(theme: ResolvedTheme): Extension {
  return theme === 'dark' ? oneDark : theme === 'eye' ? [oneDark, eyeTheme] : lightTheme;
}

function languageFor(path: string): Extension[] {
  const name = path.split('/').pop()?.toLowerCase() ?? '';
  if (name === 'dockerfile' || name.startsWith('dockerfile.')) return [StreamLanguage.define(dockerFile)];
  if (name === 'nginx.conf' || name.endsWith('.nginx')) return [StreamLanguage.define(nginx)];
  if (name === '.bashrc' || name === '.zshrc' || name === '.profile' || name === 'bashrc') return [StreamLanguage.define(shell)];
  const ext = name.includes('.') ? name.split('.').pop()! : '';
  switch (ext) {
    case 'yaml': case 'yml': return [yaml()];
    case 'json': case 'jsonc': return [json()];
    case 'md': case 'markdown': return [markdown()];
    case 'js': case 'mjs': case 'cjs': case 'jsx': return [javascript({ jsx: true })];
    case 'ts': case 'tsx': case 'mts': return [javascript({ typescript: true, jsx: ext === 'tsx' })];
    case 'sh': case 'bash': case 'zsh': return [StreamLanguage.define(shell)];
    case 'conf': case 'cfg': case 'ini': return [StreamLanguage.define(properties)];
    case 'toml': return [StreamLanguage.define(toml)];
    case 'py': return [StreamLanguage.define(python)];
    case 'css': case 'scss': case 'less': return [StreamLanguage.define(css)];
    case 'xml': case 'html': case 'htm': case 'svg': return [StreamLanguage.define(xml)];
    case 'go': return [StreamLanguage.define(go)];
    case 'rs': return [StreamLanguage.define(rust)];
    default: return [];
  }
}

export interface EditorHandle {
  close(): void;
  isDirty(): boolean;
  applyTheme(theme: ResolvedTheme): void;
}

export interface EditorOptions {
  path: string;
  content: string;
  /** Resolve true when saved; throw / resolve false to keep editor open. */
  onSave: (content: string) => Promise<boolean>;
  onClose: () => void;
  confirmDiscard: () => Promise<boolean>;
}

export function openEditor(parent: HTMLElement, opts: EditorOptions): EditorHandle {
  let dirty = false;
  let saving = false;
  let closed = false;

  const title = el('span', { class: 'editor-title' }, opts.path);
  const dirtyMark = el('span', { class: 'editor-dirty' }, '');
  const status = el('span', { class: 'editor-status' }, '');
  const saveBtn = btn('保存 (Ctrl+S)', 'btn btn-primary btn-small', () => { void save(); });
  const closeBtn = btn('关闭', 'btn btn-small', () => { void requestClose(); });
  const header = el('div', { class: 'editor-header' }, title, dirtyMark, el('span', { class: 'spacer' }), status, saveBtn, closeBtn);
  const body = el('div', { class: 'editor-body' });
  const drawer = el('div', { class: 'editor-drawer' }, header, body);
  parent.append(drawer);

  async function save(): Promise<void> {
    if (saving) return;
    saving = true;
    saveBtn.disabled = true;
    status.textContent = '保存中…';
    try {
      const ok = await opts.onSave(view.state.doc.toString());
      if (ok) {
        dirty = false;
        dirtyMark.textContent = '';
        status.textContent = '已保存';
      } else {
        status.textContent = '未保存';
      }
    } catch {
      status.textContent = '保存失败';
    } finally {
      saving = false;
      saveBtn.disabled = false;
    }
  }

  async function requestClose(): Promise<void> {
    if (dirty && !(await opts.confirmDiscard())) return;
    close();
  }

  function close(): void {
    if (closed) return;
    closed = true;
    view.destroy();
    drawer.remove();
    opts.onClose();
  }

  const themeCompartment = new Compartment();
  const view = new EditorView({
    parent: body,
    state: EditorState.create({
      doc: opts.content,
      extensions: [
        basicSetup,
        themeCompartment.of(themeExtension(resolvedTheme())),
        ...languageFor(opts.path),
        EditorView.lineWrapping,
        keymap.of([{
          key: 'Mod-s',
          preventDefault: true,
          run: () => { void save(); return true; },
        }]),
        EditorView.updateListener.of((u) => {
          if (u.docChanged && !dirty) {
            dirty = true;
            dirtyMark.textContent = '● 未保存';
            status.textContent = '';
          }
        }),
        EditorView.theme({
          '&': { height: '100%', fontSize: '13px' },
          '.cm-scroller': { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace' },
        }),
      ],
    }),
  });
  view.focus();

  return {
    close,
    isDirty: () => dirty,
    applyTheme: (theme) => {
      if (!closed) view.dispatch({ effects: themeCompartment.reconfigure(themeExtension(theme)) });
    },
  };
}
