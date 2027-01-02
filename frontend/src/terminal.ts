// xterm.js terminal + SSH WebSocket session (protocol per protocol.ts).

import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import '@xterm/xterm/css/xterm.css';
import type { ConnectMessage, VaultHost } from '../../src/shared/protocol';
import { api, errText } from './api';
import { resolvedTheme, type ResolvedTheme } from './theme';

const TERM_THEMES: Record<ResolvedTheme, Record<string, string>> = {
  dark: {
    background: '#0b0e14', foreground: '#d6deeb', cursor: '#7ee787',
    selectionBackground: '#264f78', black: '#1c2433', brightBlack: '#5b6b82',
  },
  eye: {
    background: '#272b26', foreground: '#d9d6c7', cursor: '#a3c585',
    selectionBackground: '#3d4a3a', black: '#333833', brightBlack: '#8a917f',
    red: '#e08a7a', green: '#9ec97f', yellow: '#d9b96a', blue: '#8fb3d9',
    magenta: '#c4a3d9', cyan: '#7fc4bd', white: '#e6e2d4',
    brightRed: '#eda08f', brightGreen: '#b5d99a', brightYellow: '#e8cc85',
    brightBlue: '#a9c6e6', brightMagenta: '#d4bce8', brightCyan: '#9ad4cc',
    brightWhite: '#f2eee0',
  },
  light: {
    background: '#ffffff', foreground: '#1c2735', cursor: '#047857',
    selectionBackground: '#bfdbfe', black: '#334155', brightBlack: '#64748b',
    red: '#dc2626', green: '#047857', yellow: '#b45309', blue: '#1d4ed8',
    magenta: '#7c3aed', cyan: '#0e7490', white: '#e2e8f0',
    brightRed: '#ef4444', brightGreen: '#059669', brightYellow: '#d97706',
    brightBlue: '#2563eb', brightMagenta: '#8b5cf6', brightCyan: '#0891b2',
    brightWhite: '#f8fafc',
  },
};

export type TermState = 'idle' | 'connecting' | 'fingerprint' | 'ready' | 'closed' | 'error';

export interface TerminalCallbacks {
  /** Return true to accept the host key. Called only for unknown/mismatched keys. */
  onFingerprint: (info: { fingerprint: string; hostKeyType: string; known: boolean; mismatch: boolean }) => Promise<boolean>;
  onReady: (sftpPath: string) => void;
  onState: (state: TermState, message?: string) => void;
  /** Persist a newly accepted fingerprint into the vault. */
  onFingerprintAccepted: (hostId: string, fingerprint: string) => void;
}

export class TerminalSession {
  readonly term: Terminal;
  private container: HTMLElement;
  private fit = new FitAddon();
  private ws: WebSocket | null = null;
  private resizeObs: ResizeObserver | null = null;
  private host: VaultHost | null = null;
  private sendInput: ((data: string) => void) | null = null;
  private cb: TerminalCallbacks;
  state: TermState = 'idle';

  constructor(container: HTMLElement, cb: TerminalCallbacks) {
    this.container = container;
    this.cb = cb;
    this.term = new Terminal({
      // No blinking: the cursor sometimes stayed in the off phase and
      // looked gone while typing still worked. Solid block always,
      // including when unfocused (hollow outline is invisible in light).
      cursorBlink: false,
      cursorInactiveStyle: 'block',
      fontSize: 14,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      scrollback: 5000,
      // Dark text on a saturated color block (apt progress label) is
      // unreadable; adjust foregrounds below this ratio (to white on
      // green). Normal colored text on the theme background already
      // exceeds it and is untouched.
      minimumContrastRatio: 4.5,
      theme: TERM_THEMES[resolvedTheme()],
    });
    this.term.loadAddon(this.fit);
    this.term.loadAddon(new WebLinksAddon());
    this.term.open(container);
    // Suppress IME composition in the helper textarea (a forgotten Chinese
    // IME otherwise swallows shell commands and re-commits them on Enter).
    // Capture-phase stopPropagation keeps xterm's own composition handling
    // from ever seeing it. The textarea stays editable so the right-click
    // Paste menu keeps working (readOnly removed it).
    const helper = container.querySelector<HTMLTextAreaElement>('.xterm-helper-textarea');
    if (helper) {
      helper.setAttribute('autocapitalize', 'none');
      helper.setAttribute('autocomplete', 'off');
      helper.setAttribute('autocorrect', 'off');
      helper.spellcheck = false;
      for (const type of ['compositionstart', 'compositionupdate', 'compositionend']) {
        helper.addEventListener(type, (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          helper.value = '';
        }, true);
      }
      // With an IME active, keydown arrives as key='Process' and the IME
      // composes; Enter then only commits, needing a second Enter to run.
      // Intercept before composition: derive the character from the
      // physical key code, send it directly, and swallow the event.
      helper.addEventListener('keydown', (ev) => {
        if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
        if (ev.key !== 'Process' && !ev.isComposing && ev.keyCode !== 229) return;
        const ch = physicalKeyChar(ev);
        ev.preventDefault();
        ev.stopPropagation();
        helper.value = '';
        if (ch) this.sendInput?.(ch);
      }, true);
    }
    // Clicking anywhere in the terminal area must focus the input textarea,
    // even if focus was lost to a modal/button after connecting.
    container.addEventListener('pointerdown', () => this.term.focus());
    const sendInput = (data: string) => {
      if (this.ws?.readyState === WebSocket.OPEN && this.state === 'ready') {
        try {
          this.ws.send(new TextEncoder().encode(data));
        } catch (e) {
          this.setState('error', `输入发送失败: ${errText(e)}`);
        }
      }
    };
    this.sendInput = sendInput;
    this.term.onData(sendInput);
    // Plain ASCII goes straight to the server, bypassing the IME entirely;
    // composition events are suppressed above so nothing is sent twice.
    this.term.attachCustomKeyEventHandler((ev) => {
      if (ev.type !== 'keydown' || ev.ctrlKey || ev.metaKey || ev.altKey) return true;
      if (ev.key.length === 1 && ev.key >= ' ' && ev.key <= '~') {
        sendInput(ev.key);
        return false;
      }
      return true;
    });
    this.term.onResize(({ cols, rows }) => {
      if (this.ws?.readyState === WebSocket.OPEN) {
        this.ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      }
    });
    this.resizeObs = new ResizeObserver(() => this.safeFit());
    this.resizeObs.observe(container);
    this.safeFit();
  }

  private fitQueued = false;
  private fitHistory: { cols: number; rows: number; w: number; h: number; t: number }[] = [];
  private safeFit(): void {
    // Debounce via rAF and skip no-op resizes: FitAddon resizing the terminal
    // can change the container size, retriggering ResizeObserver in a loop
    // that makes the whole view jitter. Skipping identical dims is not
    // enough: proposeDimensions can alternate A-B-A (off by one col/row as a
    // scrollbar toggles), so also detect returning to a recent size at the
    // same container size and hold off, retrying after the window expires
    // in case it was a genuine resize back.
    if (this.fitQueued) return;
    this.fitQueued = true;
    requestAnimationFrame(() => {
      this.fitQueued = false;
      try {
        const dims = this.fit.proposeDimensions();
        if (!dims) return;
        if (dims.cols === this.term.cols && dims.rows === this.term.rows) return;
        const rect = this.container.getBoundingClientRect();
        const now = performance.now();
        this.fitHistory = this.fitHistory.filter((e) => now - e.t < 1000);
        const oscillating = this.fitHistory.some((e) =>
          e.cols === dims.cols && e.rows === dims.rows &&
          Math.abs(e.w - rect.width) <= 1 && Math.abs(e.h - rect.height) <= 1);
        if (oscillating) {
          setTimeout(() => this.safeFit(), 1100);
          return;
        }
        this.fit.fit();
        this.fitHistory.push({ cols: this.term.cols, rows: this.term.rows, w: rect.width, h: rect.height, t: now });
        if (this.fitHistory.length > 8) this.fitHistory.shift();
      } catch { /* container hidden */ }
    });
  }

  fitNow(): void { this.safeFit(); this.term.focus(); }

  applyTheme(theme: ResolvedTheme): void {
    this.term.options.theme = TERM_THEMES[theme];
  }

  private setState(s: TermState, message?: string): void {
    this.state = s;
    this.cb.onState(s, message);
  }

  get connectedHostId(): string | null { return this.host?.id ?? null; }
  get connectedAlias(): string { return this.host?.alias ?? ''; }

  async connect(host: VaultHost): Promise<void> {
    this.disconnect(true);
    this.host = host;
    this.setState('connecting');
    this.term.reset();
    this.safeFit();
    let sessionId: string;
    let ticket: string;
    try {
      const r = await api<{ sessionId: string; ticket: string }>('/api/ssh/session', {});
      sessionId = r.sessionId;
      ticket = r.ticket;
    } catch (e) {
      this.setState('error', errText(e, '创建会话失败'));
      this.term.writeln(`\r\n[创建会话失败: ${errText(e)}]`);
      return;
    }
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/api/ssh/ws?session=${encodeURIComponent(sessionId)}&ticket=${encodeURIComponent(ticket)}`);
    ws.binaryType = 'arraybuffer';
    this.ws = ws;

    ws.onopen = () => {
      const msg: ConnectMessage = {
        type: 'connect',
        host: host.host,
        port: host.port,
        username: host.username,
        authMethod: host.authMethod,
        cols: this.term.cols || 80,
        rows: this.term.rows || 24,
        term: host.term || 'xterm-256color',
      };
      if (host.authMethod === 'password') msg.password = host.password ?? '';
      else msg.privateKey = host.privateKey ?? '';
      if (host.fingerprint) msg.expectedFingerprint = host.fingerprint;
      ws.send(JSON.stringify(msg));
    };

    ws.onmessage = (ev) => { void this.handleMessage(ev, host); };
    ws.onerror = () => {
      if (this.state !== 'ready') this.setState('error', 'WebSocket 连接错误');
    };
    ws.onclose = () => {
      if (this.ws === ws) this.ws = null;
      if (this.state === 'ready' || this.state === 'connecting' || this.state === 'fingerprint') {
        this.setState('closed', '连接已断开');
        this.term.writeln('\r\n[连接已断开]');
      }
    };
    this.term.focus();
  }

  private async handleMessage(ev: MessageEvent, host: VaultHost): Promise<void> {
    if (ev.data instanceof ArrayBuffer) {
      this.term.write(new Uint8Array(ev.data));
      return;
    }
    if (ev.data instanceof Blob) {
      this.term.write(new Uint8Array(await ev.data.arrayBuffer()));
      return;
    }
    let msg: Record<string, unknown>;
    try { msg = JSON.parse(String(ev.data)) as Record<string, unknown>; } catch { return; }
    switch (msg.type) {
      case 'fingerprint': {
        const fingerprint = String(msg.fingerprint ?? '');
        const known = Boolean(msg.known);
        const mismatch = Boolean(host.fingerprint) && host.fingerprint !== fingerprint;
        if (known && !mismatch && host.fingerprint === fingerprint) {
          this.ws?.send(JSON.stringify({ type: 'fingerprint', accept: true }));
          return;
        }
        this.setState('fingerprint');
        const accept = await this.cb.onFingerprint({
          fingerprint, hostKeyType: String(msg.hostKeyType ?? ''), known, mismatch,
        });
        if (this.ws?.readyState !== WebSocket.OPEN) return;
        this.ws.send(JSON.stringify({ type: 'fingerprint', accept }));
        if (accept) {
          if (host.fingerprint !== fingerprint) this.cb.onFingerprintAccepted(host.id, fingerprint);
          this.setState('connecting');
        } else {
          this.setState('closed', '已拒绝主机指纹');
          this.term.writeln('\r\n[已拒绝主机指纹，连接取消]');
        }
        break;
      }
      case 'ready': {
        this.setState('ready');
        this.safeFit();
        if (host.initialCommand?.trim()) {
          this.ws?.send(new TextEncoder().encode(host.initialCommand.replace(/\n?$/, '\n')));
        }
        this.cb.onReady(String(msg.sftpPath ?? ''));
        this.term.focus();
        break;
      }
      case 'error': {
        const message = String(msg.message ?? '连接错误');
        this.setState('error', message);
        this.term.writeln(`\r\n[错误: ${message}]`);
        break;
      }
      case 'closed': {
        const message = typeof msg.message === 'string' ? msg.message : '连接已关闭';
        this.setState('closed', message);
        this.term.writeln(`\r\n[${message}]`);
        break;
      }
      default:
        break;
    }
  }

  disconnect(silent = false): void {
    if (this.ws) {
      try {
        if (this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ type: 'disconnect' }));
      } catch { /* ignore */ }
      const ws = this.ws;
      this.ws = null;
      ws.onclose = null;
      ws.close();
    }
    if (!silent && this.state !== 'idle') {
      this.setState('closed', '已断开');
      this.term.writeln('\r\n[已断开]');
    }
  }

  dispose(): void {
    this.disconnect(true);
    this.resizeObs?.disconnect();
    this.term.dispose();
  }
}

/** Character for a physical key (US layout) when an IME hides ev.key. */
function physicalKeyChar(ev: KeyboardEvent): string | null {
  const code = ev.code;
  if (/^Key[A-Z]$/.test(code)) {
    const letter = code.slice(3).toLowerCase();
    return ev.shiftKey ? letter.toUpperCase() : letter;
  }
  if (/^Digit[0-9]$/.test(code)) {
    return ev.shiftKey ? ')!@#$%^&*('[Number(code.slice(5))] : code.slice(5);
  }
  const punct: Record<string, [string, string]> = {
    Minus: ['-', '_'], Equal: ['=', '+'], BracketLeft: ['[', '{'],
    BracketRight: [']', '}'], Backslash: ['\\', '|'], Semicolon: [';', ':'],
    Quote: ["'", '"'], Backquote: ['`', '~'], Comma: [',', '<'],
    Period: ['.', '>'], Slash: ['/', '?'], Space: [' ', ' '],
  };
  const pair = punct[code];
  if (pair) return ev.shiftKey ? pair[1] : pair[0];
  if (code === 'Enter' || code === 'NumpadEnter') return '\r';
  if (code === 'Backspace') return '\x7f';
  if (code === 'Tab') return '\t';
  return null;
}
