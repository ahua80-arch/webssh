// WebSSH frontend: setup wizard, unlock, host vault, terminal, SFTP, settings.
// Vault plaintext and keys live only in memory; cross-tab sharing uses
// BroadcastChannel, so closing all tabs locks everything.

import QRCode from 'qrcode';
import type { AuthStatus, SettingsInfo, VaultBlob, VaultData, VaultHost } from '../../src/shared/protocol';
import {
  api, apiPut, errText, ApiError, passkeySupported, registerPasskey,
  authenticatePasskeyDirect, authenticatePasskeySecond, getPrfOutput, PrfUnsupportedError, PRF_UNSUPPORTED_MESSAGE,
} from './api';
import {
  createVault, encryptVaultData, rewrapForNewPassword, unlockWithPassword, unlockWithRecoveryKey,
  decryptPayload, verifyMasterPassword, generateRecoveryCodes, recoveryCodeHashes, normalizeCode,
  passwordStrength, VaultDecryptError, newPrfSalt, wrapVaultKeyWithPrf, unwrapVaultKeyWithPrf,
} from './crypto';
import {
  initTheme, toggleTheme, onThemeChange, resolvedTheme, themePref, setThemePref,
  type ThemePref,
} from './theme';
import { el, btn, field, textInput, passwordInput, secretField, fileField, downloadBlob } from './dom';
import type { TerminalSession, TermState } from './terminal';
import type { SftpPanel } from './sftp';
import './style.css';

const DEFAULT_SETTINGS = { idleLockMinutes: 30, autoConnectFromLink: false };

interface State {
  status: AuthStatus | null;
  authenticated: boolean;
  data: VaultData | null;
  blob: VaultBlob | null;
  version: number;
  vaultKeyRaw: Uint8Array | null;
  recoveryUnlocked: boolean;
  selectedHostId: string | null;
  currentHostId: string | null;
  search: string;
  saveState: 'idle' | 'saving' | 'saved' | 'error' | 'conflict';
}

const state: State = {
  status: null, authenticated: false, data: null, blob: null, version: 0,
  vaultKeyRaw: null, recoveryUnlocked: false, selectedHostId: null,
  currentHostId: null, search: '', saveState: 'idle',
};

initTheme();

const app = document.getElementById('app')!;
const lockView = el('div', { class: 'lock-view' });
const mainView = el('div', { class: 'main-view hidden' });
const modalRoot = el('div', { class: 'modal-root' });
const toastRoot = el('div', { class: 'toast-root' });
app.append(lockView, mainView, modalRoot, toastRoot);

let terminal: TerminalSession | null = null;
let sftpPanel: SftpPanel | null = null;
let hostListEl: HTMLElement;
let saveStatusEl: HTMLElement;
let termStatusEl: HTMLElement;
let asideEl: HTMLElement;
let sftpWrapEl: HTMLElement;
let bannerEl: HTMLElement;

// ---------- Toast / modal ----------

function toast(message: string, kind: 'info' | 'error' | 'success' = 'info'): void {
  const t = el('div', { class: `toast toast-${kind}` }, message);
  toastRoot.append(t);
  setTimeout(() => t.classList.add('show'), 10);
  setTimeout(() => { t.classList.remove('show'); setTimeout(() => t.remove(), 300); }, 4200);
}

interface ModalHandle { close: () => void; body: HTMLElement }

function showModal(title: string, body: HTMLElement, opts: { wide?: boolean; onClose?: () => void } = {}): ModalHandle {
  const overlay = el('div', { class: 'modal-overlay' });
  const close = () => { overlay.remove(); opts.onClose?.(); };
  const box = el('div', { class: `modal${opts.wide ? ' modal-wide' : ''}` },
    el('div', { class: 'modal-head' }, el('strong', {}, title), btn('✕', 'btn btn-ghost btn-small', close)),
    body);
  overlay.append(box);
  overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) close(); });
  modalRoot.append(overlay);
  const first = box.querySelector<HTMLElement>('input, textarea, select, button.btn-primary');
  first?.focus();
  return { close, body };
}

function confirmDialog(title: string, message: string, danger = false): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v: boolean) => { if (!done) { done = true; modal.close(); resolve(v); } };
    const body = el('div', { class: 'modal-body' },
      el('p', { class: 'modal-text' }, message),
      el('div', { class: 'modal-actions' },
        btn('取消', 'btn', () => finish(false)),
        btn(danger ? '确定' : '确认', `btn ${danger ? 'btn-danger' : 'btn-primary'}`, () => finish(true))));
    const modal = showModal(title, body, { onClose: () => { if (!done) { done = true; resolve(false); } } });
  });
}

function promptDialog(title: string, label: string, initial = ''): Promise<string | null> {
  return new Promise((resolve) => {
    let done = false;
    const input = textInput({ value: initial });
    const finish = (v: string | null) => { if (!done) { done = true; modal.close(); resolve(v); } };
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') finish(input.value); });
    const body = el('div', { class: 'modal-body' },
      field(label, input),
      el('div', { class: 'modal-actions' },
        btn('取消', 'btn', () => finish(null)),
        btn('确定', 'btn btn-primary', () => finish(input.value))));
    const modal = showModal(title, body, { onClose: () => { if (!done) { done = true; resolve(null); } } });
    input.select();
  });
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制', 'success');
  } catch {
    toast('复制失败，请手动选择复制', 'error');
  }
}

function codesBlock(codes: string[], recoveryKey?: string): HTMLElement {
  const wrap = el('div', { class: 'codes-block' });
  if (recoveryKey) {
    wrap.append(
      el('div', { class: 'codes-label' }, '主密码恢复密钥（忘记主密码时用它解锁保险库）'),
      el('div', { class: 'recovery-key mono' }, recoveryKey),
    );
  }
  wrap.append(
    el('div', { class: 'codes-label' }, '二验恢复码（每个只能用一次，用于替代 TOTP，与主密码/主密码恢复密钥配合登录）'),
    el('div', { class: 'codes-grid' }, ...codes.map((c) => el('span', { class: 'code-item mono' }, c))),
    btn('复制全部', 'btn btn-small', () => void copyText(
      [...(recoveryKey ? [`主密码恢复密钥: ${recoveryKey}`] : []), '二验恢复码:', ...codes].join('\n'))),
  );
  return wrap;
}

// ---------- Theme toggle ----------

function themeToggleButton(extraClass = ''): HTMLButtonElement {
  const b = btn('', `btn btn-ghost btn-small theme-toggle ${extraClass}`, () => toggleTheme());
  const sync = () => {
    const cur = resolvedTheme();
    b.textContent = cur === 'light' ? '☀ 浅色' : cur === 'eye' ? '◐ 护眼' : '☾ 深色';
    b.title = '切换主题：浅色 → 护眼 → 深色（设置里可改回跟随系统）';
  };
  sync();
  onThemeChange(sync);
  return b;
}

onThemeChange((theme) => {
  terminal?.applyTheme(theme);
  sftpPanel?.applyTheme(theme);
});

// ---------- BroadcastChannel cross-tab unlock sharing ----------

const channel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('webssh-vault') : null;
let bcWaiter: ((msg: Record<string, unknown>) => void) | null = null;

channel?.addEventListener('message', (ev: MessageEvent) => {
  const msg = ev.data as Record<string, unknown>;
  if (!msg || typeof msg.type !== 'string') return;
  if (msg.type === 'request' && state.data && state.blob && state.vaultKeyRaw) {
    channel.postMessage({
      type: 'state', id: msg.id, data: state.data, blob: state.blob,
      version: state.version, vaultKeyRaw: state.vaultKeyRaw,
    });
  } else if (msg.type === 'state' && bcWaiter) {
    bcWaiter(msg);
  } else if (msg.type === 'activity' && state.data) {
    resetIdleTimer();
  } else if (msg.type === 'lock' || msg.type === 'logout') {
    // Locking is logging out: the originating tab already invalidated the
    // server session. Every other tab drops its unlocked state and shows
    // the full login form (master password alone never unlocks).
    clearUnlockedState();
    renderUnlock();
  } else if (msg.type === 'update' && state.data) {
    const version = Number(msg.version ?? 0);
    if (version > state.version) {
      state.data = msg.data as VaultData;
      state.blob = msg.blob as VaultBlob;
      state.version = version;
      renderHosts();
    }
  }
});

function requestSharedState(): Promise<boolean> {
  if (!channel) return Promise.resolve(false);
  return new Promise((resolve) => {
    const id = Math.random().toString(36).slice(2);
    const timer = setTimeout(() => { bcWaiter = null; resolve(false); }, 600);
    bcWaiter = (msg) => {
      if (msg.id !== id) return;
      clearTimeout(timer);
      bcWaiter = null;
      state.data = msg.data as VaultData;
      state.blob = msg.blob as VaultBlob;
      state.version = Number(msg.version ?? 0);
      state.vaultKeyRaw = msg.vaultKeyRaw as Uint8Array;
      resolve(true);
    };
    channel.postMessage({ type: 'request', id });
  });
}

// ---------- Vault save ----------

let saveChain: Promise<void> = Promise.resolve();

function setSaveState(s: State['saveState']): void {
  state.saveState = s;
  if (!saveStatusEl) return;
  const labels = { idle: '', saving: '保存中…', saved: '已保存', error: '保存失败，点击重试', conflict: '版本冲突' };
  saveStatusEl.textContent = labels[s];
  saveStatusEl.className = `save-status save-${s}`;
}

function saveVault(): Promise<void> {
  saveChain = saveChain.then(async () => {
    if (!state.data || !state.blob || !state.vaultKeyRaw) return;
    setSaveState('saving');
    try {
      const blob = await encryptVaultData(state.blob, state.vaultKeyRaw, state.data);
      const r = await apiPut<{ version: number }>('/api/vault', { version: state.version, blob });
      state.blob = blob;
      state.version = r.version;
      setSaveState('saved');
      channel?.postMessage({ type: 'update', data: state.data, blob: state.blob, version: state.version });
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setSaveState('conflict');
        const reload = await confirmDialog('保险库版本冲突',
          '服务器上的保险库已被其他标签页或设备更新。重新加载将放弃本地未保存的修改。是否重新加载？', true);
        if (reload) await reloadVault();
      } else {
        setSaveState('error');
        toast(`保存失败：${errText(e)}`, 'error');
      }
    }
  });
  return saveChain;
}

async function reloadVault(): Promise<void> {
  if (!state.vaultKeyRaw) return;
  try {
    const r = await api<{ version: number; blob: VaultBlob }>('/api/vault');
    state.data = await decryptPayload(r.blob, state.vaultKeyRaw);
    state.blob = r.blob;
    state.version = r.version;
    setSaveState('saved');
    renderHosts();
    toast('已重新加载保险库', 'success');
  } catch (e) {
    if (e instanceof ApiError && e.code === 'fresh_login_required') {
      toast('登录已过期，请重新登录', 'error');
      await lockAndLogout('stale_session');
      return;
    }
    toast(`重新加载失败：${errText(e)}`, 'error');
  }
}

// ---------- Lock / unlock ----------

let idleTimer: number | undefined;
function resetIdleTimer(): void {
  window.clearTimeout(idleTimer);
  const minutes = state.data?.settings.idleLockMinutes ?? 0;
  if (!state.data || !minutes || minutes <= 0) return;
  idleTimer = window.setTimeout(() => {
    toast('因空闲已自动锁定并退出登录（终端连接已断开）');
    void lockAndLogout('idle');
  }, minutes * 60_000);
}
let lastActivityPost = 0;
for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
  window.addEventListener(ev, () => {
    resetIdleTimer();
    const now = Date.now();
    if (state.data && now - lastActivityPost > 30_000) {
      lastActivityPost = now;
      channel?.postMessage({ type: 'activity' });
    }
  }, { passive: true });
}

type LockReason = 'manual' | 'idle' | 'logout' | 'stale_session';

/** Drop every unlocked secret and show the full login form. Local only:
 *  callers that own the session must also invalidate it server-side. */
function clearUnlockedState(): void {
  terminal?.disconnect(true);
  sftpPanel?.detach();
  state.data = null;
  state.blob = null;
  state.vaultKeyRaw = null;
  state.recoveryUnlocked = false;
  state.authenticated = false;
  if (state.status) state.status.authenticated = false;
  window.clearTimeout(idleTimer);
  mainView.classList.add('hidden');
  lockView.classList.remove('hidden');
  if (hostListEl) hostListEl.replaceChildren();
}

/** Locking IS logging out (user decision): the server session is deleted,
 *  so the next unlock always needs a full login — Passkey direct login, or
 *  master password / recovery key + TOTP (or recovery code). Master
 *  password alone never unlocks, not even with a leftover session cookie. */
async function lockAndLogout(reason: LockReason): Promise<void> {
  clearUnlockedState();
  channel?.postMessage({ type: 'logout' });
  renderUnlock();
  try { await api('/api/auth/logout', { reason }); } catch { /* already locked locally */ }
  // Refresh auth status: it may predate setup or settings changes (TOTP
  // enabled/disabled, passkeys added), which decide which second-factor
  // tabs the login form shows.
  try {
    state.status = await api<AuthStatus>('/api/auth/status');
    if (!state.authenticated) renderUnlock();
  } catch { /* keep the form already shown */ }
}

function lockCard(title: string, subtitle: string): { card: HTMLElement; body: HTMLElement } {
  const body = el('div', { class: 'lock-body' });
  const card = el('div', { class: 'lock-card' },
    themeToggleButton('lock-theme'),
    el('div', { class: 'lock-logo' }, '⌘'),
    el('h1', {}, title),
    el('p', { class: 'lock-subtitle' }, subtitle),
    body);
  lockView.replaceChildren(el('div', { class: 'lock-wrap' }, card));
  return { card, body };
}

function errorLine(): { node: HTMLElement; show: (m: string) => void; clear: () => void } {
  const node = el('div', { class: 'form-error hidden' });
  return {
    node,
    show: (m) => { node.textContent = m; node.classList.remove('hidden'); },
    clear: () => node.classList.add('hidden'),
  };
}

function renderUnlock(): void {
  const status = state.status;
  const directCount = status?.passkeyDirectCount ?? 0;
  const legacyCount = (status?.passkeyCount ?? 0) - directCount;
  const { body } = lockCard('WebSSH', state.authenticated
    ? '已通过验证，输入主密码解锁保险库'
    : '用 Passkey 直接登录，或用主密码 + 第二重验证登录');
  const err = errorLine();

  if (status && !status.authSecretConfigured) {
    body.append(el('div', { class: 'form-warn' }, '警告：服务器未配置 AUTH_SECRET，登录会话安全性降低。'));
  }

  // --- Path 1: Passkey direct login (PRF only) ---
  const passkeyBtn = btn('使用 Passkey 直接登录', 'btn btn-primary btn-block', () => void submitPasskey());
  if (directCount > 0 && passkeySupported()) {
    body.append(passkeyBtn);
  } else if (legacyCount > 0 && passkeySupported()) {
    body.append(el('p', { class: 'field-hint' },
      '已注册的 Passkey 可作第二重验证（主密码 + Passkey 登录）；直接登录需保管方支持 PRF，可在设置中启用。'));
  }

  body.append(el('div', { class: 'login-divider' }, '或用主密码登录'));

  // --- Path 2: master password / recovery key + TOTP (or recovery code) ---
  let useRecoveryKey = false;
  const masterInput = passwordInput();
  const recoveryKeyInput = textInput({ placeholder: 'XXXX-XXXX-XXXX-…' });
  recoveryKeyInput.classList.add('hidden');
  const toggleRecovery = btn('忘记主密码？用主密码恢复密钥解锁', 'btn btn-ghost btn-small', () => {
    useRecoveryKey = !useRecoveryKey;
    masterInput.classList.toggle('hidden', useRecoveryKey);
    recoveryKeyInput.classList.toggle('hidden', !useRecoveryKey);
    toggleRecovery.textContent = useRecoveryKey ? '改用主密码解锁' : '忘记主密码？用主密码恢复密钥解锁';
    (useRecoveryKey ? recoveryKeyInput : masterInput).focus();
  });
  body.append(field('主密码 / 主密码恢复密钥', el('span', { class: 'stack' }, masterInput, recoveryKeyInput)), toggleRecovery);

  const passkeySecondAvailable = (status?.passkeyCount ?? 0) > 0 && passkeySupported();
  let method: 'passkey' | 'totp' | 'recovery' = passkeySecondAvailable
    ? 'passkey'
    : status?.totpEnabled ? 'totp' : 'recovery';
  const totpInput = textInput({ inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '6 位验证码', maxlength: '6' });
  const recoveryInput = textInput({ placeholder: 'XXXX-XXXX-XXXX' });
  if (!state.authenticated) {
    const panes: Record<string, HTMLElement> = {};
    const tabDefs: [typeof method, string][] = [];
    if (passkeySecondAvailable) {
      panes.passkey = el('p', { class: 'field-hint' },
        '点「登录并解锁」后将弹出 Passkey 验证（在 Bitwarden / 钥匙串中确认）。');
      tabDefs.push(['passkey', 'Passkey']);
    }
    if (status?.totpEnabled) {
      panes.totp = field('TOTP 验证码', totpInput);
      tabDefs.push(['totp', 'TOTP']);
    }
    panes.recovery = field('二验恢复码（使用后失效）', recoveryInput);
    tabDefs.push(['recovery', '二验恢复码']);
    const tabs = el('div', { class: 'tabs' });
    for (const [m, label] of tabDefs) {
      const t = btn(label, `tab${m === method ? ' active' : ''}`, () => {
        method = m;
        tabs.querySelectorAll('.tab').forEach((x) => x.classList.remove('active'));
        t.classList.add('active');
        for (const [k, pane] of Object.entries(panes)) pane.classList.toggle('hidden', k !== m);
      });
      tabs.append(t);
    }
    body.append(el('div', { class: 'field-label' }, '第二重验证'), tabs,
      ...tabDefs.map(([m]) => panes[m]));
    for (const [k, pane] of Object.entries(panes)) {
      pane.classList.toggle('hidden', k !== method);
    }
    if (!status?.totpEnabled) {
      body.append(el('p', { class: 'field-hint' },
        'TOTP 已禁用：第二重验证可用 Passkey 或一次性二验恢复码。'));
    }
  }

  const unlockBtn = btn(state.authenticated ? '解锁' : '登录并解锁', 'btn btn-primary btn-block', () => void submitPassword());
  body.append(err.node, unlockBtn);
  for (const input of [masterInput, recoveryKeyInput, totpInput, recoveryInput]) {
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') void submitPassword(); });
  }
  masterInput.focus();

  async function fetchVault(): Promise<{ blob: VaultBlob; version: number } | null> {
    try {
      return await api<{ version: number; blob: VaultBlob }>('/api/vault');
    } catch (e) {
      if (e instanceof ApiError && e.code === 'fresh_login_required') {
        await lockAndLogout('stale_session');
        const newErr = lockView.querySelector('.form-error');
        if (newErr) {
          newErr.textContent = '登录已过期，请重新登录（主密码 + TOTP，或 Passkey 直接登录）';
          newErr.classList.remove('hidden');
        }
        return null;
      }
      err.show(`读取保险库失败：${errText(e)}`);
      return null;
    }
  }

  async function submitPasskey(): Promise<void> {
    err.clear();
    passkeyBtn.disabled = true;
    unlockBtn.disabled = true;
    try {
      const login = await authenticatePasskeyDirect();
      state.authenticated = true;
      if (state.status) state.status.authenticated = true;
      let vaultKeyRaw: Uint8Array;
      try {
        vaultKeyRaw = await unwrapVaultKeyWithPrf(login.prfOutput, login.credentialId, login.prfWrappedKey);
      } catch {
        err.show('Passkey 解锁保险库失败，请改用主密码 + TOTP 登录');
        renderUnlockKeepError();
        return;
      }
      const fetched = await fetchVault();
      if (!fetched) return;
      try {
        state.data = await decryptPayload(fetched.blob, vaultKeyRaw);
      } catch {
        err.show('保险库解密失败，请改用主密码 + TOTP 登录');
        renderUnlockKeepError();
        return;
      }
      state.vaultKeyRaw = vaultKeyRaw;
      state.blob = fetched.blob;
      state.version = fetched.version;
      state.recoveryUnlocked = false;
      enterMain();
    } catch (e) {
      if (e instanceof PrfUnsupportedError) {
        err.show('当前浏览器/保管方未给出 PRF，无法直接登录；可改用主密码 + Passkey 二验登录。');
      } else err.show(`Passkey 登录失败：${errText(e, '已取消或验证失败')}`);
    } finally {
      passkeyBtn.disabled = false;
      unlockBtn.disabled = false;
    }
  }

  async function submitPassword(): Promise<void> {
    err.clear();
    unlockBtn.disabled = true;
    passkeyBtn.disabled = true;
    try {
      if (!state.authenticated) {
        try {
          if (method === 'passkey') {
            await authenticatePasskeySecond();
          } else if (method === 'totp') {
            if (!totpInput.value.trim()) { err.show('请输入 TOTP 验证码'); return; }
            await api('/api/auth/totp', { code: totpInput.value.trim() });
          } else {
            if (!recoveryInput.value.trim()) { err.show('请输入二验恢复码'); return; }
            await api('/api/auth/recovery', { code: normalizeCode(recoveryInput.value) });
          }
        } catch (e) {
          err.show(method === 'passkey'
            ? `Passkey 二验失败：${errText(e, '已取消或验证未通过')}（主密码尚未校验）`
            : `验证失败：${errText(e, '验证码不正确或已过期')}`);
          return;
        }
        state.authenticated = true;
        if (state.status) state.status.authenticated = true;
      }
      const secret = useRecoveryKey ? recoveryKeyInput.value.trim() : masterInput.value;
      if (!secret) {
        err.show(useRecoveryKey ? '请输入主密码恢复密钥' : '已通过验证，请输入主密码解锁');
        renderUnlockKeepError();
        return;
      }
      const fetched = await fetchVault();
      if (!fetched) return;
      try {
        const unlocked = useRecoveryKey
          ? await unlockWithRecoveryKey(fetched.blob, secret)
          : await unlockWithPassword(fetched.blob, secret);
        state.data = unlocked.data;
        state.vaultKeyRaw = unlocked.vaultKeyRaw;
        state.blob = fetched.blob;
        state.version = fetched.version;
        state.recoveryUnlocked = useRecoveryKey;
        enterMain();
        if (useRecoveryKey) toast('已用主密码恢复密钥解锁，建议立即修改主密码', 'success');
      } catch (e) {
        if (e instanceof VaultDecryptError) {
          err.show(useRecoveryKey ? '主密码恢复密钥不正确' : '主密码不正确（已通过验证，只需重新输入主密码）');
          renderUnlockKeepError();
        } else {
          err.show(`解锁失败：${errText(e)}`);
        }
      }
    } finally {
      unlockBtn.disabled = false;
      passkeyBtn.disabled = false;
    }
  }

  // After the second factor succeeds but the master password is wrong or
  // missing, re-render in authenticated mode keeping the error visible.
  function renderUnlockKeepError(): void {
    if (!state.authenticated) return;
    const msg = err.node.textContent;
    renderUnlock();
    const newErr = lockView.querySelector('.form-error');
    if (newErr && msg) { newErr.textContent = msg; newErr.classList.remove('hidden'); }
  }
}

// ---------- Setup wizard ----------

function renderSetup(): void {
  const status = state.status;
  const { body } = lockCard('初始化 WebSSH', '首次使用需要设置主密码、TOTP 与可选的 Passkey 直接登录');
  const err = errorLine();
  let step = 1;
  let setupId = '';
  let totpSecret = '';
  let otpauthUrl = '';
  let masterPassword = '';
  let totpCode = '';
  let passkeyDone = false;
  let prfWraps: { credentialId: string; prf: Awaited<ReturnType<typeof wrapVaultKeyWithPrf>> }[] = [];
  let created: Awaited<ReturnType<typeof createVault>> | null = null;
  let recoveryCodes: string[] = [];

  const stepsBar = el('div', { class: 'steps' });
  const content = el('div', {});
  body.append(stepsBar, content, err.node);
  if (status && !status.authSecretConfigured) {
    body.prepend(el('div', { class: 'form-warn' }, '警告：服务器未配置 AUTH_SECRET，建议先配置再初始化。'));
  }

  function renderSteps(): void {
    const labels = ['主密码', 'TOTP', 'Passkey', '二验恢复码', '完成'];
    stepsBar.replaceChildren(...labels.map((l, i) =>
      el('span', { class: `step${i + 1 === step ? ' active' : ''}${i + 1 < step ? ' done' : ''}` }, `${i + 1}. ${l}`)));
  }

  function showStep(n: number): void {
    step = n;
    err.clear();
    renderSteps();
    content.replaceChildren();
    if (n === 1) stepPassword();
    else if (n === 2) void stepTotp();
    else if (n === 3) stepPasskey();
    else if (n === 4) void stepRecovery();
    else stepFinish();
  }

  function stepPassword(): void {
    const pw = passwordInput('new-password');
    const pw2 = passwordInput('new-password');
    const meter = el('div', { class: 'strength' }, el('div', { class: 'strength-bar' }), el('span', { class: 'strength-label' }, ''));
    const token = passwordInput('off');
    pw.addEventListener('input', () => {
      const { score, label } = passwordStrength(pw.value);
      const bar = meter.querySelector('.strength-bar') as HTMLElement;
      bar.style.width = `${(score / 4) * 100}%`;
      bar.className = `strength-bar strength-${score}`;
      (meter.querySelector('.strength-label') as HTMLElement).textContent = pw.value ? `强度：${label}` : '';
    });
    const next = btn('下一步', 'btn btn-primary btn-block', async () => {
      err.clear();
      if (pw.value.length < 8) { err.show('主密码至少 8 位'); return; }
      if (pw.value !== pw2.value) { err.show('两次输入的主密码不一致'); return; }
      if (status?.setupTokenRequired && !token.value.trim()) { err.show('请输入 SETUP_TOKEN'); return; }
      next.disabled = true;
      try {
        const r = await api<{ setupId: string; totpSecret: string; otpauthUrl: string }>(
          '/api/setup/start', token.value.trim() ? { setupToken: token.value.trim() } : {});
        setupId = r.setupId;
        totpSecret = r.totpSecret;
        otpauthUrl = r.otpauthUrl;
        masterPassword = pw.value;
        created = null; // password may have changed; regenerate vault later
        recoveryCodes = [];
        passkeyDone = false;
        prfWraps = []; // wraps were for the previous vault key
        showStep(2);
      } catch (e) {
        err.show(`开始初始化失败：${errText(e)}`);
      } finally { next.disabled = false; }
    });
    content.append(
      el('p', { class: 'modal-text' }, '主密码用于加密保险库，服务器无法恢复，请妥善保管。'),
      secretField('主密码', pw),
      meter,
      secretField('再次输入主密码', pw2),
    );
    if (status?.setupTokenRequired) content.append(secretField('SETUP_TOKEN', token, '服务器配置的初始化令牌'));
    content.append(next);
    pw.focus();
  }

  async function stepTotp(): Promise<void> {
    const canvas = el('canvas', { class: 'qr' });
    const code = textInput({ inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '6 位验证码', maxlength: '6', value: totpCode });
    content.append(
      el('p', { class: 'modal-text' }, '用验证器 App 扫描二维码，或手动输入密钥，然后填入验证码（完成初始化时验证）。'),
      canvas,
      el('div', { class: 'mono secret-text' }, totpSecret),
      btn('复制密钥', 'btn btn-small', () => void copyText(totpSecret)),
      field('TOTP 验证码', code),
      el('div', { class: 'modal-actions' },
        btn('上一步', 'btn', () => showStep(1)),
        btn('下一步', 'btn btn-primary', () => {
          if (!/^\d{6}$/.test(code.value.trim())) { err.show('请输入 6 位验证码'); return; }
          totpCode = code.value.trim();
          showStep(3);
        })),
    );
    try { await QRCode.toCanvas(canvas, otpauthUrl, { width: 200, margin: 2 }); }
    catch { canvas.replaceWith(el('div', { class: 'mono secret-text' }, otpauthUrl)); }
    code.focus();
  }

  function stepPasskey(): void {
    const statusLine = el('p', { class: 'modal-text' },
      passkeyDone
        ? 'Passkey 已注册。'
        : '可选：注册 Passkey 后可代替 TOTP 作第二重验证（主密码 + Passkey 登录）；保管方支持 PRF 时还能直接登录解锁（不用输主密码）。Passkey 可保存在钥匙串或密码管理器中同步使用。');
    const nextBtn = btn(passkeyDone ? '下一步' : '跳过',
      passkeyDone ? 'btn btn-primary' : 'btn', () => showStep(4));
    const regBtn = btn('注册 Passkey', 'btn btn-block', async () => {
      err.clear();
      regBtn.disabled = true;
      try {
        // The vault key must exist before registration so it can be
        // wrapped with the PRF output right away.
        if (!created) {
          created = await createVault(masterPassword, { hosts: [], settings: { ...DEFAULT_SETTINGS } });
        }
        const vaultKeyRaw = created.vaultKeyRaw;
        const registered = await registerPasskey(
          '/api/setup/passkey/options', '/api/setup/passkey/verify', { setupId }, undefined,
          async (credentialId, prfEnabled) => {
            if (!prfEnabled) return {};
            const salt = newPrfSalt();
            const prfOutput = await getPrfOutput(credentialId, salt);
            const prf = await wrapVaultKeyWithPrf(prfOutput, salt, credentialId, vaultKeyRaw);
            prfWraps = [...prfWraps.filter((w) => w.credentialId !== credentialId),
              { credentialId, prf }];
            return {};
          });
        passkeyDone = true;
        statusLine.textContent = registered.prfEnabled
          ? 'Passkey 已注册，可直接登录解锁保险库。'
          : PRF_UNSUPPORTED_MESSAGE;
        nextBtn.textContent = '下一步';
        nextBtn.className = 'btn btn-primary';
        toast('Passkey 注册成功', 'success');
      } catch (e) {
        err.show(`Passkey 注册失败：${errText(e, '已取消或不受支持')}`);
      } finally { regBtn.disabled = false; }
    });
    if (!passkeySupported()) {
      regBtn.disabled = true;
      statusLine.textContent = '当前浏览器不支持 Passkey，可跳过此步，之后用主密码 + TOTP 登录。';
    }
    content.append(statusLine, regBtn,
      el('div', { class: 'modal-actions' },
        btn('上一步', 'btn', () => showStep(2)),
        nextBtn));
  }

  async function stepRecovery(): Promise<void> {
    if (!created) {
      content.append(el('p', { class: 'modal-text' }, '正在生成保险库…'));
      created = await createVault(masterPassword, { hosts: [], settings: { ...DEFAULT_SETTINGS } });
      content.replaceChildren();
    }
    // Codes live only in memory; if an earlier step reset them, generate a
    // fresh set here so the finish step never submits an empty list.
    if (recoveryCodes.length === 0) recoveryCodes = generateRecoveryCodes(8);
    const saved = el('input', { type: 'checkbox' });
    const next = btn('下一步', 'btn btn-primary', () => {
      if (!saved.checked) { err.show('请先确认已保存二验恢复码与主密码恢复密钥'); return; }
      showStep(5);
    });
    content.append(
      el('p', { class: 'modal-text warn-text' }, '以下内容只显示这一次，请保存到安全的地方。'),
      codesBlock(recoveryCodes, created.recoveryKey),
      el('label', { class: 'check-row' }, saved, el('span', {}, '我已保存二验恢复码与主密码恢复密钥')),
      el('div', { class: 'modal-actions' }, btn('上一步', 'btn', () => showStep(3)), next),
    );
  }

  function stepFinish(): void {
    const code = textInput({ inputmode: 'numeric', placeholder: '6 位验证码', maxlength: '6', value: totpCode });
    const finish = btn('完成初始化', 'btn btn-primary btn-block', async () => {
      if (!created) return;
      if (recoveryCodes.length === 0) { showStep(4); return; }
      err.clear();
      finish.disabled = true;
      try {
        await api('/api/setup/finish', {
          setupId,
          totpCode: code.value.trim(),
          vault: created.blob,
          recoveryCodeHashes: await recoveryCodeHashes(recoveryCodes),
          prfWraps,
        });
        state.authenticated = true;
        state.data = { hosts: [], settings: { ...DEFAULT_SETTINGS } };
        state.blob = created.blob;
        state.vaultKeyRaw = created.vaultKeyRaw;
        try {
          const r = await api<{ version: number; blob: VaultBlob }>('/api/vault');
          state.version = r.version;
          state.blob = r.blob;
        } catch { state.version = 1; }
        masterPassword = '';
        toast('初始化完成', 'success');
        enterMain();
      } catch (e) {
        err.show(`完成初始化失败：${errText(e, '验证码可能已过期，请返回 TOTP 步骤重新输入')}`);
      } finally { finish.disabled = false; }
    });
    content.append(
      el('p', { class: 'modal-text' }, '确认 TOTP 验证码仍然有效（过期请改填当前验证码），然后完成初始化。'),
      field('TOTP 验证码', code),
      el('div', { class: 'modal-actions' }, btn('上一步', 'btn', () => showStep(4))),
      finish,
    );
  }

  showStep(1);
}

// ---------- Main view ----------

function newId(): string {
  return typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `h${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
}

let terminalReady: Promise<void> = Promise.resolve();
let hostParamHandled = false;

function buildMainView(): void {
  if (mainView.childElementCount) return;

  saveStatusEl = el('span', { class: 'save-status' });
  saveStatusEl.addEventListener('click', () => { if (state.saveState === 'error') void saveVault(); });

  const search = textInput({ placeholder: '搜索主机…', class: 'search-input' });
  search.addEventListener('input', () => { state.search = search.value.trim().toLowerCase(); renderHosts(); });
  hostListEl = el('div', { class: 'host-list' });

  asideEl = el('aside', { class: 'aside' + (localStorage.getItem('webssh-aside-collapsed') === '1' ? ' collapsed' : '') },
    el('div', { class: 'aside-tools' }, search, btn('＋ 新增', 'btn btn-primary btn-small', () => hostForm())),
    hostListEl,
    el('div', { class: 'aside-foot' },
      btn('批量导入', 'btn btn-small', () => importHostsDialog()),
      btn('导出保险库', 'btn btn-small', () => void exportVault()),
      btn('导入保险库', 'btn btn-small', () => importVaultDialog())),
  );

  termStatusEl = el('span', { class: 'term-status' }, '未连接');
  bannerEl = el('div', { class: 'banner hidden' });

  const termContainer = el('div', { class: 'term-container' });
  const editorHost = el('div', { class: 'editor-host' });
  const sftpContainer = el('div', { class: 'sftp-panel' });
  sftpWrapEl = el('div', { class: 'sftp-wrap hidden' }, sftpContainer);

  const termToolbar = el('div', { class: 'term-toolbar' },
    termStatusEl,
    el('span', { class: 'spacer' }),
    btn('SFTP', 'btn btn-small', () => {
      sftpWrapEl.classList.toggle('hidden');
      terminal?.fitNow();
    }),
    btn('重连', 'btn btn-small', () => {
      const host = state.data?.hosts.find((h) => h.id === state.currentHostId);
      if (host) void connectHost(host);
      else toast('没有可重连的主机', 'error');
    }),
    btn('断开', 'btn btn-small', () => { terminal?.disconnect(); sftpPanel?.detach(); }),
  );

  const header = el('header', { class: 'app-header' },
    btn('☰', 'btn btn-ghost', () => {
      // Desktop: collapse/expand the list to give the terminal the width.
      // Mobile: the list is an overlay drawer.
      if (window.matchMedia('(max-width: 820px)').matches) {
        asideEl.classList.toggle('open');
      } else {
        const collapsed = asideEl.classList.toggle('collapsed');
        localStorage.setItem('webssh-aside-collapsed', collapsed ? '1' : '0');
        terminal?.fitNow();
      }
    }),
    el('strong', { class: 'app-title' }, 'WebSSH'),
    saveStatusEl,
    el('span', { class: 'spacer' }),
    themeToggleButton(),
    btn('设置', 'btn btn-small', () => void settingsDialog()),
    btn('锁定', 'btn btn-small', () => void lockAndLogout('manual')),
  );

  mainView.append(header, bannerEl,
    el('div', { class: 'app-body' }, asideEl,
      el('section', { class: 'term-section' }, termToolbar,
        el('div', { class: 'term-and-sftp' },
          el('div', { class: 'term-wrap' }, termContainer, editorHost),
          sftpWrapEl))));

  // Lazy-load xterm/SFTP/CodeMirror so the lock screen stays light.
  terminalReady = (async () => {
    const [{ TerminalSession }, { SftpPanel }] = await Promise.all([
      import('./terminal'), import('./sftp'),
    ]);
    terminal = new TerminalSession(termContainer, {
    onFingerprint: (info) => fingerprintDialog(info),
    onReady: (sftpPath) => { void sftpPanel?.attach(sftpPath); },
    onState: (s, message) => updateTermStatus(s, message),
    onFingerprintAccepted: (hostId, fingerprint) => {
      const host = state.data?.hosts.find((h) => h.id === hostId);
      if (host && host.fingerprint !== fingerprint) {
        host.fingerprint = fingerprint;
        host.updatedAt = Date.now();
        void saveVault();
        toast('主机指纹已保存到保险库', 'success');
      }
    },
  });
    sftpPanel = new SftpPanel(sftpContainer, editorHost, {
      confirm: confirmDialog, prompt: promptDialog, toast,
    });
    terminal.fitNow();
  })();
  // Surface chunk-load / constructor failures immediately instead of
  // leaving the Connect button silently dead (stale cached index after a
  // deploy points at chunk hashes that no longer exist).
  terminalReady.catch((e) => {
    updateTermStatus('error', '终端组件加载失败');
    toast(`终端组件加载失败：${errText(e)}。请刷新页面重试。`, 'error');
  });
}

function updateTermStatus(s: TermState, message?: string): void {
  if (!termStatusEl) return;
  const alias = terminal?.connectedAlias;
  const labels: Record<TermState, string> = {
    idle: '未连接',
    connecting: `连接中 ${alias ?? ''}…`,
    fingerprint: '等待指纹确认…',
    ready: `已连接 ${alias ?? ''}`,
    closed: message ?? '已断开',
    error: message ?? '连接错误',
  };
  termStatusEl.textContent = labels[s];
  termStatusEl.className = `term-status term-${s}`;
  // The green bar marks the connected host; clear it when the session ends
  // so it never sticks on a host that is no longer connected.
  if ((s === 'closed' || s === 'error' || s === 'idle') && state.currentHostId) {
    state.currentHostId = null;
    renderHosts();
  }
  // Tab title carries the host name so multiple tabs are distinguishable.
  document.title = alias && (s === 'connecting' || s === 'fingerprint' || s === 'ready')
    ? `${alias} - WebSSH` : 'WebSSH';
}

function fingerprintDialog(info: { fingerprint: string; hostKeyType: string; known: boolean; mismatch: boolean }): Promise<boolean> {
  const host = state.data?.hosts.find((h) => h.id === state.currentHostId);
  return new Promise((resolve) => {
    let done = false;
    const finish = (v: boolean) => { if (!done) { done = true; modal.close(); resolve(v); } };
    const body = el('div', { class: 'modal-body' },
      info.mismatch
        ? el('p', { class: 'modal-text warn-text' }, '警告：服务器指纹与保险库中保存的不一致，可能是中间人攻击或服务器重装。请仔细核对后再接受。')
        : el('p', { class: 'modal-text' }, '首次连接该主机，请核对服务器指纹。接受后将保存到保险库。'),
      el('div', { class: 'fp-box' },
        el('div', {}, `主机：${host ? `${host.alias}（${host.host}:${host.port}）` : '-'}`),
        el('div', {}, `密钥类型：${info.hostKeyType || '-'}`),
        el('div', { class: 'mono fp-text' }, info.fingerprint),
        info.mismatch && host ? el('div', { class: 'mono fp-old' }, `已保存：${host.fingerprint}`) : null),
      el('div', { class: 'modal-actions' },
        btn('拒绝', 'btn btn-danger', () => finish(false)),
        btn(info.mismatch ? '仍要接受新指纹' : '接受并保存', 'btn btn-primary', () => finish(true))));
    const modal = showModal('主机指纹确认', body, { onClose: () => { if (!done) { done = true; resolve(false); } } });
  });
}

async function connectHost(host: VaultHost): Promise<void> {
  state.currentHostId = host.id;
  state.selectedHostId = host.id;
  asideEl.classList.remove('open');
  renderHosts();
  sftpPanel?.detach();
  // Immediate feedback before any await: a click must never look dead.
  if (termStatusEl) {
    termStatusEl.textContent = `连接中 ${host.alias}…`;
    termStatusEl.className = 'term-status term-connecting';
  }
  try {
    await terminalReady;
  } catch (e) {
    updateTermStatus('error', '终端组件加载失败');
    if (await confirmDialog('终端组件加载失败',
      `终端组件未能加载（${errText(e)}），多半是部署更新后浏览器缓存了旧页面。刷新页面后重新登录即可恢复。现在刷新吗？`)) {
      location.reload();
    }
    return;
  }
  if (!terminal) {
    updateTermStatus('error', '终端未初始化');
    toast('终端未初始化，请刷新页面重试。', 'error');
    return;
  }
  try {
    await terminal.connect(host);
  } catch (e) {
    updateTermStatus('error', `连接失败：${errText(e)}`);
    toast(`连接 ${host.alias} 失败：${errText(e)}`, 'error');
  }
}

function enterMain(): void {
  buildMainView();
  lockView.replaceChildren(); // drop password inputs from the DOM
  lockView.classList.add('hidden');
  mainView.classList.remove('hidden');
  renderHosts();
  bannerEl.classList.toggle('hidden', !state.recoveryUnlocked);
  if (state.recoveryUnlocked) {
    bannerEl.replaceChildren(
      el('span', {}, '你使用主密码恢复密钥解锁，建议立即修改主密码。'),
      btn('修改主密码', 'btn btn-small btn-primary', () => void settingsDialog('password')));
  }
  resetIdleTimer();
  requestAnimationFrame(() => terminal?.fitNow());

  const hostId = hostParamHandled ? null : new URLSearchParams(location.search).get('host');
  hostParamHandled = true;
  if (hostId && state.data) {
    const host = state.data.hosts.find((h) => h.id === hostId);
    if (host) {
      state.selectedHostId = host.id;
      renderHosts();
          if (state.data.settings.autoConnectFromLink || new URLSearchParams(location.search).get('connect') === '1') void connectHost(host);
    }
  }
}


// ---------- Host list ----------

function hostMatches(h: VaultHost): boolean {
  if (!state.search) return true;
  const q = state.search;
  return [h.alias, h.host, h.group, h.note, h.username].some((s) => s.toLowerCase().includes(q));
}

function renderHosts(): void {
  if (!hostListEl || !state.data) return;
  const hosts = state.data.hosts.filter(hostMatches);
  const groups = new Map<string, VaultHost[]>();
  const pinned = hosts.filter((h) => h.pinned);
  for (const h of hosts) {
    if (h.pinned) continue;
    const g = h.group || '未分组';
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g)!.push(h);
  }
  const byAlias = (a: VaultHost, b: VaultHost) => a.alias.localeCompare(b.alias);
  const sections: HTMLElement[] = [];
  const addSection = (title: string, list: VaultHost[]) => {
    if (!list.length) return;
    sections.push(el('div', { class: 'host-group' }, el('div', { class: 'host-group-title' }, title),
      ...list.sort(byAlias).map(hostCard)));
  };
  addSection('📌 置顶', pinned);
  for (const g of [...groups.keys()].sort()) addSection(g, groups.get(g)!);
  if (!sections.length) {
    sections.push(el('div', { class: 'empty-hint' },
      state.data.hosts.length ? '没有匹配的主机' : '还没有主机，点击「新增」添加'));
  }
  hostListEl.replaceChildren(...sections);
}

function hostCard(h: VaultHost): HTMLElement {
  const card = el('div', {
    class: `host-card${h.id === state.selectedHostId ? ' selected' : ''}${h.id === state.currentHostId ? ' current' : ''}`,
  },
    el('div', { class: 'host-main' },
      el('div', { class: 'host-alias' }, `${h.pinned ? '📌 ' : ''}${h.alias}`),
      el('div', { class: 'host-addr mono' }, `${h.username}@${h.host}:${h.port}`),
      h.note ? el('div', { class: 'host-note' }, h.note) : null),
    el('div', { class: 'host-ops' },
      btn('连接', 'btn btn-primary btn-small', (e) => { e.stopPropagation(); void connectHost(h); }),
      btn('新标签', 'btn btn-ghost btn-small', (e) => {
        e.stopPropagation();
        window.open(`/?host=${encodeURIComponent(h.id)}&connect=1`, '_blank');
      }),
      btn('编辑', 'btn btn-ghost btn-small', (e) => { e.stopPropagation(); hostForm(h); }),
      btn('删除', 'btn btn-ghost btn-small danger', (e) => { e.stopPropagation(); void deleteHost(h); }),
    ));
  card.addEventListener('click', () => {
    state.selectedHostId = h.id;
    renderHosts();
    });
  card.addEventListener('dblclick', () => void connectHost(h));
  return card;
}


async function deleteHost(h: VaultHost): Promise<void> {
  if (!state.data) return;
  if (!(await confirmDialog('删除主机', `确定删除 ${h.alias}（${h.host}:${h.port}）？凭据将一并从保险库删除。`, true))) return;
  state.data.hosts = state.data.hosts.filter((x) => x.id !== h.id);
  if (state.selectedHostId === h.id) state.selectedHostId = null;
  renderHosts();
  void saveVault();
}

// ---------- Host form ----------

function hostForm(existing?: VaultHost): void {
  if (!state.data) return;
  const h: VaultHost = existing ?? {
    id: newId(), alias: '', group: '', pinned: false, note: '', host: '', port: 22,
    username: 'root', authMethod: 'publickey', password: '', privateKey: '',
    initialCommand: '', term: 'xterm-256color', fingerprint: '', updatedAt: Date.now(),
  };
  const alias = textInput({ value: h.alias, placeholder: '如 香港主力机' });
  const group = textInput({ value: h.group, placeholder: '如 香港 / 美国（可空）' });
  const pinned = el('input', { type: 'checkbox' });
  pinned.checked = h.pinned;
  const note = textInput({ value: h.note });
  const host = textInput({ value: h.host, placeholder: '域名或 IP' });
  const port = textInput({ value: String(h.port), inputmode: 'numeric' });
  const username = textInput({ value: h.username });
  const authMethod = el('select', {},
    el('option', { value: 'publickey' }, '私钥'),
    el('option', { value: 'password' }, '密码'));
  authMethod.value = h.authMethod;
  const password = passwordInput('off');
  password.value = h.password ?? '';
  const privateKey = el('textarea', { class: 'key-area mono', rows: '5', spellcheck: 'false', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----' });
  privateKey.value = h.privateKey ?? '';
  const keyFile = el('input', { type: 'file', class: 'hidden' });
  keyFile.addEventListener('change', async () => {
    const f = keyFile.files?.[0];
    if (f) privateKey.value = await f.text();
    keyFile.value = '';
  });
  const initialCommand = textInput({ value: h.initialCommand, placeholder: '连接后自动执行（可空）' });
  // Host fingerprint is recorded automatically on first connect; the user
  // never edits it by hand. Read-only here, with a clear button for the
  // reinstall case (next connect re-confirms and re-saves).
  const fingerprint = textInput({ value: h.fingerprint, placeholder: '首次连接自动保存', readonly: 'readonly', class: 'mono' });
  const clearFp = btn('清除', 'btn btn-small', () => { fingerprint.value = ''; clearFp.classList.add('hidden'); });
  if (!h.fingerprint) clearFp.classList.add('hidden');
  const fpField = field('主机指纹', el('span', { class: 'fp-row' }, fingerprint, clearFp));
  fpField.classList.add('span-2');
  const err = errorLine();

  const pwField = secretField('密码', password);
  pwField.classList.add('span-2');
  const keyField = field('私钥', el('span', { class: 'stack' }, privateKey,
    btn('从文件选择私钥', 'btn btn-small', () => keyFile.click()), keyFile));
  keyField.classList.add('span-2');
  const syncAuth = () => {
    pwField.classList.toggle('hidden', authMethod.value !== 'password');
    keyField.classList.toggle('hidden', authMethod.value !== 'publickey');
  };
  authMethod.addEventListener('change', syncAuth);
  syncAuth();

  const save = btn(existing ? '保存修改' : '添加主机', 'btn btn-primary', () => {
    err.clear();
    const portNum = Number(port.value);
    if (!host.value.trim()) { err.show('请填写主机地址'); return; }
    if (!username.value.trim()) { err.show('请填写用户名'); return; }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) { err.show('端口需为 1–65535'); return; }
    if (authMethod.value === 'password' && !password.value) { err.show('请填写密码'); return; }
    if (authMethod.value === 'publickey' && !privateKey.value.trim()) { err.show('请粘贴私钥'); return; }
    const updated: VaultHost = {
      id: h.id,
      alias: alias.value.trim() || host.value.trim(),
      group: group.value.trim(),
      pinned: pinned.checked,
      note: note.value.trim(),
      host: host.value.trim(),
      port: portNum,
      username: username.value.trim(),
      authMethod: authMethod.value as VaultHost['authMethod'],
      password: authMethod.value === 'password' ? password.value : '',
      privateKey: authMethod.value === 'publickey' ? privateKey.value.trim() : '',
      initialCommand: initialCommand.value,
      term: h.term || 'xterm-256color',
      fingerprint: fingerprint.value.trim(),
      updatedAt: Date.now(),
    };
    if (existing) {
      const idx = state.data!.hosts.findIndex((x) => x.id === h.id);
      if (idx >= 0) state.data!.hosts[idx] = updated;
    } else {
      state.data!.hosts.push(updated);
    }
    state.selectedHostId = updated.id;
    modal.close();
    renderHosts();
      void saveVault();
  });

  const body = el('div', { class: 'modal-body form-grid host-form' },
    field('别名', alias), field('分组', group),
    field('主机地址', host), field('端口', port),
    field('用户名', username), field('认证方式', authMethod),
    pwField, keyField,
    field('备注', note), field('初始命令', initialCommand),
    fpField,
    el('label', { class: 'check-row' }, pinned, el('span', {}, '置顶')),
    err.node,
    el('div', { class: 'modal-actions' }, btn('取消', 'btn', () => modal.close()), save));
  const modal = showModal(existing ? '编辑主机' : '新增主机', body, { wide: true });
}

// ---------- Import / export ----------

function normalizeHost(raw: Record<string, unknown>): VaultHost | null {
  const host = String(raw.host ?? '').trim();
  const username = String(raw.username ?? '').trim();
  if (!host || !username) return null;
  const port = Number(raw.port ?? 22);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const privateKey = typeof raw.privateKey === 'string' ? raw.privateKey : '';
  const password = typeof raw.password === 'string' ? raw.password : '';
  const authMethod = raw.authMethod === 'password' || raw.authMethod === 'publickey'
    ? raw.authMethod
    : (privateKey ? 'publickey' : 'password');
  return {
    id: newId(),
    alias: String(raw.alias ?? host).trim() || host,
    group: String(raw.group ?? ''),
    pinned: Boolean(raw.pinned),
    note: String(raw.note ?? ''),
    host, port, username, authMethod,
    password: authMethod === 'password' ? password : '',
    privateKey: authMethod === 'publickey' ? privateKey : '',
    initialCommand: String(raw.initialCommand ?? ''),
    term: String(raw.term ?? 'xterm-256color') || 'xterm-256color',
    fingerprint: String(raw.fingerprint ?? ''),
    updatedAt: Date.now(),
  };
}

function importHostsDialog(): void {
  const area = el('textarea', { class: 'key-area mono', rows: '10', spellcheck: 'false',
    placeholder: '粘贴 JSON 数组，如 [{"alias":"…","host":"…","port":22,"username":"root","privateKey":"…"}]' });
  const err = errorLine();
  const doImport = btn('导入', 'btn btn-primary', () => {
    err.clear();
    let parsed: unknown;
    try { parsed = JSON.parse(area.value); } catch { err.show('JSON 解析失败'); return; }
    if (!Array.isArray(parsed)) { err.show('需要 JSON 数组'); return; }
    const hosts: VaultHost[] = [];
    let skipped = 0;
    for (const item of parsed) {
      const h = item && typeof item === 'object' ? normalizeHost(item as Record<string, unknown>) : null;
      if (h) hosts.push(h); else skipped++;
    }
    if (!hosts.length) { err.show('没有可导入的主机（需含 host 与 username）'); return; }
    state.data!.hosts.push(...hosts);
    modal.close();
    renderHosts();
    void saveVault();
    toast(`已导入 ${hosts.length} 台主机${skipped ? `，跳过 ${skipped} 条无效记录` : ''}`, 'success');
  });
  const fileInput = el('input', { type: 'file', accept: '.json,application/json' });
  fileInput.addEventListener('change', () => {
    const f = fileInput.files?.[0];
    if (!f) return;
    void f.text().then((t) => { area.value = t; err.clear(); })
      .catch(() => err.show('读取文件失败'));
  });
  const body = el('div', { class: 'modal-body' },
    el('p', { class: 'modal-text' }, '选择 JSON 文件或粘贴 JSON 数组，在本机解析校验，导入后加密保存到保险库。'),
    fileField('JSON 文件', fileInput),
    field('JSON 数组', area), err.node,
    el('div', { class: 'modal-actions' }, btn('取消', 'btn', () => modal.close()), doImport));
  const modal = showModal('批量导入主机', body, { wide: true });
}

async function exportVault(): Promise<void> {
  await saveChain;
  if (!state.blob) return;
  downloadBlob(new Blob([JSON.stringify(state.blob, null, 2)], { type: 'application/json' }), 'webssh-vault.json');
  toast('已导出加密保险库文件（仍需主密码或主密码恢复密钥解密）', 'success');
}

function importVaultDialog(): void {
  const fileInput = el('input', { type: 'file', accept: '.json,application/json' });
  const password = passwordInput();
  const useRecovery = el('input', { type: 'checkbox' });
  const modeMerge = el('input', { type: 'radio', name: 'import-mode', value: 'merge' });
  modeMerge.checked = true;
  const modeOverwrite = el('input', { type: 'radio', name: 'import-mode', value: 'overwrite' });
  const err = errorLine();
  const doImport = btn('解密并导入', 'btn btn-primary', async () => {
    err.clear();
    const file = fileInput.files?.[0];
    if (!file) { err.show('请选择保险库文件'); return; }
    if (!password.value) { err.show('请输入该保险库的主密码（或主密码恢复密钥）'); return; }
    doImport.disabled = true;
    try {
      const blob = JSON.parse(await file.text()) as VaultBlob;
      if (Array.isArray(blob)) { err.show('这是主机 JSON 数组，请用「批量导入」导入，不要用「导入保险库」'); return; }
      if (blob.format !== 1 || !blob.payload || !blob.wrappedKey) { err.show('不是有效的保险库文件（保险库文件是「导出保险库」导出的加密文件）'); return; }
      const unlocked = useRecovery.checked
        ? await unlockWithRecoveryKey(blob, password.value)
        : await unlockWithPassword(blob, password.value);
      if (modeOverwrite.checked) {
        state.data = unlocked.data;
      } else {
        const byId = new Map(state.data!.hosts.map((h) => [h.id, h]));
        for (const h of unlocked.data.hosts) byId.set(h.id, h);
        state.data!.hosts = [...byId.values()];
      }
      modal.close();
      renderHosts();
          resetIdleTimer();
      void saveVault();
      toast(modeOverwrite.checked ? '已覆盖导入保险库' : '已合并导入保险库', 'success');
    } catch (e) {
      err.show(e instanceof VaultDecryptError ? '密码不正确，解密失败' : `导入失败：${errText(e)}`);
    } finally { doImport.disabled = false; }
  });
  const body = el('div', { class: 'modal-body' },
    fileField('保险库文件', fileInput),
    secretField('主密码 / 主密码恢复密钥', password),
    el('label', { class: 'check-row' }, useRecovery, el('span', {}, '上面填的是主密码恢复密钥')),
    el('label', { class: 'check-row' }, modeMerge, el('span', {}, '合并（相同 ID 以导入为准）')),
    el('label', { class: 'check-row' }, modeOverwrite, el('span', {}, '覆盖（替换全部主机与设置）')),
    err.node,
    el('div', { class: 'modal-actions' }, btn('取消', 'btn', () => modal.close()), doImport));
  const modal = showModal('导入保险库', body);
}

// ---------- Settings ----------

/** Backend timestamps may be seconds or milliseconds; accept both. */
function fmtTs(ts: number, dateOnly = false): string {
  if (!ts) return '-';
  const d = new Date(ts < 1e12 ? ts * 1000 : ts);
  return dateOnly ? d.toLocaleDateString() : d.toLocaleString();
}

async function settingsDialog(focusSection?: string): Promise<void> {
  const body = el('div', { class: 'modal-body settings-body' }, el('p', { class: 'modal-text' }, '加载中…'));
  const modal = showModal('设置', body, { wide: true });
  let info: SettingsInfo;
  try {
    info = await api<SettingsInfo>('/api/settings');
  } catch (e) {
    body.replaceChildren(el('p', { class: 'modal-text warn-text' }, `加载设置失败：${errText(e)}`));
    return;
  }
  // Refresh re-renders this same dialog in place. Opening a fresh dialog
  // would stack a new modal over the stale one, so closing it would
  // reveal the old settings underneath.
  const refresh = async (): Promise<void> => {
    try {
      renderSettings(body, await api<SettingsInfo>('/api/settings'), () => void refresh(), modal.close);
    } catch (e) {
      toast(`刷新设置失败：${errText(e)}`, 'error');
    }
  };
  renderSettings(body, info, () => void refresh(), modal.close);
  if (focusSection === 'password') {
    body.querySelector('.settings-password')?.scrollIntoView();
  }
}

function settingsSection(title: string, ...children: (HTMLElement | null)[]): HTMLElement {
  return el('section', { class: 'settings-section' }, el('h3', {}, title),
    ...children.filter((c): c is HTMLElement => c !== null));
}

function renderSettings(body: HTMLElement, info: SettingsInfo, refresh: () => void, close: () => void): void {
  // Passkeys
  async function registerDirectPasskey(
    name?: string, replaceId?: string,
  ): Promise<{ prfEnabled: boolean }> {
    if (!state.vaultKeyRaw) throw new Error('vault_locked');
    const vaultKeyRaw = state.vaultKeyRaw;
    return registerPasskey(
      '/api/settings/passkey/options', '/api/settings/passkey/verify',
      replaceId ? { replaceId } : {}, name,
      async (credentialId, prfEnabled) => {
        if (!prfEnabled) return {};
        const salt = newPrfSalt();
        const prfOutput = await getPrfOutput(credentialId, salt);
        const prf = await wrapVaultKeyWithPrf(prfOutput, salt, credentialId, vaultKeyRaw);
        return { prf };
      });
  }

  const passkeyRows = info.passkeys.map((p) => el('div', { class: 'setting-row' },
    el('span', {}, p.name || 'Passkey'),
    p.directLogin
      ? el('span', { class: 'badge badge-ok' }, '可直接登录')
      : el('span', { class: 'badge' }, '可作二验'),
    el('span', { class: 'muted' }, `创建 ${fmtTs(p.createdAt, true)}${p.lastUsedAt ? `，上次使用 ${fmtTs(p.lastUsedAt, true)}` : ''}`),
    el('span', { class: 'spacer' }),
    p.directLogin ? null : btn('启用直接登录', 'btn btn-small', async () => {
      try {
        const registered = await registerDirectPasskey(p.name || undefined, p.id);
        if (!registered.prfEnabled) {
          toast('当前保管方不支持 PRF 直接登录，这把 Passkey 仍可作二验', 'error');
          refresh();
          return;
        }
        toast('已启用 Passkey 直接登录', 'success');
        if (await confirmDialog('删除旧 Passkey',
          '新的可直接登录 Passkey 已注册。旧的这条仍可作二验，是否删除？')) {
          try {
            await api('/api/settings/passkey/delete', { id: p.id });
            toast('旧 Passkey 已删除', 'success');
          } catch (e) { toast(`删除旧 Passkey 失败：${errText(e)}`, 'error'); }
        }
        refresh();
      } catch (e) {
        toast(`启用失败：${errText(e, '已取消或不受支持')}`, 'error');
      }
    }),
    btn('删除', 'btn btn-ghost btn-small danger', async () => {
      if (!(await confirmDialog('删除 Passkey', `确定删除「${p.name || 'Passkey'}」？`, true))) return;
      try {
        await api('/api/settings/passkey/delete', { id: p.id });
        toast('已删除 Passkey', 'success');
        refresh();
      } catch (e) { toast(`删除失败：${errText(e)}`, 'error'); }
    })));
  const addPasskey = btn('添加 Passkey', 'btn btn-small', async () => {
    const name = await promptDialog('添加 Passkey', '名称（如 手机 / 钥匙串 / 密码管理器）');
    if (name === null) return;
    try {
      const registered = await registerDirectPasskey(name || undefined);
      toast(registered.prfEnabled
        ? 'Passkey 已添加，可直接登录'
        : PRF_UNSUPPORTED_MESSAGE, 'success');
      refresh();
    } catch (e) {
      toast(`添加失败：${errText(e, '已取消或不受支持')}`, 'error');
    }
  });
  if (!passkeySupported()) addPasskey.disabled = true;

  // TOTP
  const totpArea = el('div', {});
  const resetTotp = btn(info.totpEnabled ? '重置 TOTP' : '启用 TOTP', 'btn btn-small', async () => {
    try {
      const r = await api<{ totpSecret: string; otpauthUrl: string }>('/api/settings/totp/reset/start', {});
      const canvas = el('canvas', { class: 'qr' });
      const code = textInput({ inputmode: 'numeric', placeholder: '6 位验证码', maxlength: '6' });
      totpArea.replaceChildren(
        el('p', { class: 'modal-text' }, '扫描二维码绑定新验证器，输入验证码确认。旧 TOTP 在确认后失效。'),
        canvas,
        el('div', { class: 'mono secret-text' }, r.totpSecret),
        field('验证码', code),
        btn('确认绑定', 'btn btn-primary btn-small', async () => {
          try {
            await api('/api/settings/totp/reset/finish', { code: code.value.trim() });
            toast('TOTP 已更新', 'success');
            refresh();
          } catch (e) { toast(`绑定失败：${errText(e)}`, 'error'); }
        }));
      try { await QRCode.toCanvas(canvas, r.otpauthUrl, { width: 180, margin: 2 }); } catch { /* secret shown */ }
    } catch (e) { toast(`操作失败：${errText(e)}`, 'error'); }
  });
  const disableTotp = info.totpEnabled ? btn('禁用 TOTP', 'btn btn-small btn-danger', async () => {
    if (info.passkeys.length === 0) {
      toast('没有 Passkey 时不能禁用 TOTP', 'error');
      return;
    }
    if (!(await confirmDialog('禁用 TOTP',
      '禁用后第二重验证只剩 Passkey 与一次性二验恢复码。确定？', true))) return;
    try {
      await api('/api/settings/totp/disable', {});
      toast('TOTP 已禁用', 'success');
      refresh();
    } catch (e) { toast(`禁用失败：${errText(e)}`, 'error'); }
  }) : null;

  // Recovery codes
  const regen = btn('重新生成二验恢复码', 'btn btn-small', async () => {
    if (!(await confirmDialog('重新生成二验恢复码', '旧二验恢复码将全部失效。新二验恢复码只显示一次。确定？', true))) return;
    const codes = generateRecoveryCodes(8);
    try {
      await api('/api/settings/recovery/regenerate', { recoveryCodeHashes: await recoveryCodeHashes(codes) });
      const saved = el('input', { type: 'checkbox' });
      const m = showModal('新二验恢复码', el('div', { class: 'modal-body' },
        el('p', { class: 'modal-text warn-text' }, '只显示这一次，请立即保存。'),
        codesBlock(codes),
        el('label', { class: 'check-row' }, saved, el('span', {}, '我已保存')),
        el('div', { class: 'modal-actions' }, btn('关闭', 'btn btn-primary', () => {
          if (!saved.checked) { toast('请先确认已保存', 'error'); return; }
          m.close();
          refresh();
        }))));
    } catch (e) { toast(`重新生成失败：${errText(e)}`, 'error'); }
  });

  // Change master password
  const oldPw = passwordInput();
  const newPw = passwordInput('new-password');
  const newPw2 = passwordInput('new-password');
  const pwErr = errorLine();
  const changePw = btn('修改主密码', 'btn btn-primary btn-small', async () => {
    pwErr.clear();
    if (!state.blob || !state.vaultKeyRaw || !state.data) return;
    if (newPw.value.length < 8) { pwErr.show('新主密码至少 8 位'); return; }
    if (newPw.value !== newPw2.value) { pwErr.show('两次输入的新主密码不一致'); return; }
    changePw.disabled = true;
    try {
      if (!state.recoveryUnlocked) {
        if (!(await verifyMasterPassword(state.blob, oldPw.value))) {
          pwErr.show('旧主密码不正确');
          return;
        }
      }
      const blob = await rewrapForNewPassword(state.blob, state.vaultKeyRaw, newPw.value, state.data);
      const r = await apiPut<{ version: number }>('/api/vault', { version: state.version, blob });
      state.blob = blob;
      state.version = r.version;
      state.recoveryUnlocked = false;
      bannerEl.classList.add('hidden');
      channel?.postMessage({ type: 'update', data: state.data, blob: state.blob, version: state.version });
      toast('主密码已修改（主密码恢复密钥不变）', 'success');
      oldPw.value = newPw.value = newPw2.value = '';
    } catch (e) {
      pwErr.show(e instanceof ApiError && e.status === 409
        ? '保险库版本冲突，请关闭设置后重新加载再试'
        : `修改失败：${errText(e)}`);
    } finally { changePw.disabled = false; }
  });
  const passwordSection = settingsSection('主密码',
    state.recoveryUnlocked
      ? el('p', { class: 'modal-text warn-text' }, '你使用主密码恢复密钥解锁，可直接设置新主密码。')
      : secretField('旧主密码', oldPw),
    secretField('新主密码', newPw),
    secretField('再次输入新主密码', newPw2),
    pwErr.node, changePw);
  passwordSection.classList.add('settings-password');

  // Preferences
  const themeSelect = el('select', {},
    el('option', { value: 'system' }, '跟随系统'),
    el('option', { value: 'light' }, '浅色'),
    el('option', { value: 'eye' }, '护眼'),
    el('option', { value: 'dark' }, '深色'));
  themeSelect.value = themePref();
  themeSelect.addEventListener('change', () => setThemePref(themeSelect.value as ThemePref));
  const idleInput = textInput({ inputmode: 'numeric', value: String(state.data?.settings.idleLockMinutes ?? 30) });
  const autoConnect = el('input', { type: 'checkbox' });
  autoConnect.checked = Boolean(state.data?.settings.autoConnectFromLink);
  const savePrefs = btn('保存偏好', 'btn btn-small', () => {
    if (!state.data) return;
    const minutes = Number(idleInput.value);
    if (!Number.isFinite(minutes) || minutes < 0) { toast('空闲锁定分钟数无效（0 表示不自动锁定）', 'error'); return; }
    state.data.settings.idleLockMinutes = Math.round(minutes);
    state.data.settings.autoConnectFromLink = autoConnect.checked;
    resetIdleTimer();
    void saveVault();
    toast('偏好已保存', 'success');
  });

  // Audit
  const auditArea = el('div', { class: 'audit-area' }, el('span', { class: 'muted' }, '点击加载'));
  const loadAudit = btn('加载审计日志', 'btn btn-small', async () => {
    try {
      const r = await api<{ events: { ts: number; event: string; ip: string; detail: string }[] }>('/api/settings/audit');
      if (!r.events.length) { auditArea.replaceChildren(el('span', { class: 'muted' }, '暂无记录')); return; }
      auditArea.replaceChildren(el('table', { class: 'audit-table' },
        el('thead', {}, el('tr', {}, el('th', {}, '时间'), el('th', {}, '事件'), el('th', {}, 'IP'), el('th', {}, '详情'))),
        el('tbody', {}, ...r.events.map((e) => el('tr', {},
          el('td', {}, fmtTs(e.ts)),
          el('td', {}, e.event),
          el('td', { class: 'mono' }, e.ip),
          el('td', {}, e.detail))))));
    } catch (e) { toast(`加载审计日志失败：${errText(e)}`, 'error'); }
  });

  body.replaceChildren(
    info.authSecretConfigured ? el('span') : el('div', { class: 'form-warn' }, '警告：服务器未配置 AUTH_SECRET。'),
    settingsSection('Passkey', ...(passkeyRows.length ? passkeyRows : [el('p', { class: 'muted' }, '尚未注册 Passkey')]), addPasskey),
    settingsSection('TOTP', el('p', { class: 'muted' }, info.totpEnabled ? '已启用' : '未启用'),
      el('div', { class: 'row-gap' }, resetTotp, disableTotp), totpArea),
    settingsSection('二验恢复码', el('p', { class: 'muted' }, `剩余可用 ${info.recoveryCodesRemaining} 个`), regen),
    passwordSection,
    settingsSection('偏好',
      field('主题', themeSelect),
      field('空闲自动锁定（分钟，0 = 不锁定）', idleInput),
      el('label', { class: 'check-row' }, autoConnect, el('span', {}, '通过 ?host= 链接打开时自动连接')),
      savePrefs),
    settingsSection('会话',
      el('div', { class: 'row-gap' },
        btn('立即锁定', 'btn btn-small', () => { close(); void lockAndLogout('manual'); }))),
    settingsSection('审计日志', loadAudit, auditArea),
  );
}

// ---------- Boot ----------

async function boot(): Promise<void> {
  const { body } = lockCard('WebSSH', '加载中…');
  body.append(el('div', { class: 'spinner' }));
  try {
    state.status = await api<AuthStatus>('/api/auth/status');
  } catch (e) {
    body.replaceChildren(
      el('p', { class: 'modal-text warn-text' }, `无法连接服务器：${errText(e)}`),
      btn('重试', 'btn btn-primary btn-block', () => void boot()));
    return;
  }
  state.authenticated = state.status.authenticated;
  if (!state.status.initialized) {
    renderSetup();
    return;
  }
  if (state.authenticated && (await requestSharedState())) {
    enterMain();
    return;
  }
  if (state.authenticated) {
    // Leftover session (browser stayed open / session restored) but no tab
    // holds the unlocked vault: never unlock with the master password
    // alone. Invalidate the session and require a full login with TOTP.
    // The server additionally refuses to hand out the vault blob to
    // sessions whose second factor is not fresh, so this is not UI-only.
    state.authenticated = false;
    state.status.authenticated = false;
    try { await api('/api/auth/logout', { reason: 'stale_session' }); } catch { /* render login anyway */ }
  }
  renderUnlock();
}

void boot();
