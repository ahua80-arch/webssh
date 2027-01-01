// SFTP WebSocket client + file panel. Wire format per protocol.ts
// (SftpClientMessage); replies are {id, ok, ...} with download data as
// binary frames between downloadStart/downloadDone.

import type { SftpEntry } from '../../src/shared/protocol';
import { MAX_TRANSFER_BYTES } from '../../src/shared/protocol';
import { el, btn, fmtBytes, fmtTime, permString, downloadBlob } from './dom';
import { openEditor, type EditorHandle } from './editor';
import type { ResolvedTheme } from './theme';

export class SftpError extends Error {
  code: string;
  constructor(message: string, code = '') { super(message); this.code = code; }
}

interface Pending {
  resolve: (v: Record<string, unknown>) => void;
  reject: (e: Error) => void;
  download?: { chunks: Uint8Array[]; received: number; total: number; started: boolean; onProgress?: (done: number, total: number) => void };
}

let seq = 0;

export class SftpClient {
  private ws: WebSocket;
  private pending = new Map<string, Pending>();
  private activeDownloadId: string | null = null;
  onClose: (() => void) | null = null;

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.binaryType = 'arraybuffer';
    ws.onmessage = (ev) => this.handle(ev);
    ws.onclose = () => {
      for (const p of this.pending.values()) p.reject(new SftpError('SFTP 连接已断开'));
      this.pending.clear();
      this.onClose?.();
    };
    ws.onerror = () => { /* onclose follows */ };
  }

  static connect(sftpPath: string): Promise<SftpClient> {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = sftpPath.startsWith('ws://') || sftpPath.startsWith('wss://')
      ? sftpPath
      : `${proto}//${location.host}${sftpPath.startsWith('/') ? '' : '/'}${sftpPath}`;
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      ws.onopen = () => resolve(new SftpClient(ws));
      ws.onerror = () => reject(new SftpError('SFTP 连接失败'));
    });
  }

  close(): void {
    this.ws.onclose = null;
    this.ws.close();
  }

  private handle(ev: MessageEvent): void {
    if (ev.data instanceof ArrayBuffer || ev.data instanceof Blob) {
      const id = this.activeDownloadId;
      const p = id ? this.pending.get(id) : undefined;
      if (!p?.download) return;
      const push = (buf: ArrayBuffer) => {
        p.download!.chunks.push(new Uint8Array(buf));
        p.download!.received += buf.byteLength;
        p.download!.onProgress?.(p.download!.received, p.download!.total);
      };
      if (ev.data instanceof ArrayBuffer) push(ev.data);
      else void ev.data.arrayBuffer().then(push);
      return;
    }
    let msg: Record<string, unknown>;
    try { msg = JSON.parse(String(ev.data)) as Record<string, unknown>; } catch { return; }
    const id = String(msg.id ?? '');
    const p = this.pending.get(id);
    if (!p) return;
    if (msg.op === 'downloadStart') {
      if (p.download) {
        p.download.started = true;
        p.download.total = Number(msg.size ?? msg.total ?? 0);
        this.activeDownloadId = id;
      }
      return;
    }
    if (msg.op === 'downloadDone') {
      this.pending.delete(id);
      if (this.activeDownloadId === id) this.activeDownloadId = null;
      p.resolve({ ...msg, blob: new Blob((p.download?.chunks ?? []) as BlobPart[]) });
      return;
    }
    if (msg.ok === false) {
      this.pending.delete(id);
      if (this.activeDownloadId === id) this.activeDownloadId = null;
      p.reject(new SftpError(String(msg.error ?? 'SFTP 操作失败'), String(msg.code ?? '')));
      return;
    }
    if (p.download && !p.download.started && msg.ok === true) return; // ack before downloadStart
    this.pending.delete(id);
    p.resolve(msg);
  }

  request(msg: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = `r${++seq}`;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ ...msg, id }));
    });
  }

  async init(): Promise<string> {
    const r = await this.request({ op: 'init' });
    return String(r.path ?? r.home ?? r.cwd ?? '/');
  }

  async list(path: string): Promise<{ path: string; entries: SftpEntry[] }> {
    const r = await this.request({ op: 'list', path });
    const raw = (r.entries ?? r.files ?? []) as SftpEntry[];
    return { path: String(r.path ?? path), entries: raw.filter((e) => e.name !== '.' && e.name !== '..') };
  }

  async readText(path: string): Promise<{ content: string; mtime: number; size: number }> {
    const r = await this.request({ op: 'readText', path });
    const b64 = String(r.contentBase64 ?? '');
    let content: string;
    if (b64) {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      content = new TextDecoder().decode(bytes);
    } else {
      content = String(r.content ?? '');
    }
    return { content, mtime: Number(r.mtime ?? 0), size: Number(r.size ?? new TextEncoder().encode(content).length) };
  }

  async writeText(path: string, content: string, expectedMtime: number, expectedSize: number, force = false)
    : Promise<{ mtime: number; size: number }> {
    const bytes = new TextEncoder().encode(content);
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    const r = await this.request({
      op: 'writeText', path, contentBase64: btoa(s), expectedMtime, expectedSize, ...(force ? { force: true } : {}),
    });
    return { mtime: Number(r.mtime ?? 0), size: Number(r.size ?? bytes.length) };
  }

  async upload(path: string, file: File, overwrite: boolean, onProgress: (done: number, total: number) => void): Promise<void> {
    if (file.size > MAX_TRANSFER_BYTES) throw new SftpError(`文件超过 ${fmtBytes(MAX_TRANSFER_BYTES)} 上限`);
    await this.request({ op: 'uploadStart', path, size: file.size, overwrite });
    const CHUNK = 64 * 1024;
    try {
      for (let off = 0; off < file.size; off += CHUNK) {
        const buf = await file.slice(off, off + CHUNK).arrayBuffer();
        this.ws.send(buf);
        onProgress(Math.min(off + CHUNK, file.size), file.size);
        if (this.ws.bufferedAmount > 4 * 1024 * 1024) {
          await new Promise((r) => setTimeout(r, 30));
        }
      }
      await this.request({ op: 'uploadFinish' });
    } catch (e) {
      try { await this.request({ op: 'uploadCancel' }); } catch { /* ignore */ }
      throw e;
    }
  }

  download(path: string, onProgress: (done: number, total: number) => void): Promise<Blob> {
    const id = `r${++seq}`;
    return new Promise((resolve, reject) => {
      this.pending.set(id, {
        resolve: (v) => resolve(v.blob as Blob),
        reject,
        download: { chunks: [], received: 0, total: 0, started: false, onProgress },
      });
      this.ws.send(JSON.stringify({ id, op: 'download', path }));
    });
  }

  cancelDownload(): void {
    void this.request({ op: 'downloadCancel' }).catch(() => undefined);
  }
}

// ---------- Panel ----------

export interface PanelHooks {
  confirm: (title: string, message: string, danger?: boolean) => Promise<boolean>;
  prompt: (title: string, label: string, initial?: string) => Promise<string | null>;
  toast: (message: string, kind?: 'info' | 'error' | 'success') => void;
}

function joinPath(dir: string, name: string): string {
  return dir.endsWith('/') ? dir + name : `${dir}/${name}`;
}
function parentPath(p: string): string {
  const trimmed = p.replace(/\/+$/, '');
  const idx = trimmed.lastIndexOf('/');
  return idx <= 0 ? '/' : trimmed.slice(0, idx);
}
function baseName(p: string): string {
  return p.replace(/\/+$/, '').split('/').pop() ?? p;
}

const READ_ERRORS: Record<string, string> = {
  symlink: '这是符号链接，出于安全原因不在线编辑',
  binary: '这是二进制文件，不能在线编辑',
  too_large: '文件过大，不能在线编辑（上限 2 MB）',
  not_found: '文件不存在',
  permission: '没有权限读取该文件',
};

export class SftpPanel {
  private root: HTMLElement;
  private editorHost: HTMLElement;
  private hooks: PanelHooks;
  private client: SftpClient | null = null;
  private cwd = '/';
  private home = '/';
  private entries: SftpEntry[] = [];
  private editor: EditorHandle | null = null;
  private els: {
    pathInput: HTMLInputElement; crumbs: HTMLElement; tbody: HTMLElement;
    status: HTMLElement; progressWrap: HTMLElement; progressBar: HTMLElement; progressLabel: HTMLElement;
  };

  constructor(root: HTMLElement, editorHost: HTMLElement, hooks: PanelHooks) {
    this.root = root;
    this.editorHost = editorHost;
    this.hooks = hooks;

    const pathInput = el('input', { class: 'sftp-path', type: 'text', spellcheck: 'false', autocomplete: 'off' });
    pathInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') void this.navigate(pathInput.value.trim() || '/');
    });
    const crumbs = el('div', { class: 'sftp-crumbs' });
    const tbody = el('tbody');
    const table = el('table', { class: 'sftp-table' },
      el('thead', {}, el('tr', {},
        el('th', {}, '名称'), el('th', { class: 'col-size' }, '大小'),
        el('th', { class: 'col-time' }, '修改时间'), el('th', { class: 'col-perm' }, '权限'),
        el('th', { class: 'col-ops' }, '操作'))),
      tbody);
    const status = el('div', { class: 'sftp-status' }, '未连接');
    const progressBar = el('div', { class: 'progress-bar' });
    const progressLabel = el('span', { class: 'progress-label' });
    const progressWrap = el('div', { class: 'progress-wrap hidden' },
      el('div', { class: 'progress-track' }, progressBar), progressLabel);

    const fileInput = el('input', { type: 'file', multiple: true, class: 'hidden' });
    fileInput.addEventListener('change', () => {
      if (fileInput.files?.length) void this.uploadFiles([...fileInput.files]);
      fileInput.value = '';
    });

    const toolbar = el('div', { class: 'sftp-toolbar' },
      btn('上级', 'btn btn-small', () => void this.navigate(parentPath(this.cwd))),
      btn('主目录', 'btn btn-small', () => void this.navigate(this.home)),
      btn('刷新', 'btn btn-small', () => void this.refresh()),
      el('span', { class: 'spacer' }),
      btn('上传', 'btn btn-small', () => fileInput.click()),
      btn('新建文件', 'btn btn-small', () => void this.createFile()),
      btn('新建文件夹', 'btn btn-small', () => void this.createDir()),
    );

    root.append(
      el('div', { class: 'sftp-head' }, el('strong', {}, 'SFTP 文件'), status),
      toolbar, crumbs,
      el('div', { class: 'sftp-pathrow' }, pathInput, btn('前往', 'btn btn-small', () => void this.navigate(pathInput.value.trim() || '/'))),
      progressWrap,
      el('div', { class: 'sftp-listwrap' }, table),
      el('div', { class: 'sftp-hint' }, '单击目录进入，单击文件编辑；可拖放文件到此处上传'),
      fileInput,
    );
    this.els = { pathInput, crumbs, tbody, status, progressWrap, progressBar, progressLabel };

    root.addEventListener('dragover', (e) => { e.preventDefault(); root.classList.add('drag-over'); });
    root.addEventListener('dragleave', () => root.classList.remove('drag-over'));
    root.addEventListener('drop', (e) => {
      e.preventDefault();
      root.classList.remove('drag-over');
      const files = e.dataTransfer?.files;
      if (files?.length) void this.uploadFiles([...files]);
    });
  }

  async attach(sftpPath: string): Promise<void> {
    this.detach();
    if (!sftpPath) { this.els.status.textContent = 'SFTP 不可用'; return; }
    this.els.status.textContent = '连接中…';
    try {
      this.client = await SftpClient.connect(sftpPath);
      this.client.onClose = () => { this.els.status.textContent = '已断开'; };
      this.home = await this.client.init();
      this.cwd = this.home;
      this.els.status.textContent = '已连接';
      await this.refresh();
    } catch (e) {
      this.els.status.textContent = e instanceof Error ? e.message : 'SFTP 连接失败';
    }
  }

  detach(): void {
    this.client?.close();
    this.client = null;
    this.entries = [];
    this.renderList();
    this.els.status.textContent = '未连接';
  }

  private setProgress(done: number, total: number, label: string): void {
    this.els.progressWrap.classList.remove('hidden');
    const pct = total > 0 ? Math.round((done / total) * 100) : 0;
    this.els.progressBar.style.width = `${pct}%`;
    this.els.progressLabel.textContent = `${label} ${fmtBytes(done)} / ${fmtBytes(total)} (${pct}%)`;
  }
  private hideProgress(): void { this.els.progressWrap.classList.add('hidden'); }

  private async navigate(path: string): Promise<void> {
    if (!this.client) return;
    this.cwd = path.startsWith('/') ? path : joinPath(this.cwd, path);
    await this.refresh();
  }

  async refresh(): Promise<void> {
    if (!this.client) return;
    try {
      const { path, entries } = await this.client.list(this.cwd);
      this.cwd = path;
      this.entries = entries.sort((a, b) => {
        const da = a.kind === 'directory' ? 0 : 1;
        const db = b.kind === 'directory' ? 0 : 1;
        return da - db || a.name.localeCompare(b.name);
      });
      this.els.pathInput.value = this.cwd;
      this.renderCrumbs();
      this.renderList();
    } catch (e) {
      this.hooks.toast(e instanceof Error ? e.message : '列目录失败', 'error');
    }
  }

  private renderCrumbs(): void {
    const parts = this.cwd.split('/').filter(Boolean);
    const crumbs: HTMLElement[] = [btn('/', 'crumb', () => void this.navigate('/'))];
    let acc = '';
    for (const part of parts) {
      acc += `/${part}`;
      const target = acc;
      crumbs.push(el('span', { class: 'crumb-sep' }, '/'), btn(part, 'crumb', () => void this.navigate(target)));
    }
    this.els.crumbs.replaceChildren(...crumbs);
  }

  private renderList(): void {
    const rows = this.entries.map((entry) => {
      const icon = entry.kind === 'directory' ? '📁' : entry.kind === 'symlink' ? '🔗' : '📄';
      const nameCell = el('td', { class: 'col-name' },
        el('span', { class: 'file-icon' }, icon), el('span', {}, entry.name));
      const ops = el('td', { class: 'col-ops' });
      if (entry.kind === 'file') {
        ops.append(
          btn('编辑', 'btn btn-ghost btn-small', (e) => { e.stopPropagation(); void this.openFile(entry); }),
          btn('下载', 'btn btn-ghost btn-small', (e) => { e.stopPropagation(); void this.downloadFile(entry); }),
        );
      }
      ops.append(
        btn('重命名', 'btn btn-ghost btn-small', (e) => { e.stopPropagation(); void this.renameEntry(entry); }),
        btn('删除', 'btn btn-ghost btn-small danger', (e) => { e.stopPropagation(); void this.deleteEntry(entry); }),
      );
      const row = el('tr', { class: entry.kind === 'directory' ? 'is-dir' : '' },
        nameCell,
        el('td', { class: 'col-size' }, entry.kind === 'directory' ? '-' : fmtBytes(entry.size)),
        el('td', { class: 'col-time' }, fmtTime(entry.mtime)),
        el('td', { class: 'col-perm mono' }, permString(entry.permissions, entry.kind)),
        ops,
      );
      // Single click on the name: pointer cursor means click, not dblclick.
      nameCell.addEventListener('click', () => {
        if (entry.kind === 'directory') void this.navigate(joinPath(this.cwd, entry.name));
        else if (entry.kind === 'file') void this.openFile(entry);
        else this.hooks.toast(entry.kind === 'symlink' ? READ_ERRORS.symlink : '该类型不支持打开', 'error');
      });
      return row;
    });
    if (!rows.length) {
      rows.push(el('tr', {}, el('td', { colspan: '5', class: 'empty-cell' }, this.client ? '空目录' : '连接主机后可用')));
    }
    this.els.tbody.replaceChildren(...rows);
  }

  private async openFile(entry: SftpEntry): Promise<void> {
    if (!this.client) return;
    const path = joinPath(this.cwd, entry.name);
    let data: { content: string; mtime: number; size: number };
    try {
      data = await this.client.readText(path);
    } catch (e) {
      const code = e instanceof SftpError ? e.code : '';
      this.hooks.toast(READ_ERRORS[code] ?? (e instanceof Error ? e.message : '读取失败'), 'error');
      return;
    }
    this.showEditor(path, data.content, data.mtime, data.size);
  }

  applyTheme(theme: ResolvedTheme): void {
    this.editor?.applyTheme(theme);
  }

  private showEditor(path: string, content: string, mtime: number, size: number): void {
    if (this.editor?.isDirty()) {
      this.hooks.toast('当前编辑器有未保存内容，请先保存或关闭', 'error');
      return;
    }
    this.editor?.close();
    let expectedMtime = mtime;
    let expectedSize = size;
    this.editor = openEditor(this.editorHost, {
      path,
      content,
      onSave: async (text) => {
        if (!this.client) { this.hooks.toast('SFTP 已断开', 'error'); return false; }
        try {
          const r = await this.client.writeText(path, text, expectedMtime, expectedSize);
          expectedMtime = r.mtime;
          expectedSize = r.size;
          void this.refresh();
          return true;
        } catch (e) {
          if (e instanceof SftpError && e.code === 'conflict') {
            const overwrite = await this.hooks.confirm(
              '保存冲突',
              '文件在服务器上已被修改（或大小/时间变化）。覆盖将以当前编辑内容替换服务器版本。',
              true,
            );
            if (!overwrite) return false;
            try {
              const r = await this.client.writeText(path, text, expectedMtime, expectedSize, true);
              expectedMtime = r.mtime;
              expectedSize = r.size;
              void this.refresh();
              return true;
            } catch (e2) {
              this.hooks.toast(e2 instanceof Error ? e2.message : '保存失败', 'error');
              return false;
            }
          }
          this.hooks.toast(e instanceof Error ? e.message : '保存失败', 'error');
          return false;
        }
      },
      onClose: () => { this.editor = null; },
      confirmDiscard: () => this.hooks.confirm('放弃未保存内容？', `${baseName(path)} 有未保存修改，关闭将丢失。`, true),
    });
  }

  private async uploadFiles(files: File[]): Promise<void> {
    if (!this.client) { this.hooks.toast('SFTP 未连接', 'error'); return; }
    for (const file of files) {
      const exists = this.entries.some((e) => e.name === file.name);
      let overwrite = false;
      if (exists) {
        overwrite = await this.hooks.confirm('覆盖文件？', `${file.name} 已存在，是否覆盖？`, true);
        if (!overwrite) continue;
      }
      try {
        await this.client.upload(joinPath(this.cwd, file.name), file, overwrite,
          (done, total) => this.setProgress(done, total, `上传 ${file.name}`));
        this.hooks.toast(`已上传 ${file.name}`, 'success');
      } catch (e) {
        this.hooks.toast(`上传 ${file.name} 失败：${e instanceof Error ? e.message : ''}`, 'error');
      }
    }
    this.hideProgress();
    await this.refresh();
  }

  private async downloadFile(entry: SftpEntry): Promise<void> {
    if (!this.client) return;
    try {
      const blob = await this.client.download(joinPath(this.cwd, entry.name),
        (done, total) => this.setProgress(done, total, `下载 ${entry.name}`));
      downloadBlob(blob, entry.name);
    } catch (e) {
      this.hooks.toast(`下载失败：${e instanceof Error ? e.message : ''}`, 'error');
    } finally {
      this.hideProgress();
    }
  }

  private async createFile(): Promise<void> {
    if (!this.client) return;
    const name = await this.hooks.prompt('新建文件', '文件名');
    if (!name?.trim()) return;
    const path = joinPath(this.cwd, name.trim());
    try {
      const r = await this.client.request({ op: 'createFile', path });
      await this.refresh();
      // Read back real mtime/size so the first save isn't a false conflict.
      try {
        const data = await this.client.readText(path);
        this.showEditor(path, data.content, data.mtime, data.size);
      } catch {
        this.showEditor(path, '', Number(r.mtime ?? 0), Number(r.size ?? 0));
      }
    } catch (e) {
      this.hooks.toast(e instanceof Error ? e.message : '新建文件失败', 'error');
    }
  }

  private async createDir(): Promise<void> {
    if (!this.client) return;
    const name = await this.hooks.prompt('新建文件夹', '文件夹名');
    if (!name?.trim()) return;
    try {
      await this.client.request({ op: 'mkdir', path: joinPath(this.cwd, name.trim()) });
      await this.refresh();
    } catch (e) {
      this.hooks.toast(e instanceof Error ? e.message : '新建文件夹失败', 'error');
    }
  }

  private async renameEntry(entry: SftpEntry): Promise<void> {
    if (!this.client) return;
    const name = await this.hooks.prompt('重命名', '新名称', entry.name);
    if (!name?.trim() || name.trim() === entry.name) return;
    try {
      await this.client.request({
        op: 'rename', from: joinPath(this.cwd, entry.name), to: joinPath(this.cwd, name.trim()),
      });
      await this.refresh();
    } catch (e) {
      this.hooks.toast(e instanceof Error ? e.message : '重命名失败', 'error');
    }
  }

  private async deleteEntry(entry: SftpEntry): Promise<void> {
    if (!this.client) return;
    const ok = await this.hooks.confirm(
      '删除确认',
      `确定删除${entry.kind === 'directory' ? '文件夹' : '文件'} ${entry.name}？此操作不可恢复。`,
      true,
    );
    if (!ok) return;
    try {
      await this.client.request({
        op: entry.kind === 'directory' ? 'rmdir' : 'remove', path: joinPath(this.cwd, entry.name),
      });
      await this.refresh();
    } catch (e) {
      this.hooks.toast(e instanceof Error ? e.message : '删除失败', 'error');
    }
  }
}
