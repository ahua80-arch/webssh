// Bridge between the browser WebSocket SFTP protocol (see
// src/shared/protocol.ts, SftpClientMessage) and an SFTPClient.
//
// The caller forwards every WebSocket message to handleMessage() without
// waiting for the previous one, so this class owns all ordering: upload
// chunks are written strictly in arrival order, cancel messages take effect
// immediately even while a transfer is running, and at most one transfer
// (upload or download) is active at a time.
//
// Replies are {id, ok:true, ...} or {id, ok:false, error, code, ...}.
// Transfer progress/terminal events reuse the transfer request's id with an
// `op` field, as specified in protocol.ts.
//
// The .ts extensions on relative imports are required so Node's
// --experimental-strip-types test runner can load this module; the bundler
// resolves them as well.

import {
  MAX_EDIT_BYTES,
  MAX_TRANSFER_BYTES,
  type SftpClientMessage,
} from '../shared/protocol.ts';
import {
  SFTP_CHUNK_BYTES,
  SftpError,
  tempPathFor,
  type SFTPClient,
} from '../ssh/sftp.ts';

const MAX_PATH_LENGTH = 4096;
const DOWNLOAD_PIPELINE = 8;

class HandlerError extends Error {
  readonly code: string;
  readonly extra: Record<string, unknown>;
  constructor(message: string, code: string, extra: Record<string, unknown> = {}) {
    super(message);
    this.name = 'HandlerError';
    this.code = code;
    this.extra = extra;
  }
}

interface UploadState {
  kind: 'upload';
  id: string;
  path: string; // final destination
  writePath: string; // temp file (overwrite) or destination itself
  handle: Uint8Array;
  total: number; // declared size
  loaded: number; // bytes accepted so far
  permissions?: number; // permissions to restore on the temp file
  chain: Promise<void>; // serializes chunk writes in arrival order
  failed: Error | null;
  cancelled: boolean;
  opened: boolean; // true once the write handle exists on the server
  finishing: boolean; // uploadFinish received; late chunks are ignored
}

interface DownloadState {
  kind: 'download';
  id: string;
  cancelled: boolean;
}

type TransferState = UploadState | DownloadState;

export class SftpWsHandler {
  private transfer: TransferState | null = null;
  private disposed = false;

  private readonly client: SFTPClient;
  private readonly sendJson: (obj: unknown) => void;
  private readonly sendBinary: (data: Uint8Array) => void;

  constructor(
    client: SFTPClient,
    sendJson: (obj: unknown) => void,
    sendBinary: (data: Uint8Array) => void,
  ) {
    this.client = client;
    this.sendJson = sendJson;
    this.sendBinary = sendBinary;
  }

  async handleMessage(data: string | Uint8Array | ArrayBuffer): Promise<void> {
    if (this.disposed) return;
    if (typeof data !== 'string') {
      this.onUploadChunk(data instanceof ArrayBuffer ? new Uint8Array(data) : data);
      return;
    }
    let msg: SftpClientMessage;
    try {
      msg = JSON.parse(data) as SftpClientMessage;
    } catch {
      this.replyError(null, new HandlerError('malformed request', 'bad_request'));
      return;
    }
    if (!msg || typeof msg.id !== 'string' || typeof msg.op !== 'string') {
      this.replyError(null, new HandlerError('malformed request', 'bad_request'));
      return;
    }
    // Cancels must not queue behind the transfer they are cancelling.
    if (msg.op === 'uploadCancel') return this.cancelUpload(msg.id);
    if (msg.op === 'downloadCancel') return this.cancelDownload(msg.id);
    try {
      await this.dispatch(msg);
    } catch (err) {
      this.replyError(msg.id, err);
    }
  }

  /** Abort any transfer, remove its temp file, and close the SFTP channel.
   *  Idempotent; safe to call from both socket close and session shutdown. */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    const transfer = this.transfer;
    this.transfer = null;
    if (transfer?.kind === 'download') transfer.cancelled = true;
    if (transfer?.kind === 'upload') {
      transfer.cancelled = true;
      void this.discardUpload(transfer).catch(() => undefined);
    }
    this.client.dispose();
  }

  // -------------------------------------------------------------------------
  // Request dispatch.
  // -------------------------------------------------------------------------

  private async dispatch(msg: SftpClientMessage): Promise<void> {
    switch (msg.op) {
      case 'init': {
        await this.client.init();
        const cwd = await this.client.realpath('.');
        this.reply(msg.id, { cwd });
        return;
      }
      case 'list': {
        const entries = await this.client.list(this.checkPath(msg.path));
        this.reply(msg.id, { entries });
        return;
      }
      case 'stat': {
        const attrs = await this.client.stat(this.checkPath(msg.path));
        this.reply(msg.id, {
          size: attrs.size,
          mtime: attrs.mtime,
          permissions: attrs.permissions,
          kind: attrs.kind,
        });
        return;
      }
      case 'mkdir':
        await this.client.mkdir(this.checkPath(msg.path));
        this.reply(msg.id, {});
        return;
      case 'rmdir':
        await this.client.rmdir(this.checkPath(msg.path));
        this.reply(msg.id, {});
        return;
      case 'remove':
        await this.client.remove(this.checkPath(msg.path));
        this.reply(msg.id, {});
        return;
      case 'rename':
        await this.client.rename(this.checkPath(msg.from), this.checkPath(msg.to));
        this.reply(msg.id, {});
        return;
      case 'createFile':
        await this.client.createFileExclusive(this.checkPath(msg.path));
        this.reply(msg.id, {});
        return;
      case 'readText':
        return this.readText(msg.id, this.checkPath(msg.path));
      case 'writeText':
        return this.writeText(msg);
      case 'uploadStart':
        return this.uploadStart(msg);
      case 'uploadFinish':
        return this.uploadFinish(msg.id);
      case 'download':
        return this.downloadStart(msg);
      default:
        throw new HandlerError('unknown operation', 'bad_request');
    }
  }

  private async readText(id: string, path: string): Promise<void> {
    const attrs = await this.client.lstat(path);
    if (attrs.kind === 'symlink') {
      throw new HandlerError('refusing to edit a symbolic link', 'symlink');
    }
    if (attrs.kind !== 'file') {
      throw new HandlerError('not a regular file', 'not_file');
    }
    if (attrs.size > MAX_EDIT_BYTES) {
      throw new HandlerError(
        `file is larger than the ${MAX_EDIT_BYTES}-byte edit limit`, 'too_large',
      );
    }
    const content = await this.client.readFile(path, MAX_EDIT_BYTES);
    if (content.includes(0)) {
      throw new HandlerError('file appears to be binary', 'binary');
    }
    this.reply(id, {
      contentBase64: bytesToBase64(content),
      mtime: attrs.mtime,
      size: content.length,
      permissions: attrs.permissions,
    });
  }

  private async writeText(
    msg: Extract<SftpClientMessage, { op: 'writeText' }>,
  ): Promise<void> {
    const path = this.checkPath(msg.path);
    const content = base64ToBytes(msg.contentBase64);
    if (content.length > MAX_EDIT_BYTES) {
      throw new HandlerError(
        `content is larger than the ${MAX_EDIT_BYTES}-byte edit limit`, 'too_large',
      );
    }
    const linkAttrs = await this.client.lstat(path);
    if (linkAttrs.kind === 'symlink') {
      throw new HandlerError('refusing to edit a symbolic link', 'symlink');
    }
    if (linkAttrs.kind !== 'file') {
      throw new HandlerError('not a regular file', 'not_file');
    }
    const attrs = await this.client.stat(path);
    if (!msg.force && (attrs.mtime !== msg.expectedMtime || attrs.size !== msg.expectedSize)) {
      throw new HandlerError('file changed on the server since it was opened', 'conflict', {
        mtime: attrs.mtime,
        size: attrs.size,
      });
    }
    // Atomic replace via temp file + rename; only the permission bits of
    // the original file are carried over (ownership and timestamps are not:
    // the temp file is created by the same user, and mtime must advance).
    await this.client.writeFileAtomic(path, content, attrs.permissions & 0o7777);
    const after = await this.client.stat(path);
    this.reply(msg.id, { mtime: after.mtime, size: after.size });
  }

  // -------------------------------------------------------------------------
  // Upload.
  // -------------------------------------------------------------------------

  private async uploadStart(
    msg: Extract<SftpClientMessage, { op: 'uploadStart' }>,
  ): Promise<void> {
    const path = this.checkPath(msg.path);
    if (this.transfer) {
      throw new HandlerError('another transfer is already in progress', 'busy');
    }
    if (!Number.isInteger(msg.size) || msg.size < 0) {
      throw new HandlerError('invalid upload size', 'bad_request');
    }
    if (msg.size > MAX_TRANSFER_BYTES) {
      throw new HandlerError(
        `file is larger than the ${MAX_TRANSFER_BYTES}-byte transfer limit`, 'too_large',
      );
    }
    // Claim the transfer slot before any await so a second uploadStart or
    // download arriving in the same tick is rejected as busy.
    const state: UploadState = {
      kind: 'upload',
      id: msg.id,
      path,
      writePath: path,
      handle: new Uint8Array(0),
      total: msg.size,
      loaded: 0,
      chain: Promise.resolve(),
      failed: null,
      cancelled: false,
      opened: false,
      finishing: false,
    };
    this.transfer = state;
    try {
      if (msg.overwrite) {
        // Write to a temp sibling and rename over the target at the end, so
        // a cancelled or failed upload never truncates the original.
        try {
          const existing = await this.client.lstat(path);
          if (existing.kind === 'directory') {
            throw new HandlerError('destination is a directory', 'not_file');
          }
          if (existing.kind === 'file') {
            state.permissions = existing.permissions & 0o7777;
          }
        } catch (err) {
          if (!(err instanceof SftpError && err.code === 'no_such_file')) throw err;
        }
        state.writePath = tempPathFor(path);
        state.handle = await this.client.open(
          state.writePath, { write: true, create: true, exclusive: true }, 0o600,
        );
        state.opened = true;
      } else {
        // Exclusive create makes the existence check race-free; on cancel
        // or failure we remove the partial file we created.
        try {
          state.handle = await this.client.open(
            path, { write: true, create: true, exclusive: true }, 0o644,
          );
          state.opened = true;
        } catch (err) {
          if (err instanceof SftpError && err.code === 'failure') {
            // Servers report EEXIST as a generic failure; confirm before
            // claiming the file exists.
            const exists = await this.client.lstat(path).then(
              () => true,
              () => false,
            );
            if (exists) {
              throw new HandlerError('destination already exists', 'exists');
            }
          }
          throw err;
        }
      }
    } catch (err) {
      if (this.transfer === state) this.transfer = null;
      throw err;
    }
    if (state.cancelled) {
      // Cancelled while opening: discardUpload already ran against a
      // not-yet-open handle, so clean up here instead.
      if (this.transfer === state) this.transfer = null;
      await this.discardUpload(state).catch(() => undefined);
      throw new HandlerError('upload cancelled', 'cancelled');
    }
    this.reply(msg.id, {});
  }

  private onUploadChunk(chunk: Uint8Array): void {
    const state = this.transfer;
    if (!state || state.kind !== 'upload' || state.cancelled || state.failed || state.finishing) {
      return; // stray binary frame with no upload expecting it
    }
    // Copy: the caller may reuse the underlying buffer.
    const data = chunk.slice();
    state.chain = state.chain.then(async () => {
      if (state.cancelled || state.failed) return;
      try {
        if (state.loaded + data.length > state.total) {
          throw new HandlerError('received more data than the declared size', 'size_mismatch');
        }
        if (state.loaded + data.length > MAX_TRANSFER_BYTES) {
          throw new HandlerError('upload exceeds the transfer limit', 'too_large');
        }
        await this.client.write(state.handle, state.loaded, data);
        state.loaded += data.length;
        this.sendJson({
          id: state.id, op: 'uploadProgress', loaded: state.loaded, total: state.total,
        });
      } catch (err) {
        state.failed = err instanceof Error ? err : new Error(String(err));
      }
    });
  }

  private async uploadFinish(id: string): Promise<void> {
    const state = this.transfer;
    if (!state || state.kind !== 'upload') {
      throw new HandlerError('no upload in progress', 'bad_request');
    }
    state.finishing = true;
    await state.chain;
    if (this.transfer === state) this.transfer = null;
    if (state.cancelled) {
      throw new HandlerError('upload cancelled', 'cancelled');
    }
    if (state.failed) {
      await this.discardUpload(state).catch(() => undefined);
      throw state.failed;
    }
    if (state.loaded !== state.total) {
      await this.discardUpload(state).catch(() => undefined);
      throw new HandlerError(
        `upload incomplete: received ${state.loaded} of ${state.total} bytes`,
        'size_mismatch',
      );
    }
    try {
      if (state.permissions !== undefined) {
        await this.client.fsetstat(state.handle, { permissions: state.permissions });
      }
      await this.client.closeHandle(state.handle);
      if (state.writePath !== state.path) {
        await this.client.renameOverwrite(state.writePath, state.path);
      }
    } catch (err) {
      await this.client.closeHandle(state.handle).catch(() => undefined);
      // Remove only the temp file; a direct (non-overwrite) destination
      // already holds the complete upload even if closing it reported an
      // error, and the preserveSource case must keep the temp file as the
      // only copy of the data.
      if (state.writePath !== state.path
        && !(err instanceof SftpError && err.preserveSource)) {
        await this.client.remove(state.writePath).catch(() => undefined);
      }
      throw err;
    }
    this.reply(id, { size: state.loaded });
  }

  private async cancelUpload(id: string): Promise<void> {
    const state = this.transfer;
    if (state?.kind === 'upload') {
      state.cancelled = true;
      if (this.transfer === state) this.transfer = null;
      // Reply without waiting for queued chunk writes to drain; discard
      // runs after the chain settles so it cannot race an in-flight write.
      void state.chain
        .then(() => this.discardUpload(state))
        .catch(() => undefined);
    }
    this.reply(id, {});
  }

  /** Close the upload handle and remove the partial/temp file. writePath
   *  is either our temp file or a destination we created exclusively, so
   *  removing it can never delete somebody else's data. If the open never
   *  completed there is nothing of ours on disk yet. */
  private async discardUpload(state: UploadState): Promise<void> {
    if (!state.opened) return;
    state.opened = false;
    await this.client.closeHandle(state.handle).catch(() => undefined);
    await this.client.remove(state.writePath).catch(() => undefined);
  }

  // -------------------------------------------------------------------------
  // Download.
  // -------------------------------------------------------------------------

  private async downloadStart(
    msg: Extract<SftpClientMessage, { op: 'download' }>,
  ): Promise<void> {
    const path = this.checkPath(msg.path);
    if (this.transfer) {
      throw new HandlerError('another transfer is already in progress', 'busy');
    }
    const state: DownloadState = { kind: 'download', id: msg.id, cancelled: false };
    this.transfer = state;
    // The transfer itself runs in the background so that downloadCancel (a
    // separate message) can be processed while data is flowing. Terminal
    // events are reported under the download request's id.
    void this.runDownload(state, path).catch(() => undefined);
  }

  private async runDownload(state: DownloadState, path: string): Promise<void> {
    let handle: Uint8Array | null = null;
    try {
      const attrs = await this.client.stat(path);
      if (attrs.kind !== 'file') {
        throw new HandlerError('not a regular file', 'not_file');
      }
      if (attrs.size > MAX_TRANSFER_BYTES) {
        throw new HandlerError(
          `file is larger than the ${MAX_TRANSFER_BYTES}-byte transfer limit`, 'too_large',
        );
      }
      handle = await this.client.open(path, { read: true });
      const name = path.slice(path.lastIndexOf('/') + 1) || path;
      this.sendJson({ id: state.id, op: 'downloadStart', size: attrs.size, name });

      // Prefetch a window of chunks but send strictly in order; a cancel
      // drops everything still in flight.
      let offset = 0;
      let sent = 0;
      const inFlight = new Map<number, Promise<Uint8Array | null>>();
      const launch = (at: number): void => {
        const promise = this.readRange(handle as Uint8Array, at, SFTP_CHUNK_BYTES);
        // Avoid unhandled rejections for chunks abandoned by a cancel; the
        // awaited copy below still observes the failure.
        promise.catch(() => undefined);
        inFlight.set(at, promise);
      };
      while (offset < attrs.size && inFlight.size < DOWNLOAD_PIPELINE) {
        launch(offset);
        offset += SFTP_CHUNK_BYTES;
      }
      while (inFlight.size > 0) {
        if (state.cancelled) throw new HandlerError('download cancelled', 'cancelled');
        const at = Math.min(...inFlight.keys());
        const chunk = await inFlight.get(at);
        inFlight.delete(at);
        if (state.cancelled) throw new HandlerError('download cancelled', 'cancelled');
        if (chunk && chunk.length > 0) {
          sent += chunk.length;
          if (sent > MAX_TRANSFER_BYTES) {
            throw new HandlerError('file grew beyond the transfer limit', 'too_large');
          }
          this.sendBinary(chunk);
        }
        if (offset < attrs.size) {
          launch(offset);
          offset += SFTP_CHUNK_BYTES;
        }
      }
      this.sendJson({ id: state.id, op: 'downloadDone' });
    } catch (err) {
      this.replyError(state.id, err);
    } finally {
      if (handle) await this.client.closeHandle(handle).catch(() => undefined);
      if (this.transfer === state) this.transfer = null;
    }
  }

  /** Read exactly `length` bytes at `offset` unless EOF intervenes. */
  private async readRange(
    handle: Uint8Array,
    offset: number,
    length: number,
  ): Promise<Uint8Array | null> {
    const pieces: Uint8Array[] = [];
    let got = 0;
    while (got < length) {
      const chunk = await this.client.read(handle, offset + got, length - got);
      if (chunk === null || chunk.length === 0) break;
      pieces.push(chunk);
      got += chunk.length;
    }
    if (pieces.length === 0) return null;
    if (pieces.length === 1) return pieces[0];
    const out = new Uint8Array(got);
    let at = 0;
    for (const piece of pieces) { out.set(piece, at); at += piece.length; }
    return out;
  }

  private async cancelDownload(id: string): Promise<void> {
    const state = this.transfer;
    if (state?.kind === 'download') state.cancelled = true;
    this.reply(id, {});
  }

  // -------------------------------------------------------------------------
  // Helpers.
  // -------------------------------------------------------------------------

  private checkPath(path: unknown): string {
    if (typeof path !== 'string' || path.length === 0 || path.length > MAX_PATH_LENGTH) {
      throw new HandlerError('invalid path', 'bad_request');
    }
    if (path.includes('\0')) {
      throw new HandlerError('invalid path', 'bad_request');
    }
    return path;
  }

  private reply(id: string, fields: Record<string, unknown>): void {
    this.sendJson({ id, ok: true, ...fields });
  }

  private replyError(id: string | null, err: unknown): void {
    if (err instanceof HandlerError) {
      this.sendJson({ id, ok: false, error: err.message, code: err.code, ...err.extra });
    } else if (err instanceof SftpError) {
      // SftpError messages are status explanations (plus, for the atomic
      // rename fallback, the temp path holding the user's data) — safe and
      // useful to show. Anything else is an internal detail: hide it.
      this.sendJson({ id, ok: false, error: err.message, code: err.code });
    } else {
      this.sendJson({ id, ok: false, error: 'internal error', code: 'internal' });
    }
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

function base64ToBytes(value: unknown): Uint8Array {
  if (typeof value !== 'string' || value.length > Math.ceil(MAX_EDIT_BYTES / 3) * 4 + 4) {
    throw new HandlerError('invalid content', 'bad_request');
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch {
    throw new HandlerError('invalid content encoding', 'bad_request');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
