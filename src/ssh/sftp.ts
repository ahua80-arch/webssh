// SFTP version 3 client (draft-ietf-secsh-filexfer-02) over an SSH channel.
//
// Written from the protocol draft. One instance owns one channel whose
// subsystem has already been requested as "sftp" by the caller; call init()
// before any other operation. Requests may be issued concurrently; replies
// are matched by request id.

import type { SSHChannel } from './client.ts';
import type { SftpEntry } from '../shared/protocol';

// Packet types (client -> server).
const FXP_INIT = 1;
const FXP_OPEN = 3;
const FXP_CLOSE = 4;
const FXP_READ = 5;
const FXP_WRITE = 6;
const FXP_LSTAT = 7;
const FXP_FSTAT = 8;
const FXP_SETSTAT = 9;
const FXP_FSETSTAT = 10;
const FXP_OPENDIR = 11;
const FXP_READDIR = 12;
const FXP_REMOVE = 13;
const FXP_MKDIR = 14;
const FXP_RMDIR = 15;
const FXP_REALPATH = 16;
const FXP_STAT = 17;
const FXP_RENAME = 18;
const FXP_EXTENDED = 200;

// Packet types (server -> client).
const FXP_VERSION = 2;
const FXP_STATUS = 101;
const FXP_HANDLE = 102;
const FXP_DATA = 103;
const FXP_NAME = 104;
const FXP_ATTRS = 105;

// Status codes.
const FX_OK = 0;
const FX_EOF = 1;

// Open pflags.
const FXF_READ = 0x00000001;
const FXF_WRITE = 0x00000002;
const FXF_APPEND = 0x00000004;
const FXF_CREAT = 0x00000008;
const FXF_TRUNC = 0x00000010;
const FXF_EXCL = 0x00000020;

// Attribute flags.
const ATTR_SIZE = 0x00000001;
const ATTR_UIDGID = 0x00000002;
const ATTR_PERMISSIONS = 0x00000004;
const ATTR_ACMODTIME = 0x00000008;
const ATTR_EXTENDED = 0x80000000;

const POSIX_RENAME_EXTENSION = 'posix-rename@openssh.com';

/** Largest single packet we accept from the server (length field value). */
export const MAX_SFTP_PACKET_BYTES = 2 * 1024 * 1024;
/** Chunk size for READ/WRITE requests; small enough for any server. */
export const SFTP_CHUNK_BYTES = 32 * 1024;
const PIPELINE_WINDOW = 8;
const DEFAULT_REQUEST_TIMEOUT_MS = 60_000;

const STATUS_CODE_NAMES: Record<number, string> = {
  0: 'ok',
  1: 'eof',
  2: 'no_such_file',
  3: 'permission_denied',
  4: 'failure',
  5: 'bad_message',
  6: 'no_connection',
  7: 'connection_lost',
  8: 'op_unsupported',
};

const STATUS_CODE_TEXT: Record<number, string> = {
  0: 'success',
  1: 'end of file',
  2: 'no such file or directory',
  3: 'permission denied',
  4: 'operation failed',
  5: 'bad message',
  6: 'no connection',
  7: 'connection lost',
  8: 'operation not supported',
};

/** Map a numeric SSH_FX_* status code to a stable machine-readable name. */
export function statusCodeName(statusCode: number): string {
  return STATUS_CODE_NAMES[statusCode] ?? `status_${statusCode}`;
}

export class SftpError extends Error {
  /** Machine-readable code: a statusCodeName() value, or a local code such
   *  as 'timeout', 'protocol', 'too_large', 'closed'. */
  readonly code: string;
  /** Numeric SSH_FX_* code when the error came from a STATUS reply. */
  readonly statusCode?: number;
  /** Set when a failed atomic replace left the only copy of the new data in
   *  a temporary file that must not be cleaned up automatically. */
  readonly preserveSource?: boolean;

  constructor(message: string, code: string, statusCode?: number, preserveSource?: boolean) {
    super(message);
    this.name = 'SftpError';
    this.code = code;
    this.statusCode = statusCode;
    this.preserveSource = preserveSource;
  }
}

/** Build an SftpError from a STATUS reply's code and server message. */
export function statusError(statusCode: number, serverMessage: string): SftpError {
  const text = STATUS_CODE_TEXT[statusCode] ?? `SFTP status ${statusCode}`;
  // Server messages are untrusted display text: strip control characters and
  // cap the length before they can reach the UI.
  const detail = serverMessage.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 200);
  const message = detail && detail.toLowerCase() !== text ? `${text}: ${detail}` : text;
  return new SftpError(message, statusCodeName(statusCode), statusCode);
}

export type SftpKind = 'file' | 'directory' | 'symlink' | 'other';

export interface SftpAttrs {
  size: number;
  mtime: number; // seconds since epoch; 0 when the server omitted it
  atime?: number;
  permissions: number; // raw mode bits including file type; 0 when omitted
  uid?: number;
  gid?: number;
  kind: SftpKind;
}

export interface SftpOpenOptions {
  read?: boolean;
  write?: boolean;
  append?: boolean;
  create?: boolean;
  truncate?: boolean;
  exclusive?: boolean;
}

export interface SftpSetStat {
  permissions?: number;
  atime?: number;
  mtime?: number;
}

// ---------------------------------------------------------------------------
// Pure wire codecs (exported for tests).
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function encodeUint32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0);
  return out;
}

export function encodeUint64(value: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

/** Decode a uint64 as a Number. Values above 2^53 lose integer precision,
 *  which is acceptable here: file sizes that large exceed every limit this
 *  client enforces long before precision matters. */
export function decodeUint64(bytes: Uint8Array, offset = 0): { value: number; bytesRead: number } {
  if (offset + 8 > bytes.length) throw new SftpError('truncated uint64', 'protocol');
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
  return { value: Number(view.getBigUint64(0)), bytesRead: 8 };
}

/** Encode an SFTP "string": uint32 length followed by UTF-8 bytes. */
export function encodeString(value: string): Uint8Array {
  return encodeBytes(textEncoder.encode(value));
}

/** Encode an SFTP "string" from raw bytes (handles, file data). */
export function encodeBytes(value: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + value.length);
  new DataView(out.buffer).setUint32(0, value.length);
  out.set(value, 4);
  return out;
}

export function decodeString(
  bytes: Uint8Array,
  offset = 0,
): { value: string; bytesRead: number } {
  const raw = decodeBytes(bytes, offset);
  return { value: textDecoder.decode(raw.value), bytesRead: raw.bytesRead };
}

export function decodeBytes(
  bytes: Uint8Array,
  offset = 0,
): { value: Uint8Array; bytesRead: number } {
  if (offset + 4 > bytes.length) throw new SftpError('truncated string length', 'protocol');
  const length = new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0);
  if (offset + 4 + length > bytes.length) {
    throw new SftpError('string length exceeds packet', 'protocol');
  }
  return { value: bytes.slice(offset + 4, offset + 4 + length), bytesRead: 4 + length };
}

export function kindFromPermissions(permissions: number): SftpKind {
  switch (permissions & 0o170000) {
    case 0o100000: return 'file';
    case 0o040000: return 'directory';
    case 0o120000: return 'symlink';
    default: return 'other';
  }
}

export function encodeAttrs(attrs: {
  size?: number;
  uid?: number;
  gid?: number;
  permissions?: number;
  atime?: number;
  mtime?: number;
}): Uint8Array {
  let flags = 0;
  const parts: Uint8Array[] = [];
  if (attrs.size !== undefined) { flags |= ATTR_SIZE; parts.push(encodeUint64(attrs.size)); }
  if (attrs.uid !== undefined || attrs.gid !== undefined) {
    flags |= ATTR_UIDGID;
    parts.push(encodeUint32(attrs.uid ?? 0), encodeUint32(attrs.gid ?? 0));
  }
  if (attrs.permissions !== undefined) {
    flags |= ATTR_PERMISSIONS;
    parts.push(encodeUint32(attrs.permissions));
  }
  if (attrs.atime !== undefined || attrs.mtime !== undefined) {
    flags |= ATTR_ACMODTIME;
    parts.push(encodeUint32(attrs.atime ?? 0), encodeUint32(attrs.mtime ?? 0));
  }
  return concatBytes([encodeUint32(flags), ...parts]);
}

export function decodeAttrs(
  bytes: Uint8Array,
  offset = 0,
): { attrs: SftpAttrs; bytesRead: number } {
  const reader = new PacketReader(bytes.subarray(offset));
  const flags = reader.uint32();
  const attrs: SftpAttrs = { size: 0, mtime: 0, permissions: 0, kind: 'other' };
  if (flags & ATTR_SIZE) attrs.size = reader.uint64();
  if (flags & ATTR_UIDGID) { attrs.uid = reader.uint32(); attrs.gid = reader.uint32(); }
  if (flags & ATTR_PERMISSIONS) attrs.permissions = reader.uint32();
  if (flags & ATTR_ACMODTIME) { attrs.atime = reader.uint32(); attrs.mtime = reader.uint32(); }
  if (flags & ATTR_EXTENDED) {
    const count = reader.uint32();
    for (let i = 0; i < count; i++) { reader.string(); reader.string(); }
  }
  attrs.kind = kindFromPermissions(attrs.permissions);
  return { attrs, bytesRead: reader.offset };
}

/** Frame one packet: uint32 length (type byte + payload), type, payload. */
export function encodePacket(type: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  new DataView(out.buffer).setUint32(0, payload.length + 1);
  out[4] = type;
  out.set(payload, 5);
  return out;
}

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

/** Sequential reader over one packet payload; throws SftpError('protocol')
 *  on any overrun so malformed server packets cannot read out of bounds. */
export class PacketReader {
  offset = 0;
  private readonly bytes: Uint8Array;
  constructor(bytes: Uint8Array) { this.bytes = bytes; }

  get remaining(): number { return this.bytes.length - this.offset; }

  uint8(): number {
    if (this.remaining < 1) throw new SftpError('truncated packet', 'protocol');
    return this.bytes[this.offset++];
  }

  uint32(): number {
    if (this.remaining < 4) throw new SftpError('truncated packet', 'protocol');
    const value = new DataView(
      this.bytes.buffer, this.bytes.byteOffset + this.offset, 4,
    ).getUint32(0);
    this.offset += 4;
    return value;
  }

  uint64(): number {
    const { value, bytesRead } = decodeUint64(this.bytes, this.offset);
    this.offset += bytesRead;
    return value;
  }

  bytesField(): Uint8Array {
    const { value, bytesRead } = decodeBytes(this.bytes, this.offset);
    this.offset += bytesRead;
    return value;
  }

  string(): string {
    const { value, bytesRead } = decodeString(this.bytes, this.offset);
    this.offset += bytesRead;
    return value;
  }

  attrs(): SftpAttrs {
    const { attrs, bytesRead } = decodeAttrs(this.bytes, this.offset);
    this.offset += bytesRead;
    return attrs;
  }
}

/** Temporary sibling path used for atomic replaces: same directory as the
 *  target so the final rename stays on one filesystem. */
export function tempPathFor(path: string): string {
  const slash = path.lastIndexOf('/');
  const dir = slash >= 0 ? path.slice(0, slash + 1) : '';
  const random = crypto.getRandomValues(new Uint8Array(8));
  const suffix = [...random].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${dir}.webssh-tmp-${suffix}`;
}

// ---------------------------------------------------------------------------
// Client.
// ---------------------------------------------------------------------------

interface PendingRequest {
  resolve: (response: { type: number; reader: PacketReader }) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout> | null;
}

export class SFTPClient {
  private buffer: Uint8Array = new Uint8Array(0);
  private readonly pending = new Map<number, PendingRequest>();
  private nextId = 1;
  private closed = false;
  private initPromise: Promise<{ version: number; extensions: Record<string, string> }> | null = null;
  private initPending: {
    resolve: (info: { version: number; extensions: Record<string, string> }) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout> | null;
  } | null = null;
  private extensions: Record<string, string> = {};
  private readonly requestTimeoutMs: number;

  private readonly channel: SSHChannel;

  constructor(channel: SSHChannel, options: { requestTimeoutMs?: number } = {}) {
    this.channel = channel;
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    channel.onData = (data: Uint8Array) => this.onData(data);
    channel.onClose = () => this.onChannelClose();
  }

  /** Handshake. Idempotent: concurrent and repeat calls share one result. */
  init(): Promise<{ version: number; extensions: Record<string, string> }> {
    if (this.initPromise) return this.initPromise;
    this.initPromise = (async () => {
      if (this.closed) throw new SftpError('SFTP channel is closed', 'closed');
      const result = new Promise<{ version: number; extensions: Record<string, string> }>(
        (resolve, reject) => {
          const timer = this.requestTimeoutMs > 0
            ? setTimeout(() => {
                this.initPending = null;
                reject(new SftpError('SFTP handshake timed out', 'timeout'));
              }, this.requestTimeoutMs)
            : null;
          this.initPending = { resolve, reject, timer };
        },
      );
      try {
        await this.channel.send(encodePacket(FXP_INIT, encodeUint32(3)));
      } catch (err) {
        const pending = this.initPending;
        this.initPending = null;
        if (pending?.timer) clearTimeout(pending.timer);
        pending?.reject(err instanceof Error ? err : new Error(String(err)));
      }
      const info = await result;
      this.extensions = info.extensions;
      return info;
    })();
    // A failed handshake may be retried by a later init() call.
    this.initPromise.catch(() => { this.initPromise = null; });
    return this.initPromise;
  }

  /** Close the channel and reject every pending request. Idempotent. */
  dispose(): void {
    if (this.closed) return;
    this.closed = true;
    this.rejectAll(new SftpError('SFTP channel is closed', 'closed'));
    try { this.channel.close(); } catch { /* already gone */ }
  }

  async realpath(path: string): Promise<string> {
    const { type, reader } = await this.request(FXP_REALPATH, [encodeString(path)]);
    this.expectType(type, FXP_NAME, reader);
    const count = reader.uint32();
    if (count < 1) throw new SftpError('empty realpath reply', 'protocol');
    return reader.string();
  }

  async list(path: string): Promise<SftpEntry[]> {
    const handle = await this.openDir(path);
    const entries: SftpEntry[] = [];
    try {
      for (;;) {
        const { type, reader } = await this.request(FXP_READDIR, [encodeBytes(handle)]);
        if (type === FXP_STATUS) {
          const status = this.readStatus(reader);
          if (status === FX_EOF) break;
          throw this.statusFromReader(status, reader);
        }
        this.expectType(type, FXP_NAME, reader);
        const count = reader.uint32();
        for (let i = 0; i < count; i++) {
          const name = reader.string();
          reader.string(); // longname, display only
          const attrs = reader.attrs();
          if (name === '.' || name === '..') continue;
          entries.push({
            name,
            kind: attrs.kind,
            size: attrs.size,
            mtime: attrs.mtime,
            permissions: attrs.permissions,
          });
        }
      }
    } finally {
      await this.closeHandle(handle).catch(() => undefined);
    }
    return entries;
  }

  stat(path: string): Promise<SftpAttrs> {
    return this.statLike(FXP_STAT, path);
  }

  lstat(path: string): Promise<SftpAttrs> {
    return this.statLike(FXP_LSTAT, path);
  }

  async open(
    path: string,
    options: SftpOpenOptions,
    permissions = 0o644,
  ): Promise<Uint8Array> {
    let pflags = 0;
    if (options.read) pflags |= FXF_READ;
    if (options.write) pflags |= FXF_WRITE;
    if (options.append) pflags |= FXF_APPEND;
    if (options.create) pflags |= FXF_CREAT;
    if (options.truncate) pflags |= FXF_TRUNC;
    if (options.exclusive) pflags |= FXF_EXCL;
    const attrs = options.create ? encodeAttrs({ permissions }) : encodeAttrs({});
    const { type, reader } = await this.request(FXP_OPEN, [
      encodeString(path), encodeUint32(pflags), attrs,
    ]);
    this.expectType(type, FXP_HANDLE, reader);
    return reader.bytesField();
  }

  /** Read up to `length` bytes at `offset`; null at end of file. A short
   *  (non-null) result does not imply EOF. */
  async read(handle: Uint8Array, offset: number, length: number): Promise<Uint8Array | null> {
    const { type, reader } = await this.request(FXP_READ, [
      encodeBytes(handle), encodeUint64(offset), encodeUint32(length),
    ]);
    if (type === FXP_STATUS) {
      const status = this.readStatus(reader);
      if (status === FX_EOF) return null;
      throw this.statusFromReader(status, reader);
    }
    this.expectType(type, FXP_DATA, reader);
    return reader.bytesField();
  }

  /** Write all of `data` at `offset`, split into chunk-sized WRITE requests
   *  issued with a small pipeline window. */
  async write(handle: Uint8Array, offset: number, data: Uint8Array): Promise<void> {
    const chunks: { offset: number; data: Uint8Array }[] = [];
    for (let i = 0; i < data.length; i += SFTP_CHUNK_BYTES) {
      chunks.push({ offset: offset + i, data: data.subarray(i, i + SFTP_CHUNK_BYTES) });
    }
    await this.pipeline(chunks, async (chunk) => {
      const { type, reader } = await this.request(FXP_WRITE, [
        encodeBytes(handle), encodeUint64(chunk.offset), encodeBytes(chunk.data),
      ]);
      this.expectOk(type, reader);
    });
  }

  async closeHandle(handle: Uint8Array): Promise<void> {
    const { type, reader } = await this.request(FXP_CLOSE, [encodeBytes(handle)]);
    this.expectOk(type, reader);
  }

  async fstat(handle: Uint8Array): Promise<SftpAttrs> {
    const { type, reader } = await this.request(FXP_FSTAT, [encodeBytes(handle)]);
    this.expectType(type, FXP_ATTRS, reader);
    return reader.attrs();
  }

  async fsetstat(handle: Uint8Array, attrs: SftpSetStat): Promise<void> {
    const { type, reader } = await this.request(FXP_FSETSTAT, [
      encodeBytes(handle), encodeAttrs(attrs),
    ]);
    this.expectOk(type, reader);
  }

  /** Read a whole file, refusing anything larger than `maxBytes`. The size
   *  is checked via fstat first and again while reading, so a file that
   *  grows mid-read still cannot exceed the cap in memory. */
  async readFile(path: string, maxBytes: number): Promise<Uint8Array> {
    const handle = await this.open(path, { read: true });
    try {
      const { size } = await this.fstat(handle);
      if (size > maxBytes) {
        throw new SftpError(`file is larger than ${maxBytes} bytes`, 'too_large');
      }
      if (size === 0) {
        // Empty file, or a special file reporting size 0: read sequentially
        // until EOF, enforcing the cap as bytes arrive.
        const parts: Uint8Array[] = [];
        let total = 0;
        for (;;) {
          const chunk = await this.read(handle, total, SFTP_CHUNK_BYTES);
          if (chunk === null || chunk.length === 0) break;
          total += chunk.length;
          if (total > maxBytes) {
            throw new SftpError(`file is larger than ${maxBytes} bytes`, 'too_large');
          }
          parts.push(chunk);
        }
        return concatBytes(parts);
      }
      const ranges: { offset: number; length: number }[] = [];
      for (let offset = 0; offset < size; offset += SFTP_CHUNK_BYTES) {
        ranges.push({ offset, length: Math.min(SFTP_CHUNK_BYTES, size - offset) });
      }
      const parts = await this.pipeline(ranges, async (range) => {
        // One range may need several READs if the server answers short.
        const pieces: Uint8Array[] = [];
        let got = 0;
        while (got < range.length) {
          const chunk = await this.read(handle, range.offset + got, range.length - got);
          if (chunk === null || chunk.length === 0) break; // file shrank
          pieces.push(chunk);
          got += chunk.length;
        }
        return concatBytes(pieces);
      });
      return concatBytes(parts);
    } finally {
      await this.closeHandle(handle).catch(() => undefined);
    }
  }

  /** Replace `path` with `data` atomically: write a temporary sibling file,
   *  set its permissions, then rename over the target. Readers never see a
   *  half-written file, and a failure leaves the original untouched (except
   *  for the documented non-atomic fallback in renameOverwrite). */
  async writeFileAtomic(path: string, data: Uint8Array, permissions?: number): Promise<void> {
    let lastError: Error | null = null;
    for (let attempt = 0; attempt < 4; attempt++) {
      const tempPath = tempPathFor(path);
      let handle: Uint8Array;
      try {
        handle = await this.open(
          tempPath, { write: true, create: true, exclusive: true }, 0o600,
        );
      } catch (err) {
        // Exclusive-create collision with a leftover temp file: pick a new
        // random name. Any other failure (missing directory, permission)
        // would fail identically on retry, so surface it at once.
        lastError = err instanceof Error ? err : new Error(String(err));
        if (err instanceof SftpError && err.code === 'failure') continue;
        throw lastError;
      }
      try {
        await this.write(handle, 0, data);
        if (permissions !== undefined) {
          await this.fsetstat(handle, { permissions: permissions & 0o7777 });
        }
        await this.closeHandle(handle);
      } catch (err) {
        await this.closeHandle(handle).catch(() => undefined);
        await this.remove(tempPath).catch(() => undefined);
        throw err;
      }
      try {
        await this.renameOverwrite(tempPath, path);
      } catch (err) {
        if (!(err instanceof SftpError && err.preserveSource)) {
          await this.remove(tempPath).catch(() => undefined);
        }
        throw err;
      }
      return;
    }
    throw lastError ?? new SftpError('could not create temporary file', 'failure');
  }

  /** Create an empty file, failing if it already exists. */
  async createFileExclusive(path: string): Promise<void> {
    const handle = await this.open(
      path, { write: true, create: true, exclusive: true }, 0o644,
    );
    await this.closeHandle(handle);
  }

  async remove(path: string): Promise<void> {
    const { type, reader } = await this.request(FXP_REMOVE, [encodeString(path)]);
    this.expectOk(type, reader);
  }

  async mkdir(path: string, permissions = 0o755): Promise<void> {
    const { type, reader } = await this.request(FXP_MKDIR, [
      encodeString(path), encodeAttrs({ permissions }),
    ]);
    this.expectOk(type, reader);
  }

  async rmdir(path: string): Promise<void> {
    const { type, reader } = await this.request(FXP_RMDIR, [encodeString(path)]);
    this.expectOk(type, reader);
  }

  /** Plain SSH_FXP_RENAME. Per the draft this fails when the target exists
   *  (some servers overwrite anyway); use renameOverwrite to replace. */
  async rename(from: string, to: string): Promise<void> {
    const { type, reader } = await this.request(FXP_RENAME, [
      encodeString(from), encodeString(to),
    ]);
    this.expectOk(type, reader);
  }

  /** Rename `from` over `to`, replacing an existing target.
   *
   *  Preferred path is the posix-rename@openssh.com extension, which is a
   *  true atomic rename(2). Without it we first try plain rename (OpenSSH
   *  servers overwrite despite the draft). Only if that fails *and* the
   *  target exists do we fall back to remove-then-rename. That fallback is
   *  NOT atomic: there is a window where the target is missing, and if the
   *  second rename also fails the data survives only in the source file, so
   *  the thrown error carries preserveSource and names the source path for
   *  manual recovery instead of letting callers delete it as cleanup. */
  async renameOverwrite(from: string, to: string): Promise<void> {
    if (POSIX_RENAME_EXTENSION in this.extensions) {
      const { type, reader } = await this.request(FXP_EXTENDED, [
        encodeString(POSIX_RENAME_EXTENSION), encodeString(from), encodeString(to),
      ]);
      this.expectOk(type, reader);
      return;
    }
    try {
      await this.rename(from, to);
      return;
    } catch (renameError) {
      let targetExists = false;
      try {
        await this.lstat(to);
        targetExists = true;
      } catch (err) {
        if (!(err instanceof SftpError && err.code === 'no_such_file')) throw renameError;
      }
      if (!targetExists) throw renameError;
      await this.remove(to);
      try {
        await this.rename(from, to);
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        throw new SftpError(
          `rename failed after removing the original file; new data kept at ${from} (${detail})`,
          err instanceof SftpError ? err.code : 'failure',
          err instanceof SftpError ? err.statusCode : undefined,
          true,
        );
      }
    }
  }

  async setstat(path: string, attrs: SftpSetStat): Promise<void> {
    const { type, reader } = await this.request(FXP_SETSTAT, [
      encodeString(path), encodeAttrs(attrs),
    ]);
    this.expectOk(type, reader);
  }

  // -------------------------------------------------------------------------
  // Internals.
  // -------------------------------------------------------------------------

  private async openDir(path: string): Promise<Uint8Array> {
    const { type, reader } = await this.request(FXP_OPENDIR, [encodeString(path)]);
    this.expectType(type, FXP_HANDLE, reader);
    return reader.bytesField();
  }

  private async statLike(type: number, path: string): Promise<SftpAttrs> {
    const response = await this.request(type, [encodeString(path)]);
    this.expectType(response.type, FXP_ATTRS, response.reader);
    return response.reader.attrs();
  }

  /** Run `fn` over items with at most PIPELINE_WINDOW in flight, preserving
   *  result order. First failure rejects; in-flight requests still settle. */
  private async pipeline<T, R>(items: T[], fn: (item: T) => Promise<R>): Promise<R[]> {
    const results = new Array<R>(items.length);
    let next = 0;
    const workers = Array.from(
      { length: Math.min(PIPELINE_WINDOW, items.length) },
      async () => {
        while (next < items.length) {
          const index = next++;
          results[index] = await fn(items[index]);
        }
      },
    );
    await Promise.all(workers);
    return results;
  }

  private request(
    type: number,
    payloadParts: Uint8Array[],
  ): Promise<{ type: number; reader: PacketReader }> {
    if (this.closed) {
      return Promise.reject(new SftpError('SFTP channel is closed', 'closed'));
    }
    const id = this.nextId;
    this.nextId = this.nextId >= 0x7fffffff ? 1 : this.nextId + 1;
    const packet = encodePacket(type, concatBytes([encodeUint32(id), ...payloadParts]));
    return new Promise((resolve, reject) => {
      const timer = this.requestTimeoutMs > 0
        ? setTimeout(() => {
            this.pending.delete(id);
            reject(new SftpError('SFTP request timed out', 'timeout'));
          }, this.requestTimeoutMs)
        : null;
      this.pending.set(id, { resolve, reject, timer });
      this.channel.send(packet).catch((err: unknown) => {
        const pending = this.pending.get(id);
        if (pending) {
          this.pending.delete(id);
          if (pending.timer) clearTimeout(pending.timer);
          pending.reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    });
  }

  private onData(data: Uint8Array): void {
    if (this.closed) return;
    this.buffer = this.buffer.length === 0 ? data.slice() : concatBytes([this.buffer, data]);
    for (;;) {
      if (this.buffer.length < 4) return;
      const length = new DataView(
        this.buffer.buffer, this.buffer.byteOffset, 4,
      ).getUint32(0);
      if (length < 1 || length > MAX_SFTP_PACKET_BYTES) {
        // Framing is unrecoverable; fail everything and drop the channel.
        const err = new SftpError(`invalid SFTP packet length ${length}`, 'protocol');
        this.closed = true;
        this.rejectAll(err);
        try { this.channel.close(); } catch { /* already gone */ }
        return;
      }
      if (this.buffer.length < 4 + length) return;
      const type = this.buffer[4];
      const payload = this.buffer.slice(5, 4 + length);
      this.buffer = this.buffer.slice(4 + length);
      this.dispatch(type, payload);
    }
  }

  private dispatch(type: number, payload: Uint8Array): void {
    if (type === FXP_VERSION && this.initPending) {
      const pending = this.initPending;
      this.initPending = null;
      if (pending.timer) clearTimeout(pending.timer);
      try {
        const reader = new PacketReader(payload);
        const version = reader.uint32();
        if (version < 3) {
          throw new SftpError(`unsupported SFTP version ${version}`, 'protocol');
        }
        const extensions: Record<string, string> = {};
        while (reader.remaining > 0) {
          const name = reader.string();
          extensions[name] = reader.string();
        }
        pending.resolve({ version, extensions });
      } catch (err) {
        pending.reject(err instanceof Error ? err : new Error(String(err)));
      }
      return;
    }
    if (payload.length < 4) return; // cannot carry a request id; ignore
    const id = new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0);
    const pending = this.pending.get(id);
    if (!pending) return; // late reply to a timed-out request; ignore
    this.pending.delete(id);
    if (pending.timer) clearTimeout(pending.timer);
    pending.resolve({ type, reader: new PacketReader(payload.subarray(4)) });
  }

  private onChannelClose(): void {
    if (this.closed) return;
    this.closed = true;
    this.rejectAll(new SftpError('SFTP channel closed', 'connection_lost'));
  }

  private rejectAll(err: Error): void {
    if (this.initPending) {
      if (this.initPending.timer) clearTimeout(this.initPending.timer);
      this.initPending.reject(err);
      this.initPending = null;
    }
    for (const pending of this.pending.values()) {
      if (pending.timer) clearTimeout(pending.timer);
      pending.reject(err);
    }
    this.pending.clear();
  }

  private readStatus(reader: PacketReader): number {
    return reader.uint32();
  }

  private statusFromReader(status: number, reader: PacketReader): SftpError {
    let message = '';
    try {
      if (reader.remaining >= 4) message = reader.string();
    } catch { /* message is optional display text */ }
    return statusError(status, message);
  }

  private expectOk(type: number, reader: PacketReader): void {
    if (type !== FXP_STATUS) {
      throw new SftpError(`unexpected SFTP reply type ${type}`, 'protocol');
    }
    const status = this.readStatus(reader);
    if (status !== FX_OK) throw this.statusFromReader(status, reader);
  }

  private expectType(type: number, expected: number, reader: PacketReader): void {
    if (type === FXP_STATUS) {
      const status = this.readStatus(reader);
      if (status !== FX_OK) throw this.statusFromReader(status, reader);
      throw new SftpError('unexpected empty SFTP reply', 'protocol');
    }
    if (type !== expected) {
      throw new SftpError(`unexpected SFTP reply type ${type}`, 'protocol');
    }
  }
}
