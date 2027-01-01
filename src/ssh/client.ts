// Self-written SSH 2.0 client (RFC 4251-4254) over an abstract byte-stream
// socket, so the same code runs on Cloudflare Workers connect() sockets and
// on Node net sockets (see scripts/itest-ssh.ts).
//
// Supported:
//   KEX        curve25519-sha256, ecdh-sha2-nistp256/384/521
//              (strict-KEX marker advertised; sequence numbers reset after
//              the initial NEWKEYS when the server also supports it)
//   Host keys  ssh-ed25519, ecdsa-sha2-nistp256/384/521, rsa-sha2-256/512
//   Ciphers    aes256/128-gcm@openssh.com, aes256/128-ctr
//   MACs       hmac-sha2-256/512 and their etm variants
//   Auth       none probe, password, keyboard-interactive (single prompt),
//              publickey with unencrypted openssh-key-v1 keys
//   Channels   session channels with window flow control, pty/shell/
//              subsystem requests, window-change, exit-status
//   Rekey      server-initiated rekey is completed in place; outgoing
//              non-KEX packets are held until it finishes

import {
  Reader,
  Writer,
  randomBytes,
  utf8Decode,
  utf8Encode,
} from './encoding.ts';
import {
  hostKeyFingerprint,
  parseOpenSSHPrivateKey,
  verifyHostKeySignature,
  type ParsedPrivateKey,
} from './keys.ts';
import {
  PacketDecoder,
  PacketEncoder,
  cipherInfo,
  deriveDirectionKeys,
} from './transport.ts';
import { digestBytes, subtle } from './webcrypto.ts';

export interface SocketAdapter {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close(): void;
}

export interface HostKeyInfo {
  fingerprint: string;
  hostKeyType: string;
}

export interface SSHClientOptions {
  hostKeyVerifier: (info: HostKeyInfo) => Promise<boolean>;
  onClose?: (reason?: string) => void;
  /** Per-packet wait limit during version exchange and KEX. Default 30s. */
  connectTimeoutMs?: number;
  /** Per-packet wait limit during authentication. Default 60s. */
  authTimeoutMs?: number;
  /** keepalive@openssh.com interval; 0 disables. Default 30s. */
  keepaliveIntervalMs?: number;
}

export interface SSHConnectConfig {
  username: string;
  authMethod: 'password' | 'publickey';
  password?: string;
  privateKey?: string;
}

export interface SSHChannel {
  readonly id: number;
  send(data: Uint8Array): Promise<void>;
  onData: ((data: Uint8Array) => void) | null;
  onClose: (() => void) | null;
  requestPty(cols: number, rows: number, term: string): Promise<void>;
  requestShell(): Promise<void>;
  requestSubsystem(name: string): Promise<void>;
  windowChange(cols: number, rows: number): void;
  close(): void;
  /** Exit status reported by the server, when it sends one. */
  readonly exitStatus?: number | null;
  onExitStatus?: ((status: number) => void) | null;
  /** Half-close: signal EOF without closing the channel. */
  sendEof?: () => void;
}

export class SSHError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SSHError';
  }
}

const MSG = {
  DISCONNECT: 1,
  IGNORE: 2,
  UNIMPLEMENTED: 3,
  DEBUG: 4,
  SERVICE_REQUEST: 5,
  SERVICE_ACCEPT: 6,
  EXT_INFO: 7,
  KEXINIT: 20,
  NEWKEYS: 21,
  KEX_ECDH_INIT: 30,
  KEX_ECDH_REPLY: 31,
  USERAUTH_REQUEST: 50,
  USERAUTH_FAILURE: 51,
  USERAUTH_SUCCESS: 52,
  USERAUTH_BANNER: 53,
  // 60/61 are context dependent: PK_OK / password-change / info-request,
  // and info-response.
  USERAUTH_PK_OK_OR_INFO: 60,
  USERAUTH_INFO_RESPONSE: 61,
  GLOBAL_REQUEST: 80,
  REQUEST_SUCCESS: 81,
  REQUEST_FAILURE: 82,
  CHANNEL_OPEN: 90,
  CHANNEL_OPEN_CONFIRMATION: 91,
  CHANNEL_OPEN_FAILURE: 92,
  CHANNEL_WINDOW_ADJUST: 93,
  CHANNEL_DATA: 94,
  CHANNEL_EXTENDED_DATA: 95,
  CHANNEL_EOF: 96,
  CHANNEL_CLOSE: 97,
  CHANNEL_REQUEST: 98,
  CHANNEL_SUCCESS: 99,
  CHANNEL_FAILURE: 100,
} as const;

const CLIENT_VERSION = 'SSH-2.0-webssh_1.0';
const INITIAL_WINDOW = 2 * 1024 * 1024;
const MAX_CHANNEL_PACKET = 32768;
const STRICT_KEX_CLIENT = 'kex-strict-c-v00@openssh.com';
const STRICT_KEX_SERVER = 'kex-strict-s-v00@openssh.com';

const KEX_ALGORITHMS = [
  'curve25519-sha256',
  // Pre-RFC name for the identical exchange; some servers only offer this.
  'curve25519-sha256@libssh.org',
  'ecdh-sha2-nistp256',
  'ecdh-sha2-nistp384',
  'ecdh-sha2-nistp521',
];
const HOST_KEY_ALGORITHMS = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'rsa-sha2-512',
  'rsa-sha2-256',
];
const CIPHER_ALGORITHMS = [
  'aes256-gcm@openssh.com',
  'aes128-gcm@openssh.com',
  'aes256-ctr',
  'aes128-ctr',
];
const MAC_ALGORITHMS = [
  'hmac-sha2-256-etm@openssh.com',
  'hmac-sha2-512-etm@openssh.com',
  'hmac-sha2-256',
  'hmac-sha2-512',
];

const ECDH_KEX: Record<string, { curve: string; hash: string; coordSize: number }> = {
  'ecdh-sha2-nistp256': { curve: 'P-256', hash: 'SHA-256', coordSize: 32 },
  'ecdh-sha2-nistp384': { curve: 'P-384', hash: 'SHA-384', coordSize: 48 },
  'ecdh-sha2-nistp521': { curve: 'P-521', hash: 'SHA-512', coordSize: 66 },
};

interface RuntimeSupport {
  x25519: boolean;
  ed25519: boolean;
}

let runtimeSupportPromise: Promise<RuntimeSupport> | null = null;
function probeRuntimeSupport(): Promise<RuntimeSupport> {
  if (!runtimeSupportPromise) {
    runtimeSupportPromise = (async () => {
      const probe = async (algorithm: Record<string, unknown>, usages: string[]) => {
        try {
          await subtle.generateKey(algorithm, false, usages);
          return true;
        } catch {
          return false;
        }
      };
      return {
        x25519: await probe({ name: 'X25519' }, ['deriveBits']),
        ed25519: await probe({ name: 'Ed25519' }, ['sign', 'verify']),
      };
    })();
  }
  return runtimeSupportPromise;
}

function sanitizeServerText(s: string): string {
  // Server-supplied descriptions end up in error messages; cap and strip
  // control characters so they cannot forge log/UI lines.
  return s.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 200).trim();
}

/** Growable byte buffer with a consume offset, for the inbound stream. */
class ByteBuffer {
  private buf = new Uint8Array(64 * 1024);
  private start = 0;
  private end = 0;

  get length(): number {
    return this.end - this.start;
  }

  append(chunk: Uint8Array): void {
    if (this.end + chunk.length > this.buf.length) {
      const needed = this.length + chunk.length;
      if (needed <= this.buf.length) {
        this.buf.copyWithin(0, this.start, this.end);
      } else {
        let capacity = this.buf.length * 2;
        while (capacity < needed) capacity *= 2;
        const next = new Uint8Array(capacity);
        next.set(this.buf.subarray(this.start, this.end));
        this.buf = next;
      }
      this.end = this.length;
      this.start = 0;
    }
    this.buf.set(chunk, this.end);
    this.end += chunk.length;
  }

  view(): Uint8Array {
    return this.buf.subarray(this.start, this.end);
  }

  consume(n: number): void {
    this.start += n;
    if (this.start === this.end) {
      this.start = 0;
      this.end = 0;
    }
  }

  /** Read one LF-terminated line (without CRLF), or null if incomplete. */
  readLine(maxLength: number): string | null {
    const view = this.view();
    const idx = view.indexOf(0x0a);
    if (idx === -1) {
      if (view.length > maxLength) throw new SSHError('server version line too long');
      return null;
    }
    if (idx > maxLength) throw new SSHError('server version line too long');
    let line = utf8Decode(view.slice(0, idx));
    if (line.endsWith('\r')) line = line.slice(0, -1);
    this.consume(idx + 1);
    return line;
  }
}

interface PendingSend {
  payload: Uint8Array;
  isKex: boolean;
  afterSend?: () => Promise<void> | void;
  resolve: () => void;
  reject: (err: Error) => void;
}

interface PendingReply {
  resolve: (payload: Uint8Array) => void;
  reject: (err: Error) => void;
}

export class SSHClient {
  private socket: SocketAdapter;
  private options: SSHClientOptions;
  private writer: WritableStreamDefaultWriter<Uint8Array>;
  private reader: ReadableStreamDefaultReader<Uint8Array>;

  private encoder = new PacketEncoder();
  private decoder = new PacketDecoder();
  private recvBuffer = new ByteBuffer();
  private dataWaiters: Array<() => void> = [];
  private readerDone = false;
  private closed = false;
  private closeReason: string | undefined;
  private onCloseFired = false;

  private sendQueue: PendingSend[] = [];
  private sendPumpRunning = false;
  private rekeying = false;
  private deferredPayloads: Uint8Array[] = [];

  private sessionId: Uint8Array | null = null;
  private hostFingerprint: string | null = null;
  private serverVersion = '';
  private authenticated = false;
  private connectStarted = false;
  private keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  private keepaliveUnanswered = 0;

  private nextChannelId = 0;
  private channels = new Map<number, ChannelImpl>();
  private pendingOpens = new Map<number, PendingReply>();
  private pendingGlobal: PendingReply[] = [];

  constructor(socket: SocketAdapter, options: SSHClientOptions) {
    this.socket = socket;
    this.options = options;
    this.writer = socket.writable.getWriter();
    this.reader = socket.readable.getReader();
  }

  async connect(config: SSHConnectConfig): Promise<void> {
    if (this.closed) throw new SSHError('connection closed');
    if (this.authenticated || this.connectStarted) {
      throw new SSHError('connect() may only be called once');
    }
    if (!config.username) throw new SSHError('username is required');
    let privateKey: ParsedPrivateKey | null = null;
    if (config.authMethod === 'publickey') {
      if (!config.privateKey) throw new SSHError('private key is required');
      privateKey = parseOpenSSHPrivateKey(config.privateKey);
    } else if (config.password === undefined) {
      throw new SSHError('password is required');
    }

    this.connectStarted = true;
    try {
      void this.readLoop();
      await this.exchangeVersions();
      await this.performKex(null, true);
      await this.authenticate(config, privateKey);
    } catch (err) {
      const error = err instanceof Error ? err : new SSHError(String(err));
      this.failClose(error.message);
      throw error;
    }
    this.authenticated = true;
    this.startKeepalive();
    void this.dispatchLoop();
  }

  async openChannel(): Promise<SSHChannel> {
    if (this.closed || !this.authenticated) throw new SSHError('not connected');
    const localId = this.nextChannelId++;
    const channel = new ChannelImpl(this, localId);
    const replyPromise = new Promise<Uint8Array>((resolve, reject) => {
      this.pendingOpens.set(localId, { resolve, reject });
    });
    const payload = new Writer()
      .byte(MSG.CHANNEL_OPEN)
      .string('session')
      .uint32(localId)
      .uint32(INITIAL_WINDOW)
      .uint32(MAX_CHANNEL_PACKET)
      .build();
    try {
      await this.sendPacket(payload, false);
      const reply = await this.withTimeout(replyPromise, 30_000, 'channel open timed out', () => {
        this.pendingOpens.delete(localId);
      });
      const r = new Reader(reply);
      const type = r.byte();
      r.uint32(); // recipient (our local id)
      if (type === MSG.CHANNEL_OPEN_FAILURE) {
        r.uint32(); // reason code
        const description = sanitizeServerText(r.stringUtf8());
        throw new SSHError(
          `channel open refused${description ? `: ${description}` : ''}`,
        );
      }
      const remoteId = r.uint32();
      const remoteWindow = r.uint32();
      const remoteMaxPacket = r.uint32();
      channel.initRemote(remoteId, remoteWindow, remoteMaxPacket);
      this.channels.set(localId, channel);
      return channel;
    } catch (err) {
      this.pendingOpens.delete(localId);
      throw err;
    }
  }

  close(): void {
    this.failClose(undefined);
  }

  // ---- internal API used by ChannelImpl ----

  /** @internal */
  sendPacketInternal(payload: Uint8Array, isKex = false): Promise<void> {
    return this.sendPacket(payload, isKex);
  }

  /** @internal */
  get isClosed(): boolean {
    return this.closed;
  }

  /** @internal */
  unregisterChannel(localId: number): void {
    this.channels.delete(localId);
  }

  // ---- stream plumbing ----

  private async readLoop(): Promise<void> {
    try {
      for (;;) {
        // Backpressure: stop pulling from the socket when a large amount
        // of undecrypted data is waiting (e.g. during a host-key prompt).
        while (this.recvBuffer.length > 8 * 1024 * 1024 && !this.closed) {
          await this.waitForData(1000);
        }
        if (this.closed) break;
        const { value, done } = await this.reader.read();
        if (done) break;
        if (value && value.length > 0) {
          this.recvBuffer.append(value);
          this.notifyDataWaiters();
        }
      }
    } catch {
      // Stream error; treated as connection loss below.
    }
    this.readerDone = true;
    this.notifyDataWaiters();
    if (!this.closed) {
      this.failClose('connection closed by server');
    }
  }

  private notifyDataWaiters(): void {
    const waiters = this.dataWaiters;
    this.dataWaiters = [];
    for (const w of waiters) w();
  }

  private waitForData(timeoutMs?: number): Promise<void> {
    return new Promise((resolve) => {
      let timer: ReturnType<typeof setTimeout> | null = null;
      const done = () => {
        if (timer !== null) clearTimeout(timer);
        resolve();
      };
      this.dataWaiters.push(done);
      if (timeoutMs !== undefined) timer = setTimeout(done, timeoutMs);
    });
  }

  private async pullPacket(timeoutMs?: number): Promise<Uint8Array> {
    const deadline = timeoutMs === undefined ? null : Date.now() + timeoutMs;
    for (;;) {
      if (this.recvBuffer.length > 0) {
        const decoded = await this.decoder.tryDecode(this.recvBuffer.view());
        if (decoded) {
          this.recvBuffer.consume(decoded.consumed);
          this.notifyDataWaiters();
          return decoded.payload;
        }
      }
      if (this.closed || this.readerDone) {
        throw new SSHError(this.closeReason ?? 'connection closed');
      }
      if (deadline !== null) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw new SSHError('timed out waiting for server');
        await this.waitForData(remaining);
        if (Date.now() >= deadline && this.recvBuffer.length === 0) {
          throw new SSHError('timed out waiting for server');
        }
      } else {
        await this.waitForData();
      }
    }
  }

  private sendPacket(
    payload: Uint8Array,
    isKex: boolean,
    afterSend?: () => Promise<void> | void,
  ): Promise<void> {
    if (this.closed) return Promise.reject(new SSHError('connection closed'));
    return new Promise<void>((resolve, reject) => {
      this.sendQueue.push({ payload, isKex, afterSend, resolve, reject });
      void this.pumpSends();
    });
  }

  private async pumpSends(): Promise<void> {
    if (this.sendPumpRunning) return;
    this.sendPumpRunning = true;
    try {
      for (;;) {
        if (this.closed) {
          const queued = this.sendQueue;
          this.sendQueue = [];
          for (const item of queued) item.reject(new SSHError('connection closed'));
          return;
        }
        // During rekey only KEX packets may go out; they jump ahead of
        // queued channel/global packets, which wait for NEWKEYS.
        let index = 0;
        if (this.rekeying) {
          index = this.sendQueue.findIndex((item) => item.isKex);
          if (index === -1) return;
        }
        if (this.sendQueue.length === 0) return;
        const [item] = this.sendQueue.splice(index, 1);
        try {
          const wire = await this.encoder.encode(item.payload);
          await this.writer.write(wire);
          if (item.afterSend) await item.afterSend();
          item.resolve();
        } catch (err) {
          item.reject(err instanceof Error ? err : new SSHError(String(err)));
          this.failClose('failed to write to server');
          return;
        }
      }
    } finally {
      this.sendPumpRunning = false;
      // Restart only if progress is possible; during rekey with only
      // non-KEX packets queued we must wait for NEWKEYS, not spin.
      const canProgress =
        !this.rekeying || this.sendQueue.some((item) => item.isKex);
      if (this.sendQueue.length > 0 && !this.closed && canProgress) {
        void this.pumpSends();
      }
    }
  }

  private failClose(reason: string | undefined): void {
    if (this.closed) {
      // Still make sure onClose fired exactly once with the first reason.
      return;
    }
    this.closed = true;
    this.closeReason = reason;
    if (this.keepaliveTimer !== null) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
    const error = new SSHError(reason ?? 'connection closed');
    for (const pending of this.pendingOpens.values()) pending.reject(error);
    this.pendingOpens.clear();
    for (const pending of this.pendingGlobal) pending.reject(error);
    this.pendingGlobal = [];
    const queued = this.sendQueue;
    this.sendQueue = [];
    for (const item of queued) item.reject(error);
    for (const channel of [...this.channels.values()]) channel.handleTransportClose();
    this.channels.clear();
    this.notifyDataWaiters();
    try {
      this.socket.close();
    } catch {
      // Socket already gone.
    }
    if (!this.onCloseFired) {
      this.onCloseFired = true;
      try {
        this.options.onClose?.(reason);
      } catch {
        // Consumer callback errors must not break teardown.
      }
    }
  }

  private async withTimeout<T>(
    promise: Promise<T>,
    timeoutMs: number,
    message: string,
    onTimeout?: () => void,
  ): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        onTimeout?.();
        reject(new SSHError(message));
      }, timeoutMs);
    });
    try {
      return await Promise.race([promise, timeout]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  // ---- version exchange ----

  private async exchangeVersions(): Promise<void> {
    await this.writer.write(utf8Encode(CLIENT_VERSION + '\r\n'));
    const timeoutMs = this.options.connectTimeoutMs ?? 30_000;
    const deadline = Date.now() + timeoutMs;
    let bannerLines = 0;
    for (;;) {
      const line = this.recvBuffer.readLine(1024);
      if (line === null) {
        if (this.closed || this.readerDone) {
          throw new SSHError(this.closeReason ?? 'connection closed during version exchange');
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw new SSHError('timed out waiting for server version');
        await this.waitForData(remaining);
        continue;
      }
      if (line.startsWith('SSH-')) {
        const match = line.match(/^SSH-(\d+\.\d+)-/);
        if (!match || (match[1] !== '2.0' && match[1] !== '1.99')) {
          throw new SSHError(`unsupported SSH protocol version: ${sanitizeServerText(line)}`);
        }
        this.serverVersion = line;
        return;
      }
      // Pre-version banner lines are allowed by RFC 4253 section 4.2.
      if (++bannerLines > 50) throw new SSHError('too many banner lines from server');
    }
  }

  // ---- key exchange ----

  private async buildKexInit(): Promise<Uint8Array> {
    const support = await probeRuntimeSupport();
    const kexAlgorithms = KEX_ALGORITHMS.filter(
      (name) => !name.startsWith('curve25519-') || support.x25519,
    );
    const hostKeyAlgorithms = HOST_KEY_ALGORITHMS.filter(
      (name) => name !== 'ssh-ed25519' || support.ed25519,
    );
    return new Writer()
      .byte(MSG.KEXINIT)
      .raw(randomBytes(16))
      .nameList([...kexAlgorithms, STRICT_KEX_CLIENT])
      .nameList(hostKeyAlgorithms)
      .nameList(CIPHER_ALGORITHMS)
      .nameList(CIPHER_ALGORITHMS)
      .nameList(MAC_ALGORITHMS)
      .nameList(MAC_ALGORITHMS)
      .nameList(['none'])
      .nameList(['none'])
      .nameList([])
      .nameList([])
      .boolean(false)
      .uint32(0)
      .build();
  }

  private negotiate(clientList: string[], serverList: string[], what: string): string {
    for (const name of clientList) {
      if (serverList.includes(name)) return name;
    }
    throw new SSHError(`no matching ${what} algorithm (server offers: ${serverList.join(',')})`);
  }

  /**
   * Pull packets during KEX until one of `wantedTypes` arrives.
   * Ignore/debug are dropped; during rekey, crossing non-KEX packets are
   * deferred for the dispatch loop; during initial KEX they are an error.
   */
  private async pullKexPacket(
    wantedTypes: number[],
    isInitial: boolean,
    strictState: { strict: boolean | null; extraneous: number },
  ): Promise<Uint8Array> {
    const timeoutMs = this.options.connectTimeoutMs ?? 30_000;
    for (;;) {
      const payload = await this.pullPacket(timeoutMs);
      const type = payload[0];
      if (wantedTypes.includes(type)) return payload;
      if (type === MSG.DISCONNECT) throw this.disconnectError(payload);
      if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.UNIMPLEMENTED) {
        strictState.extraneous++;
        continue;
      }
      if (!isInitial) {
        // Packet that crossed our rekey; dispatch it afterwards.
        this.deferredPayloads.push(payload);
        continue;
      }
      throw new SSHError(`unexpected message ${type} during key exchange`);
    }
  }

  private disconnectError(payload: Uint8Array): SSHError {
    try {
      const r = new Reader(payload);
      r.byte();
      r.uint32();
      const description = sanitizeServerText(r.stringUtf8());
      return new SSHError(
        `server disconnected${description ? `: ${description}` : ''}`,
      );
    } catch {
      return new SSHError('server disconnected');
    }
  }

  private async performKex(
    serverKexInit: Uint8Array | null,
    isInitial: boolean,
  ): Promise<void> {
    const strictState = { strict: null as boolean | null, extraneous: 0 };
    const ourKexInit = await this.buildKexInit();
    await this.sendPacket(ourKexInit, true);
    if (!serverKexInit) {
      serverKexInit = await this.pullKexPacket([MSG.KEXINIT], isInitial, strictState);
    }

    const r = new Reader(serverKexInit);
    r.byte();
    r.raw(16); // cookie
    const serverKex = r.nameList();
    const serverHostKey = r.nameList();
    const serverEncC2S = r.nameList();
    const serverEncS2C = r.nameList();
    const serverMacC2S = r.nameList();
    const serverMacS2C = r.nameList();
    const serverCompC2S = r.nameList();
    const serverCompS2C = r.nameList();
    r.nameList(); // languages c2s
    r.nameList(); // languages s2c
    const firstKexPacketFollows = r.boolean();
    r.uint32(); // reserved

    const support = await probeRuntimeSupport();
    const ourKex = KEX_ALGORITHMS.filter(
      (name) => !name.startsWith('curve25519-') || support.x25519,
    );
    const ourHostKey = HOST_KEY_ALGORITHMS.filter(
      (name) => name !== 'ssh-ed25519' || support.ed25519,
    );
    const kexAlg = this.negotiate(ourKex, serverKex, 'key exchange');
    const hostKeyAlg = this.negotiate(ourHostKey, serverHostKey, 'host key');
    const cipherC2S = this.negotiate(CIPHER_ALGORITHMS, serverEncC2S, 'cipher (client to server)');
    const cipherS2C = this.negotiate(CIPHER_ALGORITHMS, serverEncS2C, 'cipher (server to client)');
    const macC2S = cipherInfo(cipherC2S)?.aead
      ? null
      : this.negotiate(MAC_ALGORITHMS, serverMacC2S, 'MAC (client to server)');
    const macS2C = cipherInfo(cipherS2C)?.aead
      ? null
      : this.negotiate(MAC_ALGORITHMS, serverMacS2C, 'MAC (server to client)');
    this.negotiate(['none'], serverCompC2S, 'compression (client to server)');
    this.negotiate(['none'], serverCompS2C, 'compression (server to client)');

    const strict = serverKex.includes(STRICT_KEX_SERVER);
    strictState.strict = strict;
    if (isInitial && strict && strictState.extraneous > 0) {
      throw new SSHError('strict key exchange violation by server');
    }

    if (firstKexPacketFollows) {
      // The server guessed the negotiated algorithms and sent its first KEX
      // packet already. For ECDH-style exchanges it cannot have produced a
      // valid reply before seeing our ephemeral key, so a wrong guess means
      // one packet must be discarded (RFC 4253 section 7.1).
      const guessCorrect = serverKex[0] === kexAlg && serverHostKey[0] === hostKeyAlg;
      if (!guessCorrect) {
        await this.pullPacket(this.options.connectTimeoutMs ?? 30_000);
      }
    }

    // Ephemeral key pair + shared secret.
    let hashAlgorithm: string;
    let ourPublic: Uint8Array;
    let deriveShared: (serverPublic: Uint8Array) => Promise<Uint8Array>;
    if (kexAlg === 'curve25519-sha256' || kexAlg === 'curve25519-sha256@libssh.org') {
      hashAlgorithm = 'SHA-256';
      const keyPair = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
      ourPublic = new Uint8Array(await subtle.exportKey('raw', keyPair.publicKey) as ArrayBuffer);
      deriveShared = async (serverPublic) => {
        if (serverPublic.length !== 32) throw new SSHError('invalid Curve25519 public key from server');
        const peer = await subtle.importKey('raw', serverPublic, { name: 'X25519' }, false, []);
        const secret = new Uint8Array(
          await subtle.deriveBits({ name: 'X25519', public: peer }, keyPair.privateKey, 256),
        );
        if (secret.every((b) => b === 0)) {
          throw new SSHError('invalid Curve25519 shared secret');
        }
        return secret;
      };
    } else {
      const ecdh = ECDH_KEX[kexAlg];
      if (!ecdh) throw new SSHError(`unsupported key exchange ${kexAlg}`);
      hashAlgorithm = ecdh.hash;
      const keyPair = await subtle.generateKey(
        { name: 'ECDH', namedCurve: ecdh.curve },
        true,
        ['deriveBits'],
      );
      ourPublic = new Uint8Array(await subtle.exportKey('raw', keyPair.publicKey) as ArrayBuffer);
      deriveShared = async (serverPublic) => {
        if (serverPublic.length !== 1 + 2 * ecdh.coordSize || serverPublic[0] !== 0x04) {
          throw new SSHError('invalid ECDH public key from server');
        }
        const peer = await subtle.importKey(
          'raw',
          serverPublic,
          { name: 'ECDH', namedCurve: ecdh.curve },
          false,
          [],
        );
        return new Uint8Array(
          await subtle.deriveBits(
            { name: 'ECDH', public: peer },
            keyPair.privateKey,
            ecdh.coordSize * 8,
          ),
        );
      };
    }

    await this.sendPacket(
      new Writer().byte(MSG.KEX_ECDH_INIT).string(ourPublic).build(),
      true,
    );
    const reply = await this.pullKexPacket([MSG.KEX_ECDH_REPLY], isInitial, strictState);
    const rr = new Reader(reply);
    rr.byte();
    const hostKeyBlob = rr.string();
    const serverPublic = rr.string();
    const signatureBlob = rr.string();
    rr.expectEnd();

    const sharedSecret = await deriveShared(serverPublic);

    // Exchange hash H (RFC 5656 section 4 / RFC 8731 section 3).
    const hashInput = new Writer()
      .string(CLIENT_VERSION)
      .string(this.serverVersion)
      .string(ourKexInit)
      .string(serverKexInit)
      .string(hostKeyBlob)
      .string(ourPublic)
      .string(serverPublic)
      .mpintBytes(sharedSecret)
      .build();
    const exchangeHash = await digestBytes(hashAlgorithm, hashInput);

    const signatureOk = await verifyHostKeySignature(
      hostKeyBlob,
      hostKeyAlg,
      signatureBlob,
      exchangeHash,
    );
    if (!signatureOk) {
      throw new SSHError('host key signature verification failed');
    }

    const fingerprint = await hostKeyFingerprint(hostKeyBlob);
    if (isInitial) {
      // Credentials are only sent after this point.
      const accepted = await this.options.hostKeyVerifier({
        fingerprint,
        hostKeyType: hostKeyAlg,
      });
      if (!accepted) throw new SSHError('host key rejected');
      this.hostFingerprint = fingerprint;
      this.sessionId = exchangeHash;
    } else if (fingerprint !== this.hostFingerprint) {
      throw new SSHError('host key changed during rekey');
    }
    const sessionId = this.sessionId;
    if (!sessionId) throw new SSHError('internal error: no session id');

    const keysC2S = await deriveDirectionKeys({
      hashAlgorithm,
      sharedSecret,
      exchangeHash,
      sessionId,
      cipherName: cipherC2S,
      macName: macC2S,
      direction: 'c2s',
    });
    const keysS2C = await deriveDirectionKeys({
      hashAlgorithm,
      sharedSecret,
      exchangeHash,
      sessionId,
      cipherName: cipherS2C,
      macName: macS2C,
      direction: 's2c',
    });

    await this.sendPacket(new Uint8Array([MSG.NEWKEYS]), true, async () => {
      await this.encoder.setKeys(keysC2S);
      if (isInitial && strict) this.encoder.resetSequence();
    });
    await this.pullKexPacket([MSG.NEWKEYS], isInitial, strictState);
    await this.decoder.setKeys(keysS2C);
    if (isInitial && strict) this.decoder.resetSequence();
  }

  // ---- authentication ----

  private async pullAuthPacket(): Promise<Uint8Array> {
    const timeoutMs = this.options.authTimeoutMs ?? 60_000;
    for (;;) {
      const payload = await this.pullPacket(timeoutMs);
      const type = payload[0];
      if (type === MSG.DISCONNECT) throw this.disconnectError(payload);
      if (
        type === MSG.IGNORE ||
        type === MSG.DEBUG ||
        type === MSG.UNIMPLEMENTED ||
        type === MSG.EXT_INFO ||
        type === MSG.USERAUTH_BANNER
      ) {
        continue;
      }
      return payload;
    }
  }

  private parseAuthFailure(payload: Uint8Array): { methods: string[]; partial: boolean } {
    const r = new Reader(payload);
    r.byte();
    const methods = r.nameList();
    const partial = r.boolean();
    return { methods, partial };
  }

  private async authenticate(
    config: SSHConnectConfig,
    privateKey: ParsedPrivateKey | null,
  ): Promise<void> {
    await this.sendPacket(
      new Writer().byte(MSG.SERVICE_REQUEST).string('ssh-userauth').build(),
      false,
    );
    for (;;) {
      const payload = await this.pullAuthPacket();
      if (payload[0] === MSG.SERVICE_ACCEPT) break;
      throw new SSHError(`unexpected message ${payload[0]} during authentication setup`);
    }

    // "none" probe: learns the offered methods (and occasionally succeeds).
    await this.sendPacket(this.authRequest(config.username, 'none').build(), false);
    let reply = await this.pullAuthPacket();
    if (reply[0] === MSG.USERAUTH_SUCCESS) return;
    if (reply[0] !== MSG.USERAUTH_FAILURE) {
      throw new SSHError(`unexpected message ${reply[0]} during authentication`);
    }
    let { methods, partial } = this.parseAuthFailure(reply);
    if (partial) throw new SSHError('server requires additional authentication factors');

    if (config.authMethod === 'password') {
      const password = config.password ?? '';
      if (methods.includes('password') || methods.length === 0) {
        const result = await this.tryPassword(config.username, password);
        if (result.ok) return;
        methods = result.methods;
      }
      if (methods.includes('keyboard-interactive')) {
        const result = await this.tryKeyboardInteractive(config.username, password);
        if (result.ok) return;
        methods = result.methods;
      }
      throw new SSHError(
        methods.length > 0
          ? `password authentication failed (server offers: ${methods.join(', ')})`
          : 'password authentication failed',
      );
    }

    // Publickey.
    if (!privateKey) throw new SSHError('private key is required');
    if (!methods.includes('publickey') && methods.length > 0) {
      throw new SSHError(
        `server does not offer publickey authentication (offers: ${methods.join(', ')})`,
      );
    }
    for (const algorithm of privateKey.signatureAlgorithms) {
      // Query first: only sign once the server says the key is acceptable.
      const query = this.authRequest(config.username, 'publickey')
        .boolean(false)
        .string(algorithm)
        .string(privateKey.publicKeyBlob)
        .build();
      await this.sendPacket(query, false);
      reply = await this.pullAuthPacket();
      if (reply[0] === MSG.USERAUTH_SUCCESS) return;
      if (reply[0] === MSG.USERAUTH_FAILURE) {
        const failure = this.parseAuthFailure(reply);
        if (failure.partial) throw new SSHError('server requires additional authentication factors');
        continue; // try the next signature algorithm (RSA fallbacks)
      }
      if (reply[0] !== MSG.USERAUTH_PK_OK_OR_INFO) {
        throw new SSHError(`unexpected message ${reply[0]} during publickey authentication`);
      }

      const sessionId = this.sessionId;
      if (!sessionId) throw new SSHError('internal error: no session id');
      const signedData = new Writer()
        .string(sessionId)
        .byte(MSG.USERAUTH_REQUEST)
        .string(config.username)
        .string('ssh-connection')
        .string('publickey')
        .boolean(true)
        .string(algorithm)
        .string(privateKey.publicKeyBlob)
        .build();
      const signatureBlob = await privateKey.sign(algorithm, signedData);
      const signed = this.authRequest(config.username, 'publickey')
        .boolean(true)
        .string(algorithm)
        .string(privateKey.publicKeyBlob)
        .string(signatureBlob)
        .build();
      await this.sendPacket(signed, false);
      reply = await this.pullAuthPacket();
      if (reply[0] === MSG.USERAUTH_SUCCESS) return;
      if (reply[0] === MSG.USERAUTH_FAILURE) {
        const failure = this.parseAuthFailure(reply);
        if (failure.partial) throw new SSHError('server requires additional authentication factors');
        continue;
      }
      throw new SSHError(`unexpected message ${reply[0]} during publickey authentication`);
    }
    throw new SSHError('public key authentication failed');
  }

  private authRequest(username: string, method: string): Writer {
    return new Writer()
      .byte(MSG.USERAUTH_REQUEST)
      .string(username)
      .string('ssh-connection')
      .string(method);
  }

  private async tryPassword(
    username: string,
    password: string,
  ): Promise<{ ok: boolean; methods: string[] }> {
    const payload = this.authRequest(username, 'password')
      .boolean(false)
      .string(password)
      .build();
    await this.sendPacket(payload, false);
    const reply = await this.pullAuthPacket();
    if (reply[0] === MSG.USERAUTH_SUCCESS) return { ok: true, methods: [] };
    if (reply[0] === MSG.USERAUTH_FAILURE) {
      const failure = this.parseAuthFailure(reply);
      if (failure.partial) throw new SSHError('server requires additional authentication factors');
      return { ok: false, methods: failure.methods };
    }
    if (reply[0] === MSG.USERAUTH_PK_OK_OR_INFO) {
      throw new SSHError('server requires a password change, which is not supported');
    }
    throw new SSHError(`unexpected message ${reply[0]} during password authentication`);
  }

  private async tryKeyboardInteractive(
    username: string,
    password: string,
  ): Promise<{ ok: boolean; methods: string[] }> {
    const payload = this.authRequest(username, 'keyboard-interactive')
      .string('') // language tag
      .string('') // submethods
      .build();
    await this.sendPacket(payload, false);
    for (let round = 0; round < 8; round++) {
      const reply = await this.pullAuthPacket();
      if (reply[0] === MSG.USERAUTH_SUCCESS) return { ok: true, methods: [] };
      if (reply[0] === MSG.USERAUTH_FAILURE) {
        const failure = this.parseAuthFailure(reply);
        if (failure.partial) throw new SSHError('server requires additional authentication factors');
        return { ok: false, methods: failure.methods };
      }
      if (reply[0] !== MSG.USERAUTH_PK_OK_OR_INFO) {
        throw new SSHError(`unexpected message ${reply[0]} during keyboard-interactive authentication`);
      }
      const r = new Reader(reply);
      r.byte();
      r.stringUtf8(); // name
      r.stringUtf8(); // instruction
      r.stringUtf8(); // language
      const numPrompts = r.uint32();
      if (numPrompts > 1) {
        throw new SSHError('keyboard-interactive with multiple prompts is not supported');
      }
      for (let i = 0; i < numPrompts; i++) {
        r.stringUtf8(); // prompt
        r.boolean(); // echo
      }
      const response = new Writer().byte(MSG.USERAUTH_INFO_RESPONSE).uint32(numPrompts);
      if (numPrompts === 1) response.string(password);
      await this.sendPacket(response.build(), false);
    }
    throw new SSHError('keyboard-interactive authentication did not complete');
  }

  // ---- post-auth dispatch ----

  private startKeepalive(): void {
    const interval = this.options.keepaliveIntervalMs ?? 30_000;
    if (interval <= 0) return;
    this.keepaliveTimer = setInterval(() => {
      if (this.closed) return;
      if (this.keepaliveUnanswered >= 3) {
        this.failClose('keepalive timeout');
        return;
      }
      this.keepaliveUnanswered++;
      const replyPromise = new Promise<Uint8Array>((resolve, reject) => {
        this.pendingGlobal.push({ resolve, reject });
      });
      replyPromise.then(
        () => {
          this.keepaliveUnanswered = 0;
        },
        () => undefined,
      );
      const payload = new Writer()
        .byte(MSG.GLOBAL_REQUEST)
        .string('keepalive@openssh.com')
        .boolean(true)
        .build();
      this.sendPacket(payload, false).catch(() => undefined);
    }, interval);
  }

  private async dispatchLoop(): Promise<void> {
    try {
      while (!this.closed) {
        const payload =
          this.deferredPayloads.length > 0
            ? this.deferredPayloads.shift()!
            : await this.pullPacket();
        await this.handlePayload(payload);
      }
    } catch (err) {
      if (!this.closed) {
        this.failClose(err instanceof Error ? err.message : 'connection error');
      }
    }
  }

  private async handlePayload(payload: Uint8Array): Promise<void> {
    const type = payload[0];
    switch (type) {
      case MSG.DISCONNECT:
        throw this.disconnectError(payload);
      case MSG.IGNORE:
      case MSG.DEBUG:
      case MSG.UNIMPLEMENTED:
      case MSG.EXT_INFO:
      case MSG.USERAUTH_BANNER:
        return;
      case MSG.KEXINIT: {
        this.rekeying = true;
        try {
          await this.performKex(payload, false);
        } finally {
          this.rekeying = false;
          void this.pumpSends();
        }
        return;
      }
      case MSG.GLOBAL_REQUEST: {
        const r = new Reader(payload);
        r.byte();
        r.stringUtf8();
        const wantReply = r.boolean();
        if (wantReply) {
          await this.sendPacket(new Uint8Array([MSG.REQUEST_FAILURE]), false);
        }
        return;
      }
      case MSG.REQUEST_SUCCESS:
      case MSG.REQUEST_FAILURE: {
        const pending = this.pendingGlobal.shift();
        pending?.resolve(payload);
        return;
      }
      case MSG.CHANNEL_OPEN: {
        // Server-initiated channels (port forwarding etc.) are not supported.
        const r = new Reader(payload);
        r.byte();
        r.stringUtf8();
        const senderChannel = r.uint32();
        const failure = new Writer()
          .byte(MSG.CHANNEL_OPEN_FAILURE)
          .uint32(senderChannel)
          .uint32(3) // unknown channel type
          .string('unsupported channel type')
          .string('')
          .build();
        await this.sendPacket(failure, false);
        return;
      }
      case MSG.CHANNEL_OPEN_CONFIRMATION:
      case MSG.CHANNEL_OPEN_FAILURE: {
        const r = new Reader(payload);
        r.byte();
        const localId = r.uint32();
        const pending = this.pendingOpens.get(localId);
        if (pending) {
          this.pendingOpens.delete(localId);
          pending.resolve(payload);
        } else if (type === MSG.CHANNEL_OPEN_CONFIRMATION) {
          // Confirmation arrived after we gave up waiting; close the
          // server-side channel so it does not leak.
          try {
            const remoteId = r.uint32();
            const close = new Writer()
              .byte(MSG.CHANNEL_CLOSE)
              .uint32(remoteId)
              .build();
            await this.sendPacket(close, false).catch(() => undefined);
          } catch {
            // malformed confirmation; nothing to clean up
          }
        }
        return;
      }
      case MSG.CHANNEL_WINDOW_ADJUST:
      case MSG.CHANNEL_DATA:
      case MSG.CHANNEL_EXTENDED_DATA:
      case MSG.CHANNEL_EOF:
      case MSG.CHANNEL_CLOSE:
      case MSG.CHANNEL_REQUEST:
      case MSG.CHANNEL_SUCCESS:
      case MSG.CHANNEL_FAILURE: {
        const r = new Reader(payload);
        r.byte();
        const localId = r.uint32();
        const channel = this.channels.get(localId);
        if (channel) {
          await channel.handleMessage(type, payload);
        } else if (type === MSG.CHANNEL_DATA || type === MSG.CHANNEL_EXTENDED_DATA) {
          // Data for a channel we already dropped: tell the server to close it.
          // The recipient field for our close must be the server's channel id,
          // which we no longer know, so there is nothing useful to send.
        }
        return;
      }
      default: {
        const unimplemented = new Writer()
          .byte(MSG.UNIMPLEMENTED)
          .uint32((this.decoder.currentSequence - 1) >>> 0)
          .build();
        await this.sendPacket(unimplemented, false).catch(() => undefined);
        return;
      }
    }
  }
}

class ChannelImpl implements SSHChannel {
  readonly id: number;
  onData: ((data: Uint8Array) => void) | null = null;
  onClose: (() => void) | null = null;
  onExitStatus: ((status: number) => void) | null = null;
  exitStatus: number | null = null;

  private client: SSHClient;
  private remoteId = -1;
  private remoteWindow = 0;
  private remoteMaxPacket = 32768;
  private localWindow = INITIAL_WINDOW;
  private sendChain: Promise<void> = Promise.resolve();
  private windowWaiters: Array<() => void> = [];
  private pendingRequests: PendingReply[] = [];
  private closeSent = false;
  private closeReceived = false;
  private finalized = false;
  private closeTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(client: SSHClient, localId: number) {
    this.client = client;
    this.id = localId;
  }

  initRemote(remoteId: number, remoteWindow: number, remoteMaxPacket: number): void {
    this.remoteId = remoteId;
    this.remoteWindow = remoteWindow;
    this.remoteMaxPacket = remoteMaxPacket > 0 ? remoteMaxPacket : 32768;
  }

  async send(data: Uint8Array): Promise<void> {
    const result = this.sendChain.then(() => this.sendNow(data));
    this.sendChain = result.catch(() => undefined);
    return result;
  }

  private async sendNow(data: Uint8Array): Promise<void> {
    let offset = 0;
    while (offset < data.length) {
      if (this.finalized || this.closeSent || this.client.isClosed) {
        throw new SSHError('channel closed');
      }
      if (this.remoteWindow <= 0) {
        await new Promise<void>((resolve) => this.windowWaiters.push(resolve));
        continue;
      }
      const chunkSize = Math.min(
        data.length - offset,
        this.remoteWindow,
        Math.max(1, this.remoteMaxPacket - 128),
      );
      const chunk = data.subarray(offset, offset + chunkSize);
      this.remoteWindow -= chunkSize;
      const payload = new Writer()
        .byte(MSG.CHANNEL_DATA)
        .uint32(this.remoteId)
        .string(chunk)
        .build();
      await this.client.sendPacketInternal(payload);
      offset += chunkSize;
    }
  }

  private notifyWindowWaiters(): void {
    const waiters = this.windowWaiters;
    this.windowWaiters = [];
    for (const w of waiters) w();
  }

  private async channelRequest(
    requestType: string,
    buildExtra: (w: Writer) => void,
  ): Promise<void> {
    if (this.finalized || this.client.isClosed) throw new SSHError('channel closed');
    let pendingRef: PendingReply | null = null;
    const replyPromise = new Promise<Uint8Array>((resolve, reject) => {
      pendingRef = { resolve, reject };
      this.pendingRequests.push(pendingRef);
    });
    const w = new Writer()
      .byte(MSG.CHANNEL_REQUEST)
      .uint32(this.remoteId)
      .string(requestType)
      .boolean(true);
    buildExtra(w);
    try {
      await this.client.sendPacketInternal(w.build());
    } catch (err) {
      this.pendingRequests = this.pendingRequests.filter((p) => p !== pendingRef);
      throw err;
    }
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      const reply = await Promise.race([
        replyPromise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            this.pendingRequests = this.pendingRequests.filter((p) => p !== pendingRef);
            reject(new SSHError(`${requestType} request timed out`));
          }, 30_000);
        }),
      ]);
      if (reply[0] === MSG.CHANNEL_FAILURE) {
        throw new SSHError(`${requestType} request refused by server`);
      }
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  async requestPty(cols: number, rows: number, term: string): Promise<void> {
    await this.channelRequest('pty-req', (w) => {
      w.string(term || 'xterm-256color')
        .uint32(Math.max(1, cols))
        .uint32(Math.max(1, rows))
        .uint32(0) // width in pixels
        .uint32(0) // height in pixels
        .string(new Uint8Array([0])); // terminal modes: just the terminator
    });
  }

  async requestShell(): Promise<void> {
    await this.channelRequest('shell', () => undefined);
  }

  async requestSubsystem(name: string): Promise<void> {
    await this.channelRequest('subsystem', (w) => {
      w.string(name);
    });
  }

  windowChange(cols: number, rows: number): void {
    if (this.finalized || this.closeSent || this.client.isClosed) return;
    const payload = new Writer()
      .byte(MSG.CHANNEL_REQUEST)
      .uint32(this.remoteId)
      .string('window-change')
      .boolean(false)
      .uint32(Math.max(1, cols))
      .uint32(Math.max(1, rows))
      .uint32(0)
      .uint32(0)
      .build();
    this.client.sendPacketInternal(payload).catch(() => undefined);
  }

  sendEof(): void {
    if (this.finalized || this.closeSent || this.client.isClosed) return;
    const payload = new Writer().byte(MSG.CHANNEL_EOF).uint32(this.remoteId).build();
    this.client.sendPacketInternal(payload).catch(() => undefined);
  }

  close(): void {
    if (this.finalized || this.closeSent) return;
    this.closeSent = true;
    this.notifyWindowWaiters();
    if (!this.client.isClosed && this.remoteId >= 0) {
      const payload = new Writer().byte(MSG.CHANNEL_CLOSE).uint32(this.remoteId).build();
      this.client.sendPacketInternal(payload).catch(() => undefined);
      // If the server never answers our close, finalize anyway.
      this.closeTimer = setTimeout(() => this.finalize(), 5_000);
    } else {
      this.finalize();
    }
  }

  handleTransportClose(): void {
    this.finalize();
  }

  private finalize(): void {
    if (this.finalized) return;
    this.finalized = true;
    if (this.closeTimer !== null) clearTimeout(this.closeTimer);
    this.notifyWindowWaiters();
    const error = new SSHError('channel closed');
    for (const pending of this.pendingRequests) pending.reject(error);
    this.pendingRequests = [];
    this.client.unregisterChannel(this.id);
    try {
      this.onClose?.();
    } catch {
      // Consumer callback errors must not break teardown.
    }
  }

  async handleMessage(type: number, payload: Uint8Array): Promise<void> {
    const r = new Reader(payload);
    r.byte();
    r.uint32(); // recipient (our local id)
    switch (type) {
      case MSG.CHANNEL_WINDOW_ADJUST: {
        const add = r.uint32();
        this.remoteWindow = Math.min(this.remoteWindow + add, 0xffffffff);
        this.notifyWindowWaiters();
        return;
      }
      case MSG.CHANNEL_DATA: {
        const data = r.string();
        this.deliver(data);
        return;
      }
      case MSG.CHANNEL_EXTENDED_DATA: {
        r.uint32(); // data type (1 = stderr); merged into the same stream
        const data = r.string();
        this.deliver(data);
        return;
      }
      case MSG.CHANNEL_EOF:
        return;
      case MSG.CHANNEL_CLOSE: {
        this.closeReceived = true;
        if (!this.closeSent) {
          this.closeSent = true;
          if (!this.client.isClosed) {
            const reply = new Writer()
              .byte(MSG.CHANNEL_CLOSE)
              .uint32(this.remoteId)
              .build();
            await this.client.sendPacketInternal(reply).catch(() => undefined);
          }
        }
        this.finalize();
        return;
      }
      case MSG.CHANNEL_SUCCESS:
      case MSG.CHANNEL_FAILURE: {
        const pending = this.pendingRequests.shift();
        pending?.resolve(payload);
        return;
      }
      case MSG.CHANNEL_REQUEST: {
        const requestType = r.stringUtf8();
        const wantReply = r.boolean();
        if (requestType === 'exit-status') {
          this.exitStatus = r.uint32();
          try {
            this.onExitStatus?.(this.exitStatus);
          } catch {
            // ignore consumer errors
          }
        }
        if (wantReply && !this.client.isClosed) {
          const reply = new Writer()
            .byte(MSG.CHANNEL_FAILURE)
            .uint32(this.remoteId)
            .build();
          await this.client.sendPacketInternal(reply).catch(() => undefined);
        }
        return;
      }
      default:
        return;
    }
  }

  private deliver(data: Uint8Array): void {
    this.localWindow -= data.length;
    try {
      this.onData?.(data);
    } catch {
      // A throwing consumer must not kill the transport.
    }
    if (
      !this.finalized &&
      !this.closeSent &&
      !this.closeReceived &&
      this.localWindow < INITIAL_WINDOW / 2
    ) {
      const add = INITIAL_WINDOW - this.localWindow;
      this.localWindow += add;
      const payload = new Writer()
        .byte(MSG.CHANNEL_WINDOW_ADJUST)
        .uint32(this.remoteId)
        .uint32(add)
        .build();
      this.client.sendPacketInternal(payload).catch(() => undefined);
    }
  }
}

