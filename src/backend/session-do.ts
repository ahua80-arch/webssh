import { connect } from 'cloudflare:sockets';
import type { ConnectMessage, Env } from '../shared/protocol';
import { resolvePublicHost } from '../shared/ip';
import { SSHClient, type SocketAdapter } from '../ssh/client';
import { SFTPClient } from '../ssh/sftp';
import { SftpWsHandler } from './sftp-handler';

/** Normalize a binary WebSocket message to bytes. Workers delivers binary
 *  messages as Blob (not ArrayBuffer), so both must be handled or terminal
 *  input / SFTP upload chunks are silently dropped. */
async function binaryMessageBytes(data: unknown): Promise<Uint8Array | null> {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (data instanceof Blob) return new Uint8Array(await data.arrayBuffer());
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return null;
}

const TICKET_TTL_MS = 60_000;
const FINGERPRINT_TIMEOUT_MS = 120_000;

function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export class SSHSessionDO {
  private ticketHash = '';
  private ticketExpires = 0;
  private sftpTokenHash = '';
  private ssh: SSHClient | null = null;
  private terminalWs: WebSocket | null = null;
  private sftpHandler: SftpWsHandler | null = null;
  private fingerprintResolve: ((accept: boolean) => void) | null = null;
  private closed = false;

  constructor(private state: DurableObjectState, private env: Env) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/ticket' && request.method === 'POST') {
      const ticket = randomToken();
      this.ticketHash = await sha256Hex(ticket);
      this.ticketExpires = Date.now() + TICKET_TTL_MS;
      return Response.json({ ticket, expiresAt: this.ticketExpires });
    }
    if (url.pathname === '/connect') return this.handleTerminalUpgrade(request, url);
    if (url.pathname === '/sftp') return this.handleSftpUpgrade(request, url);
    return new Response('Not found', { status: 404 });
  }

  private async handleTerminalUpgrade(request: Request, url: URL): Promise<Response> {
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('WebSocket required', { status: 426 });
    }
    const ticket = url.searchParams.get('ticket') ?? '';
    const ok = this.ticketHash !== '' && Date.now() < this.ticketExpires
      && timingSafeEqual(await sha256Hex(ticket), this.ticketHash);
    this.ticketHash = ''; // one-time regardless of outcome
    if (!ok) return new Response('Invalid or expired ticket', { status: 401 });
    if (this.terminalWs) return new Response('Session already connected', { status: 409 });

    const pair = new WebSocketPair();
    const [client, server] = [pair[0], pair[1]];
    server.accept();
    this.terminalWs = server;
    let connectStarted = false;
    server.addEventListener('message', (event) => {
      void (async () => {
        if (typeof event.data !== 'string') {
          // Terminal input. Workers delivers binary WS messages as Blob,
          // not ArrayBuffer (verified against workerd), so normalize both.
          const data = await binaryMessageBytes(event.data);
          if (data && this.shellChannel) await this.shellChannel.send(data).catch(() => undefined);
          return;
        }
        let msg: Record<string, unknown>;
        try { msg = JSON.parse(event.data) as Record<string, unknown>; } catch { return; }
        if (msg.type === 'connect' && !connectStarted) {
          connectStarted = true;
          await this.startSsh(server, msg as unknown as ConnectMessage).catch((err: unknown) => {
            this.sendJson(server, { type: 'error', message: err instanceof Error ? err.message : 'Connection failed' });
            this.shutdown('connection failed');
          });
        } else if (msg.type === 'resize' && this.shellChannel) {
          const cols = clampInt(msg.cols, 10, 1000, 120);
          const rows = clampInt(msg.rows, 5, 1000, 40);
          this.shellChannel.windowChange(cols, rows);
        } else if (msg.type === 'fingerprint') {
          this.fingerprintResolve?.(msg.accept === true);
          this.fingerprintResolve = null;
        } else if (msg.type === 'disconnect') {
          this.shutdown('client disconnect');
        }
      })();
    });
    server.addEventListener('close', () => this.shutdown('terminal closed'));
    server.addEventListener('error', () => this.shutdown('terminal error'));
    return new Response(null, { status: 101, webSocket: client });
  }

  private shellChannel: Awaited<ReturnType<SSHClient['openChannel']>> | null = null;

  private async startSsh(ws: WebSocket, msg: ConnectMessage): Promise<void> {
    validateConnect(msg);
    const ip = await resolvePublicHost(msg.host);
    const socket = connect({ hostname: ip, port: msg.port });
    const adapter: SocketAdapter = {
      readable: socket.readable as ReadableStream<Uint8Array>,
      writable: socket.writable as WritableStream<Uint8Array>,
      close: () => { void socket.close().catch(() => undefined); },
    };
    const expected = msg.expectedFingerprint?.trim() ?? '';
    const ssh = new SSHClient(adapter, {
      hostKeyVerifier: async (info) => {
        if (expected && timingSafeEqual(expected, info.fingerprint)) return true;
        this.sendJson(ws, {
          type: 'fingerprint',
          fingerprint: info.fingerprint,
          hostKeyType: info.hostKeyType,
          known: expected !== '',
        });
        return new Promise<boolean>((resolve) => {
          const timer = setTimeout(() => { this.fingerprintResolve = null; resolve(false); }, FINGERPRINT_TIMEOUT_MS);
          this.fingerprintResolve = (accept) => { clearTimeout(timer); resolve(accept); };
        });
      },
      onClose: (reason) => {
        if (!this.closed) {
          this.sendJson(ws, { type: 'closed', message: reason ?? 'SSH connection closed' });
          this.shutdown('ssh closed');
        }
      },
    });
    this.ssh = ssh;
    await ssh.connect({
      username: msg.username,
      authMethod: msg.authMethod,
      password: msg.password,
      privateKey: msg.privateKey,
    });
    const channel = await ssh.openChannel();
    this.shellChannel = channel;
    channel.onData = (data) => { try { ws.send(data); } catch { /* closed */ } };
    channel.onClose = () => {
      if (!this.closed) {
        this.sendJson(ws, { type: 'closed', message: 'Shell exited' });
        this.shutdown('shell exited');
      }
    };
    await channel.requestPty(clampInt(msg.cols, 10, 1000, 120), clampInt(msg.rows, 5, 1000, 40), safeTerm(msg.term));
    await channel.requestShell();
    const sftpToken = randomToken();
    this.sftpTokenHash = await sha256Hex(sftpToken);
    const sessionId = this.state.id.toString();
    this.sendJson(ws, {
      type: 'ready',
      sftpPath: `/api/sftp/ws?session=${encodeURIComponent(sessionId)}&token=${encodeURIComponent(sftpToken)}`,
    });
  }

  private async handleSftpUpgrade(request: Request, url: URL): Promise<Response> {
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('WebSocket required', { status: 426 });
    }
    const token = url.searchParams.get('token') ?? '';
    const ok = this.sftpTokenHash !== '' && this.ssh !== null
      && timingSafeEqual(await sha256Hex(token), this.sftpTokenHash);
    this.sftpTokenHash = ''; // one-time
    if (!ok || !this.ssh) return new Response('Invalid or expired SFTP token', { status: 401 });

    const pair = new WebSocketPair();
    const [client, server] = [pair[0], pair[1]];
    server.accept();
    try {
      const channel = await this.ssh.openChannel();
      await channel.requestSubsystem('sftp');
      const sftp = new SFTPClient(channel);
      const handler = new SftpWsHandler(
        sftp,
        (obj) => { try { server.send(JSON.stringify(obj)); } catch { /* closed */ } },
        (data) => { try { server.send(data); } catch { /* closed */ } },
      );
      this.sftpHandler = handler;
      server.addEventListener('message', (event) => {
        void (async () => {
          // Binary upload chunks arrive as Blob in Workers; normalize.
          const data = typeof event.data === 'string'
            ? event.data
            : await binaryMessageBytes(event.data);
          if (data !== null) await handler.handleMessage(data);
        })().catch(() => undefined);
      });
      server.addEventListener('close', () => handler.dispose());
      server.addEventListener('error', () => handler.dispose());
    } catch (err) {
      try { server.close(1011, 'SFTP unavailable'); } catch { /* ignore */ }
      return new Response(null, { status: 101, webSocket: client });
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  private sendJson(ws: WebSocket, obj: unknown): void {
    try { ws.send(JSON.stringify(obj)); } catch { /* closed */ }
  }

  private shutdown(_reason: string): void {
    if (this.closed) return;
    this.closed = true;
    this.fingerprintResolve?.(false);
    this.fingerprintResolve = null;
    this.sftpHandler?.dispose();
    this.sftpHandler = null;
    try { this.shellChannel?.close(); } catch { /* ignore */ }
    try { this.ssh?.close(); } catch { /* ignore */ }
    this.ssh = null;
    try { this.terminalWs?.close(); } catch { /* ignore */ }
    this.terminalWs = null;
  }
}

function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : fallback;
  return Math.min(max, Math.max(min, n));
}

function safeTerm(term: unknown): string {
  return typeof term === 'string' && /^[A-Za-z0-9._+-]{1,64}$/.test(term) ? term : 'xterm-256color';
}

function validateConnect(msg: ConnectMessage): void {
  if (!msg || msg.type !== 'connect') throw new Error('Invalid connect message');
  if (typeof msg.host !== 'string' || msg.host.length < 1 || msg.host.length > 253) throw new Error('Invalid host');
  if (!Number.isInteger(msg.port) || msg.port < 1 || msg.port > 65535) throw new Error('Invalid port');
  if (msg.port === 25) throw new Error('Port 25 is not allowed');
  if (typeof msg.username !== 'string' || msg.username.length < 1 || msg.username.length > 128 || /[\0\r\n]/.test(msg.username)) {
    throw new Error('Invalid username');
  }
  if (msg.authMethod === 'password') {
    if (typeof msg.password !== 'string' || msg.password.length > 4096) throw new Error('Password required');
  } else if (msg.authMethod === 'publickey') {
    if (typeof msg.privateKey !== 'string' || msg.privateKey.length > 128 * 1024
      || !msg.privateKey.includes('BEGIN OPENSSH PRIVATE KEY')) throw new Error('Unencrypted OpenSSH private key required');
  } else {
    throw new Error('Invalid auth method');
  }
  if (msg.expectedFingerprint !== undefined && msg.expectedFingerprint !== ''
    && !/^SHA256:[A-Za-z0-9+/]{43}$/.test(msg.expectedFingerprint)) throw new Error('Invalid fingerprint');
}
