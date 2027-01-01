import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_SFTP_PACKET_BYTES,
  PacketReader,
  SFTPClient,
  SftpError,
  concatBytes,
  decodeAttrs,
  decodeString,
  decodeUint64,
  encodeAttrs,
  encodeBytes,
  encodePacket,
  encodeString,
  encodeUint32,
  encodeUint64,
  kindFromPermissions,
  statusCodeName,
  statusError,
  tempPathFor,
} from '../src/ssh/sftp.ts';
import { SftpWsHandler } from '../src/backend/sftp-handler.ts';
import { MAX_EDIT_BYTES } from '../src/shared/protocol.ts';

// ---------------------------------------------------------------------------
// Codec unit tests.
// ---------------------------------------------------------------------------

test('string codec round-trips unicode and reports bytes read', () => {
  const encoded = encodeString('héllo/文件.txt');
  const { value, bytesRead } = decodeString(encoded);
  assert.equal(value, 'héllo/文件.txt');
  assert.equal(bytesRead, encoded.length);
  assert.throws(() => decodeString(encoded.subarray(0, 5)), /protocol|exceeds/);
});

test('uint64 codec handles values beyond 32 bits', () => {
  for (const n of [0, 1, 0xffffffff, 5 * 1024 * 1024 * 1024]) {
    assert.equal(decodeUint64(encodeUint64(n)).value, n);
  }
});

test('attrs codec round-trips and skips extended pairs', () => {
  const encoded = encodeAttrs({
    size: 123456789012, uid: 1000, gid: 100, permissions: 0o100640,
    atime: 1700000000, mtime: 1700000100,
  });
  const { attrs, bytesRead } = decodeAttrs(encoded);
  assert.equal(bytesRead, encoded.length);
  assert.equal(attrs.size, 123456789012);
  assert.equal(attrs.uid, 1000);
  assert.equal(attrs.gid, 100);
  assert.equal(attrs.permissions, 0o100640);
  assert.equal(attrs.mtime, 1700000100);
  assert.equal(attrs.kind, 'file');

  // Hand-built attrs with the extended flag set must be skipped cleanly.
  const withExtended = concatBytes([
    encodeUint32(0x80000004), // extended + permissions
    encodeUint32(0o040755),
    encodeUint32(1),
    encodeString('vendor@example.com'),
    encodeString('opaque'),
  ]);
  const decoded = decodeAttrs(withExtended);
  assert.equal(decoded.attrs.kind, 'directory');
  assert.equal(decoded.bytesRead, withExtended.length);
});

test('kindFromPermissions maps mode type bits', () => {
  assert.equal(kindFromPermissions(0o100644), 'file');
  assert.equal(kindFromPermissions(0o040755), 'directory');
  assert.equal(kindFromPermissions(0o120777), 'symlink');
  assert.equal(kindFromPermissions(0o060600), 'other');
  assert.equal(kindFromPermissions(0), 'other');
});

test('status codes map to stable names and sanitized messages', () => {
  assert.equal(statusCodeName(2), 'no_such_file');
  assert.equal(statusCodeName(3), 'permission_denied');
  assert.equal(statusCodeName(99), 'status_99');
  const err = statusError(3, 'Permission denied\r\ninjected');
  assert.equal(err.code, 'permission_denied');
  assert.equal(err.statusCode, 3);
  assert.ok(!/[\r\n]/.test(err.message));
});

test('packet framing and temp paths', () => {
  const packet = encodePacket(3, encodeString('/tmp/x'));
  const length = new DataView(packet.buffer).getUint32(0);
  assert.equal(length, packet.length - 4);
  assert.equal(packet[4], 3);
  assert.match(tempPathFor('/home/u/file.txt'), /^\/home\/u\/\.webssh-tmp-[0-9a-f]{16}$/);
  assert.match(tempPathFor('file.txt'), /^\.webssh-tmp-[0-9a-f]{16}$/);
});

// ---------------------------------------------------------------------------
// In-memory SFTP v3 server behind a fake SSHChannel.
// ---------------------------------------------------------------------------

interface FakeNode {
  type: 'file' | 'directory' | 'symlink';
  data: Uint8Array;
  target: string;
  permissions: number; // permission bits only
  mtime: number;
}

const TYPE_BITS = { file: 0o100000, directory: 0o040000, symlink: 0o120000 } as const;

class FakeSftpServer {
  readonly nodes = new Map<string, FakeNode>();
  posixRename = true;
  readDelayMs = 0;
  closed = false;
  onData: ((data: Uint8Array) => void) | null = null;
  onClose: (() => void) | null = null;
  private buffer: Uint8Array = new Uint8Array(0);
  private handles = new Map<string, { path: string; dirEntries?: string[] }>();
  private nextHandle = 1;
  private clock = 1700000000;

  constructor() {
    this.addDir('/');
    this.addDir('/home');
    this.addDir('/home/u');
  }

  addDir(path: string): void {
    this.nodes.set(path, {
      type: 'directory', data: new Uint8Array(0), target: '',
      permissions: 0o755, mtime: this.clock,
    });
  }

  addFile(path: string, content: string | Uint8Array, permissions = 0o644): void {
    const data = typeof content === 'string' ? new TextEncoder().encode(content) : content;
    this.nodes.set(path, {
      type: 'file', data: data.slice(), target: '', permissions, mtime: this.clock,
    });
  }

  addSymlink(path: string, target: string): void {
    this.nodes.set(path, {
      type: 'symlink', data: new Uint8Array(0), target,
      permissions: 0o777, mtime: this.clock,
    });
  }

  text(path: string): string {
    return new TextDecoder().decode(this.nodes.get(path)?.data ?? new Uint8Array(0));
  }

  // SSHChannel surface used by SFTPClient.
  readonly id = 1;
  async requestPty(): Promise<void> {}
  async requestShell(): Promise<void> {}
  async requestSubsystem(): Promise<void> {}
  windowChange(): void {}
  close(): void { this.closed = true; }

  async send(data: Uint8Array): Promise<void> {
    this.buffer = concatBytes([this.buffer, data]);
    for (;;) {
      if (this.buffer.length < 4) return;
      const length = new DataView(this.buffer.buffer, this.buffer.byteOffset, 4).getUint32(0);
      if (this.buffer.length < 4 + length) return;
      const type = this.buffer[4];
      const payload = this.buffer.slice(5, 4 + length);
      this.buffer = this.buffer.slice(4 + length);
      this.handle(type, payload);
    }
  }

  private reply(type: number, parts: Uint8Array[]): void {
    this.onData?.(encodePacket(type, concatBytes(parts)));
  }

  private status(id: number, code: number, message = ''): void {
    this.reply(101, [encodeUint32(id), encodeUint32(code), encodeString(message), encodeString('')]);
  }

  private attrsOf(node: FakeNode): Uint8Array {
    return encodeAttrs({
      size: node.type === 'symlink' ? node.target.length : node.data.length,
      uid: 1000, gid: 1000,
      permissions: TYPE_BITS[node.type] | node.permissions,
      atime: node.mtime, mtime: node.mtime,
    });
  }

  private resolve(path: string, follow: boolean): FakeNode | undefined {
    let node = this.nodes.get(path);
    if (follow && node?.type === 'symlink') node = this.nodes.get(node.target);
    return node;
  }

  private handle(type: number, payload: Uint8Array): void {
    if (type === 1) { // INIT
      const parts = [encodeUint32(3)];
      if (this.posixRename) {
        parts.push(encodeString('posix-rename@openssh.com'), encodeString('1'));
      }
      this.reply(2, parts);
      return;
    }
    const reader = new PacketReader(payload);
    const id = reader.uint32();
    switch (type) {
      case 16: { // REALPATH
        const path = reader.string();
        const resolved = path === '.' ? '/home/u' : path;
        this.reply(104, [
          encodeUint32(id), encodeUint32(1),
          encodeString(resolved), encodeString(resolved), encodeAttrs({}),
        ]);
        return;
      }
      case 7: case 17: { // LSTAT / STAT
        const node = this.resolve(reader.string(), type === 17);
        if (!node) return this.status(id, 2, 'No such file');
        this.reply(105, [encodeUint32(id), this.attrsOf(node)]);
        return;
      }
      case 11: { // OPENDIR
        const path = reader.string();
        const node = this.resolve(path, true);
        if (!node) return this.status(id, 2, 'No such file');
        if (node.type !== 'directory') return this.status(id, 4, 'Not a directory');
        const prefix = path === '/' ? '/' : `${path}/`;
        const children = [...this.nodes.keys()]
          .filter((p) => p.startsWith(prefix) && p.length > prefix.length
            && !p.slice(prefix.length).includes('/'))
          .map((p) => p.slice(prefix.length));
        const handle = String(this.nextHandle++);
        this.handles.set(handle, { path, dirEntries: ['.', '..', ...children] });
        this.reply(102, [encodeUint32(id), encodeString(handle)]);
        return;
      }
      case 12: { // READDIR
        const handle = reader.string();
        const state = this.handles.get(handle);
        if (!state?.dirEntries || state.dirEntries.length === 0) {
          return this.status(id, 1, 'EOF');
        }
        const names = state.dirEntries;
        state.dirEntries = [];
        const parts = [encodeUint32(id), encodeUint32(names.length)];
        for (const name of names) {
          const childPath = name === '.' || name === '..'
            ? state.path
            : `${state.path === '/' ? '' : state.path}/${name}`;
          const node = this.nodes.get(childPath) as FakeNode;
          parts.push(encodeString(name), encodeString(name), this.attrsOf(node));
        }
        this.reply(104, parts);
        return;
      }
      case 3: { // OPEN
        const path = reader.string();
        const pflags = reader.uint32();
        const attrs = reader.attrs();
        const existing = this.nodes.get(path);
        if (existing?.type === 'directory') return this.status(id, 4, 'Is a directory');
        if (!existing) {
          if (!(pflags & 0x08)) return this.status(id, 2, 'No such file');
          this.nodes.set(path, {
            type: 'file', data: new Uint8Array(0), target: '',
            permissions: attrs.permissions & 0o7777 || 0o644, mtime: ++this.clock,
          });
        } else if (pflags & 0x20) {
          return this.status(id, 4, 'File exists');
        } else if (pflags & 0x10) {
          existing.data = new Uint8Array(0);
        }
        const handle = String(this.nextHandle++);
        this.handles.set(handle, { path });
        this.reply(102, [encodeUint32(id), encodeString(handle)]);
        return;
      }
      case 4: { // CLOSE
        this.handles.delete(reader.string());
        return this.status(id, 0);
      }
      case 5: { // READ
        const handle = reader.string();
        const offset = reader.uint64();
        const length = reader.uint32();
        const respond = (): void => {
          const state = this.handles.get(handle);
          const node = state ? this.resolve(state.path, true) : undefined;
          if (!node || offset >= node.data.length) return this.status(id, 1, 'EOF');
          this.reply(103, [
            encodeUint32(id),
            encodeBytes(node.data.subarray(offset, offset + length)),
          ]);
        };
        if (this.readDelayMs > 0) {
          (setTimeout(respond, this.readDelayMs) as unknown as { unref?: () => void }).unref?.();
        }
        else respond();
        return;
      }
      case 6: { // WRITE
        const handle = reader.string();
        const offset = reader.uint64();
        const data = reader.bytesField();
        const state = this.handles.get(handle);
        const node = state ? this.nodes.get(state.path) : undefined;
        if (!node) return this.status(id, 4, 'Bad handle');
        const grown = new Uint8Array(Math.max(node.data.length, offset + data.length));
        grown.set(node.data);
        grown.set(data, offset);
        node.data = grown;
        node.mtime = ++this.clock;
        return this.status(id, 0);
      }
      case 8: { // FSTAT
        const state = this.handles.get(reader.string());
        const node = state ? this.resolve(state.path, true) : undefined;
        if (!node) return this.status(id, 4, 'Bad handle');
        this.reply(105, [encodeUint32(id), this.attrsOf(node)]);
        return;
      }
      case 10: { // FSETSTAT
        const state = this.handles.get(reader.string());
        const attrs = reader.attrs();
        const node = state ? this.nodes.get(state.path) : undefined;
        if (!node) return this.status(id, 4, 'Bad handle');
        if (attrs.permissions) node.permissions = attrs.permissions & 0o7777;
        return this.status(id, 0);
      }
      case 9: { // SETSTAT
        const node = this.nodes.get(reader.string());
        const attrs = reader.attrs();
        if (!node) return this.status(id, 2, 'No such file');
        if (attrs.permissions) node.permissions = attrs.permissions & 0o7777;
        return this.status(id, 0);
      }
      case 13: { // REMOVE
        const path = reader.string();
        const node = this.nodes.get(path);
        if (!node) return this.status(id, 2, 'No such file');
        if (node.type === 'directory') return this.status(id, 4, 'Is a directory');
        this.nodes.delete(path);
        return this.status(id, 0);
      }
      case 14: { // MKDIR
        const path = reader.string();
        if (this.nodes.has(path)) return this.status(id, 4, 'File exists');
        this.addDir(path);
        return this.status(id, 0);
      }
      case 15: { // RMDIR
        const path = reader.string();
        const node = this.nodes.get(path);
        if (!node) return this.status(id, 2, 'No such file');
        if (node.type !== 'directory') return this.status(id, 4, 'Not a directory');
        this.nodes.delete(path);
        return this.status(id, 0);
      }
      case 18: { // RENAME (draft semantics: fails if target exists)
        const from = reader.string();
        const to = reader.string();
        const node = this.nodes.get(from);
        if (!node) return this.status(id, 2, 'No such file');
        if (this.nodes.has(to)) return this.status(id, 4, 'File exists');
        this.nodes.delete(from);
        this.nodes.set(to, node);
        return this.status(id, 0);
      }
      case 200: { // EXTENDED posix-rename
        const name = reader.string();
        const from = reader.string();
        const to = reader.string();
        if (name !== 'posix-rename@openssh.com' || !this.posixRename) {
          return this.status(id, 8, 'Unsupported');
        }
        const node = this.nodes.get(from);
        if (!node) return this.status(id, 2, 'No such file');
        this.nodes.delete(from);
        this.nodes.set(to, node);
        return this.status(id, 0);
      }
      default:
        return this.status(id, 8, 'Unsupported');
    }
  }
}

async function connectedClient(server = new FakeSftpServer()): Promise<{
  server: FakeSftpServer; client: SFTPClient;
}> {
  const client = new SFTPClient(server);
  await client.init();
  return { server, client };
}

// ---------------------------------------------------------------------------
// Client tests.
// ---------------------------------------------------------------------------

test('init negotiates version and extensions; realpath and list work', async () => {
  const server = new FakeSftpServer();
  server.addFile('/home/u/a.txt', 'hello');
  server.addDir('/home/u/sub');
  server.addSymlink('/home/u/link', '/home/u/a.txt');
  const client = new SFTPClient(server);
  const info = await client.init();
  assert.equal(info.version, 3);
  assert.equal(info.extensions['posix-rename@openssh.com'], '1');
  assert.equal(await client.realpath('.'), '/home/u');
  const entries = await client.list('/home/u');
  assert.deepEqual(
    entries.map((e) => [e.name, e.kind]).sort(),
    [['a.txt', 'file'], ['link', 'symlink'], ['sub', 'directory']],
  );
});

test('stat follows symlinks, lstat does not; missing file maps status', async () => {
  const { server, client } = await connectedClient();
  server.addFile('/home/u/a.txt', 'hello');
  server.addSymlink('/home/u/link', '/home/u/a.txt');
  assert.equal((await client.lstat('/home/u/link')).kind, 'symlink');
  const followed = await client.stat('/home/u/link');
  assert.equal(followed.kind, 'file');
  assert.equal(followed.size, 5);
  await assert.rejects(client.stat('/home/u/nope'), (err: unknown) => {
    assert.ok(err instanceof SftpError);
    assert.equal(err.code, 'no_such_file');
    return true;
  });
});

test('readFile enforces the size cap and reads across chunks', async () => {
  const { server, client } = await connectedClient();
  const big = new Uint8Array(200_000).fill(0x61);
  server.addFile('/home/u/big.bin', big);
  assert.deepEqual(await client.readFile('/home/u/big.bin', 300_000), big);
  await assert.rejects(client.readFile('/home/u/big.bin', 1000), /larger/);
});

test('writeFileAtomic replaces via posix-rename and sets permissions', async () => {
  const { server, client } = await connectedClient();
  server.addFile('/home/u/a.txt', 'old', 0o640);
  await client.writeFileAtomic('/home/u/a.txt', new TextEncoder().encode('new content'), 0o640);
  assert.equal(server.text('/home/u/a.txt'), 'new content');
  assert.equal(server.nodes.get('/home/u/a.txt')?.permissions, 0o640);
  assert.equal([...server.nodes.keys()].filter((p) => p.includes('.webssh-tmp-')).length, 0);
});

test('writeFileAtomic falls back to remove+rename without the extension', async () => {
  const server = new FakeSftpServer();
  server.posixRename = false;
  const { client } = await connectedClient(server);
  server.addFile('/home/u/a.txt', 'old');
  await client.writeFileAtomic('/home/u/a.txt', new TextEncoder().encode('new'));
  assert.equal(server.text('/home/u/a.txt'), 'new');
  assert.equal([...server.nodes.keys()].filter((p) => p.includes('.webssh-tmp-')).length, 0);
});

test('createFileExclusive, mkdir, rename, remove, rmdir, setstat', async () => {
  const { server, client } = await connectedClient();
  await client.createFileExclusive('/home/u/new.txt');
  await assert.rejects(client.createFileExclusive('/home/u/new.txt'));
  await client.mkdir('/home/u/dir');
  await client.rename('/home/u/new.txt', '/home/u/dir/moved.txt');
  await client.setstat('/home/u/dir/moved.txt', { permissions: 0o600 });
  assert.equal(server.nodes.get('/home/u/dir/moved.txt')?.permissions, 0o600);
  await client.remove('/home/u/dir/moved.txt');
  await client.rmdir('/home/u/dir');
  assert.equal(server.nodes.has('/home/u/dir'), false);
});

test('channel close rejects pending requests', async () => {
  const server = new FakeSftpServer();
  server.readDelayMs = 60_000;
  const { client } = await connectedClient(server);
  server.addFile('/home/u/a.txt', 'hello');
  const handle = await client.open('/home/u/a.txt', { read: true });
  const pending = client.read(handle, 0, 5);
  server.onClose?.();
  await assert.rejects(pending, (err: unknown) => {
    assert.ok(err instanceof SftpError);
    assert.equal(err.code, 'connection_lost');
    return true;
  });
});

test('oversized packet length is a protocol error and closes the channel', async () => {
  const server = new FakeSftpServer();
  const { client } = await connectedClient(server);
  server.addFile('/home/u/a.txt', 'hello');
  server.readDelayMs = 60_000;
  const handle = await client.open('/home/u/a.txt', { read: true });
  const pending = client.read(handle, 0, 5);
  const header = new Uint8Array(4);
  new DataView(header.buffer).setUint32(0, MAX_SFTP_PACKET_BYTES + 1);
  server.onData?.(header);
  await assert.rejects(pending, (err: unknown) => {
    assert.ok(err instanceof SftpError);
    assert.equal(err.code, 'protocol');
    return true;
  });
  assert.equal(server.closed, true);
});

// ---------------------------------------------------------------------------
// Handler tests.
// ---------------------------------------------------------------------------

interface Harness {
  server: FakeSftpServer;
  handler: SftpWsHandler;
  json: Record<string, unknown>[];
  binary: Uint8Array[];
  send: (msg: Record<string, unknown>) => Promise<void>;
  replyFor: (id: string) => Record<string, unknown> | undefined;
}

async function harness(server = new FakeSftpServer()): Promise<Harness> {
  const { client } = await connectedClient(server);
  const json: Record<string, unknown>[] = [];
  const binary: Uint8Array[] = [];
  const handler = new SftpWsHandler(
    client,
    (obj) => json.push(obj as Record<string, unknown>),
    (data) => binary.push(data.slice()),
  );
  return {
    server,
    handler,
    json,
    binary,
    send: (msg) => handler.handleMessage(JSON.stringify(msg)),
    replyFor: (id) => json.filter((m) => m.id === id).at(-1),
  };
}

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 5));

test('handler init returns cwd; list and basic ops reply ok', async () => {
  const h = await harness();
  h.server.addFile('/home/u/a.txt', 'hello');
  await h.send({ id: '1', op: 'init' });
  assert.deepEqual(h.replyFor('1'), { id: '1', ok: true, cwd: '/home/u' });
  await h.send({ id: '2', op: 'list', path: '/home/u' });
  const list = h.replyFor('2');
  assert.equal(list?.ok, true);
  assert.equal((list?.entries as unknown[]).length, 1);
  await h.send({ id: '3', op: 'createFile', path: '/home/u/b.txt' });
  assert.equal(h.replyFor('3')?.ok, true);
  await h.send({ id: '4', op: 'stat', path: '/home/u/missing' });
  assert.equal(h.replyFor('4')?.ok, false);
  assert.equal(h.replyFor('4')?.code, 'no_such_file');
  await h.send({ id: '5', op: 'list', path: '/bad\0path' });
  assert.equal(h.replyFor('5')?.code, 'bad_request');
});

test('readText rejects symlinks, binary content, and oversized files', async () => {
  const h = await harness();
  h.server.addFile('/home/u/a.txt', 'hello');
  h.server.addSymlink('/home/u/link', '/home/u/a.txt');
  h.server.addFile('/home/u/bin.dat', new Uint8Array([1, 2, 0, 3]));
  h.server.addFile('/home/u/huge.txt', new Uint8Array(MAX_EDIT_BYTES + 1).fill(0x61));

  await h.send({ id: 's', op: 'readText', path: '/home/u/link' });
  assert.equal(h.replyFor('s')?.code, 'symlink');
  await h.send({ id: 'b', op: 'readText', path: '/home/u/bin.dat' });
  assert.equal(h.replyFor('b')?.code, 'binary');
  await h.send({ id: 't', op: 'readText', path: '/home/u/huge.txt' });
  assert.equal(h.replyFor('t')?.code, 'too_large');
  await h.send({ id: 'ok', op: 'readText', path: '/home/u/a.txt' });
  const ok = h.replyFor('ok');
  assert.equal(ok?.ok, true);
  assert.equal(atob(ok?.contentBase64 as string), 'hello');
  assert.equal(ok?.size, 5);
});

test('writeText detects conflicts, force overrides, permissions preserved', async () => {
  const h = await harness();
  h.server.addFile('/home/u/a.txt', 'version one', 0o640);
  await h.send({ id: 'r', op: 'readText', path: '/home/u/a.txt' });
  const read = h.replyFor('r') as Record<string, unknown>;

  // Simulate a concurrent edit on the server.
  const node = h.server.nodes.get('/home/u/a.txt') as FakeNode;
  node.data = new TextEncoder().encode('version two is longer');
  node.mtime += 10;

  const content = btoa('my edit');
  await h.send({
    id: 'w1', op: 'writeText', path: '/home/u/a.txt', contentBase64: content,
    expectedMtime: read.mtime, expectedSize: read.size,
  });
  const conflict = h.replyFor('w1');
  assert.equal(conflict?.ok, false);
  assert.equal(conflict?.code, 'conflict');
  assert.equal(conflict?.mtime, node.mtime);
  assert.equal(conflict?.size, node.data.length);
  assert.equal(h.server.text('/home/u/a.txt'), 'version two is longer');

  await h.send({
    id: 'w2', op: 'writeText', path: '/home/u/a.txt', contentBase64: content,
    expectedMtime: read.mtime, expectedSize: read.size, force: true,
  });
  assert.equal(h.replyFor('w2')?.ok, true);
  assert.equal(h.server.text('/home/u/a.txt'), 'my edit');
  assert.equal(h.server.nodes.get('/home/u/a.txt')?.permissions, 0o640);
});

test('writeText refuses to follow a symlink', async () => {
  const h = await harness();
  h.server.addFile('/home/u/a.txt', 'hello');
  h.server.addSymlink('/home/u/link', '/home/u/a.txt');
  await h.send({
    id: 'w', op: 'writeText', path: '/home/u/link', contentBase64: btoa('x'),
    expectedMtime: 0, expectedSize: 0, force: true,
  });
  assert.equal(h.replyFor('w')?.code, 'symlink');
  assert.equal(h.server.text('/home/u/a.txt'), 'hello');
});

test('upload overwrite is atomic, reports progress, preserves permissions', async () => {
  const h = await harness();
  h.server.addFile('/home/u/a.txt', 'old content here', 0o751);
  await h.send({ id: 'u', op: 'uploadStart', path: '/home/u/a.txt', size: 5, overwrite: true });
  assert.equal(h.replyFor('u')?.ok, true);
  await h.handler.handleMessage(new TextEncoder().encode('he').buffer as ArrayBuffer);
  await h.handler.handleMessage(new TextEncoder().encode('llo').buffer as ArrayBuffer);
  await h.send({ id: 'f', op: 'uploadFinish' });
  assert.equal(h.replyFor('f')?.ok, true);
  assert.equal(h.server.text('/home/u/a.txt'), 'hello');
  assert.equal(h.server.nodes.get('/home/u/a.txt')?.permissions, 0o751);
  const progress = h.json.filter((m) => m.op === 'uploadProgress');
  assert.deepEqual(progress.map((p) => p.loaded), [2, 5]);
  assert.equal([...h.server.nodes.keys()].some((p) => p.includes('.webssh-tmp-')), false);
});

test('upload without overwrite refuses existing files; cancel cleans up', async () => {
  const h = await harness();
  h.server.addFile('/home/u/a.txt', 'keep me');
  await h.send({ id: 'u1', op: 'uploadStart', path: '/home/u/a.txt', size: 3, overwrite: false });
  assert.equal(h.replyFor('u1')?.code, 'exists');

  await h.send({ id: 'u2', op: 'uploadStart', path: '/home/u/a.txt', size: 100, overwrite: true });
  assert.equal(h.replyFor('u2')?.ok, true);
  await h.handler.handleMessage(new TextEncoder().encode('partial').buffer as ArrayBuffer);
  await h.send({ id: 'c', op: 'uploadCancel' });
  assert.equal(h.replyFor('c')?.ok, true);
  await tick();
  assert.equal(h.server.text('/home/u/a.txt'), 'keep me');
  assert.equal([...h.server.nodes.keys()].some((p) => p.includes('.webssh-tmp-')), false);
});

test('download streams chunks between start and done; transfers exclude each other', async () => {
  const server = new FakeSftpServer();
  server.readDelayMs = 20;
  const h = await harness(server);
  const data = new Uint8Array(100_000).map((_, i) => i % 251);
  h.server.addFile('/home/u/big.bin', data);

  await h.send({ id: 'd', op: 'download', path: '/home/u/big.bin' });
  // A second transfer while the download runs is rejected as busy.
  await h.send({ id: 'u', op: 'uploadStart', path: '/home/u/x', size: 1, overwrite: false });
  assert.equal(h.replyFor('u')?.code, 'busy');

  for (let i = 0; i < 50 && !h.json.some((m) => m.op === 'downloadDone'); i++) {
    await tick();
  }
  const start = h.json.find((m) => m.op === 'downloadStart');
  assert.equal(start?.size, data.length);
  assert.equal(start?.name, 'big.bin');
  assert.ok(h.json.some((m) => m.op === 'downloadDone' && m.id === 'd'));
  assert.deepEqual(concatBytes(h.binary), data);
});

test('downloadCancel aborts the transfer and frees the slot', async () => {
  const server = new FakeSftpServer();
  server.readDelayMs = 30;
  const h = await harness(server);
  h.server.addFile('/home/u/big.bin', new Uint8Array(500_000).fill(0x62));

  await h.send({ id: 'd', op: 'download', path: '/home/u/big.bin' });
  await tick();
  await h.send({ id: 'c', op: 'downloadCancel' });
  assert.equal(h.replyFor('c')?.ok, true);
  for (let i = 0; i < 50 && !h.json.some((m) => m.id === 'd' && m.ok === false); i++) {
    await tick();
  }
  assert.equal(h.replyFor('d')?.code, 'cancelled');
  assert.equal(h.json.some((m) => m.op === 'downloadDone'), false);
  // Slot freed: a fresh operation works.
  await h.send({ id: 'l', op: 'list', path: '/home/u' });
  assert.equal(h.replyFor('l')?.ok, true);
});
