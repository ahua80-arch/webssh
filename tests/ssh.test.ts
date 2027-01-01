// Tests for the SSH client modules. All keys/passwords here are generated
// at runtime or are obvious test fixtures; no real credentials are used.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { createServer, connect as netConnect, type Socket } from 'node:net';

import {
  Reader,
  Writer,
  base64Decode,
  base64Encode,
  bigIntFromMpintPayload,
  concatBytes,
  mpintPayloadFromBigInt,
  mpintPayloadFromUnsignedBytes,
  utf8Decode,
  utf8Encode,
} from '../src/ssh/encoding.ts';
import {
  hostKeyFingerprint,
  parseOpenSSHPrivateKey,
  verifyHostKeySignature,
} from '../src/ssh/keys.ts';
import {
  PacketDecoder,
  PacketEncoder,
  buildPlainPacket,
  deriveDirectionKeys,
  type DirectionKeys,
} from '../src/ssh/transport.ts';
import { SSHClient, type SocketAdapter } from '../src/ssh/client.ts';
import { subtle } from '../src/ssh/webcrypto.ts';

// ---------- encoding ----------

test('mpint encoding boundaries', () => {
  const cases: Array<[bigint, number[]]> = [
    [0n, []],
    [1n, [0x01]],
    [0x7fn, [0x7f]],
    [0x80n, [0x00, 0x80]],
    [0xffn, [0x00, 0xff]],
    [0x100n, [0x01, 0x00]],
    [0x80ffn, [0x00, 0x80, 0xff]],
    [-1n, [0xff]],
    [-128n, [0x80]],
    [-129n, [0xff, 0x7f]],
    [-256n, [0xff, 0x00]],
  ];
  for (const [value, expected] of cases) {
    assert.deepEqual([...mpintPayloadFromBigInt(value)], expected, `encode ${value}`);
    assert.equal(bigIntFromMpintPayload(new Uint8Array(expected)), value, `decode ${value}`);
  }
  const big = (1n << 521n) - 1n;
  assert.equal(bigIntFromMpintPayload(mpintPayloadFromBigInt(big)), big);
});

test('mpint from unsigned bytes strips leading zeros and adds sign byte', () => {
  assert.deepEqual([...mpintPayloadFromUnsignedBytes(new Uint8Array([0, 0, 0]))], []);
  assert.deepEqual([...mpintPayloadFromUnsignedBytes(new Uint8Array([0, 0, 0x7f]))], [0x7f]);
  assert.deepEqual(
    [...mpintPayloadFromUnsignedBytes(new Uint8Array([0, 0x80, 0x01]))],
    [0x00, 0x80, 0x01],
  );
});

test('string and name-list roundtrip', () => {
  const w = new Writer()
    .string('héllo')
    .string(new Uint8Array([1, 2, 3]))
    .string('')
    .nameList(['a', 'b-c', 'd@e'])
    .nameList([])
    .uint32(0xdeadbeef)
    .boolean(true)
    .boolean(false)
    .mpint(-42n);
  const r = new Reader(w.build());
  assert.equal(r.stringUtf8(), 'héllo');
  assert.deepEqual([...r.string()], [1, 2, 3]);
  assert.equal(r.stringUtf8(), '');
  assert.deepEqual(r.nameList(), ['a', 'b-c', 'd@e']);
  assert.deepEqual(r.nameList(), []);
  assert.equal(r.uint32(), 0xdeadbeef);
  assert.equal(r.boolean(), true);
  assert.equal(r.boolean(), false);
  assert.equal(r.mpint(), -42n);
  r.expectEnd();
});

test('reader rejects truncated input', () => {
  assert.throws(() => new Reader(new Uint8Array([0, 0, 0, 5, 1])).string());
  assert.throws(() => new Reader(new Uint8Array([0, 0])).uint32());
});

// ---------- packet framing / ciphers ----------

function extractPayload(plain: Uint8Array): Uint8Array {
  const packetLength = new DataView(plain.buffer, plain.byteOffset).getUint32(0);
  assert.equal(plain.length, 4 + packetLength);
  const paddingLength = plain[4];
  assert.ok(paddingLength >= 4);
  return plain.slice(5, 4 + packetLength - paddingLength);
}

test('plain packet alignment for encrypted and cleartext length', () => {
  for (const payloadLength of [1, 5, 16, 100, 1000]) {
    const payload = new Uint8Array(payloadLength).fill(0x61);
    const encryptedLength = buildPlainPacket(payload, 16, true);
    assert.equal(encryptedLength.length % 16, 0);
    assert.deepEqual(extractPayload(encryptedLength), payload);
    const clearLength = buildPlainPacket(payload, 16, false);
    assert.equal((clearLength.length - 4) % 16, 0);
    assert.deepEqual(extractPayload(clearLength), payload);
    const none = buildPlainPacket(payload, 8, true);
    assert.equal(none.length % 8, 0);
    assert.deepEqual(extractPayload(none), payload);
  }
});

async function roundtrip(keys: DirectionKeys | null, tamper = false): Promise<void> {
  const encoder = new PacketEncoder();
  const decoder = new PacketDecoder();
  await encoder.setKeys(keys);
  await decoder.setKeys(keys);
  const payloads = [new Uint8Array([20, 1, 2, 3]), utf8Encode('x'.repeat(500)), new Uint8Array([94])];
  for (const payload of payloads) {
    const wire = await encoder.encode(payload);
    // Partial input must yield null, not an error or a bogus packet.
    assert.equal(await decoder.tryDecode(wire.slice(0, wire.length - 1)), null);
    const toDecode = new Uint8Array(wire);
    if (tamper) toDecode[toDecode.length - 1] ^= 0xff;
    if (tamper) {
      await assert.rejects(() => decoder.tryDecode(toDecode), /authentication|MAC/);
      return;
    }
    const decoded = await decoder.tryDecode(toDecode);
    assert.ok(decoded);
    assert.equal(decoded.consumed, wire.length);
    assert.deepEqual(decoded.payload, payload);
  }
  assert.equal(encoder.currentSequence, payloads.length);
  assert.equal(decoder.currentSequence, payloads.length);
}

const FIXTURE_SECRET = utf8Encode('fixture-shared-secret-for-tests-only-0123456789');
const FIXTURE_HASH = new Uint8Array(32).fill(7);
const FIXTURE_SESSION = new Uint8Array(32).fill(9);

async function fixtureKeys(cipherName: string, macName: string | null): Promise<DirectionKeys> {
  return deriveDirectionKeys({
    hashAlgorithm: 'SHA-256',
    sharedSecret: FIXTURE_SECRET,
    exchangeHash: FIXTURE_HASH,
    sessionId: FIXTURE_SESSION,
    cipherName,
    macName,
    direction: 'c2s',
  });
}

test('packet roundtrip: none, aes256-gcm, aes128-ctr+etm, aes256-ctr+hmac', async () => {
  await roundtrip(null);
  await roundtrip(await fixtureKeys('aes256-gcm@openssh.com', null));
  await roundtrip(await fixtureKeys('aes128-gcm@openssh.com', null));
  await roundtrip(await fixtureKeys('aes128-ctr', 'hmac-sha2-256-etm@openssh.com'));
  await roundtrip(await fixtureKeys('aes256-ctr', 'hmac-sha2-512'));
  await roundtrip(await fixtureKeys('aes256-ctr', 'hmac-sha2-256'));
});

test('packet authentication failure is rejected', async () => {
  await roundtrip(await fixtureKeys('aes256-gcm@openssh.com', null), true);
  await roundtrip(await fixtureKeys('aes128-ctr', 'hmac-sha2-256-etm@openssh.com'), true);
  await roundtrip(await fixtureKeys('aes256-ctr', 'hmac-sha2-512'), true);
});

test('key derivation lengths and direction separation', async () => {
  const c2s = await fixtureKeys('aes256-gcm@openssh.com', null);
  assert.equal(c2s.key.length, 32);
  assert.equal(c2s.iv.length, 12);
  assert.equal(c2s.macKey, null);
  const s2c = await deriveDirectionKeys({
    hashAlgorithm: 'SHA-256',
    sharedSecret: FIXTURE_SECRET,
    exchangeHash: FIXTURE_HASH,
    sessionId: FIXTURE_SESSION,
    cipherName: 'aes256-gcm@openssh.com',
    macName: null,
    direction: 's2c',
  });
  assert.notDeepEqual(c2s.key, s2c.key);
  assert.notDeepEqual(c2s.iv, s2c.iv);
  const ctr = await fixtureKeys('aes128-ctr', 'hmac-sha2-512-etm@openssh.com');
  assert.equal(ctr.key.length, 16);
  assert.equal(ctr.iv.length, 16);
  assert.equal(ctr.macKey?.length, 64);
});

// ---------- openssh-key-v1 fixtures ----------

function pemEncode(der: Uint8Array): string {
  const b64 = base64Encode(der);
  const lines = b64.match(/.{1,70}/g) ?? [];
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

function opensshKeyFile(
  keyType: string,
  publicBlob: Uint8Array,
  privateFields: (w: Writer) => void,
): string {
  const check = 0x12345678;
  const priv = new Writer().uint32(check).uint32(check).string(keyType);
  privateFields(priv);
  priv.string('test-fixture');
  let body = priv.build();
  const padLength = (8 - (body.length % 8)) % 8;
  const padding = new Uint8Array(padLength);
  for (let i = 0; i < padLength; i++) padding[i] = i + 1;
  body = concatBytes([body, padding]);
  const file = new Writer()
    .raw(utf8Encode('openssh-key-v1\0'))
    .string('none')
    .string('none')
    .string('')
    .uint32(1)
    .string(publicBlob)
    .string(body)
    .build();
  return pemEncode(file);
}

function b64urlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  return base64Decode(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
}

test('openssh-key-v1 Ed25519 parse and sign', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string; d: string };
  const pub = b64urlDecode(jwk.x);
  const seed = b64urlDecode(jwk.d);
  const publicBlob = new Writer().string('ssh-ed25519').string(pub).build();
  const pem = opensshKeyFile('ssh-ed25519', publicBlob, (w) => {
    w.string(pub).string(concatBytes([seed, pub]));
  });
  const parsed = parseOpenSSHPrivateKey(pem);
  assert.equal(parsed.keyType, 'ssh-ed25519');
  assert.deepEqual(parsed.publicKeyBlob, publicBlob);
  const data = utf8Encode('sign me');
  const sigBlob = await parsed.sign('ssh-ed25519', data);
  const r = new Reader(sigBlob);
  assert.equal(r.stringUtf8(), 'ssh-ed25519');
  const sig = r.string();
  const verifyKey = await subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
  assert.equal(await subtle.verify({ name: 'Ed25519' }, verifyKey, sig, data), true);
});

test('openssh-key-v1 RSA parse and sign (rsa-sha2-512)', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = privateKey.export({ format: 'jwk' }) as Record<string, string>;
  const n = b64urlDecode(jwk.n);
  const e = b64urlDecode(jwk.e);
  const publicBlob = new Writer().string('ssh-rsa').mpintBytes(e).mpintBytes(n).build();
  const pem = opensshKeyFile('ssh-rsa', publicBlob, (w) => {
    w.mpintBytes(n)
      .mpintBytes(e)
      .mpintBytes(b64urlDecode(jwk.d))
      .mpintBytes(b64urlDecode(jwk.qi))
      .mpintBytes(b64urlDecode(jwk.p))
      .mpintBytes(b64urlDecode(jwk.q));
  });
  const parsed = parseOpenSSHPrivateKey(pem);
  assert.deepEqual(parsed.signatureAlgorithms, ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa']);
  const data = utf8Encode('rsa sign me');
  const sigBlob = await parsed.sign('rsa-sha2-512', data);
  // Verify through the host-key path (same blob/signature formats).
  assert.equal(await verifyHostKeySignature(publicBlob, 'rsa-sha2-512', sigBlob, data), true);
  assert.equal(
    await verifyHostKeySignature(publicBlob, 'rsa-sha2-512', sigBlob, utf8Encode('other')),
    false,
  );
});

test('openssh-key-v1 ECDSA P-256/P-384/P-521 parse and sign', async () => {
  const curves = [
    ['prime256v1', 'ecdsa-sha2-nistp256', 'nistp256'],
    ['secp384r1', 'ecdsa-sha2-nistp384', 'nistp384'],
    ['secp521r1', 'ecdsa-sha2-nistp521', 'nistp521'],
  ] as const;
  for (const [nodeCurve, keyType, curveName] of curves) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: nodeCurve });
    const jwk = privateKey.export({ format: 'jwk' }) as Record<string, string>;
    const point = concatBytes([new Uint8Array([4]), b64urlDecode(jwk.x), b64urlDecode(jwk.y)]);
    const publicBlob = new Writer().string(keyType).string(curveName).string(point).build();
    const pem = opensshKeyFile(keyType, publicBlob, (w) => {
      w.string(curveName).string(point).mpintBytes(b64urlDecode(jwk.d));
    });
    const parsed = parseOpenSSHPrivateKey(pem);
    const data = utf8Encode(`ecdsa ${keyType}`);
    const sigBlob = await parsed.sign(keyType, data);
    assert.equal(await verifyHostKeySignature(publicBlob, keyType, sigBlob, data), true, keyType);
  }
});

test('encrypted and foreign private keys are rejected clearly', () => {
  assert.throws(
    () => parseOpenSSHPrivateKey('-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----'),
    /only unencrypted OpenSSH/,
  );
  assert.throws(() => parseOpenSSHPrivateKey('not a key'), /not an OpenSSH/);
});

test('host key fingerprint format', async () => {
  const blob = new Writer().string('ssh-ed25519').string(new Uint8Array(32).fill(3)).build();
  const expected =
    'SHA256:' +
    createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  assert.equal(await hostKeyFingerprint(blob), expected);
});

// ---------- mock SSH server (end-to-end) ----------

function socketAdapter(socket: Socket): SocketAdapter {
  let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  const readable = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
      socket.on('data', (chunk: Buffer) => {
        try {
          c.enqueue(new Uint8Array(chunk));
        } catch {
          // stream already closed
        }
      });
      socket.on('end', () => {
        try {
          c.close();
        } catch {
          // already closed
        }
      });
      socket.on('error', () => {
        try {
          c.close();
        } catch {
          // already closed
        }
      });
    },
    cancel() {
      socket.destroy();
    },
  });
  void controller;
  const writable = new WritableStream<Uint8Array>({
    write(chunk) {
      return new Promise<void>((resolve, reject) => {
        socket.write(chunk, (err) => (err ? reject(err) : resolve()));
      });
    },
    close() {
      socket.end();
    },
    abort() {
      socket.destroy();
    },
  });
  return {
    readable,
    writable,
    close() {
      socket.destroy();
    },
  };
}

interface MockServerOptions {
  cipher: string;
  mac: string | null;
  auth: 'publickey' | 'password' | 'keyboard-interactive';
  rekeyAfterAuth?: boolean;
  password?: string;
}

interface MockServer {
  port: number;
  rekeyDone: Promise<void>;
  keepalivesSeen: () => number;
  close: () => Promise<void>;
}

async function startMockServer(options: MockServerOptions): Promise<MockServer> {
  const hostKeyPair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const hostPub = new Uint8Array(
    (await subtle.exportKey('raw', hostKeyPair.publicKey)) as ArrayBuffer,
  );
  const hostBlob = new Writer().string('ssh-ed25519').string(hostPub).build();
  const serverVersion = 'SSH-2.0-mockserver_1.0';
  let keepalives = 0;
  let resolveRekey: () => void = () => undefined;
  const rekeyDone = new Promise<void>((resolve) => {
    resolveRekey = resolve;
  });

  const server = createServer((socket) => {
    void (async () => {
      const encoder = new PacketEncoder();
      const decoder = new PacketDecoder();
      let buffer = new Uint8Array(0);
      const waiters: Array<() => void> = [];
      socket.on('error', () => undefined);
      socket.on('data', (chunk: Buffer) => {
        buffer = concatBytes([buffer, new Uint8Array(chunk)]);
        for (const w of waiters.splice(0)) w();
      });
      const waitData = () => new Promise<void>((resolve) => waiters.push(resolve));

      const readLine = async (): Promise<string> => {
        for (;;) {
          const idx = buffer.indexOf(0x0a);
          if (idx !== -1) {
            let line = utf8Decode(buffer.slice(0, idx));
            if (line.endsWith('\r')) line = line.slice(0, -1);
            buffer = buffer.slice(idx + 1);
            return line;
          }
          await waitData();
        }
      };
      const readPacket = async (): Promise<Uint8Array> => {
        for (;;) {
          if (buffer.length > 0) {
            const decoded = await decoder.tryDecode(buffer);
            if (decoded) {
              buffer = buffer.slice(decoded.consumed);
              return decoded.payload;
            }
          }
          await waitData();
        }
      };
      const sendPacket = async (payload: Uint8Array) => {
        socket.write(await encoder.encode(payload));
      };

      let sessionId: Uint8Array | null = null;
      let clientVersion = '';

      const doKex = async (isInitial: boolean, clientKexInit: Uint8Array | null) => {
        const serverKexInit = new Writer()
          .byte(20)
          .raw(new Uint8Array(16).fill(5))
          .nameList(['curve25519-sha256', 'kex-strict-s-v00@openssh.com'])
          .nameList(['ssh-ed25519'])
          .nameList([options.cipher])
          .nameList([options.cipher])
          .nameList(options.mac ? [options.mac] : ['hmac-sha2-256'])
          .nameList(options.mac ? [options.mac] : ['hmac-sha2-256'])
          .nameList(['none'])
          .nameList(['none'])
          .nameList([])
          .nameList([])
          .boolean(false)
          .uint32(0)
          .build();
        await sendPacket(serverKexInit);
        if (!clientKexInit) clientKexInit = await readPacket();
        assert.equal(clientKexInit[0], 20);
        const init = await readPacket();
        assert.equal(init[0], 30);
        const clientPublic = new Reader(init.slice(1)).string();
        const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
        const serverPublic = new Uint8Array(
          (await subtle.exportKey('raw', eph.publicKey)) as ArrayBuffer,
        );
        const peer = await subtle.importKey('raw', clientPublic, { name: 'X25519' }, false, []);
        const shared = new Uint8Array(
          await subtle.deriveBits({ name: 'X25519', public: peer }, eph.privateKey, 256),
        );
        const hashInput = new Writer()
          .string(clientVersion)
          .string(serverVersion)
          .string(clientKexInit)
          .string(serverKexInit)
          .string(hostBlob)
          .string(clientPublic)
          .string(serverPublic)
          .mpintBytes(shared)
          .build();
        const exchangeHash = new Uint8Array(await subtle.digest('SHA-256', hashInput));
        if (isInitial) sessionId = exchangeHash;
        const sig = new Uint8Array(
          await subtle.sign({ name: 'Ed25519' }, hostKeyPair.privateKey, exchangeHash),
        );
        const sigBlob = new Writer().string('ssh-ed25519').string(sig).build();
        await sendPacket(
          new Writer().byte(31).string(hostBlob).string(serverPublic).string(sigBlob).build(),
        );
        const keysS2C = await deriveDirectionKeys({
          hashAlgorithm: 'SHA-256',
          sharedSecret: shared,
          exchangeHash,
          sessionId: sessionId!,
          cipherName: options.cipher,
          macName: options.mac,
          direction: 's2c',
        });
        const keysC2S = await deriveDirectionKeys({
          hashAlgorithm: 'SHA-256',
          sharedSecret: shared,
          exchangeHash,
          sessionId: sessionId!,
          cipherName: options.cipher,
          macName: options.mac,
          direction: 'c2s',
        });
        await sendPacket(new Uint8Array([21]));
        await encoder.setKeys(keysS2C);
        if (isInitial) encoder.resetSequence();
        const newKeys = await readPacket();
        assert.equal(newKeys[0], 21);
        await decoder.setKeys(keysC2S);
        if (isInitial) decoder.resetSequence();
      };

      try {
        socket.write('mock banner line\r\n' + serverVersion + '\r\n');
        clientVersion = await readLine();
        assert.ok(clientVersion.startsWith('SSH-2.0-'));
        await doKex(true, null);

        // Service request.
        let packet = await readPacket();
        assert.equal(packet[0], 5);
        await sendPacket(new Writer().byte(6).string('ssh-userauth').build());

        // none probe.
        packet = await readPacket();
        assert.equal(packet[0], 50);
        const methods =
          options.auth === 'publickey'
            ? ['publickey']
            : options.auth === 'password'
              ? ['password', 'keyboard-interactive']
              : ['keyboard-interactive'];
        await sendPacket(new Writer().byte(51).nameList(methods).boolean(false).build());

        // Real auth attempt(s).
        for (;;) {
          packet = await readPacket();
          const r = new Reader(packet);
          assert.equal(r.byte(), 50);
          const username = r.stringUtf8();
          r.stringUtf8();
          const method = r.stringUtf8();
          if (method === 'publickey') {
            const hasSignature = r.boolean();
            const algorithm = r.stringUtf8();
            const blob = r.string();
            if (!hasSignature) {
              await sendPacket(new Writer().byte(60).string(algorithm).string(blob).build());
              continue;
            }
            const sigBlob = r.string();
            const signedData = new Writer()
              .string(sessionId!)
              .byte(50)
              .string(username)
              .string('ssh-connection')
              .string('publickey')
              .boolean(true)
              .string(algorithm)
              .string(blob)
              .build();
            const ok = await verifyHostKeySignature(blob, algorithm, sigBlob, signedData);
            assert.ok(ok, 'client publickey signature must verify');
            await sendPacket(new Uint8Array([52]));
            break;
          }
          if (method === 'password') {
            r.boolean();
            const password = r.stringUtf8();
            assert.equal(password, options.password);
            await sendPacket(new Uint8Array([52]));
            break;
          }
          if (method === 'keyboard-interactive') {
            r.stringUtf8();
            r.stringUtf8();
            await sendPacket(
              new Writer()
                .byte(60)
                .string('')
                .string('')
                .string('')
                .uint32(1)
                .string('Password: ')
                .boolean(false)
                .build(),
            );
            const response = await readPacket();
            const rr = new Reader(response);
            assert.equal(rr.byte(), 61);
            assert.equal(rr.uint32(), 1);
            assert.equal(rr.stringUtf8(), options.password);
            await sendPacket(new Uint8Array([52]));
            break;
          }
          throw new Error(`unexpected auth method ${method}`);
        }

        if (options.rekeyAfterAuth) {
          await doKex(false, null);
          resolveRekey();
        }

        // Post-auth loop: channels, global requests, shell echo.
        let clientChannelId = -1;
        for (;;) {
          packet = await readPacket();
          const r = new Reader(packet);
          const type = r.byte();
          if (type === 80) {
            const name = r.stringUtf8();
            const wantReply = r.boolean();
            if (name === 'keepalive@openssh.com') keepalives++;
            if (wantReply) await sendPacket(new Uint8Array([81]));
          } else if (type === 90) {
            r.stringUtf8();
            clientChannelId = r.uint32();
            r.uint32();
            r.uint32();
            await sendPacket(
              new Writer().byte(91).uint32(clientChannelId).uint32(7).uint32(1024).uint32(32768).build(),
            );
          } else if (type === 98) {
            r.uint32();
            const requestType = r.stringUtf8();
            const wantReply = r.boolean();
            if (wantReply) {
              await sendPacket(new Writer().byte(99).uint32(clientChannelId).build());
            }
            if (requestType === 'shell') {
              await sendPacket(
                new Writer().byte(94).uint32(clientChannelId).string('mock-shell-ready\r\n').build(),
              );
            }
          } else if (type === 94) {
            r.uint32();
            const data = utf8Decode(r.string());
            // Grant more window and echo; finish once the full command
            // (terminated by a newline) has arrived.
            await sendPacket(new Writer().byte(93).uint32(clientChannelId).uint32(65536).build());
            await sendPacket(
              new Writer().byte(94).uint32(clientChannelId).string(`echo:${data}`).build(),
            );
            if (!data.includes('\n')) continue;
            await sendPacket(
              new Writer()
                .byte(98)
                .uint32(clientChannelId)
                .string('exit-status')
                .boolean(false)
                .uint32(0)
                .build(),
            );
            await sendPacket(new Writer().byte(96).uint32(clientChannelId).build());
            await sendPacket(new Writer().byte(97).uint32(clientChannelId).build());
          } else if (type === 97) {
            // client channel close; keep serving until socket ends
          } else if (type === 93 || type === 96) {
            // window adjust / eof: nothing to do
          }
        }
      } catch {
        socket.destroy();
      }
    })();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  return {
    port: address.port,
    rekeyDone,
    keepalivesSeen: () => keepalives,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        // Force-close any lingering sockets so the test process can exit.
        server.closeAllConnections?.();
      }),
  };
}

async function makeClientKeyPem(): Promise<string> {
  const { privateKey } = generateKeyPairSync('ed25519');
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string; d: string };
  const pub = b64urlDecode(jwk.x);
  const seed = b64urlDecode(jwk.d);
  const publicBlob = new Writer().string('ssh-ed25519').string(pub).build();
  return opensshKeyFile('ssh-ed25519', publicBlob, (w) => {
    w.string(pub).string(concatBytes([seed, pub]));
  });
}

async function exerciseShell(client: SSHClient): Promise<string> {
  const channel = await client.openChannel();
  let output = '';
  const closed = new Promise<void>((resolve) => {
    channel.onClose = () => resolve();
  });
  channel.onData = (data) => {
    output += utf8Decode(data);
  };
  await channel.requestPty(80, 24, 'xterm-256color');
  await channel.requestShell();
  // Larger than the mock server's initial 1024-byte window: exercises
  // client-side flow control waiting for WINDOW_ADJUST.
  await channel.send(utf8Encode('webssh-itest-ok ' + 'y'.repeat(2000) + '\n'));
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    await Promise.race([
      closed,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('channel did not close')), 5000);
      }),
    ]);
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
  assert.equal(channel.exitStatus, 0);
  return output;
}

test('end-to-end: aes256-gcm + publickey + strict kex + rekey + keepalive', async () => {
  const mock = await startMockServer({
    cipher: 'aes256-gcm@openssh.com',
    mac: null,
    auth: 'publickey',
    rekeyAfterAuth: true,
  });
  try {
    const socket = netConnect(mock.port, '127.0.0.1');
    let seenFingerprint = '';
    const client = new SSHClient(socketAdapter(socket), {
      hostKeyVerifier: async (info) => {
        seenFingerprint = info.fingerprint;
        assert.equal(info.hostKeyType, 'ssh-ed25519');
        return true;
      },
      keepaliveIntervalMs: 50,
    });
    await client.connect({
      username: 'fixture-user',
      authMethod: 'publickey',
      privateKey: await makeClientKeyPem(),
    });
    assert.match(seenFingerprint, /^SHA256:[A-Za-z0-9+/]+$/);
    await mock.rekeyDone;
    // Give the client a moment to finish its side of the rekey.
    await new Promise((resolve) => setTimeout(resolve, 100));
    const output = await exerciseShell(client);
    assert.match(output, /mock-shell-ready/);
    assert.match(output, /echo:webssh-itest-ok/);
    assert.ok(mock.keepalivesSeen() >= 1, 'server should see keepalive requests');
    client.close();
  } finally {
    await mock.close();
  }
});

test('end-to-end: aes128-ctr + etm MAC + password', async () => {
  const mock = await startMockServer({
    cipher: 'aes128-ctr',
    mac: 'hmac-sha2-256-etm@openssh.com',
    auth: 'password',
    password: 'fixture-password',
  });
  try {
    const client = new SSHClient(socketAdapter(netConnect(mock.port, '127.0.0.1')), {
      hostKeyVerifier: async () => true,
      keepaliveIntervalMs: 0,
    });
    await client.connect({
      username: 'fixture-user',
      authMethod: 'password',
      password: 'fixture-password',
    });
    const output = await exerciseShell(client);
    assert.match(output, /echo:webssh-itest-ok/);
    client.close();
  } finally {
    await mock.close();
  }
});

test('end-to-end: aes256-ctr + hmac-sha2-512 + keyboard-interactive', async () => {
  const mock = await startMockServer({
    cipher: 'aes256-ctr',
    mac: 'hmac-sha2-512',
    auth: 'keyboard-interactive',
    password: 'fixture-password',
  });
  try {
    const client = new SSHClient(socketAdapter(netConnect(mock.port, '127.0.0.1')), {
      hostKeyVerifier: async () => true,
      keepaliveIntervalMs: 0,
    });
    await client.connect({
      username: 'fixture-user',
      authMethod: 'password',
      password: 'fixture-password',
    });
    const output = await exerciseShell(client);
    assert.match(output, /echo:webssh-itest-ok/);
    client.close();
  } finally {
    await mock.close();
  }
});

test('host key rejection aborts before authentication', async () => {
  const mock = await startMockServer({
    cipher: 'aes256-gcm@openssh.com',
    mac: null,
    auth: 'password',
    password: 'fixture-password',
  });
  try {
    const client = new SSHClient(socketAdapter(netConnect(mock.port, '127.0.0.1')), {
      hostKeyVerifier: async () => false,
      keepaliveIntervalMs: 0,
    });
    await assert.rejects(
      client.connect({
        username: 'fixture-user',
        authMethod: 'password',
        password: 'fixture-password',
      }),
      /host key rejected/,
    );
  } finally {
    await mock.close();
  }
});
