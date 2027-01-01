// Unit tests for the pure auth logic (TOTP, CBOR, WebAuthn verification,
// recovery codes, rate limiting, session cookies). Run with:
//   node --test --experimental-strip-types tests/auth.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { base32Decode, base32Encode, hotp, otpauthUrl, totp, verifyTotp } from '../src/auth/totp.ts';
import { decodeCbor, decodeCborExact } from '../src/auth/cbor.ts';
import {
  credentialChallenge,
  derEcdsaSignatureToRaw,
  verifyAssertion,
  verifyAttestation,
} from '../src/auth/webauthn.ts';
import {
  isRecoveryCodeHash,
  normalizeRecoveryCode,
  recoveryCodeHashCandidates,
} from '../src/auth/recovery.ts';
import {
  emptyAttempt,
  isLocked,
  lockDurationMs,
  normalizeAttempt,
  recordFailure,
  retryAfterSeconds,
} from '../src/auth/ratelimit.ts';
import {
  buildClearSessionCookie,
  buildSessionCookie,
  parseSessionCookie,
} from '../src/auth/session.ts';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  constantTimeEqual,
  hexToBytes,
  sha256,
  sha256Hex,
  utf8Encode,
} from '../src/auth/util.ts';

// ---------- TOTP ----------

test('HOTP matches RFC 4226 Appendix D vectors', async () => {
  const secret = utf8Encode('12345678901234567890');
  const expected = [
    '755224', '287082', '359152', '969429', '338314',
    '254676', '287922', '162583', '399871', '520489',
  ];
  for (let counter = 0; counter < expected.length; counter++) {
    assert.equal(await hotp(secret, counter), expected[counter], `counter ${counter}`);
  }
});

test('TOTP matches RFC 6238 Appendix B SHA-1 vectors (8 digits)', async () => {
  const secret = utf8Encode('12345678901234567890');
  const vectors: [number, string][] = [
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ];
  for (const [seconds, expected] of vectors) {
    assert.equal(await totp(secret, seconds * 1000, 8), expected, `t=${seconds}`);
  }
});

test('base32 encode/decode round-trips and matches RFC 4648 vectors', () => {
  assert.equal(base32Encode(utf8Encode('foobar')), 'MZXW6YTBOI');
  assert.equal(base32Encode(utf8Encode('f')), 'MY');
  assert.deepEqual(base32Decode('MZXW6YTBOI======'), utf8Encode('foobar'));
  assert.deepEqual(base32Decode('mzxw6 ytb-oi'), utf8Encode('foobar'));
  const random = new Uint8Array(20).map((_, i) => (i * 37 + 11) % 256);
  assert.deepEqual(base32Decode(base32Encode(random)), random);
  assert.throws(() => base32Decode('not!base32'));
});

test('verifyTotp accepts window ±1 and rejects others', async () => {
  const secret = utf8Encode('12345678901234567890');
  const timeMs = 1234567890 * 1000;
  const center = Math.floor(1234567890 / 30);
  const codeNow = await totp(secret, timeMs);
  assert.equal(await verifyTotp(secret, codeNow, timeMs), center);
  const codePrev = await hotp(secret, center - 1);
  assert.equal(await verifyTotp(secret, codePrev, timeMs), center - 1);
  const codeOld = await hotp(secret, center - 2);
  assert.equal(await verifyTotp(secret, codeOld, timeMs), null);
  assert.equal(await verifyTotp(secret, '000000', timeMs), null);
  assert.equal(await verifyTotp(secret, '12ab56', timeMs), null);
  assert.equal(await verifyTotp(secret, '12345', timeMs), null);
  // Whitespace grouping is tolerated.
  const spaced = `${codeNow.slice(0, 3)} ${codeNow.slice(3)}`;
  assert.equal(await verifyTotp(secret, spaced, timeMs), center);
});

test('otpauthUrl carries issuer, account and parameters', () => {
  const url = otpauthUrl('JBSWY3DPEHPK3PXP');
  assert.ok(url.startsWith('otpauth://totp/WebSSH:owner?'));
  assert.ok(url.includes('secret=JBSWY3DPEHPK3PXP'));
  assert.ok(url.includes('issuer=WebSSH'));
  assert.ok(url.includes('algorithm=SHA1'));
  assert.ok(url.includes('digits=6'));
  assert.ok(url.includes('period=30'));
});

// ---------- CBOR ----------

test('CBOR decodes RFC 8949 Appendix A examples', () => {
  assert.equal(decodeCborExact(hexToBytes('00')), 0);
  assert.equal(decodeCborExact(hexToBytes('17')), 23);
  assert.equal(decodeCborExact(hexToBytes('1818')), 24);
  assert.equal(decodeCborExact(hexToBytes('190100')), 256);
  assert.equal(decodeCborExact(hexToBytes('1a000f4240')), 1000000);
  assert.equal(decodeCborExact(hexToBytes('20')), -1);
  assert.equal(decodeCborExact(hexToBytes('3863')), -100);
  assert.deepEqual(decodeCborExact(hexToBytes('4401020304')), hexToBytes('01020304'));
  assert.equal(decodeCborExact(hexToBytes('6449455446')), 'IETF');
  assert.deepEqual(decodeCborExact(hexToBytes('83010203')), [1, 2, 3]);
  assert.deepEqual(
    decodeCborExact(hexToBytes('a201020304')),
    new Map([[1, 2], [3, 4]]),
  );
  assert.deepEqual(
    decodeCborExact(hexToBytes('a1616101')),
    new Map([['a', 1]]),
  );
  assert.equal(decodeCborExact(hexToBytes('f4')), false);
  assert.equal(decodeCborExact(hexToBytes('f5')), true);
  assert.equal(decodeCborExact(hexToBytes('f6')), null);
  assert.equal(decodeCborExact(hexToBytes('f93c00')), 1.0);
  assert.equal(decodeCborExact(hexToBytes('fa47c35000')), 100000.0);
  // Indefinite-length array and map.
  assert.deepEqual(decodeCborExact(hexToBytes('9f0102ff')), [1, 2]);
  assert.deepEqual(decodeCborExact(hexToBytes('bf616101ff')), new Map([['a', 1]]));
  // Tag wrapping is transparent.
  assert.equal(decodeCborExact(hexToBytes('c11a514b67b0')), 1363896240);
});

test('CBOR rejects truncated input and trailing bytes; partial parse reports bytesRead', () => {
  assert.throws(() => decodeCborExact(hexToBytes('830102')));
  assert.throws(() => decodeCborExact(hexToBytes('440102')));
  assert.throws(() => decodeCborExact(hexToBytes('0102')));
  const partial = decodeCbor(hexToBytes('0102'));
  assert.equal(partial.value, 1);
  assert.equal(partial.bytesRead, 1);
});

// ---------- WebAuthn fixtures ----------

function cborHead(major: number, argument: number): number[] {
  if (argument < 24) return [(major << 5) | argument];
  if (argument < 256) return [(major << 5) | 24, argument];
  return [(major << 5) | 25, (argument >> 8) & 0xff, argument & 0xff];
}

function cborEncode(value: unknown): Uint8Array {
  if (typeof value === 'number') {
    return value >= 0
      ? new Uint8Array(cborHead(0, value))
      : new Uint8Array(cborHead(1, -1 - value));
  }
  if (typeof value === 'string') {
    const bytes = utf8Encode(value);
    return concatBytes(new Uint8Array(cborHead(3, bytes.length)), bytes);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(new Uint8Array(cborHead(2, value.length)), value);
  }
  if (Array.isArray(value)) {
    return concatBytes(
      new Uint8Array(cborHead(4, value.length)),
      ...value.map((item) => cborEncode(item)),
    );
  }
  if (value instanceof Map) {
    const parts: Uint8Array[] = [new Uint8Array(cborHead(5, value.size))];
    for (const [k, v] of value) parts.push(cborEncode(k), cborEncode(v));
    return concatBytes(...parts);
  }
  if (value !== null && typeof value === 'object') {
    return cborEncode(new Map(Object.entries(value as Record<string, unknown>)));
  }
  throw new Error(`cannot encode ${String(value)}`);
}

function rawEcdsaSignatureToDer(raw: Uint8Array): Uint8Array {
  const part = (bytes: Uint8Array): Uint8Array => {
    let trimmed = bytes;
    while (trimmed.length > 1 && trimmed[0] === 0 && (trimmed[1] & 0x80) === 0) {
      trimmed = trimmed.subarray(1);
    }
    const needsPad = (trimmed[0] & 0x80) !== 0;
    const body = needsPad ? concatBytes(new Uint8Array([0]), trimmed) : trimmed;
    return concatBytes(new Uint8Array([0x02, body.length]), body);
  };
  const body = concatBytes(part(raw.subarray(0, 32)), part(raw.subarray(32, 64)));
  return concatBytes(new Uint8Array([0x30, body.length]), body);
}

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';

async function makeEs256Key() {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { pair, jwk };
}

async function buildAssertion(options: {
  privateKey: CryptoKey;
  alg: 'ES256' | 'EdDSA';
  challenge: Uint8Array;
  signCount: number;
  flags?: number;
  origin?: string;
  credentialId: Uint8Array;
  userHandle?: Uint8Array;
}) {
  const rpIdHash = await sha256(utf8Encode(RP_ID));
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = options.flags ?? 0x05; // UP | UV
  authData[33] = (options.signCount >>> 24) & 0xff;
  authData[34] = (options.signCount >>> 16) & 0xff;
  authData[35] = (options.signCount >>> 8) & 0xff;
  authData[36] = options.signCount & 0xff;
  const clientData = utf8Encode(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: bytesToBase64Url(options.challenge),
      origin: options.origin ?? ORIGIN,
      crossOrigin: false,
    }),
  );
  const signed = concatBytes(authData, await sha256(clientData));
  const rawSignature = new Uint8Array(
    await crypto.subtle.sign(
      options.alg === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : { name: 'Ed25519' },
      options.privateKey,
      signed as BufferSource,
    ),
  );
  const signature =
    options.alg === 'ES256' ? rawEcdsaSignatureToDer(rawSignature) : rawSignature;
  return {
    id: bytesToBase64Url(options.credentialId),
    rawId: bytesToBase64Url(options.credentialId),
    type: 'public-key',
    response: {
      clientDataJSON: bytesToBase64Url(clientData),
      authenticatorData: bytesToBase64Url(authData),
      signature: bytesToBase64Url(signature),
      ...(options.userHandle
        ? { userHandle: bytesToBase64Url(options.userHandle) }
        : {}),
    },
  };
}

test('WebAuthn ES256 assertion verifies; tampering and replay are rejected', async () => {
  const { pair, jwk } = await makeEs256Key();
  const credentialId = new Uint8Array(16).map((_, i) => i + 1);
  const challenge = new Uint8Array(32).map((_, i) => 255 - i);
  const stored = { alg: -7, jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } };

  const credential = await buildAssertion({
    privateKey: pair.privateKey,
    alg: 'ES256',
    challenge,
    signCount: 7,
    credentialId,
  });
  assert.equal(credentialChallenge(credential), bytesToBase64Url(challenge));

  const result = await verifyAssertion({
    credential,
    publicKey: stored,
    storedSignCount: 3,
    expectedChallenge: bytesToBase64Url(challenge),
    expectedOrigin: ORIGIN,
    rpId: RP_ID,
  });
  assert.equal(result.signCount, 7);

  // Tampered signature.
  const tampered = structuredClone(credential);
  const sigBytes = base64UrlToBytes(tampered.response.signature);
  sigBytes[sigBytes.length - 1] ^= 0xff;
  tampered.response.signature = bytesToBase64Url(sigBytes);
  await assert.rejects(() =>
    verifyAssertion({
      credential: tampered,
      publicKey: stored,
      storedSignCount: 3,
      expectedChallenge: bytesToBase64Url(challenge),
      expectedOrigin: ORIGIN,
      rpId: RP_ID,
    }),
  );

  // Wrong challenge.
  await assert.rejects(() =>
    verifyAssertion({
      credential,
      publicKey: stored,
      storedSignCount: 3,
      expectedChallenge: bytesToBase64Url(new Uint8Array(32)),
      expectedOrigin: ORIGIN,
      rpId: RP_ID,
    }),
  );

  // Sign-count replay (stored already at 7).
  await assert.rejects(() =>
    verifyAssertion({
      credential,
      publicKey: stored,
      storedSignCount: 7,
      expectedChallenge: bytesToBase64Url(challenge),
      expectedOrigin: ORIGIN,
      rpId: RP_ID,
    }),
  );

  // Missing user-verification flag.
  const noUv = await buildAssertion({
    privateKey: pair.privateKey,
    alg: 'ES256',
    challenge,
    signCount: 8,
    flags: 0x01,
    credentialId,
  });
  await assert.rejects(() =>
    verifyAssertion({
      credential: noUv,
      publicKey: stored,
      storedSignCount: 3,
      expectedChallenge: bytesToBase64Url(challenge),
      expectedOrigin: ORIGIN,
      rpId: RP_ID,
    }),
  );

  // Wrong origin.
  const wrongOrigin = await buildAssertion({
    privateKey: pair.privateKey,
    alg: 'ES256',
    challenge,
    signCount: 8,
    origin: 'https://evil.example',
    credentialId,
  });
  await assert.rejects(() =>
    verifyAssertion({
      credential: wrongOrigin,
      publicKey: stored,
      storedSignCount: 3,
      expectedChallenge: bytesToBase64Url(challenge),
      expectedOrigin: ORIGIN,
      rpId: RP_ID,
    }),
  );
});

test('WebAuthn EdDSA assertion verifies', async () => {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const challenge = new Uint8Array(32).fill(9);
  const credential = await buildAssertion({
    privateKey: pair.privateKey,
    alg: 'EdDSA',
    challenge,
    signCount: 0,
    credentialId: new Uint8Array(8).fill(3),
  });
  const result = await verifyAssertion({
    credential,
    publicKey: { alg: -8, jwk: { kty: 'OKP', crv: 'Ed25519', x: jwk.x } },
    storedSignCount: 0,
    expectedChallenge: bytesToBase64Url(challenge),
    expectedOrigin: ORIGIN,
    rpId: RP_ID,
  });
  assert.equal(result.signCount, 0);
});

test('WebAuthn "none" attestation parses COSE key; bad fmt / flags rejected', async () => {
  const { jwk } = await makeEs256Key();
  const credentialId = new Uint8Array(20).map((_, i) => i * 3);
  const challenge = new Uint8Array(32).fill(42);
  const coseKey = new Map<unknown, unknown>([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, base64UrlToBytes(jwk.x as string)],
    [-3, base64UrlToBytes(jwk.y as string)],
  ]);

  const build = async (fmt: string, flags: number) => {
    const rpIdHash = await sha256(utf8Encode(RP_ID));
    const header = new Uint8Array(37);
    header.set(rpIdHash, 0);
    header[32] = flags;
    const attested = concatBytes(
      new Uint8Array(16), // aaguid
      new Uint8Array([(credentialId.length >> 8) & 0xff, credentialId.length & 0xff]),
      credentialId,
      cborEncode(coseKey),
    );
    const authData = concatBytes(header, attested);
    const attestationObject = cborEncode(
      new Map<unknown, unknown>([
        ['fmt', fmt],
        ['attStmt', new Map()],
        ['authData', authData],
      ]),
    );
    const clientData = utf8Encode(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: bytesToBase64Url(challenge),
        origin: ORIGIN,
        crossOrigin: false,
      }),
    );
    return {
      id: bytesToBase64Url(credentialId),
      rawId: bytesToBase64Url(credentialId),
      type: 'public-key',
      response: {
        clientDataJSON: bytesToBase64Url(clientData),
        attestationObject: bytesToBase64Url(attestationObject),
        transports: ['internal', 'hybrid'],
      },
    };
  };

  const credential = await build('none', 0x45); // UP | UV | AT
  const result = await verifyAttestation({
    credential,
    expectedChallenge: bytesToBase64Url(challenge),
    expectedOrigin: ORIGIN,
    rpId: RP_ID,
  });
  assert.equal(result.credentialId, bytesToBase64Url(credentialId));
  assert.equal(result.publicKey.alg, -7);
  assert.equal(result.publicKey.jwk.x, jwk.x);
  assert.equal(result.publicKey.jwk.y, jwk.y);
  assert.equal(result.signCount, 0);

  await assert.rejects(async () =>
    verifyAttestation({
      credential: await build('packed', 0x45),
      expectedChallenge: bytesToBase64Url(challenge),
      expectedOrigin: ORIGIN,
      rpId: RP_ID,
    }),
  );
  await assert.rejects(async () =>
    verifyAttestation({
      credential: await build('none', 0x41), // UP | AT, no UV
      expectedChallenge: bytesToBase64Url(challenge),
      expectedOrigin: ORIGIN,
      rpId: RP_ID,
    }),
  );
});

test('DER ECDSA signature conversion round-trips', () => {
  const raw = new Uint8Array(64).map((_, i) => (i * 13 + 7) % 256);
  raw[0] = 0x80; // forces sign padding in DER
  const der = rawEcdsaSignatureToDer(raw);
  assert.deepEqual(derEcdsaSignatureToRaw(der, 32), raw);
  assert.throws(() => derEcdsaSignatureToRaw(new Uint8Array([0x30, 0x00])));
});

// ---------- recovery codes ----------

test('recovery code hash format and normalization candidates', async () => {
  assert.ok(isRecoveryCodeHash('a'.repeat(64)));
  assert.ok(isRecoveryCodeHash('0123456789ABCDEF'.repeat(4)));
  assert.ok(!isRecoveryCodeHash('a'.repeat(63)));
  assert.ok(!isRecoveryCodeHash('g'.repeat(64)));
  assert.ok(!isRecoveryCodeHash(1234));
  assert.equal(normalizeRecoveryCode(' abcd-efgh ijkl '), 'ABCDEFGHIJKL');
  const candidates = await recoveryCodeHashCandidates('abcd-efgh-ijkl');
  assert.ok(candidates.includes(await sha256Hex('ABCDEFGHIJKL')));
  assert.ok(candidates.includes(await sha256Hex('abcd-efgh-ijkl')));
  for (const candidate of candidates) assert.ok(isRecoveryCodeHash(candidate));
});

// ---------- rate limiting ----------

test('lockout: 5 failures lock 5 minutes, then exponential backoff capped at 1 hour', () => {
  assert.equal(lockDurationMs(0), 0);
  assert.equal(lockDurationMs(4), 0);
  assert.equal(lockDurationMs(5), 5 * 60 * 1000);
  assert.equal(lockDurationMs(6), 10 * 60 * 1000);
  assert.equal(lockDurationMs(7), 20 * 60 * 1000);
  assert.equal(lockDurationMs(8), 40 * 60 * 1000);
  assert.equal(lockDurationMs(9), 60 * 60 * 1000);
  assert.equal(lockDurationMs(30), 60 * 60 * 1000);

  let state = emptyAttempt();
  const now = 1_700_000_000_000;
  for (let i = 0; i < 4; i++) state = recordFailure(state, now);
  assert.equal(isLocked(state, now), false);
  state = recordFailure(state, now);
  assert.equal(isLocked(state, now), true);
  assert.equal(retryAfterSeconds(state, now), 300);
  assert.equal(isLocked(state, now + 5 * 60 * 1000), false);

  // Next failure after the lock expires doubles the lock.
  state = recordFailure(state, now + 5 * 60 * 1000);
  assert.equal(retryAfterSeconds(state, now + 5 * 60 * 1000), 600);
});

test('stale failures decay so old typos never accumulate into a lock', () => {
  let state = emptyAttempt();
  const now = 1_700_000_000_000;
  for (let i = 0; i < 4; i++) state = recordFailure(state, now);
  const later = now + 61 * 60 * 1000;
  assert.equal(normalizeAttempt(state, later).count, 0);
  state = recordFailure(state, later);
  assert.equal(state.count, 1);
  assert.equal(isLocked(state, later), false);
});

// ---------- session cookie / misc ----------

test('session cookie attributes and parsing', () => {
  const cookie = buildSessionCookie('abcDEF123-_xyzABC456');
  assert.ok(cookie.startsWith('webssh_session=abcDEF123-_xyzABC456;'));
  assert.ok(cookie.includes('HttpOnly'));
  assert.ok(cookie.includes('Secure'));
  assert.ok(cookie.includes('SameSite=Strict'));
  assert.ok(cookie.includes('Path=/'));
  // Browser-session cookie: closing the browser must log out, so the
  // cookie carries no Max-Age/Expires (server record TTL is the cap).
  assert.ok(!/max-age/i.test(cookie));
  assert.ok(!/expires/i.test(cookie));
  assert.ok(buildClearSessionCookie().includes('Max-Age=0'));

  assert.equal(
    parseSessionCookie('other=1; webssh_session=abcDEF123-_xyzABC456; theme=dark'),
    'abcDEF123-_xyzABC456',
  );
  assert.equal(parseSessionCookie('other=1'), null);
  assert.equal(parseSessionCookie(null), null);
  assert.equal(parseSessionCookie('webssh_session=short'), null);
  assert.equal(parseSessionCookie('webssh_session=has space in it......'), null);
});

test('constantTimeEqual compares content and length', () => {
  assert.ok(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])));
  assert.ok(!constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])));
  assert.ok(!constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0])));
  assert.ok(constantTimeEqual(new Uint8Array(0), new Uint8Array(0)));
});
