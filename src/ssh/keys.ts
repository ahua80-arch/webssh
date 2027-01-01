// SSH public-key blobs, host-key signature verification, and parsing of
// unencrypted openssh-key-v1 private keys (Ed25519 / RSA / ECDSA).
// Formats per RFC 4253 section 6.6, RFC 5656, RFC 8332 and OpenSSH
// PROTOCOL.key. All code written from those specifications.

import {
  Reader,
  Writer,
  base64Decode,
  base64Encode,
  base64UrlEncode,
  bigIntFromMpintPayload,
  concatBytes,
  mpintPayloadFromUnsignedBytes,
  unsignedBytesFromBigInt,
  utf8Decode,
} from './encoding.ts';
import { sha256, subtle, type CryptoKeyLike } from './webcrypto.ts';

export const ECDSA_CURVES: Record<
  string,
  { curveName: string; jwkCurve: string; hash: string; coordSize: number }
> = {
  'ecdsa-sha2-nistp256': { curveName: 'nistp256', jwkCurve: 'P-256', hash: 'SHA-256', coordSize: 32 },
  'ecdsa-sha2-nistp384': { curveName: 'nistp384', jwkCurve: 'P-384', hash: 'SHA-384', coordSize: 48 },
  'ecdsa-sha2-nistp521': { curveName: 'nistp521', jwkCurve: 'P-521', hash: 'SHA-512', coordSize: 66 },
};

const RSA_HASHES: Record<string, string> = {
  'rsa-sha2-256': 'SHA-256',
  'rsa-sha2-512': 'SHA-512',
  'ssh-rsa': 'SHA-1',
};

/** OpenSSH-style fingerprint: SHA256:<base64 without padding>. */
export async function hostKeyFingerprint(hostKeyBlob: Uint8Array): Promise<string> {
  const digest = await sha256(hostKeyBlob);
  return 'SHA256:' + base64Encode(digest).replace(/=+$/, '');
}

export function hostKeyBlobType(hostKeyBlob: Uint8Array): string {
  return new Reader(hostKeyBlob).stringUtf8();
}

/**
 * Verify the KEX signature over the exchange hash H.
 * `negotiatedAlg` is the host-key algorithm chosen in KEXINIT; for RSA keys
 * the blob itself is typed "ssh-rsa" while the signature algorithm is
 * rsa-sha2-256/512.
 */
export async function verifyHostKeySignature(
  hostKeyBlob: Uint8Array,
  negotiatedAlg: string,
  signatureBlob: Uint8Array,
  exchangeHash: Uint8Array,
): Promise<boolean> {
  const sigReader = new Reader(signatureBlob);
  const sigAlg = sigReader.stringUtf8();
  const sig = sigReader.string();
  sigReader.expectEnd();
  if (sigAlg !== negotiatedAlg) return false;

  const keyReader = new Reader(hostKeyBlob);
  const keyType = keyReader.stringUtf8();

  try {
    if (keyType === 'ssh-ed25519' && negotiatedAlg === 'ssh-ed25519') {
      const pub = keyReader.string();
      keyReader.expectEnd();
      if (pub.length !== 32 || sig.length !== 64) return false;
      const key = await subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
      return await subtle.verify({ name: 'Ed25519' }, key, sig, exchangeHash);
    }

    const ecdsa = ECDSA_CURVES[keyType];
    if (ecdsa && negotiatedAlg === keyType) {
      const curveName = keyReader.stringUtf8();
      const point = keyReader.string();
      keyReader.expectEnd();
      if (curveName !== ecdsa.curveName) return false;
      if (point.length !== 1 + 2 * ecdsa.coordSize || point[0] !== 0x04) return false;
      const key = await subtle.importKey(
        'raw',
        point,
        { name: 'ECDSA', namedCurve: ecdsa.jwkCurve },
        false,
        ['verify'],
      );
      // Signature body is mpint r || mpint s; WebCrypto wants fixed-width r||s.
      const r = new Reader(sig);
      const rVal = r.mpint();
      const sVal = r.mpint();
      r.expectEnd();
      if (rVal <= 0n || sVal <= 0n) return false;
      const rawSig = concatBytes([
        unsignedBytesFromBigInt(rVal, ecdsa.coordSize),
        unsignedBytesFromBigInt(sVal, ecdsa.coordSize),
      ]);
      return await subtle.verify(
        { name: 'ECDSA', hash: ecdsa.hash },
        key,
        rawSig,
        exchangeHash,
      );
    }

    if (keyType === 'ssh-rsa' && RSA_HASHES[negotiatedAlg]) {
      const e = keyReader.mpintUnsignedBytes();
      const n = keyReader.mpintUnsignedBytes();
      keyReader.expectEnd();
      const key = await subtle.importKey(
        'jwk',
        { kty: 'RSA', n: base64UrlEncode(n), e: base64UrlEncode(e) },
        { name: 'RSASSA-PKCS1-v1_5', hash: RSA_HASHES[negotiatedAlg] },
        false,
        ['verify'],
      );
      return await subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        key,
        sig,
        exchangeHash,
      );
    }
  } catch {
    return false;
  }
  return false;
}

// ---- private keys (openssh-key-v1, unencrypted) ----

export interface ParsedPrivateKey {
  /** Key type as stored, e.g. "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256". */
  keyType: string;
  /** Public key blob (the K_S / key blob sent in auth requests). */
  publicKeyBlob: Uint8Array;
  /**
   * Signature algorithms to try, most preferred first. RSA keys map to
   * rsa-sha2-512, then rsa-sha2-256, then legacy ssh-rsa.
   */
  signatureAlgorithms: string[];
  /** Produce a signature blob: string algorithm || string signature. */
  sign(algorithm: string, data: Uint8Array): Promise<Uint8Array>;
}

const OPENSSH_MAGIC = 'openssh-key-v1\0';

export function parseOpenSSHPrivateKey(pem: string): ParsedPrivateKey {
  const match = pem.match(
    /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)-----END OPENSSH PRIVATE KEY-----/,
  );
  if (!match) {
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(pem)) {
      throw new Error(
        'unsupported private key format: only unencrypted OpenSSH keys (BEGIN OPENSSH PRIVATE KEY) are supported',
      );
    }
    throw new Error('not an OpenSSH private key');
  }
  let decoded: Uint8Array;
  try {
    decoded = base64Decode(match[1]);
  } catch {
    throw new Error('private key is not valid base64');
  }
  const reader = new Reader(decoded);
  const magic = utf8Decode(reader.raw(OPENSSH_MAGIC.length));
  if (magic !== OPENSSH_MAGIC) throw new Error('not an openssh-key-v1 private key');
  const cipherName = reader.stringUtf8();
  const kdfName = reader.stringUtf8();
  reader.string(); // kdf options
  if (cipherName !== 'none' || kdfName !== 'none') {
    throw new Error('encrypted private keys are not supported; use an unencrypted key');
  }
  const nKeys = reader.uint32();
  if (nKeys !== 1) throw new Error('private key file must contain exactly one key');
  const publicKeyBlob = reader.string();
  const privateSection = reader.string();
  reader.expectEnd();

  const priv = new Reader(privateSection);
  const check1 = priv.uint32();
  const check2 = priv.uint32();
  if (check1 !== check2) throw new Error('corrupt private key (check values differ)');
  const keyType = priv.stringUtf8();

  let parsed: ParsedPrivateKey;
  if (keyType === 'ssh-ed25519') {
    parsed = parseEd25519(priv, publicKeyBlob);
  } else if (keyType === 'ssh-rsa') {
    parsed = parseRsa(priv, publicKeyBlob);
  } else if (ECDSA_CURVES[keyType]) {
    parsed = parseEcdsa(keyType, priv, publicKeyBlob);
  } else {
    throw new Error(`unsupported private key type: ${keyType}`);
  }

  priv.string(); // comment
  // Padding bytes 1,2,3,... up to the cipher block size (8 for "none").
  let expected = 1;
  while (priv.remaining > 0) {
    if (priv.byte() !== (expected & 0xff)) throw new Error('corrupt private key (padding)');
    expected++;
  }
  return parsed;
}

function parseEd25519(priv: Reader, publicKeyBlob: Uint8Array): ParsedPrivateKey {
  const pub = priv.string();
  const secret = priv.string(); // 64 bytes: 32-byte seed || 32-byte public key
  if (pub.length !== 32 || secret.length !== 64) {
    throw new Error('corrupt Ed25519 private key');
  }
  const seed = secret.slice(0, 32);
  let keyPromise: Promise<CryptoKeyLike> | null = null;
  const importKey = () => {
    if (!keyPromise) {
      // PKCS#8 wrapping of an Ed25519 seed (RFC 8410):
      // SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING seed } }
      const prefix = new Uint8Array([
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
        0x04, 0x20,
      ]);
      keyPromise = subtle.importKey(
        'pkcs8',
        concatBytes([prefix, seed]),
        { name: 'Ed25519' },
        false,
        ['sign'],
      );
    }
    return keyPromise;
  };
  return {
    keyType: 'ssh-ed25519',
    publicKeyBlob,
    signatureAlgorithms: ['ssh-ed25519'],
    async sign(algorithm, data) {
      if (algorithm !== 'ssh-ed25519') throw new Error(`unsupported signature algorithm ${algorithm}`);
      const sig = new Uint8Array(await subtle.sign({ name: 'Ed25519' }, await importKey(), data));
      return new Writer().string('ssh-ed25519').string(sig).build();
    },
  };
}

function parseRsa(priv: Reader, publicKeyBlob: Uint8Array): ParsedPrivateKey {
  const n = priv.mpintUnsignedBytes();
  const e = priv.mpintUnsignedBytes();
  const d = priv.mpintUnsignedBytes();
  const iqmp = priv.mpintUnsignedBytes();
  const p = priv.mpintUnsignedBytes();
  const q = priv.mpintUnsignedBytes();
  const nVal = bigIntFromMpintPayload(mpintPayloadFromUnsignedBytes(n));
  const dVal = bigIntFromMpintPayload(mpintPayloadFromUnsignedBytes(d));
  const pVal = bigIntFromMpintPayload(mpintPayloadFromUnsignedBytes(p));
  const qVal = bigIntFromMpintPayload(mpintPayloadFromUnsignedBytes(q));
  if (pVal <= 1n || qVal <= 1n || pVal * qVal !== nVal) {
    throw new Error('corrupt RSA private key');
  }
  const dp = unsignedBytesFromBigInt(dVal % (pVal - 1n));
  const dq = unsignedBytesFromBigInt(dVal % (qVal - 1n));
  const jwk = {
    kty: 'RSA',
    n: base64UrlEncode(n),
    e: base64UrlEncode(e),
    d: base64UrlEncode(d),
    p: base64UrlEncode(p),
    q: base64UrlEncode(q),
    dp: base64UrlEncode(dp),
    dq: base64UrlEncode(dq),
    qi: base64UrlEncode(iqmp),
  };
  const keyCache = new Map<string, Promise<CryptoKeyLike>>();
  return {
    keyType: 'ssh-rsa',
    publicKeyBlob,
    signatureAlgorithms: ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'],
    async sign(algorithm, data) {
      const hash = RSA_HASHES[algorithm];
      if (!hash) throw new Error(`unsupported signature algorithm ${algorithm}`);
      let keyPromise = keyCache.get(algorithm);
      if (!keyPromise) {
        keyPromise = subtle.importKey(
          'jwk',
          jwk,
          { name: 'RSASSA-PKCS1-v1_5', hash },
          false,
          ['sign'],
        );
        keyCache.set(algorithm, keyPromise);
      }
      const sig = new Uint8Array(
        await subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, await keyPromise, data),
      );
      return new Writer().string(algorithm).string(sig).build();
    },
  };
}

function parseEcdsa(
  keyType: string,
  priv: Reader,
  publicKeyBlob: Uint8Array,
): ParsedPrivateKey {
  const info = ECDSA_CURVES[keyType];
  const curveName = priv.stringUtf8();
  const point = priv.string();
  const dBytes = priv.mpintUnsignedBytes();
  if (curveName !== info.curveName) throw new Error('corrupt ECDSA private key (curve)');
  if (point.length !== 1 + 2 * info.coordSize || point[0] !== 0x04) {
    throw new Error('corrupt ECDSA private key (public point)');
  }
  const x = point.slice(1, 1 + info.coordSize);
  const y = point.slice(1 + info.coordSize);
  const dPadded = new Uint8Array(info.coordSize);
  if (dBytes.length > info.coordSize) throw new Error('corrupt ECDSA private key (scalar)');
  dPadded.set(dBytes, info.coordSize - dBytes.length);
  const jwk = {
    kty: 'EC',
    crv: info.jwkCurve,
    x: base64UrlEncode(x),
    y: base64UrlEncode(y),
    d: base64UrlEncode(dPadded),
  };
  let keyPromise: Promise<CryptoKeyLike> | null = null;
  return {
    keyType,
    publicKeyBlob,
    signatureAlgorithms: [keyType],
    async sign(algorithm, data) {
      if (algorithm !== keyType) throw new Error(`unsupported signature algorithm ${algorithm}`);
      if (!keyPromise) {
        keyPromise = subtle.importKey(
          'jwk',
          jwk,
          { name: 'ECDSA', namedCurve: info.jwkCurve },
          false,
          ['sign'],
        );
      }
      const raw = new Uint8Array(
        await subtle.sign({ name: 'ECDSA', hash: info.hash }, await keyPromise, data),
      );
      if (raw.length !== 2 * info.coordSize) throw new Error('unexpected ECDSA signature length');
      const r = raw.slice(0, info.coordSize);
      const s = raw.slice(info.coordSize);
      const sigBody = new Writer().mpintBytes(r).mpintBytes(s).build();
      return new Writer().string(keyType).string(sigBody).build();
    },
  };
}
