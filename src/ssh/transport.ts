// SSH binary packet protocol (RFC 4253 section 6) with the cipher/MAC
// combinations this client supports, plus key derivation (section 7.2).
//
// Supported packet protection:
//   - aes256-gcm@openssh.com / aes128-gcm@openssh.com (OpenSSH AEAD form:
//     packet_length stays in cleartext and is the GCM AAD, the 12-byte IV is
//     a 4-byte fixed part plus a 64-bit big-endian invocation counter that
//     increments per packet, the 16-byte tag trails the ciphertext)
//   - aes256-ctr / aes128-ctr with hmac-sha2-256 / hmac-sha2-512, both the
//     classic encrypt-and-MAC form (length encrypted, MAC over plaintext)
//     and the etm form (length in cleartext, MAC over ciphertext)
//   - "none" before NEWKEYS
//
// Padding aligns the encrypted portion to the cipher block size; when the
// length field itself is encrypted it is part of that portion.

import {
  Writer,
  bytesEqual,
  concatBytes,
  mpintPayloadFromUnsignedBytes,
  randomBytes,
  readUint32BE,
  uint32BE,
} from './encoding.ts';
import { digestBytes, subtle, type CryptoKeyLike } from './webcrypto.ts';

export const MAX_PACKET_LENGTH = 512 * 1024;

export interface CipherInfo {
  keyLength: number;
  ivLength: number;
  aead: boolean;
}

export function cipherInfo(name: string): CipherInfo | null {
  switch (name) {
    case 'aes256-gcm@openssh.com':
      return { keyLength: 32, ivLength: 12, aead: true };
    case 'aes128-gcm@openssh.com':
      return { keyLength: 16, ivLength: 12, aead: true };
    case 'aes256-ctr':
      return { keyLength: 32, ivLength: 16, aead: false };
    case 'aes128-ctr':
      return { keyLength: 16, ivLength: 16, aead: false };
    default:
      return null;
  }
}

export interface MacInfo {
  hash: string;
  keyLength: number;
  macLength: number;
  etm: boolean;
}

export function macInfo(name: string): MacInfo | null {
  switch (name) {
    case 'hmac-sha2-256':
      return { hash: 'SHA-256', keyLength: 32, macLength: 32, etm: false };
    case 'hmac-sha2-512':
      return { hash: 'SHA-512', keyLength: 64, macLength: 64, etm: false };
    case 'hmac-sha2-256-etm@openssh.com':
      return { hash: 'SHA-256', keyLength: 32, macLength: 32, etm: true };
    case 'hmac-sha2-512-etm@openssh.com':
      return { hash: 'SHA-512', keyLength: 64, macLength: 64, etm: true };
    default:
      return null;
  }
}

export interface DirectionKeys {
  cipherName: string;
  macName: string | null;
  iv: Uint8Array;
  key: Uint8Array;
  macKey: Uint8Array | null;
}

/**
 * Derive IV / encryption key / MAC key for one direction (RFC 4253 7.2).
 * `sharedSecret` is the unsigned big-endian KEX output; it is mpint-encoded
 * inside the derivation exactly as in the exchange hash.
 */
export async function deriveDirectionKeys(opts: {
  hashAlgorithm: string;
  sharedSecret: Uint8Array;
  exchangeHash: Uint8Array;
  sessionId: Uint8Array;
  cipherName: string;
  macName: string | null;
  direction: 'c2s' | 's2c';
}): Promise<DirectionKeys> {
  const cipher = cipherInfo(opts.cipherName);
  if (!cipher) throw new Error(`unsupported cipher ${opts.cipherName}`);
  const mac = opts.macName ? macInfo(opts.macName) : null;
  if (opts.macName && !mac) throw new Error(`unsupported MAC ${opts.macName}`);

  const kMpint = new Writer().string(mpintPayloadFromUnsignedBytes(opts.sharedSecret)).build();
  const derive = async (letter: string, length: number): Promise<Uint8Array> => {
    let out = await digestBytes(
      opts.hashAlgorithm,
      concatBytes([kMpint, opts.exchangeHash, new Uint8Array([letter.charCodeAt(0)]), opts.sessionId]),
    );
    while (out.length < length) {
      const more = await digestBytes(
        opts.hashAlgorithm,
        concatBytes([kMpint, opts.exchangeHash, out]),
      );
      out = concatBytes([out, more]);
    }
    return out.slice(0, length);
  };

  const letters =
    opts.direction === 'c2s' ? { iv: 'A', key: 'C', mac: 'E' } : { iv: 'B', key: 'D', mac: 'F' };
  return {
    cipherName: opts.cipherName,
    macName: opts.macName,
    iv: await derive(letters.iv, cipher.ivLength),
    key: await derive(letters.key, cipher.keyLength),
    macKey: mac ? await derive(letters.mac, mac.keyLength) : null,
  };
}

// ---- packet framing ----

/** Build the plaintext packet: length || padding_length || payload || padding. */
export function buildPlainPacket(
  payload: Uint8Array,
  blockSize: number,
  lengthIsEncrypted: boolean,
): Uint8Array {
  const alignedBase = (lengthIsEncrypted ? 4 : 0) + 1 + payload.length;
  let paddingLength = blockSize - (alignedBase % blockSize);
  if (paddingLength < 4) paddingLength += blockSize;
  let packetLength = 1 + payload.length + paddingLength;
  while (packetLength < 16) {
    paddingLength += blockSize;
    packetLength += blockSize;
  }
  const packet = new Uint8Array(4 + packetLength);
  packet.set(uint32BE(packetLength), 0);
  packet[4] = paddingLength;
  packet.set(payload, 5);
  packet.set(randomBytes(paddingLength), 5 + payload.length);
  return packet;
}

type CipherState =
  | { kind: 'none' }
  | { kind: 'gcm'; key: CryptoKeyLike; iv: Uint8Array }
  | {
      kind: 'ctr';
      key: CryptoKeyLike;
      counter: bigint;
      macKey: CryptoKeyLike | null;
      macLength: number;
      etm: boolean;
    };

async function makeCipherState(keys: DirectionKeys | null): Promise<CipherState> {
  if (!keys) return { kind: 'none' };
  const cipher = cipherInfo(keys.cipherName);
  if (!cipher) throw new Error(`unsupported cipher ${keys.cipherName}`);
  if (cipher.aead) {
    const key = await subtle.importKey(
      'raw',
      keys.key,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt'],
    );
    return { kind: 'gcm', key, iv: new Uint8Array(keys.iv) };
  }
  const key = await subtle.importKey(
    'raw',
    keys.key,
    { name: 'AES-CTR' },
    false,
    ['encrypt', 'decrypt'],
  );
  let counter = 0n;
  for (const b of keys.iv) counter = (counter << 8n) | BigInt(b);
  let macKey: CryptoKeyLike | null = null;
  let macLength = 0;
  let etm = false;
  if (keys.macName) {
    const mac = macInfo(keys.macName);
    if (!mac || !keys.macKey) throw new Error(`unsupported MAC ${keys.macName}`);
    macKey = await subtle.importKey(
      'raw',
      keys.macKey,
      { name: 'HMAC', hash: mac.hash },
      false,
      ['sign'],
    );
    macLength = mac.macLength;
    etm = mac.etm;
  }
  return { kind: 'ctr', key, counter, macKey, macLength, etm };
}

function counterBlock(counter: bigint): Uint8Array {
  const out = new Uint8Array(16);
  let v = counter & ((1n << 128n) - 1n);
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

async function ctrCrypt(
  state: Extract<CipherState, { kind: 'ctr' }>,
  data: Uint8Array,
  advance: boolean,
): Promise<Uint8Array> {
  const out = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-CTR', counter: counterBlock(state.counter), length: 128 },
      state.key,
      data,
    ),
  );
  if (advance) {
    state.counter = (state.counter + BigInt(Math.ceil(data.length / 16))) & ((1n << 128n) - 1n);
  }
  return out;
}

function gcmInvocationCounter(iv: Uint8Array): bigint {
  let v = 0n;
  for (let i = 4; i < 12; i++) v = (v << 8n) | BigInt(iv[i]);
  return v;
}

function incrementGcmIv(state: Extract<CipherState, { kind: 'gcm' }>): void {
  const counter = gcmInvocationCounter(state.iv);
  if (counter >= (1n << 64n) - 1n) {
    throw new Error('AES-GCM invocation counter exhausted; rekey required');
  }
  let v = counter + 1n;
  for (let i = 11; i >= 4; i--) {
    state.iv[i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

async function computeMac(
  state: Extract<CipherState, { kind: 'ctr' }>,
  sequence: number,
  data: Uint8Array,
): Promise<Uint8Array> {
  if (!state.macKey) return new Uint8Array(0);
  const mac = new Uint8Array(
    await subtle.sign({ name: 'HMAC' }, state.macKey, concatBytes([uint32BE(sequence), data])),
  );
  return mac.slice(0, state.macLength);
}

export class PacketEncoder {
  private state: CipherState = { kind: 'none' };
  private sequence = 0;

  async setKeys(keys: DirectionKeys | null): Promise<void> {
    this.state = await makeCipherState(keys);
  }

  resetSequence(): void {
    this.sequence = 0;
  }

  get currentSequence(): number {
    return this.sequence;
  }

  async encode(payload: Uint8Array): Promise<Uint8Array> {
    const state = this.state;
    const sequence = this.sequence;
    let wire: Uint8Array;
    if (state.kind === 'none') {
      wire = buildPlainPacket(payload, 8, true);
    } else if (state.kind === 'gcm') {
      const plain = buildPlainPacket(payload, 16, false);
      const lengthField = plain.slice(0, 4);
      const encrypted = new Uint8Array(
        await subtle.encrypt(
          { name: 'AES-GCM', iv: state.iv, additionalData: lengthField, tagLength: 128 },
          state.key,
          plain.slice(4),
        ),
      );
      incrementGcmIv(state);
      wire = concatBytes([lengthField, encrypted]);
    } else if (state.etm) {
      const plain = buildPlainPacket(payload, 16, false);
      const lengthField = plain.slice(0, 4);
      const encrypted = await ctrCrypt(state, plain.slice(4), true);
      const mac = await computeMac(state, sequence, concatBytes([lengthField, encrypted]));
      wire = concatBytes([lengthField, encrypted, mac]);
    } else {
      const plain = buildPlainPacket(payload, 16, true);
      const mac = await computeMac(state, sequence, plain);
      const encrypted = await ctrCrypt(state, plain, true);
      wire = concatBytes([encrypted, mac]);
    }
    this.sequence = (this.sequence + 1) >>> 0;
    return wire;
  }
}

export class PacketDecoder {
  private state: CipherState = { kind: 'none' };
  private sequence = 0;

  async setKeys(keys: DirectionKeys | null): Promise<void> {
    this.state = await makeCipherState(keys);
  }

  resetSequence(): void {
    this.sequence = 0;
  }

  get currentSequence(): number {
    return this.sequence;
  }

  private macLength(): number {
    const state = this.state;
    if (state.kind === 'gcm') return 16;
    if (state.kind === 'ctr') return state.macLength;
    return 0;
  }

  /**
   * Try to extract one packet from the front of `buf`.
   * Returns null when more bytes are needed; throws on protocol or
   * authentication failure (the connection must be dropped).
   */
  async tryDecode(
    buf: Uint8Array,
  ): Promise<{ payload: Uint8Array; consumed: number } | null> {
    const state = this.state;
    const sequence = this.sequence;

    let packetLength: number;
    if (state.kind === 'ctr' && !state.etm) {
      // Length field is encrypted; peek at the first block without
      // advancing the counter until the whole packet is present.
      if (buf.length < 16) return null;
      const firstBlock = await ctrCrypt(state, buf.slice(0, 16), false);
      packetLength = readUint32BE(firstBlock, 0);
    } else {
      if (buf.length < 4) return null;
      packetLength = readUint32BE(buf, 0);
    }

    if (packetLength < 5 || packetLength > MAX_PACKET_LENGTH) {
      throw new Error(`invalid SSH packet length ${packetLength}`);
    }
    if (state.kind !== 'none') {
      const encryptedLength =
        state.kind === 'ctr' && !state.etm ? packetLength + 4 : packetLength;
      if (encryptedLength % 16 !== 0) {
        throw new Error('SSH packet is not block aligned');
      }
    }

    const total = 4 + packetLength + this.macLength();
    if (buf.length < total) return null;
    const packet = buf.slice(0, total);
    const lengthField = packet.slice(0, 4);
    const body = packet.slice(4, 4 + packetLength);
    const mac = packet.slice(4 + packetLength);

    let plainBody: Uint8Array; // padding_length || payload || padding
    if (state.kind === 'none') {
      plainBody = body;
    } else if (state.kind === 'gcm') {
      try {
        plainBody = new Uint8Array(
          await subtle.decrypt(
            { name: 'AES-GCM', iv: state.iv, additionalData: lengthField, tagLength: 128 },
            state.key,
            concatBytes([body, mac]),
          ),
        );
      } catch {
        throw new Error('SSH packet authentication failed');
      }
      incrementGcmIv(state);
    } else if (state.etm) {
      const expected = await computeMac(state, sequence, concatBytes([lengthField, body]));
      if (!bytesEqual(expected, mac)) throw new Error('SSH packet MAC verification failed');
      plainBody = await ctrCrypt(state, body, true);
    } else {
      const plain = await ctrCrypt(state, concatBytes([lengthField, body]), true);
      const expected = await computeMac(state, sequence, plain);
      if (!bytesEqual(expected, mac)) throw new Error('SSH packet MAC verification failed');
      plainBody = plain.slice(4);
    }

    const paddingLength = plainBody[0];
    if (paddingLength < 4 || paddingLength + 1 >= packetLength) {
      throw new Error('invalid SSH packet padding');
    }
    const payload = plainBody.slice(1, packetLength - paddingLength);
    this.sequence = (this.sequence + 1) >>> 0;
    return { payload, consumed: total };
  }
}
