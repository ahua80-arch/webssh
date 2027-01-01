// SSH wire-format primitives (RFC 4251 section 5): byte, boolean, uint32,
// string, name-list and mpint, plus small byte helpers shared by the SSH
// modules. Written from the RFC; no third-party code.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function utf8Encode(s: string): Uint8Array {
  return textEncoder.encode(s);
}

export function utf8Decode(b: Uint8Array): string {
  return textDecoder.decode(b);
}

export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  // getRandomValues is limited to 65536 bytes per call; n is always small here.
  crypto.getRandomValues(out);
  return out;
}

// ---- base64 (standard and URL-safe, no padding for the latter) ----

export function base64Encode(b: Uint8Array): string {
  let bin = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < b.length; i += CHUNK) {
    bin += String.fromCharCode(...b.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

export function base64Decode(s: string): Uint8Array {
  const clean = s.replace(/[\s\r\n]/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function base64UrlEncode(b: Uint8Array): string {
  return base64Encode(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ---- mpint ----

/**
 * Encode a signed integer as SSH mpint payload bytes (without the uint32
 * length prefix): two's complement, minimal length, zero is empty.
 */
export function mpintPayloadFromBigInt(value: bigint): Uint8Array {
  if (value === 0n) return new Uint8Array(0);
  if (value > 0n) {
    const bytes: number[] = [];
    let v = value;
    while (v > 0n) {
      bytes.unshift(Number(v & 0xffn));
      v >>= 8n;
    }
    if (bytes[0] & 0x80) bytes.unshift(0);
    return new Uint8Array(bytes);
  }
  // Negative: smallest two's-complement representation whose sign bit is set.
  let length = 1;
  for (;;) {
    const min = -(1n << BigInt(8 * length - 1));
    if (value >= min) break;
    length++;
  }
  const mod = 1n << BigInt(8 * length);
  let v = value + mod;
  const bytes = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--) {
    bytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return bytes;
}

/**
 * mpint payload for an unsigned big-endian byte string (e.g. a DH/ECDH shared
 * secret or an RSA parameter): strip leading zero bytes, prepend 0x00 when
 * the top bit would otherwise read as a sign bit. All-zero input is zero.
 */
export function mpintPayloadFromUnsignedBytes(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  if (i === b.length) return new Uint8Array(0);
  const body = b.subarray(i);
  if (body[0] & 0x80) {
    const out = new Uint8Array(body.length + 1);
    out.set(body, 1);
    return out;
  }
  return new Uint8Array(body);
}

export function bigIntFromMpintPayload(b: Uint8Array): bigint {
  if (b.length === 0) return 0n;
  let v = 0n;
  for (const byte of b) v = (v << 8n) | BigInt(byte);
  if (b[0] & 0x80) v -= 1n << BigInt(8 * b.length);
  return v;
}

/** Unsigned big-endian bytes of a non-negative bigint, optionally fixed width. */
export function unsignedBytesFromBigInt(value: bigint, width?: number): Uint8Array {
  if (value < 0n) throw new Error('negative value has no unsigned encoding');
  const bytes: number[] = [];
  let v = value;
  while (v > 0n) {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
  }
  if (width !== undefined) {
    if (bytes.length > width) throw new Error('integer does not fit requested width');
    while (bytes.length < width) bytes.unshift(0);
  }
  return new Uint8Array(bytes);
}

// ---- Writer / Reader ----

export class Writer {
  private parts: Uint8Array[] = [];
  private length = 0;

  private push(b: Uint8Array): this {
    this.parts.push(b);
    this.length += b.length;
    return this;
  }

  raw(b: Uint8Array): this {
    return this.push(new Uint8Array(b));
  }

  byte(n: number): this {
    return this.push(new Uint8Array([n & 0xff]));
  }

  boolean(v: boolean): this {
    return this.byte(v ? 1 : 0);
  }

  uint32(n: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n >>> 0);
    return this.push(b);
  }

  /** SSH string: uint32 length + bytes. Accepts text (UTF-8) or raw bytes. */
  string(data: Uint8Array | string): this {
    const b = typeof data === 'string' ? utf8Encode(data) : data;
    this.uint32(b.length);
    return this.push(new Uint8Array(b));
  }

  nameList(names: readonly string[]): this {
    return this.string(names.join(','));
  }

  /** mpint from a bigint (signed) — includes the uint32 length prefix. */
  mpint(value: bigint): this {
    return this.string(mpintPayloadFromBigInt(value));
  }

  /** mpint from unsigned big-endian bytes — includes the length prefix. */
  mpintBytes(unsigned: Uint8Array): this {
    return this.string(mpintPayloadFromUnsignedBytes(unsigned));
  }

  build(): Uint8Array {
    return concatBytes(this.parts);
  }

  get size(): number {
    return this.length;
  }
}

export class Reader {
  private buf: Uint8Array;
  private pos = 0;

  constructor(buf: Uint8Array) {
    this.buf = buf;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  get offset(): number {
    return this.pos;
  }

  private need(n: number): void {
    if (this.remaining < n) throw new Error('truncated SSH message');
  }

  raw(n: number): Uint8Array {
    this.need(n);
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  byte(): number {
    this.need(1);
    return this.buf[this.pos++];
  }

  boolean(): boolean {
    return this.byte() !== 0;
  }

  uint32(): number {
    this.need(4);
    const v = new DataView(this.buf.buffer, this.buf.byteOffset + this.pos, 4).getUint32(0);
    this.pos += 4;
    return v;
  }

  string(): Uint8Array {
    const len = this.uint32();
    // Guard against absurd lengths before slicing.
    if (len > this.remaining) throw new Error('truncated SSH message (string)');
    return this.raw(len);
  }

  stringUtf8(): string {
    return utf8Decode(this.string());
  }

  nameList(): string[] {
    const s = this.stringUtf8();
    return s === '' ? [] : s.split(',');
  }

  /** mpint payload bytes (as sent, sign byte included when present). */
  mpintPayload(): Uint8Array {
    return this.string();
  }

  mpint(): bigint {
    return bigIntFromMpintPayload(this.string());
  }

  /** Unsigned byte view of an mpint: leading sign/zero bytes stripped. */
  mpintUnsignedBytes(): Uint8Array {
    const payload = this.string();
    let i = 0;
    while (i < payload.length && payload[i] === 0) i++;
    return payload.slice(i);
  }

  expectEnd(): void {
    if (this.remaining !== 0) throw new Error('trailing bytes in SSH message');
  }
}

export function readUint32BE(b: Uint8Array, offset: number): number {
  return new DataView(b.buffer, b.byteOffset + offset, 4).getUint32(0);
}

export function uint32BE(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0);
  return b;
}
