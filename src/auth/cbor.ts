// Minimal CBOR (RFC 8949) decoder, sufficient for WebAuthn attestation
// objects and COSE keys. Maps decode to JS Map (keys may be ints or
// strings), byte strings to Uint8Array. Indefinite-length items, tags and
// half/single/double floats are supported; encoding is not needed.
//
// The decoder is defensive: nesting depth and total item count are capped,
// truncated input throws, and callers that need an exact parse can check
// `bytesRead` (attested credential data embeds a COSE key followed by
// optional extensions, so a partial parse is a feature there).

export type CborValue =
  | number
  | string
  | boolean
  | null
  | undefined
  | Uint8Array
  | CborValue[]
  | Map<CborValue, CborValue>;

const MAX_DEPTH = 32;
const MAX_ITEMS = 10000;

class Reader {
  offset = 0;
  items = 0;
  readonly bytes: Uint8Array;
  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  readByte(): number {
    if (this.offset >= this.bytes.length) throw new Error('cbor: truncated');
    return this.bytes[this.offset++];
  }

  readBytes(length: number): Uint8Array {
    if (length < 0 || this.offset + length > this.bytes.length) {
      throw new Error('cbor: truncated');
    }
    const out = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return new Uint8Array(out);
  }

  /** Argument value for a major type; -1 means indefinite length. */
  readArgument(additional: number): number {
    if (additional < 24) return additional;
    if (additional === 24) return this.readByte();
    if (additional === 25) {
      const b = this.readBytes(2);
      return (b[0] << 8) | b[1];
    }
    if (additional === 26) {
      const b = this.readBytes(4);
      return b[0] * 0x1000000 + ((b[1] << 16) | (b[2] << 8) | b[3]);
    }
    if (additional === 27) {
      const b = this.readBytes(8);
      let value = 0n;
      for (const byte of b) value = (value << 8n) | BigInt(byte);
      if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error('cbor: integer too large');
      }
      return Number(value);
    }
    if (additional === 31) return -1;
    throw new Error('cbor: reserved additional information');
  }
}

function decodeFloat16(bits: number): number {
  const sign = bits & 0x8000 ? -1 : 1;
  const exponent = (bits >> 10) & 0x1f;
  const fraction = bits & 0x03ff;
  if (exponent === 0) return sign * (fraction / 1024) * 2 ** -14;
  if (exponent === 0x1f) return fraction === 0 ? sign * Infinity : NaN;
  return sign * (1 + fraction / 1024) * 2 ** (exponent - 15);
}

function decodeItem(reader: Reader, depth: number): CborValue {
  if (depth > MAX_DEPTH) throw new Error('cbor: nesting too deep');
  if (++reader.items > MAX_ITEMS) throw new Error('cbor: too many items');
  const initial = reader.readByte();
  const major = initial >> 5;
  const additional = initial & 0x1f;

  switch (major) {
    case 0: {
      const value = reader.readArgument(additional);
      if (value < 0) throw new Error('cbor: indefinite unsigned int');
      return value;
    }
    case 1: {
      const value = reader.readArgument(additional);
      if (value < 0) throw new Error('cbor: indefinite negative int');
      return -1 - value;
    }
    case 2:
    case 3: {
      const length = reader.readArgument(additional);
      if (length >= 0) {
        const bytes = reader.readBytes(length);
        return major === 2 ? bytes : new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      }
      // Indefinite length: sequence of definite chunks of the same major
      // type, terminated by the "break" stop code.
      const chunks: Uint8Array[] = [];
      let total = 0;
      for (;;) {
        const peek = reader.bytes[reader.offset];
        if (peek === 0xff) {
          reader.offset++;
          break;
        }
        const chunk = decodeItem(reader, depth + 1);
        if (major === 2) {
          if (!(chunk instanceof Uint8Array)) throw new Error('cbor: bad byte string chunk');
          chunks.push(chunk);
          total += chunk.length;
        } else {
          if (typeof chunk !== 'string') throw new Error('cbor: bad text string chunk');
          const encoded = new TextEncoder().encode(chunk);
          chunks.push(encoded);
          total += encoded.length;
        }
      }
      const joined = new Uint8Array(total);
      let pos = 0;
      for (const chunk of chunks) {
        joined.set(chunk, pos);
        pos += chunk.length;
      }
      return major === 2 ? joined : new TextDecoder('utf-8', { fatal: true }).decode(joined);
    }
    case 4: {
      const length = reader.readArgument(additional);
      const out: CborValue[] = [];
      if (length >= 0) {
        for (let i = 0; i < length; i++) out.push(decodeItem(reader, depth + 1));
      } else {
        while (reader.bytes[reader.offset] !== 0xff) {
          if (reader.offset >= reader.bytes.length) throw new Error('cbor: truncated');
          out.push(decodeItem(reader, depth + 1));
        }
        reader.offset++;
      }
      return out;
    }
    case 5: {
      const length = reader.readArgument(additional);
      const out = new Map<CborValue, CborValue>();
      const readPair = () => {
        const key = decodeItem(reader, depth + 1);
        const value = decodeItem(reader, depth + 1);
        out.set(key, value);
      };
      if (length >= 0) {
        for (let i = 0; i < length; i++) readPair();
      } else {
        while (reader.bytes[reader.offset] !== 0xff) {
          if (reader.offset >= reader.bytes.length) throw new Error('cbor: truncated');
          readPair();
        }
        reader.offset++;
      }
      return out;
    }
    case 6: {
      // Tag: the tag number itself carries no meaning for WebAuthn payloads;
      // decode and return the tagged item.
      reader.readArgument(additional);
      return decodeItem(reader, depth + 1);
    }
    case 7: {
      if (additional < 20) return additional; // unassigned simple value
      if (additional === 20) return false;
      if (additional === 21) return true;
      if (additional === 22) return null;
      if (additional === 23) return undefined;
      if (additional === 24) return reader.readByte();
      if (additional === 25) {
        const b = reader.readBytes(2);
        return decodeFloat16((b[0] << 8) | b[1]);
      }
      if (additional === 26) {
        const b = reader.readBytes(4);
        return new DataView(b.buffer, b.byteOffset, 4).getFloat32(0);
      }
      if (additional === 27) {
        const b = reader.readBytes(8);
        return new DataView(b.buffer, b.byteOffset, 8).getFloat64(0);
      }
      throw new Error('cbor: invalid simple/float encoding');
    }
    default:
      throw new Error('cbor: invalid major type');
  }
}

export interface CborDecodeResult {
  value: CborValue;
  bytesRead: number;
}

/** Decode the first CBOR item in `bytes`; trailing bytes are allowed. */
export function decodeCbor(bytes: Uint8Array): CborDecodeResult {
  const reader = new Reader(bytes);
  const value = decodeItem(reader, 0);
  return { value, bytesRead: reader.offset };
}

/** Decode and require that the item consumes the entire input. */
export function decodeCborExact(bytes: Uint8Array): CborValue {
  const { value, bytesRead } = decodeCbor(bytes);
  if (bytesRead !== bytes.length) throw new Error('cbor: trailing bytes');
  return value;
}
