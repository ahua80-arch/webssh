// Small encoding / comparison helpers shared by the auth modules.
// Pure Web-standard APIs only (no Workers-only globals), so Node tests can
// import this file directly.

export function utf8Encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(text: string): Uint8Array {
  if (typeof text !== 'string' || text.length % 4 === 1) {
    throw new Error('invalid base64');
  }
  // Reject characters outside the standard alphabet (atob is lenient about
  // whitespace, which we do not want to accept silently).
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text)) throw new Error('invalid base64');
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function isValidBase64(text: unknown): text is string {
  if (typeof text !== 'string' || text.length === 0) return false;
  try {
    base64ToBytes(text);
    return true;
  } catch {
    return false;
  }
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(text: string): Uint8Array {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*={0,2}$/.test(text)) {
    throw new Error('invalid base64url');
  }
  const stripped = text.replace(/=+$/, '');
  if (stripped.length % 4 === 1) throw new Error('invalid base64url');
  const padded = stripped.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (padded.length % 4)) % 4;
  return base64ToBytes(padded + '='.repeat(pad));
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(text: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(text) || text.length % 2 !== 0) {
    throw new Error('invalid hex');
  }
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return new Uint8Array(digest);
}

export async function sha256Hex(text: string): Promise<string> {
  return bytesToHex(await sha256(utf8Encode(text)));
}

/**
 * Constant-time equality for byte arrays. Length difference is folded into
 * the accumulator; the loop always runs over the longer input so timing does
 * not reveal the position of the first mismatch.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/** Constant-time string equality (via UTF-8 bytes). */
export function constantTimeEqualString(a: string, b: string): boolean {
  return constantTimeEqual(utf8Encode(a), utf8Encode(b));
}

/**
 * Constant-time comparison of two secrets of possibly different lengths:
 * both sides are hashed first so neither length nor content leaks via timing.
 */
export async function constantTimeSecretEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([sha256(utf8Encode(a)), sha256(utf8Encode(b))]);
  return constantTimeEqual(ha, hb);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
