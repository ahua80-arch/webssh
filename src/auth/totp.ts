// RFC 4226 HOTP / RFC 6238 TOTP (SHA-1, 6 digits, 30 s period) plus
// RFC 4648 base32 for the shared secret. Pure WebCrypto; Node-importable.

import { constantTimeEqualString } from './util.ts';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }
  return out;
}

export function base32Decode(text: string): Uint8Array {
  const cleaned = text.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  if (!/^[A-Z2-7]*$/.test(cleaned)) throw new Error('invalid base32');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** RFC 4226 HOTP for an explicit counter value. */
export async function hotp(
  secret: Uint8Array,
  counter: number,
  digits = 6,
): Promise<string> {
  const counterBytes = new Uint8Array(8);
  let remaining = BigInt(counter);
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  const key = await crypto.subtle.importKey(
    'raw',
    secret as BufferSource,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, counterBytes as BufferSource),
  );
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  const modulus = 10 ** digits;
  return String(binary % modulus).padStart(digits, '0');
}

export function totpCounter(timeMs: number, periodSeconds = 30): number {
  return Math.floor(timeMs / 1000 / periodSeconds);
}

/** RFC 6238 TOTP code for a point in time. */
export async function totp(
  secret: Uint8Array,
  timeMs: number,
  digits = 6,
  periodSeconds = 30,
): Promise<string> {
  return hotp(secret, totpCounter(timeMs, periodSeconds), digits);
}

/**
 * Verify a user-supplied code against the current counter ± window.
 * Returns the matched counter (so the caller can reject replays of a code
 * that was already consumed), or null when nothing matches. Whitespace in
 * the input is ignored; anything else non-numeric fails.
 */
export async function verifyTotp(
  secret: Uint8Array,
  code: string,
  timeMs: number,
  window = 1,
  digits = 6,
  periodSeconds = 30,
): Promise<number | null> {
  if (typeof code !== 'string') return null;
  const cleaned = code.replace(/\s/g, '');
  if (cleaned.length !== digits || !/^\d+$/.test(cleaned)) return null;
  const center = totpCounter(timeMs, periodSeconds);
  let matched: number | null = null;
  // Check every candidate in the window (no early exit) and compare in
  // constant time so timing does not reveal which step matched.
  for (let delta = -window; delta <= window; delta++) {
    const counter = center + delta;
    if (counter < 0) continue;
    const candidate = await hotp(secret, counter, digits);
    if (constantTimeEqualString(candidate, cleaned)) {
      matched = counter;
    }
  }
  return matched;
}

export function otpauthUrl(secretBase32: string, issuer = 'WebSSH', account = 'owner'): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}
