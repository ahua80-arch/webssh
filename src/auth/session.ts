// Session cookie helpers. The cookie carries a random 32-byte token; the
// server stores only its SHA-256 hash, so a database leak does not yield
// usable sessions.

import { bytesToBase64Url, randomBytes, sha256Hex } from './util.ts';

export const SESSION_COOKIE_NAME = 'webssh_session';
export const SESSION_TTL_SECONDS = 12 * 60 * 60; // 43200

export function newSessionToken(): string {
  return bytesToBase64Url(randomBytes(32));
}

export async function sessionTokenHash(token: string): Promise<string> {
  return sha256Hex(token);
}

export function buildSessionCookie(token: string): string {
  return (
    `${SESSION_COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Strict; ` +
    `Path=/; Max-Age=${SESSION_TTL_SECONDS}`
  );
}

export function buildClearSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

export function parseSessionCookie(cookieHeader: string | null): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const name = part.slice(0, eq).trim();
    if (name !== SESSION_COOKIE_NAME) continue;
    const value = part.slice(eq + 1).trim();
    // Tokens we issue are base64url; reject anything else outright.
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(value)) return null;
    return value;
  }
  return null;
}
