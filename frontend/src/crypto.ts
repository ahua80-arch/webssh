// Vault encryption (WebCrypto). Format strictly per src/shared/protocol.ts VaultBlob.
// PBKDF2-SHA256 (600k) derives a KEK that wraps a random 32-byte vault key;
// the vault key AES-256-GCM-encrypts the VaultData JSON. A second wrapped copy
// is keyed by the recovery key. Nothing plaintext is ever persisted.

import type { PrfWrappedKey, VaultBlob, VaultData } from '../../src/shared/protocol';

export const PBKDF2_ITERATIONS = 600_000;

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64encode(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function b64decode(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

async function deriveKek(secret: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function aesEncrypt(key: CryptoKey, plaintext: Uint8Array): Promise<{ iv: string; data: string }> {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, plaintext as BufferSource);
  return { iv: b64encode(iv), data: b64encode(new Uint8Array(ct)) };
}

async function aesDecrypt(key: CryptoKey, part: { iv: string; data: string }): Promise<Uint8Array> {
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64decode(part.iv) as BufferSource },
    key,
    b64decode(part.data) as BufferSource,
  );
  return new Uint8Array(pt);
}

async function importVaultKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw as BufferSource, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export interface CreatedVault {
  blob: VaultBlob;
  vaultKeyRaw: Uint8Array;
  /** Display form, grouped: XXXX-XXXX-... Shown once. */
  recoveryKey: string;
}

export async function createVault(masterPassword: string, data: VaultData): Promise<CreatedVault> {
  const vaultKeyRaw = randomBytes(32);
  const vaultKey = await importVaultKey(vaultKeyRaw);

  const salt = randomBytes(32);
  const kek = await deriveKek(masterPassword, salt, PBKDF2_ITERATIONS);
  const wrappedKey = await aesEncrypt(kek, vaultKeyRaw);

  const recoveryKeyRaw = randomBytes(20); // 160 bits, shown as grouped hex
  const recoveryKey = groupHex(recoveryKeyRaw);
  const recoverySalt = randomBytes(32);
  const recoveryKek = await deriveKek(normalizeCode(recoveryKey), recoverySalt, PBKDF2_ITERATIONS);
  const recoveryWrappedKey = await aesEncrypt(recoveryKek, vaultKeyRaw);

  const payload = await aesEncrypt(vaultKey, enc.encode(JSON.stringify(data)));
  return {
    blob: {
      format: 1,
      kdf: { name: 'PBKDF2-SHA256', iterations: PBKDF2_ITERATIONS, salt: b64encode(salt) },
      wrappedKey,
      recoveryWrappedKey,
      recoveryKdfSalt: b64encode(recoverySalt),
      payload,
    },
    vaultKeyRaw,
    recoveryKey,
  };
}

/** Re-encrypt VaultData with the existing vault key, preserving all wrapping material. */
export async function encryptVaultData(template: VaultBlob, vaultKeyRaw: Uint8Array, data: VaultData): Promise<VaultBlob> {
  const vaultKey = await importVaultKey(vaultKeyRaw);
  const payload = await aesEncrypt(vaultKey, enc.encode(JSON.stringify(data)));
  return { ...template, payload };
}

/** Re-wrap the vault key under a new master password (recovery copy untouched). */
export async function rewrapForNewPassword(
  template: VaultBlob,
  vaultKeyRaw: Uint8Array,
  newPassword: string,
  data: VaultData,
): Promise<VaultBlob> {
  const salt = randomBytes(32);
  const kek = await deriveKek(newPassword, salt, PBKDF2_ITERATIONS);
  const wrappedKey = await aesEncrypt(kek, vaultKeyRaw);
  const vaultKey = await importVaultKey(vaultKeyRaw);
  const payload = await aesEncrypt(vaultKey, enc.encode(JSON.stringify(data)));
  return {
    ...template,
    kdf: { name: 'PBKDF2-SHA256', iterations: PBKDF2_ITERATIONS, salt: b64encode(salt) },
    wrappedKey,
    payload,
  };
}

export class VaultDecryptError extends Error {
  constructor() { super('decrypt_failed'); this.name = 'VaultDecryptError'; }
}

async function unwrapAndDecrypt(blob: VaultBlob, kek: CryptoKey, wrapped: { iv: string; data: string }) {
  let vaultKeyRaw: Uint8Array;
  try {
    vaultKeyRaw = await aesDecrypt(kek, wrapped);
  } catch {
    throw new VaultDecryptError();
  }
  if (vaultKeyRaw.length !== 32) throw new VaultDecryptError();
  const data = await decryptPayload(blob, vaultKeyRaw);
  return { data, vaultKeyRaw };
}

export async function decryptPayload(blob: VaultBlob, vaultKeyRaw: Uint8Array): Promise<VaultData> {
  const vaultKey = await importVaultKey(vaultKeyRaw);
  let plain: Uint8Array;
  try {
    plain = await aesDecrypt(vaultKey, blob.payload);
  } catch {
    throw new VaultDecryptError();
  }
  const parsed = JSON.parse(dec.decode(plain)) as VaultData;
  if (!parsed || !Array.isArray(parsed.hosts) || typeof parsed.settings !== 'object') {
    throw new VaultDecryptError();
  }
  parsed.settings = {
    idleLockMinutes: Number(parsed.settings.idleLockMinutes ?? 30),
    autoConnectFromLink: Boolean(parsed.settings.autoConnectFromLink),
  };
  return parsed;
}

export async function unlockWithPassword(blob: VaultBlob, masterPassword: string) {
  const kek = await deriveKek(masterPassword, b64decode(blob.kdf.salt), blob.kdf.iterations);
  return unwrapAndDecrypt(blob, kek, blob.wrappedKey);
}

export async function unlockWithRecoveryKey(blob: VaultBlob, recoveryKeyInput: string) {
  const kek = await deriveKek(normalizeCode(recoveryKeyInput), b64decode(blob.recoveryKdfSalt), PBKDF2_ITERATIONS);
  return unwrapAndDecrypt(blob, kek, blob.recoveryWrappedKey);
}

// ---------- Passkey PRF direct unlock ----------
// The authenticator's PRF output (derived inside the authenticator from a
// per-credential salt, released only to this origin after user
// verification) is HKDF-expanded into a KEK that wraps the vault key.
// The wrapped copy is bound to the credential id as GCM additional data,
// so a wrapped key cannot be transplanted onto another credential.

export function newPrfSalt(): Uint8Array {
  return randomBytes(32);
}

async function derivePrfKek(prfOutput: Uint8Array): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', prfOutput as BufferSource, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode('webssh-prf-v1') as BufferSource,
      info: enc.encode('vault-key-wrap') as BufferSource,
    },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function prfAad(credentialId: string): Uint8Array {
  return enc.encode(`webssh-prf-wrap-v1:${credentialId}`);
}

export async function wrapVaultKeyWithPrf(
  prfOutput: Uint8Array,
  salt: Uint8Array,
  credentialId: string,
  vaultKeyRaw: Uint8Array,
): Promise<PrfWrappedKey> {
  const kek = await derivePrfKek(prfOutput);
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: prfAad(credentialId) as BufferSource },
    kek,
    vaultKeyRaw as BufferSource,
  );
  return { salt: b64encode(salt), iv: b64encode(iv), data: b64encode(new Uint8Array(ct)) };
}

/** Throws VaultDecryptError when the PRF output / credential does not match. */
export async function unwrapVaultKeyWithPrf(
  prfOutput: Uint8Array,
  credentialId: string,
  wrapped: PrfWrappedKey,
): Promise<Uint8Array> {
  const kek = await derivePrfKek(prfOutput);
  let raw: Uint8Array;
  try {
    const pt = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: b64decode(wrapped.iv) as BufferSource,
        additionalData: prfAad(credentialId) as BufferSource,
      },
      kek,
      b64decode(wrapped.data) as BufferSource,
    );
    raw = new Uint8Array(pt);
  } catch {
    throw new VaultDecryptError();
  }
  if (raw.length !== 32) throw new VaultDecryptError();
  return raw;
}

/** Verify a master password against a blob without needing the payload. */
export async function verifyMasterPassword(blob: VaultBlob, masterPassword: string): Promise<boolean> {
  try {
    const kek = await deriveKek(masterPassword, b64decode(blob.kdf.salt), blob.kdf.iterations);
    const raw = await aesDecrypt(kek, blob.wrappedKey);
    return raw.length === 32;
  } catch {
    return false;
  }
}

// ---------- Recovery codes / keys ----------

/** Canonical form for codes: uppercase alphanumerics only. Hashes and server
 *  submissions both use this form so dashes/spaces typed by the user don't matter. */
export function normalizeCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function groupHex(bytes: Uint8Array): string {
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return hex.replace(/(.{4})(?=.)/g, '$1-');
}

export function generateRecoveryCodes(count = 8): string[] {
  return Array.from({ length: count }, () => groupHex(randomBytes(6))); // XXXX-XXXX-XXXX
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function recoveryCodeHashes(codes: string[]): Promise<string[]> {
  return Promise.all(codes.map((c) => sha256Hex(normalizeCode(c))));
}

/** Rough strength score 0..4 for the setup wizard hint. */
export function passwordStrength(pw: string): { score: number; label: string } {
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  if (pw.length < 8) score = Math.min(score, 1);
  score = Math.min(score, 4);
  return { score, label: ['太弱', '弱', '一般', '较强', '强'][score] };
}
