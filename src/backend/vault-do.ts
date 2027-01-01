// VaultDO: single-owner account state for WebSSH.
//
// Holds everything the authentication gate needs in Durable Object SQLite:
// the encrypted TOTP secret, passkey public keys, recovery-code hashes,
// sessions (hashed tokens), the encrypted vault blob (opaque to the
// server), rate-limit counters and a short audit log. The vault blob is
// never decrypted or logged here; the master password never reaches the
// server at all.
//
// All /api/auth/*, /api/setup/*, /api/vault and /api/settings/* traffic is
// forwarded here by the worker (see src/auth/guard.ts). Responses are
// returned verbatim so Set-Cookie reaches the browser.

import type {
  AuditEvent,
  AuthStatus,
  Env,
  PrfWrappedKey,
  SettingsInfo,
  VaultBlob,
} from '../shared/protocol.ts';
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  constantTimeSecretEqual,
  isValidBase64,
  randomBytes,
  sha256Hex,
  utf8Decode,
  utf8Encode,
} from '../auth/util.ts';
import { base32Encode, otpauthUrl, verifyTotp } from '../auth/totp.ts';
import {
  credentialChallenge,
  credentialIdOf,
  verifyAssertion,
  verifyAttestation,
  type StoredPublicKey,
} from '../auth/webauthn.ts';
import {
  emptyAttempt,
  isLocked,
  normalizeAttempt,
  recordFailure,
  retryAfterSeconds,
  type AttemptState,
} from '../auth/ratelimit.ts';
import { isRecoveryCodeHash, recoveryCodeHashCandidates } from '../auth/recovery.ts';
import {
  buildClearSessionCookie,
  buildSessionCookie,
  newSessionToken,
  parseSessionCookie,
  sessionTokenHash,
  SESSION_TTL_SECONDS,
} from '../auth/session.ts';

const MAX_JSON_BODY_BYTES = 64 * 1024;
const MAX_VAULT_BLOB_BYTES = 2 * 1024 * 1024;
const MAX_VAULT_BODY_BYTES = MAX_VAULT_BLOB_BYTES + 128 * 1024;
const SETUP_TTL_MS = 15 * 60 * 1000;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const AUDIT_KEEP = 200;
/** The vault blob is only handed out shortly after the second factor
 *  succeeded (session creation). A leftover/restored session cookie alone
 *  can therefore never fetch the blob and unlock with just the master
 *  password; locking also deletes the session outright. */
const VAULT_FETCH_FRESH_MS = 15 * 60 * 1000;
const GENERIC_LOGIN_ERROR = '验证失败，请重试';

class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = code;
  }
}

type SqlValue = string | number | null;

interface AccountRow extends Record<string, SqlValue> {
  id: number;
  totp_secret_enc: string | null;
  totp_enabled: number;
  vault_blob: string | null;
  vault_version: number;
  created_at: number;
  last_totp_counter: number;
}

interface PasskeyRow extends Record<string, SqlValue> {
  id: string;
  name: string;
  credential_id: string;
  public_key: string;
  sign_count: number;
  transports: string | null;
  created_at: number;
  last_used_at: number;
  // PRF direct-login material (added after v1; NULL on legacy passkeys).
  prf_salt: string | null;
  prf_wrapped_key: string | null;
}

interface SetupRow extends Record<string, SqlValue> {
  id: number;
  setup_id_hash: string;
  totp_secret_enc: string;
  pending_passkey: string | null;
  expires_at: number;
  created_at: number;
}

interface PendingPasskey {
  credentialId: string;
  publicKey: StoredPublicKey;
  signCount: number;
  transports: string[];
  prf?: PrfWrappedKey;
}

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return jsonResponse({ error: code, message }, status);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export class VaultDO {
  private readonly state: DurableObjectState;
  private readonly env: Env;
  private readonly sql: SqlStorage;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
    this.sql = state.storage.sql;
    this.initSchema();
  }

  private initSchema(): void {
    const statements = [
      `CREATE TABLE IF NOT EXISTS meta (
         key TEXT PRIMARY KEY,
         value TEXT NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS account (
         id INTEGER PRIMARY KEY CHECK (id = 1),
         totp_secret_enc TEXT,
         totp_enabled INTEGER NOT NULL DEFAULT 1,
         vault_blob TEXT,
         vault_version INTEGER NOT NULL DEFAULT 0,
         created_at INTEGER NOT NULL,
         last_totp_counter INTEGER NOT NULL DEFAULT -1
       )`,
      `CREATE TABLE IF NOT EXISTS passkeys (
         id TEXT PRIMARY KEY,
         name TEXT NOT NULL,
         credential_id TEXT NOT NULL UNIQUE,
         public_key TEXT NOT NULL,
         sign_count INTEGER NOT NULL DEFAULT 0,
         transports TEXT,
         created_at INTEGER NOT NULL,
         last_used_at INTEGER NOT NULL DEFAULT 0
       )`,
      `CREATE TABLE IF NOT EXISTS recovery_codes (
         hash TEXT PRIMARY KEY,
         used_at INTEGER
       )`,
      `CREATE TABLE IF NOT EXISTS sessions (
         token_hash TEXT PRIMARY KEY,
         created_at INTEGER NOT NULL,
         expires_at INTEGER NOT NULL,
         ip TEXT NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS setup_state (
         id INTEGER PRIMARY KEY CHECK (id = 1),
         setup_id_hash TEXT NOT NULL,
         totp_secret_enc TEXT NOT NULL,
         pending_passkey TEXT,
         expires_at INTEGER NOT NULL,
         created_at INTEGER NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS challenges (
         challenge TEXT PRIMARY KEY,
         purpose TEXT NOT NULL,
         context TEXT NOT NULL DEFAULT '',
         expires_at INTEGER NOT NULL,
         created_at INTEGER NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS attempts (
         key TEXT PRIMARY KEY,
         count INTEGER NOT NULL DEFAULT 0,
         locked_until INTEGER NOT NULL DEFAULT 0,
         updated_at INTEGER NOT NULL DEFAULT 0
       )`,
      `CREATE TABLE IF NOT EXISTS audit (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         ts INTEGER NOT NULL,
         event TEXT NOT NULL,
         ip TEXT NOT NULL,
         detail TEXT NOT NULL DEFAULT ''
       )`,
    ];
    for (const statement of statements) this.sql.exec(statement);
    // Additive migration for deployments created before PRF direct login:
    // legacy passkey rows keep NULL prf columns and stay listed until the
    // owner re-registers them from settings. Nothing is rewritten.
    const columns = this.sql
      .exec<{ name: string }>('PRAGMA table_info(passkeys)')
      .toArray()
      .map((row) => row.name);
    if (!columns.includes('prf_salt')) {
      this.sql.exec('ALTER TABLE passkeys ADD COLUMN prf_salt TEXT');
    }
    if (!columns.includes('prf_wrapped_key')) {
      this.sql.exec('ALTER TABLE passkeys ADD COLUMN prf_wrapped_key TEXT');
    }
  }

  async fetch(request: Request): Promise<Response> {
    try {
      return await this.route(request);
    } catch (error) {
      if (error instanceof HttpError) {
        return errorResponse(error.status, error.code, error.message);
      }
      // Never include request data in logs: bodies may carry codes or blobs.
      console.error('vault-do error', error instanceof Error ? error.message : 'unknown');
      return errorResponse(500, 'internal_error', '服务器内部错误');
    }
  }

  private async route(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    // Defense in depth: the worker already checks same-origin, but the DO
    // re-checks that a present Origin belongs to this host.
    const origin = request.headers.get('Origin');
    if (origin) {
      let originHost: string | null = null;
      try {
        originHost = new URL(origin).host.toLowerCase();
      } catch {
        originHost = null;
      }
      const host = (request.headers.get('Host') ?? url.host).toLowerCase();
      if (!originHost || originHost !== host) {
        return errorResponse(403, 'forbidden_origin', '来源不被允许');
      }
    }

    const routes: Record<string, Record<string, () => Promise<Response>>> = {
      '/internal/verify-session': { GET: () => this.internalVerifySession(request) },
      '/api/auth/status': { GET: () => this.authStatus(request) },
      '/api/setup/start': { POST: () => this.setupStart(request) },
      '/api/setup/passkey/options': { POST: () => this.setupPasskeyOptions(request) },
      '/api/setup/passkey/verify': { POST: () => this.setupPasskeyVerify(request) },
      '/api/setup/finish': { POST: () => this.setupFinish(request) },
      '/api/auth/totp': { POST: () => this.loginTotp(request) },
      '/api/auth/recovery': { POST: () => this.loginRecovery(request) },
      '/api/auth/passkey/options': { POST: () => this.loginPasskeyOptions(request) },
      '/api/auth/passkey/verify': { POST: () => this.loginPasskeyVerify(request) },
      '/api/auth/logout': { POST: () => this.logout(request) },
      '/api/vault': {
        GET: () => this.vaultGet(request),
        PUT: () => this.vaultPut(request),
      },
      '/api/settings': { GET: () => this.settingsGet(request) },
      '/api/settings/passkey/options': { POST: () => this.settingsPasskeyOptions(request) },
      '/api/settings/passkey/verify': { POST: () => this.settingsPasskeyVerify(request) },
      '/api/settings/passkey/delete': { POST: () => this.settingsPasskeyDelete(request) },
      '/api/settings/totp/reset/start': { POST: () => this.totpResetStart(request) },
      '/api/settings/totp/reset/finish': { POST: () => this.totpResetFinish(request) },
      '/api/settings/totp/disable': { POST: () => this.totpDisable(request) },
      '/api/settings/recovery/regenerate': { POST: () => this.recoveryRegenerate(request) },
      '/api/settings/audit': { GET: () => this.auditList(request) },
    };

    const byMethod = routes[pathname];
    if (!byMethod) return errorResponse(404, 'not_found', '接口不存在');
    const handler = byMethod[method];
    if (!handler) return errorResponse(405, 'method_not_allowed', '方法不被允许');
    return handler();
  }

  // ---------- small storage helpers ----------

  private metaGet(key: string): string | null {
    const rows = this.sql
      .exec<{ value: string }>('SELECT value FROM meta WHERE key = ?', key)
      .toArray();
    return rows.length > 0 ? rows[0].value : null;
  }

  private metaSet(key: string, value: string): void {
    this.sql.exec(
      'INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      key,
      value,
    );
  }

  private metaDelete(key: string): void {
    this.sql.exec('DELETE FROM meta WHERE key = ?', key);
  }

  private account(): AccountRow | null {
    const rows = this.sql.exec<AccountRow>('SELECT * FROM account WHERE id = 1').toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  private passkeys(): PasskeyRow[] {
    return this.sql
      .exec<PasskeyRow>('SELECT * FROM passkeys ORDER BY created_at ASC')
      .toArray();
  }

  private audit(event: string, ip: string, detail = ''): void {
    this.sql.exec(
      'INSERT INTO audit (ts, event, ip, detail) VALUES (?, ?, ?, ?)',
      Date.now(),
      event,
      ip,
      detail.slice(0, 200),
    );
    this.sql.exec(
      `DELETE FROM audit WHERE id NOT IN
         (SELECT id FROM audit ORDER BY id DESC LIMIT ?)`,
      AUDIT_KEEP,
    );
  }

  private clientIp(request: Request): string {
    const ip = request.headers.get('CF-Connecting-IP');
    return ip && ip.length > 0 ? ip.slice(0, 64) : 'local';
  }

  private cleanupExpired(now: number): void {
    this.sql.exec('DELETE FROM sessions WHERE expires_at <= ?', now);
    this.sql.exec('DELETE FROM challenges WHERE expires_at <= ?', now);
    this.sql.exec('DELETE FROM attempts WHERE updated_at < ? AND locked_until <= ?', now - 7 * 24 * 3600 * 1000, now);
  }

  private transact<T>(fn: () => T): T {
    if (typeof this.state.storage.transactionSync === 'function') {
      return this.state.storage.transactionSync(fn);
    }
    return fn();
  }

  // ---------- TOTP secret encryption at rest ----------

  private authSecretConfigured(): boolean {
    return typeof this.env.AUTH_SECRET === 'string' && this.env.AUTH_SECRET.length > 0;
  }

  private generatedAuthSecret(create: boolean): Uint8Array | null {
    const existing = this.metaGet('generated_auth_secret');
    if (existing) {
      try {
        return base64ToBytes(existing);
      } catch {
        return null;
      }
    }
    if (!create) return null;
    const secret = randomBytes(32);
    this.metaSet('generated_auth_secret', bytesToBase64(secret));
    return secret;
  }

  private async deriveEncryptionKey(material: Uint8Array): Promise<CryptoKey> {
    const baseKey = await crypto.subtle.importKey('raw', material as BufferSource, 'HKDF', false, [
      'deriveKey',
    ]);
    return crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: utf8Encode('webssh-auth-v1') as BufferSource,
        info: utf8Encode('totp-secret-encryption') as BufferSource,
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  }

  private async encryptSecret(plaintext: Uint8Array): Promise<string> {
    const material = this.authSecretConfigured()
      ? utf8Encode(this.env.AUTH_SECRET as string)
      : (this.generatedAuthSecret(true) as Uint8Array);
    const key = await this.deriveEncryptionKey(material);
    const iv = randomBytes(12);
    const data = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv as BufferSource },
        key,
        plaintext as BufferSource,
      ),
    );
    return JSON.stringify({ v: 1, iv: bytesToBase64(iv), data: bytesToBase64(data) });
  }

  private async decryptSecret(encoded: string): Promise<Uint8Array> {
    let parsed: Record<string, unknown> | null;
    try {
      parsed = asRecord(JSON.parse(encoded));
    } catch {
      parsed = null;
    }
    if (!parsed || typeof parsed.iv !== 'string' || typeof parsed.data !== 'string') {
      throw new Error('stored secret is malformed');
    }
    const iv = base64ToBytes(parsed.iv);
    const data = base64ToBytes(parsed.data);
    // Try the configured AUTH_SECRET first; fall back to the generated
    // secret so setting AUTH_SECRET after first setup does not lock the
    // owner out (the stored secret is then re-encrypted on next write).
    const materials: Uint8Array[] = [];
    if (this.authSecretConfigured()) materials.push(utf8Encode(this.env.AUTH_SECRET as string));
    const generated = this.generatedAuthSecret(false);
    if (generated) materials.push(generated);
    let lastError: unknown = null;
    for (const material of materials) {
      try {
        const key = await this.deriveEncryptionKey(material);
        const plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: iv as BufferSource },
          key,
          data as BufferSource,
        );
        return new Uint8Array(plain);
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError instanceof Error ? lastError : new Error('cannot decrypt stored secret');
  }

  // ---------- sessions ----------

  private async sessionFromRequest(request: Request): Promise<boolean> {
    return (await this.sessionRowFromRequest(request)) !== null;
  }

  /** Session row, or null. created_at is when the second factor succeeded
   *  (every login path creates the session only after TOTP / recovery /
   *  Passkey verification), so it doubles as the second-factor timestamp. */
  private async sessionRowFromRequest(
    request: Request,
  ): Promise<{ created_at: number; expires_at: number } | null> {
    const token = parseSessionCookie(request.headers.get('Cookie'));
    if (!token) return null;
    const hash = await sessionTokenHash(token);
    const rows = this.sql
      .exec<{ created_at: number; expires_at: number }>(
        'SELECT created_at, expires_at FROM sessions WHERE token_hash = ?', hash)
      .toArray();
    if (rows.length === 0) return null;
    if (rows[0].expires_at <= Date.now()) {
      this.sql.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
      return null;
    }
    return rows[0];
  }

  private async createSession(ip: string): Promise<string> {
    const token = newSessionToken();
    const hash = await sessionTokenHash(token);
    const now = Date.now();
    this.cleanupExpired(now);
    this.sql.exec(
      'INSERT INTO sessions (token_hash, created_at, expires_at, ip) VALUES (?, ?, ?, ?)',
      hash,
      now,
      now + SESSION_TTL_SECONDS * 1000,
      ip,
    );
    return buildSessionCookie(token);
  }

  private unauthorized(): Response {
    return errorResponse(401, 'unauthorized', '未登录或登录已过期');
  }

  // ---------- rate limiting ----------

  private getAttempt(key: string): AttemptState {
    const rows = this.sql
      .exec<{ count: number; locked_until: number; updated_at: number }>(
        'SELECT count, locked_until, updated_at FROM attempts WHERE key = ?',
        key,
      )
      .toArray();
    if (rows.length === 0) return emptyAttempt();
    return {
      count: rows[0].count,
      lockedUntil: rows[0].locked_until,
      updatedAt: rows[0].updated_at,
    };
  }

  /** Returns a 429 response when locked, otherwise null. */
  private rateLimitResponse(key: string): Response | null {
    const now = Date.now();
    const state = normalizeAttempt(this.getAttempt(key), now);
    if (!isLocked(state, now)) return null;
    return jsonResponse(
      {
        error: 'rate_limited',
        message: '尝试次数过多，请稍后再试',
        retryAfterSeconds: retryAfterSeconds(state, now),
      },
      429,
      { 'Retry-After': String(retryAfterSeconds(state, now)) },
    );
  }

  private noteFailure(key: string): void {
    const next = recordFailure(this.getAttempt(key), Date.now());
    this.sql.exec(
      `INSERT INTO attempts (key, count, locked_until, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET count = excluded.count,
         locked_until = excluded.locked_until, updated_at = excluded.updated_at`,
      key,
      next.count,
      next.lockedUntil,
      next.updatedAt,
    );
  }

  private clearFailures(key: string): void {
    this.sql.exec('DELETE FROM attempts WHERE key = ?', key);
  }

  // ---------- request body ----------

  private async readJsonBody(request: Request, maxBytes = MAX_JSON_BODY_BYTES): Promise<Record<string, unknown>> {
    const declared = request.headers.get('Content-Length');
    if (declared && Number(declared) > maxBytes) {
      throw new HttpError(413, 'body_too_large', '请求体过大');
    }
    const buffer = await request.arrayBuffer();
    if (buffer.byteLength > maxBytes) {
      throw new HttpError(413, 'body_too_large', '请求体过大');
    }
    if (buffer.byteLength === 0) return {};
    let parsed: unknown;
    try {
      parsed = JSON.parse(utf8Decode(new Uint8Array(buffer)));
    } catch {
      throw new HttpError(400, 'invalid_json', '请求格式不正确');
    }
    const record = asRecord(parsed);
    if (!record) throw new HttpError(400, 'invalid_json', '请求格式不正确');
    return record;
  }

  // ---------- validation helpers ----------

  private validateVaultBlob(value: unknown): VaultBlob {
    const bad = () => new HttpError(400, 'invalid_vault', '保险库数据格式不正确');
    const blob = asRecord(value);
    if (!blob || blob.format !== 1) throw bad();
    if (utf8Encode(JSON.stringify(blob)).length > MAX_VAULT_BLOB_BYTES) {
      throw new HttpError(413, 'vault_too_large', '保险库数据过大');
    }
    const base64Field = (record: Record<string, unknown>, field: string, min: number, max: number) => {
      const fieldValue = record[field];
      if (!isValidBase64(fieldValue)) throw bad();
      const decodedLength = base64ToBytes(fieldValue).length;
      if (decodedLength < min || decodedLength > max) throw bad();
    };
    const wrapped = (field: string) => {
      const record = asRecord(blob[field]);
      if (!record) throw bad();
      base64Field(record, 'iv', 8, 32);
      base64Field(record, 'data', 16, MAX_VAULT_BLOB_BYTES);
    };
    const kdf = asRecord(blob.kdf);
    if (!kdf || kdf.name !== 'PBKDF2-SHA256') throw bad();
    if (
      typeof kdf.iterations !== 'number' ||
      !Number.isInteger(kdf.iterations) ||
      kdf.iterations < 1000 ||
      kdf.iterations > 100_000_000
    ) {
      throw bad();
    }
    base64Field(kdf, 'salt', 8, 64);
    wrapped('wrappedKey');
    wrapped('recoveryWrappedKey');
    wrapped('payload');
    base64Field(blob, 'recoveryKdfSalt', 8, 64);
    return blob as unknown as VaultBlob;
  }

  private validateRecoveryHashes(value: unknown): string[] {
    if (!Array.isArray(value) || value.length === 0 || value.length > 100) {
      throw new HttpError(400, 'invalid_recovery_codes', '恢复码数据不正确');
    }
    const normalized: string[] = [];
    for (const entry of value) {
      if (!isRecoveryCodeHash(entry)) {
        throw new HttpError(400, 'invalid_recovery_codes', '恢复码数据不正确');
      }
      normalized.push(entry.toLowerCase());
    }
    if (new Set(normalized).size !== normalized.length) {
      throw new HttpError(400, 'invalid_recovery_codes', '恢复码数据不正确');
    }
    return normalized;
  }

  /** Validate a client-supplied PRF wrapped vault key (opaque to server). */
  private validatePrfWrappedKey(value: unknown): PrfWrappedKey {
    const bad = () => new HttpError(400, 'invalid_prf_wrap', 'Passkey 直接登录数据格式不正确');
    const record = asRecord(value);
    if (!record) throw bad();
    const field = (name: string, min: number, max: number): string => {
      const v = record[name];
      if (!isValidBase64(v)) throw bad();
      const len = base64ToBytes(v).length;
      if (len < min || len > max) throw bad();
      return v;
    };
    return {
      salt: field('salt', 16, 64),
      iv: field('iv', 8, 32),
      // 32-byte vault key + 16-byte GCM tag = 48 bytes.
      data: field('data', 32, 128),
    };
  }

  /** True when the registration response reports the PRF extension enabled. */
  private prfEnabledOf(credential: unknown): boolean {
    const record = asRecord(credential);
    const results = record ? asRecord(record.clientExtensionResults) : null;
    const prf = results ? asRecord(results.prf) : null;
    return prf?.enabled === true;
  }

  private directPasskeys(): PasskeyRow[] {
    return this.passkeys().filter((p) => p.prf_salt !== null && p.prf_wrapped_key !== null);
  }

  // ---------- WebAuthn helpers ----------

  private userHandle(): { bytes: Uint8Array; base64url: string } {
    let stored = this.metaGet('webauthn_user_id');
    if (!stored) {
      stored = bytesToBase64Url(randomBytes(32));
      this.metaSet('webauthn_user_id', stored);
    }
    return { bytes: base64UrlToBytes(stored), base64url: stored };
  }

  private createChallenge(purpose: string, context = ''): string {
    const now = Date.now();
    this.cleanupExpired(now);
    // Cap outstanding challenges so unauthenticated options calls cannot
    // grow the table without bound.
    const count = this.sql
      .exec<{ n: number }>('SELECT COUNT(*) AS n FROM challenges')
      .toArray()[0].n;
    if (count >= 100) {
      this.sql.exec(
        `DELETE FROM challenges WHERE challenge IN
           (SELECT challenge FROM challenges ORDER BY created_at ASC LIMIT ?)`,
        count - 99,
      );
    }
    const challenge = bytesToBase64Url(randomBytes(32));
    this.sql.exec(
      'INSERT INTO challenges (challenge, purpose, context, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
      challenge,
      purpose,
      context,
      now + CHALLENGE_TTL_MS,
      now,
    );
    return challenge;
  }

  /**
   * Look up and consume a challenge. The row is deleted whether or not it
   * turns out usable, so a challenge can never be replayed or probed twice.
   * Synchronous on purpose: no await between lookup and delete.
   */
  private consumeChallenge(challenge: string, purpose: string, context = ''): boolean {
    const rows = this.sql
      .exec<{ purpose: string; context: string; expires_at: number }>(
        'SELECT purpose, context, expires_at FROM challenges WHERE challenge = ?',
        challenge,
      )
      .toArray();
    if (rows.length === 0) return false;
    this.sql.exec('DELETE FROM challenges WHERE challenge = ?', challenge);
    const row = rows[0];
    return row.purpose === purpose && row.context === context && row.expires_at > Date.now();
  }

  private creationOptions(
    request: Request,
    challenge: string,
    excludeCredentialIds: string[],
  ): Record<string, unknown> {
    const hostname = new URL(request.url).hostname;
    return {
      publicKey: {
        challenge,
        rp: { name: 'WebSSH', id: hostname },
        user: {
          id: this.userHandle().base64url,
          name: 'owner',
          displayName: 'owner',
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -8 },
          { type: 'public-key', alg: -257 },
        ],
        timeout: CHALLENGE_TTL_MS,
        attestation: 'none',
        // No authenticatorAttachment restriction: synced passkeys held by
        // keychain / password-manager providers must be allowed, not only
        // platform authenticators. Whether such a provider supports PRF
        // is checked at registration time (prf.enabled).
        authenticatorSelection: {
          residentKey: 'preferred',
          userVerification: 'required',
        },
        excludeCredentials: excludeCredentialIds.map((id) => ({ type: 'public-key', id })),
        extensions: { prf: {} },
      },
    };
  }

  private expectedOrigin(request: Request): string {
    return request.headers.get('Origin') ?? new URL(request.url).origin;
  }

  private transportsOf(credential: unknown): string[] {
    const record = asRecord(credential);
    const response = record ? asRecord(record.response) : null;
    const transports = response?.transports;
    if (!Array.isArray(transports)) return [];
    return transports
      .filter((t): t is string => typeof t === 'string' && /^[a-z-]{1,20}$/.test(t))
      .slice(0, 8);
  }

  // ---------- internal / status ----------

  private async internalVerifySession(request: Request): Promise<Response> {
    if (request.headers.get('X-WebSSH-Internal') !== '1') {
      return errorResponse(404, 'not_found', '接口不存在');
    }
    const authenticated = await this.sessionFromRequest(request);
    return jsonResponse({ authenticated }, authenticated ? 200 : 401);
  }

  private async authStatus(request: Request): Promise<Response> {
    this.cleanupExpired(Date.now());
    const account = this.account();
    const status: AuthStatus = {
      initialized: account !== null,
      authenticated: await this.sessionFromRequest(request),
      totpEnabled: account !== null && account.totp_enabled === 1,
      passkeyCount: this.passkeys().length,
      passkeyDirectCount: this.directPasskeys().length,
      setupTokenRequired:
        typeof this.env.SETUP_TOKEN === 'string' && this.env.SETUP_TOKEN.length > 0,
      authSecretConfigured: this.authSecretConfigured(),
    };
    return jsonResponse(status);
  }

  // ---------- first-run setup ----------

  private setupRow(): SetupRow | null {
    const rows = this.sql.exec<SetupRow>('SELECT * FROM setup_state WHERE id = 1').toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  /** Resolve and validate a setupId against the pending setup state. */
  private async validSetup(setupId: unknown): Promise<SetupRow | null> {
    if (typeof setupId !== 'string' || setupId.length === 0 || setupId.length > 200) {
      return null;
    }
    const row = this.setupRow();
    if (!row) return null;
    if (row.expires_at <= Date.now()) {
      this.sql.exec('DELETE FROM setup_state WHERE id = 1');
      return null;
    }
    const presentedHash = await sha256Hex(setupId);
    if (!(await constantTimeSecretEqual(presentedHash, row.setup_id_hash))) return null;
    return row;
  }

  private async setupStart(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (this.account()) {
      return errorResponse(409, 'already_initialized', '已完成初始化');
    }
    const attemptKey = `${ip}:setup`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request);

    const setupToken = this.env.SETUP_TOKEN;
    if (typeof setupToken === 'string' && setupToken.length > 0) {
      const presented = typeof body.setupToken === 'string' ? body.setupToken : '';
      if (!(await constantTimeSecretEqual(presented, setupToken))) {
        this.noteFailure(attemptKey);
        this.audit('login_failed', ip, 'setup_token');
        return errorResponse(401, 'invalid_setup_token', GENERIC_LOGIN_ERROR);
      }
    }

    const secret = randomBytes(20);
    const setupId = bytesToBase64Url(randomBytes(32));
    const now = Date.now();
    this.sql.exec(
      `INSERT INTO setup_state (id, setup_id_hash, totp_secret_enc, pending_passkey, expires_at, created_at)
       VALUES (1, ?, ?, NULL, ?, ?)
       ON CONFLICT(id) DO UPDATE SET setup_id_hash = excluded.setup_id_hash,
         totp_secret_enc = excluded.totp_secret_enc, pending_passkey = NULL,
         expires_at = excluded.expires_at, created_at = excluded.created_at`,
      await sha256Hex(setupId),
      await this.encryptSecret(secret),
      now + SETUP_TTL_MS,
      now,
    );
    this.clearFailures(attemptKey);
    const totpSecret = base32Encode(secret);
    return jsonResponse({ setupId, totpSecret, otpauthUrl: otpauthUrl(totpSecret) });
  }

  private async setupPasskeyOptions(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (this.account()) return errorResponse(409, 'already_initialized', '已完成初始化');
    const attemptKey = `${ip}:setup`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request);
    const setup = await this.validSetup(body.setupId);
    if (!setup) {
      this.noteFailure(attemptKey);
      return errorResponse(401, 'invalid_setup', GENERIC_LOGIN_ERROR);
    }
    const pending: PendingPasskey[] = setup.pending_passkey
      ? (JSON.parse(setup.pending_passkey) as PendingPasskey[])
      : [];
    const challenge = this.createChallenge('setup-passkey', setup.setup_id_hash);
    return jsonResponse(
      this.creationOptions(request, challenge, pending.map((p) => p.credentialId)),
    );
  }

  private async setupPasskeyVerify(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (this.account()) return errorResponse(409, 'already_initialized', '已完成初始化');
    const attemptKey = `${ip}:setup`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request);
    const setup = await this.validSetup(body.setupId);
    if (!setup) {
      this.noteFailure(attemptKey);
      return errorResponse(401, 'invalid_setup', GENERIC_LOGIN_ERROR);
    }
    try {
      const challenge = credentialChallenge(body.credential);
      if (!this.consumeChallenge(challenge, 'setup-passkey', setup.setup_id_hash)) {
        throw new Error('challenge not recognized');
      }
      // No PRF is fine: the passkey is stored as a second-factor passkey
      // (master password + Passkey login). Only PRF passkeys additionally
      // get a wrapped vault key at finish time for direct login.
      const prfEnabled = this.prfEnabledOf(body.credential);
      const result = await verifyAttestation({
        credential: body.credential,
        expectedChallenge: challenge,
        expectedOrigin: this.expectedOrigin(request),
        rpId: new URL(request.url).hostname,
      });
      const pending: PendingPasskey[] = setup.pending_passkey
        ? (JSON.parse(setup.pending_passkey) as PendingPasskey[])
        : [];
      const entry: PendingPasskey = {
        credentialId: result.credentialId,
        publicKey: result.publicKey,
        signCount: result.signCount,
        transports: this.transportsOf(body.credential),
      };
      const next = [...pending.filter((p) => p.credentialId !== entry.credentialId), entry];
      this.sql.exec(
        'UPDATE setup_state SET pending_passkey = ? WHERE id = 1',
        JSON.stringify(next),
      );
      return jsonResponse({ ok: true, prfEnabled });
    } catch {
      this.noteFailure(attemptKey);
      return errorResponse(400, 'passkey_verification_failed', GENERIC_LOGIN_ERROR);
    }
  }

  private async setupFinish(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (this.account()) return errorResponse(409, 'already_initialized', '已完成初始化');
    const attemptKey = `${ip}:setup`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request, MAX_VAULT_BODY_BYTES);
    const setup = await this.validSetup(body.setupId);
    if (!setup) {
      this.noteFailure(attemptKey);
      return errorResponse(401, 'invalid_setup', GENERIC_LOGIN_ERROR);
    }
    const blob = this.validateVaultBlob(body.vault);
    const recoveryHashes = this.validateRecoveryHashes(body.recoveryCodeHashes);

    const secret = await this.decryptSecret(setup.totp_secret_enc);
    const matchedCounter =
      typeof body.totpCode === 'string'
        ? await verifyTotp(secret, body.totpCode, Date.now())
        : null;
    if (matchedCounter === null) {
      this.noteFailure(attemptKey);
      this.audit('login_failed', ip, 'setup_totp');
      return errorResponse(401, 'invalid_credentials', GENERIC_LOGIN_ERROR);
    }

    const pending: PendingPasskey[] = setup.pending_passkey
      ? (JSON.parse(setup.pending_passkey) as PendingPasskey[])
      : [];
    // PRF wrapped vault keys arrive at finish time: the vault key only
    // exists once the wizard has created the vault, after the passkey
    // step. A pending passkey without a wrap is stored as legacy and can
    // be enabled later from settings.
    if (body.prfWraps !== undefined) {
      if (!Array.isArray(body.prfWraps) || body.prfWraps.length > 20) {
        throw new HttpError(400, 'invalid_prf_wrap', 'Passkey 直接登录数据格式不正确');
      }
      for (const entry of body.prfWraps) {
        const record = asRecord(entry);
        if (!record || typeof record.credentialId !== 'string') {
          throw new HttpError(400, 'invalid_prf_wrap', 'Passkey 直接登录数据格式不正确');
        }
        const wrap = this.validatePrfWrappedKey(record.prf);
        const target = pending.find((p) => p.credentialId === record.credentialId);
        if (target) target.prf = wrap;
      }
    }
    const now = Date.now();
    this.transact(() => {
      this.sql.exec(
        `INSERT INTO account (id, totp_secret_enc, totp_enabled, vault_blob, vault_version, created_at, last_totp_counter)
         VALUES (1, ?, 1, ?, 1, ?, ?)`,
        setup.totp_secret_enc,
        JSON.stringify(blob),
        now,
        matchedCounter,
      );
      for (const passkey of pending) {
        this.sql.exec(
          `INSERT INTO passkeys (id, name, credential_id, public_key, sign_count, transports, created_at, last_used_at, prf_salt, prf_wrapped_key)
           VALUES (?, 'Passkey', ?, ?, ?, ?, ?, 0, ?, ?)`,
          crypto.randomUUID(),
          passkey.credentialId,
          JSON.stringify(passkey.publicKey),
          passkey.signCount,
          JSON.stringify(passkey.transports),
          now,
          passkey.prf ? passkey.prf.salt : null,
          passkey.prf ? JSON.stringify({ iv: passkey.prf.iv, data: passkey.prf.data }) : null,
        );
      }
      for (const hash of recoveryHashes) {
        this.sql.exec('INSERT INTO recovery_codes (hash, used_at) VALUES (?, NULL)', hash);
      }
      this.sql.exec('DELETE FROM setup_state WHERE id = 1');
      this.sql.exec("DELETE FROM challenges WHERE purpose = 'setup-passkey'");
    });
    this.clearFailures(attemptKey);
    this.audit('setup', ip, pending.length > 0 ? `passkeys=${pending.length}` : '');
    const cookie = await this.createSession(ip);
    return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
  }

  // ---------- login ----------

  private async loginTotp(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    const attemptKey = `${ip}:totp`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request);
    const account = this.account();

    let matchedCounter: number | null = null;
    if (account && account.totp_enabled === 1 && account.totp_secret_enc && typeof body.code === 'string') {
      const secret = await this.decryptSecret(account.totp_secret_enc);
      matchedCounter = await verifyTotp(secret, body.code, Date.now());
      // Replay protection: a code (counter) that already logged in once
      // cannot be used again inside its validity window.
      if (matchedCounter !== null && matchedCounter <= account.last_totp_counter) {
        matchedCounter = null;
      }
    }
    if (matchedCounter === null || !account) {
      this.noteFailure(attemptKey);
      this.audit('login_failed', ip, 'totp');
      return errorResponse(401, 'invalid_credentials', GENERIC_LOGIN_ERROR);
    }
    this.sql.exec('UPDATE account SET last_totp_counter = ? WHERE id = 1', matchedCounter);
    this.clearFailures(attemptKey);
    this.audit('login_totp', ip, 'master_password_totp');
    const cookie = await this.createSession(ip);
    return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
  }

  private async loginRecovery(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    const attemptKey = `${ip}:recovery`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request);
    const account = this.account();

    let matchedHash: string | null = null;
    if (account && typeof body.code === 'string' && body.code.trim().length > 0 && body.code.length <= 200) {
      const candidates = await recoveryCodeHashCandidates(body.code);
      for (const candidate of candidates) {
        const rows = this.sql
          .exec<{ hash: string; used_at: number | null }>(
            'SELECT hash, used_at FROM recovery_codes WHERE hash = ?',
            candidate,
          )
          .toArray();
        if (rows.length > 0 && rows[0].used_at === null) {
          matchedHash = candidate;
          break;
        }
      }
    }
    if (!matchedHash) {
      this.noteFailure(attemptKey);
      this.audit('login_failed', ip, 'recovery');
      return errorResponse(401, 'invalid_credentials', GENERIC_LOGIN_ERROR);
    }
    // Single use: mark consumed before issuing the session.
    const updated = this.sql.exec(
      'UPDATE recovery_codes SET used_at = ? WHERE hash = ? AND used_at IS NULL',
      Date.now(),
      matchedHash,
    );
    if (updated.rowsWritten === 0) {
      this.noteFailure(attemptKey);
      this.audit('login_failed', ip, 'recovery');
      return errorResponse(401, 'invalid_credentials', GENERIC_LOGIN_ERROR);
    }
    this.clearFailures(attemptKey);
    this.audit('login_recovery', ip, 'recovery_code');
    const cookie = await this.createSession(ip);
    return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
  }

  private async loginPasskeyOptions(request: Request): Promise<Response> {
    const body = await this.readJsonBody(request);
    // Two modes share the assertion machinery:
    //  - direct: only PRF passkeys, evalByCredential salts, assertion also
    //    unlocks the vault (no master password / TOTP).
    //  - second: every registered passkey, plain assertion as the second
    //    factor next to the master password (Bitwarden etc. need no PRF).
    const mode = body.mode === 'second' ? 'second' : 'direct';
    const challenge = this.createChallenge(
      mode === 'second' ? 'login-passkey-second' : 'login-passkey');
    const candidates = mode === 'second' ? this.passkeys() : this.directPasskeys();
    const allowCredentials = candidates.map((passkey) => {
      const entry: Record<string, unknown> = {
        type: 'public-key',
        id: passkey.credential_id,
      };
      const transports = passkey.transports ? (JSON.parse(passkey.transports) as string[]) : [];
      if (transports.length > 0) entry.transports = transports;
      return entry;
    });
    const publicKey: Record<string, unknown> = {
      challenge,
      rpId: new URL(request.url).hostname,
      allowCredentials,
      userVerification: 'required',
      timeout: CHALLENGE_TTL_MS,
    };
    if (mode === 'direct') {
      // Salts are not secret, so they can ride along in evalByCredential.
      const evalByCredential: Record<string, { first: string }> = {};
      for (const passkey of candidates) {
        evalByCredential[passkey.credential_id] = {
          first: bytesToBase64Url(base64ToBytes(passkey.prf_salt as string)),
        };
      }
      publicKey.extensions = { prf: { evalByCredential } };
    }
    return jsonResponse({ publicKey });
  }

  private async loginPasskeyVerify(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    const attemptKey = `${ip}:passkey`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request);
    const mode = body.mode === 'second' ? 'second' : 'direct';
    try {
      const challenge = credentialChallenge(body.credential);
      if (!this.consumeChallenge(
        challenge, mode === 'second' ? 'login-passkey-second' : 'login-passkey')) {
        throw new Error('challenge not recognized');
      }
      const credentialId = credentialIdOf(body.credential);
      const rows = this.sql
        .exec<PasskeyRow>('SELECT * FROM passkeys WHERE credential_id = ?', credentialId)
        .toArray();
      if (rows.length === 0) throw new Error('unknown credential');
      const passkey = rows[0];
      if (mode === 'direct' && (!passkey.prf_salt || !passkey.prf_wrapped_key)) {
        throw new Error('passkey has no PRF direct login');
      }
      const result = await verifyAssertion({
        credential: body.credential,
        publicKey: JSON.parse(passkey.public_key) as StoredPublicKey,
        storedSignCount: passkey.sign_count,
        expectedChallenge: challenge,
        expectedOrigin: this.expectedOrigin(request),
        rpId: new URL(request.url).hostname,
        expectedUserHandle: this.userHandle().bytes,
      });
      const now = Date.now();
      this.sql.exec(
        'UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?',
        result.signCount,
        now,
        passkey.id,
      );
      this.clearFailures(attemptKey);
      const cookie = await this.createSession(ip);
      if (mode === 'second') {
        this.audit('login_passkey', ip, `second_factor ${passkey.id}`);
        return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
      }
      this.audit('login_passkey', ip, `prf ${passkey.id}`);
      const wrapped = JSON.parse(passkey.prf_wrapped_key as string) as { iv: string; data: string };
      const prfWrappedKey: PrfWrappedKey = {
        salt: passkey.prf_salt as string,
        iv: wrapped.iv,
        data: wrapped.data,
      };
      return jsonResponse({ ok: true, prfWrappedKey }, 200, { 'Set-Cookie': cookie });
    } catch {
      this.noteFailure(attemptKey);
      this.audit('login_failed', ip, mode === 'second' ? 'passkey_second' : 'passkey');
      return errorResponse(401, 'invalid_credentials', GENERIC_LOGIN_ERROR);
    }
  }

  private async logout(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    // Locking is logging out; the client says why so the audit log can
    // tell a manual/idle lock from an explicit logout or a stale session.
    let reason = 'logout';
    try {
      const body = await this.readJsonBody(request);
      if (typeof body.reason === 'string'
        && ['manual', 'idle', 'logout', 'stale_session'].includes(body.reason)) {
        reason = body.reason;
      }
    } catch { /* reason is optional */ }
    const token = parseSessionCookie(request.headers.get('Cookie'));
    if (token) {
      const hash = await sessionTokenHash(token);
      const deleted = this.sql.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
      if (deleted.rowsWritten > 0) {
        this.audit(reason === 'logout' ? 'logout' : 'lock', ip, reason);
      }
    }
    return jsonResponse({ ok: true }, 200, { 'Set-Cookie': buildClearSessionCookie() });
  }

  // ---------- vault ----------

  private async vaultGet(request: Request): Promise<Response> {
    const session = await this.sessionRowFromRequest(request);
    if (!session) return this.unauthorized();
    if (Date.now() - session.created_at > VAULT_FETCH_FRESH_MS) {
      // Leftover session without a fresh second factor: refuse the blob
      // server-side so master-password-only unlock is impossible even if
      // the client UI is bypassed. A full re-login creates a fresh session.
      this.audit('vault_fetch_stale_session', this.clientIp(request));
      return errorResponse(403, 'fresh_login_required',
        '登录已过期，请重新登录（主密码 + TOTP，或 Passkey 直接登录）');
    }
    const account = this.account();
    if (!account || !account.vault_blob) {
      return errorResponse(404, 'vault_not_found', '保险库不存在');
    }
    return jsonResponse({
      version: account.vault_version,
      blob: JSON.parse(account.vault_blob) as VaultBlob,
    });
  }

  private async vaultPut(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const body = await this.readJsonBody(request, MAX_VAULT_BODY_BYTES);
    const account = this.account();
    if (!account) return errorResponse(404, 'vault_not_found', '保险库不存在');
    if (typeof body.version !== 'number' || !Number.isInteger(body.version)) {
      throw new HttpError(400, 'invalid_version', '版本号不正确');
    }
    const blob = this.validateVaultBlob(body.blob);
    if (body.version !== account.vault_version) {
      return jsonResponse(
        { error: 'version_conflict', message: '保险库已被更新，请重新加载', version: account.vault_version },
        409,
      );
    }
    const nextVersion = account.vault_version + 1;
    const updated = this.sql.exec(
      'UPDATE account SET vault_blob = ?, vault_version = ? WHERE id = 1 AND vault_version = ?',
      JSON.stringify(blob),
      nextVersion,
      account.vault_version,
    );
    if (updated.rowsWritten === 0) {
      const current = this.account();
      return jsonResponse(
        {
          error: 'version_conflict',
          message: '保险库已被更新，请重新加载',
          version: current ? current.vault_version : account.vault_version,
        },
        409,
      );
    }
    this.audit('vault_update', ip, `version=${nextVersion}`);
    return jsonResponse({ version: nextVersion });
  }

  // ---------- settings ----------

  private async settingsGet(request: Request): Promise<Response> {
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const account = this.account();
    const remaining = this.sql
      .exec<{ n: number }>('SELECT COUNT(*) AS n FROM recovery_codes WHERE used_at IS NULL')
      .toArray()[0].n;
    const info: SettingsInfo = {
      totpEnabled: account !== null && account.totp_enabled === 1,
      passkeys: this.passkeys().map((passkey) => ({
        id: passkey.id,
        name: passkey.name,
        createdAt: passkey.created_at,
        lastUsedAt: passkey.last_used_at,
        directLogin: passkey.prf_salt !== null && passkey.prf_wrapped_key !== null,
      })),
      recoveryCodesRemaining: remaining,
      authSecretConfigured: this.authSecretConfigured(),
    };
    return jsonResponse(info);
  }

  private async settingsPasskeyOptions(request: Request): Promise<Response> {
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const body = await this.readJsonBody(request);
    const challenge = this.createChallenge('settings-passkey');
    // Migration ("启用直接登录") re-registers on the same authenticator
    // that still holds the legacy credential; excluding it would make
    // create() fail with InvalidStateError, so it is left out.
    const replaceId = typeof body.replaceId === 'string' ? body.replaceId : null;
    return jsonResponse(
      this.creationOptions(
        request,
        challenge,
        this.passkeys()
          .filter((p) => p.id !== replaceId)
          .map((p) => p.credential_id),
      ),
    );
  }

  private async settingsPasskeyVerify(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const body = await this.readJsonBody(request);
    try {
      const challenge = credentialChallenge(body.credential);
      if (!this.consumeChallenge(challenge, 'settings-passkey')) {
        throw new Error('challenge not recognized');
      }
      // The PRF wrap is optional: without it (provider has no PRF) the
      // passkey is stored as a second-factor passkey instead of rejected.
      const prf = body.prf === undefined || body.prf === null
        ? null
        : this.validatePrfWrappedKey(body.prf);
      const result = await verifyAttestation({
        credential: body.credential,
        expectedChallenge: challenge,
        expectedOrigin: this.expectedOrigin(request),
        rpId: new URL(request.url).hostname,
      });
      const existing = this.sql
        .exec<PasskeyRow>(
          'SELECT * FROM passkeys WHERE credential_id = ?',
          result.credentialId,
        )
        .toArray();
      if (existing.length > 0) {
        // Same credential re-registered with a PRF wrap upgrades the
        // existing second-factor row to direct login in place.
        if (prf && !(existing[0].prf_salt && existing[0].prf_wrapped_key)) {
          this.sql.exec(
            'UPDATE passkeys SET prf_salt = ?, prf_wrapped_key = ? WHERE id = ?',
            prf.salt,
            JSON.stringify({ iv: prf.iv, data: prf.data }),
            existing[0].id,
          );
          this.audit('passkey_add', ip, `${existing[0].id} direct_upgrade`);
          return jsonResponse({ ok: true, id: existing[0].id, directLogin: true });
        }
        return errorResponse(409, 'passkey_already_registered', '该 Passkey 已注册');
      }
      const name =
        typeof body.name === 'string' && body.name.trim().length > 0
          ? body.name.trim().slice(0, 64)
          : 'Passkey';
      const id = crypto.randomUUID();
      this.sql.exec(
        `INSERT INTO passkeys (id, name, credential_id, public_key, sign_count, transports, created_at, last_used_at, prf_salt, prf_wrapped_key)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
        id,
        name,
        result.credentialId,
        JSON.stringify(result.publicKey),
        result.signCount,
        JSON.stringify(this.transportsOf(body.credential)),
        Date.now(),
        prf ? prf.salt : null,
        prf ? JSON.stringify({ iv: prf.iv, data: prf.data }) : null,
      );
      this.audit('passkey_add', ip, prf ? `${id} direct` : `${id} second_factor`);
      return jsonResponse({ ok: true, id, directLogin: prf !== null });
    } catch (error) {
      if (error instanceof HttpError) throw error;
      return errorResponse(400, 'passkey_verification_failed', GENERIC_LOGIN_ERROR);
    }
  }

  private async settingsPasskeyDelete(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const body = await this.readJsonBody(request);
    if (typeof body.id !== 'string') {
      throw new HttpError(400, 'invalid_request', '请求不正确');
    }
    const account = this.account();
    const all = this.passkeys();
    const target = all.find((p) => p.id === body.id);
    if (!target) return errorResponse(404, 'passkey_not_found', 'Passkey 不存在');
    if (
      all.length - 1 === 0 &&
      account &&
      account.totp_enabled !== 1
    ) {
      return errorResponse(
        409,
        'last_authenticator',
        'TOTP 已禁用，不能删除最后一个 Passkey',
      );
    }
    this.sql.exec('DELETE FROM passkeys WHERE id = ?', target.id);
    this.audit('passkey_delete', ip, target.id);
    return jsonResponse({ ok: true });
  }

  private async totpResetStart(request: Request): Promise<Response> {
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    await this.readJsonBody(request);
    const secret = randomBytes(20);
    this.metaSet('pending_totp_secret_enc', await this.encryptSecret(secret));
    this.metaSet('pending_totp_expires_at', String(Date.now() + SETUP_TTL_MS));
    const totpSecret = base32Encode(secret);
    return jsonResponse({ totpSecret, otpauthUrl: otpauthUrl(totpSecret) });
  }

  private async totpResetFinish(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const attemptKey = `${ip}:totp-reset`;
    const limited = this.rateLimitResponse(attemptKey);
    if (limited) return limited;
    const body = await this.readJsonBody(request);
    const pendingEnc = this.metaGet('pending_totp_secret_enc');
    const expiresAt = Number(this.metaGet('pending_totp_expires_at') ?? 0);
    if (!pendingEnc || expiresAt <= Date.now()) {
      return errorResponse(400, 'no_pending_totp_reset', '没有进行中的 TOTP 重置，请重新开始');
    }
    const secret = await this.decryptSecret(pendingEnc);
    const matchedCounter =
      typeof body.code === 'string' ? await verifyTotp(secret, body.code, Date.now()) : null;
    if (matchedCounter === null) {
      this.noteFailure(attemptKey);
      return errorResponse(401, 'invalid_credentials', GENERIC_LOGIN_ERROR);
    }
    this.transact(() => {
      this.sql.exec(
        'UPDATE account SET totp_secret_enc = ?, totp_enabled = 1, last_totp_counter = ? WHERE id = 1',
        pendingEnc,
        matchedCounter,
      );
      this.metaDelete('pending_totp_secret_enc');
      this.metaDelete('pending_totp_expires_at');
    });
    this.clearFailures(attemptKey);
    this.audit('totp_reset', ip);
    return jsonResponse({ ok: true });
  }

  private async totpDisable(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    await this.readJsonBody(request);
    const account = this.account();
    if (!account) return this.unauthorized();
    if (account.totp_enabled !== 1) return jsonResponse({ ok: true });
    const remaining = this.sql
      .exec<{ n: number }>('SELECT COUNT(*) AS n FROM recovery_codes WHERE used_at IS NULL')
      .toArray()[0].n;
    if (this.passkeys().length < 1 || remaining < 1) {
      return errorResponse(
        409,
        'cannot_disable_totp',
        '禁用 TOTP 需要至少一个 Passkey（直接登录或二验均可）和未用完的恢复码',
      );
    }
    this.sql.exec(
      'UPDATE account SET totp_enabled = 0, totp_secret_enc = NULL WHERE id = 1',
    );
    this.metaDelete('pending_totp_secret_enc');
    this.metaDelete('pending_totp_expires_at');
    this.audit('totp_disable', ip);
    return jsonResponse({ ok: true });
  }

  private async recoveryRegenerate(request: Request): Promise<Response> {
    const ip = this.clientIp(request);
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const body = await this.readJsonBody(request);
    const hashes = this.validateRecoveryHashes(body.recoveryCodeHashes);
    this.transact(() => {
      this.sql.exec('DELETE FROM recovery_codes');
      for (const hash of hashes) {
        this.sql.exec('INSERT INTO recovery_codes (hash, used_at) VALUES (?, NULL)', hash);
      }
    });
    this.audit('recovery_regenerate', ip, `count=${hashes.length}`);
    return jsonResponse({ ok: true });
  }

  private async auditList(request: Request): Promise<Response> {
    if (!(await this.sessionFromRequest(request))) return this.unauthorized();
    const events: AuditEvent[] = this.sql
      .exec<{ ts: number; event: string; ip: string; detail: string }>(
        'SELECT ts, event, ip, detail FROM audit ORDER BY id DESC LIMIT ?',
        AUDIT_KEEP,
      )
      .toArray()
      .map((row) => ({ ts: row.ts, event: row.event, ip: row.ip, detail: row.detail }));
    return jsonResponse({ events });
  }
}
