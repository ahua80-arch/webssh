// HTTP API client + WebAuthn JSON conversion. Endpoints/fields per protocol.ts.

import type { PrfWrappedKey } from '../../src/shared/protocol';

export class ApiError extends Error {
  status: number;
  code: string;
  body: Record<string, unknown>;
  constructor(status: number, body: Record<string, unknown>) {
    super(typeof body.error === 'string' ? body.error : `http_${status}`);
    this.status = status;
    this.code = typeof body.error === 'string' ? body.error : '';
    this.body = body;
  }
}

export async function api<T = Record<string, unknown>>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    credentials: 'same-origin',
    headers: body === undefined ? undefined : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data: Record<string, unknown> = {};
  try { data = (await res.json()) as Record<string, unknown>; } catch { /* empty body */ }
  if (!res.ok) throw new ApiError(res.status, data);
  return data as T;
}

export async function apiPut<T = Record<string, unknown>>(path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method: 'PUT',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  let data: Record<string, unknown> = {};
  try { data = (await res.json()) as Record<string, unknown>; } catch { /* empty body */ }
  if (!res.ok) throw new ApiError(res.status, data);
  return data as T;
}

/** Human-readable message for an API failure, without leaking internals. */
export function errText(e: unknown, fallback = '操作失败，请重试'): string {
  if (e instanceof ApiError) {
    if (e.status === 401 || e.status === 403) return '验证失败，请检查输入';
    if (e.status === 429) return '尝试次数过多，请稍后再试';
    if (e.status >= 500) return '服务器错误，请稍后再试';
    return typeof e.body.message === 'string' ? e.body.message : fallback;
  }
  if (e instanceof TypeError) return '网络连接失败';
  return fallback;
}

// ---------- WebAuthn (Passkey) ----------

function b64urlToBuffer(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=');
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

function bufferToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

type Json = Record<string, unknown>;

function prepareCreationOptions(json: Json): PublicKeyCredentialCreationOptions {
  const opts = { ...json } as unknown as PublicKeyCredentialCreationOptions & Json;
  opts.challenge = b64urlToBuffer(String(json.challenge));
  const user = { ...(json.user as Json) };
  user.id = b64urlToBuffer(String(user.id));
  opts.user = user as unknown as PublicKeyCredentialUserEntity;
  if (Array.isArray(json.excludeCredentials)) {
    opts.excludeCredentials = (json.excludeCredentials as Json[]).map((c) => ({
      ...c, id: b64urlToBuffer(String(c.id)),
    })) as PublicKeyCredentialDescriptor[];
  }
  return opts;
}

function prepareRequestOptions(json: Json): PublicKeyCredentialRequestOptions {
  const opts = { ...json } as unknown as PublicKeyCredentialRequestOptions & Json;
  opts.challenge = b64urlToBuffer(String(json.challenge));
  if (Array.isArray(json.allowCredentials)) {
    opts.allowCredentials = (json.allowCredentials as Json[]).map((c) => ({
      ...c, id: b64urlToBuffer(String(c.id)),
    })) as PublicKeyCredentialDescriptor[];
  }
  // PRF extension inputs arrive as base64url JSON; convert salts to buffers.
  const extensions = json.extensions as Json | undefined;
  const prf = extensions?.prf as Json | undefined;
  if (prf) {
    const converted: { eval?: { first: ArrayBuffer }; evalByCredential?: Record<string, { first: ArrayBuffer }> } = {};
    const evalJson = prf.eval as Json | undefined;
    if (evalJson && typeof evalJson.first === 'string') {
      converted.eval = { first: b64urlToBuffer(evalJson.first) };
    }
    const byCred = prf.evalByCredential as Record<string, Json> | undefined;
    if (byCred) {
      converted.evalByCredential = {};
      for (const [credId, values] of Object.entries(byCred)) {
        if (values && typeof values.first === 'string') {
          converted.evalByCredential[credId] = { first: b64urlToBuffer(values.first) };
        }
      }
    }
    opts.extensions = { ...(extensions ?? {}), prf: converted } as AuthenticationExtensionsClientInputs;
  }
  return opts;
}

function serializeCredential(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const response: Json = { clientDataJSON: bufferToB64url(r.clientDataJSON) };
  if (r.attestationObject) response.attestationObject = bufferToB64url(r.attestationObject);
  if (r.authenticatorData) response.authenticatorData = bufferToB64url(r.authenticatorData);
  if (r.signature) response.signature = bufferToB64url(r.signature);
  if (r.userHandle) response.userHandle = bufferToB64url(r.userHandle);
  if (typeof r.getTransports === 'function') {
    try { response.transports = r.getTransports(); } catch { /* optional */ }
  }
  return {
    id: cred.id,
    rawId: bufferToB64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response,
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}

export function passkeySupported(): boolean {
  return typeof window.PublicKeyCredential !== 'undefined' && !!navigator.credentials;
}

/** The authenticator/browser cannot do PRF, so this passkey could never
 *  unlock the vault directly. Registration is refused rather than storing
 *  a credential that looks usable but is not. */
export class PrfUnsupportedError extends Error {
  constructor() { super('prf_unsupported'); this.name = 'PrfUnsupportedError'; }
}

export const PRF_UNSUPPORTED_MESSAGE =
  '当前 Passkey 保管方不支持 PRF 直接登录，已保存为二验 Passkey' +
  '（主密码 + Passkey 登录）。直接登录需换支持 PRF 的钥匙串/密码管理器。';

export interface RegisteredPasskey {
  credentialId: string;
  /** True when the provider enabled PRF and a wrapped vault key was stored. */
  prfEnabled: boolean;
}

/**
 * Create a passkey (server options request the PRF extension) and verify
 * it with the server. `extraVerify` may be a callback run after creation
 * (it receives the credential id and whether PRF was enabled, e.g. to
 * obtain the PRF output and wrap the vault key) whose result is merged
 * into the verify body. A provider without PRF (e.g. Bitwarden) is not an
 * error: the credential is stored as a second-factor passkey and
 * prfEnabled comes back false.
 */
export async function registerPasskey(
  optionsPath: string,
  verifyPath: string,
  extra: Json = {},
  name?: string,
  extraVerify: Json | ((credentialId: string, prfEnabled: boolean) => Promise<Json>) = {},
): Promise<RegisteredPasskey> {
  const { publicKey } = await api<{ publicKey: Json }>(optionsPath, extra);
  const cred = (await navigator.credentials.create({ publicKey: prepareCreationOptions(publicKey) })) as PublicKeyCredential | null;
  if (!cred) throw new Error('passkey_cancelled');
  const prfEnabled = cred.getClientExtensionResults().prf?.enabled === true;
  const extraFields = typeof extraVerify === 'function'
    ? await extraVerify(cred.id, prfEnabled) : extraVerify;
  await api(verifyPath, {
    ...extra, ...extraFields,
    credential: serializeCredential(cred),
    ...(name ? { name } : {}),
  });
  return { credentialId: cred.id, prfEnabled };
}

/**
 * Run an assertion against a just-registered credential purely to obtain
 * its PRF output for wrapping the vault key. The challenge is local: the
 * output is only released to this origin by the authenticator, and the
 * server never sees it, so no server round-trip is needed here.
 */
export async function getPrfOutput(credentialId: string, salt: Uint8Array): Promise<Uint8Array> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname,
      allowCredentials: [{ type: 'public-key', id: b64urlToBuffer(credentialId) }],
      userVerification: 'required',
      timeout: 5 * 60 * 1000,
      extensions: { prf: { eval: { first: salt as BufferSource } } },
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('passkey_cancelled');
  const first = cred.getClientExtensionResults().prf?.results?.first;
  if (!first) throw new PrfUnsupportedError();
  return new Uint8Array(first as ArrayBuffer);
}

export interface PasskeyDirectLogin {
  credentialId: string;
  prfOutput: Uint8Array;
  prfWrappedKey: PrfWrappedKey;
}

/**
 * Passkey direct login: server options carry per-credential PRF salts
 * (evalByCredential); the assertion both authenticates to the server and
 * yields the PRF output that unwraps the vault key locally.
 */
export async function authenticatePasskeyDirect(): Promise<PasskeyDirectLogin> {
  const { publicKey } = await api<{ publicKey: Json }>('/api/auth/passkey/options', { mode: 'direct' });
  const cred = (await navigator.credentials.get({ publicKey: prepareRequestOptions(publicKey) })) as PublicKeyCredential | null;
  if (!cred) throw new Error('passkey_cancelled');
  const first = cred.getClientExtensionResults().prf?.results?.first;
  if (!first) throw new PrfUnsupportedError();
  const r = await api<{ ok: true; prfWrappedKey: PrfWrappedKey }>(
    '/api/auth/passkey/verify', { credential: serializeCredential(cred), mode: 'direct' });
  return {
    credentialId: cred.id,
    prfOutput: new Uint8Array(first as ArrayBuffer),
    prfWrappedKey: r.prfWrappedKey,
  };
}

/**
 * Passkey as second factor: plain WebAuthn assertion (no PRF), for
 * providers like Bitwarden that cannot do direct login. On success the
 * server creates the session; the master password still decrypts locally.
 */
export async function authenticatePasskeySecond(): Promise<void> {
  const { publicKey } = await api<{ publicKey: Json }>(
    '/api/auth/passkey/options', { mode: 'second' });
  const cred = (await navigator.credentials.get(
    { publicKey: prepareRequestOptions(publicKey) })) as PublicKeyCredential | null;
  if (!cred) throw new Error('passkey_cancelled');
  await api('/api/auth/passkey/verify',
    { credential: serializeCredential(cred), mode: 'second' });
}
