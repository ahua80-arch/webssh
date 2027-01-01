// Shared contracts between frontend, worker, and backend modules.
// This file is the single source of truth for wire formats.

export interface Env {
  VAULT: DurableObjectNamespace;
  SSH_SESSIONS: DurableObjectNamespace;
  ASSETS?: Fetcher;
  AUTH_SECRET?: string;
  SETUP_TOKEN?: string;
}

// ---------- Vault ----------
export interface VaultBlob {
  format: 1;
  kdf: { name: 'PBKDF2-SHA256'; iterations: number; salt: string }; // salt base64
  wrappedKey: { iv: string; data: string }; // vault key wrapped by master-password KEK, base64
  recoveryWrappedKey: { iv: string; data: string }; // vault key wrapped by recovery-key KEK
  recoveryKdfSalt: string; // base64
  payload: { iv: string; data: string }; // AES-256-GCM(vaultKey, JSON VaultData)
}

export interface VaultHost {
  id: string;
  alias: string;
  group: string;
  pinned: boolean;
  note: string;
  host: string;
  port: number;
  username: string;
  authMethod: 'password' | 'publickey';
  password?: string;
  privateKey?: string;
  initialCommand: string;
  term: string;
  fingerprint: string; // SHA256:... or ''
  updatedAt: number;
}

export interface VaultData {
  hosts: VaultHost[];
  settings: { idleLockMinutes: number; autoConnectFromLink: boolean };
}

// ---------- Passkey direct login (WebAuthn PRF) ----------
// A passkey registered with the PRF extension can unlock the vault on its
// own: the authenticator derives a secret from a per-credential salt, the
// browser HKDF-derives a KEK from that PRF output and AES-256-GCM-wraps
// the vault key. The server only stores the salt (not a secret) and the
// wrapped key; it can never unwrap it. Passkeys whose provider has no PRF
// (e.g. Bitwarden) have no wrapped copy: they cannot log in directly, but
// work as the second factor next to the master password (plain WebAuthn
// assertion, no PRF needed).
export interface PrfWrappedKey {
  salt: string; // base64, PRF eval input (not secret)
  iv: string; // base64
  data: string; // base64, AES-256-GCM(HKDF(PRF output), vault key)
}

// ---------- Auth API ----------
// Login paths:
//   1. Passkey direct login (PRF): assertion unlocks the vault, no master
//      password / TOTP.
//   2. Master password (or recovery key) + second factor, one of:
//      Passkey assertion (any registered passkey), TOTP, or a one-time
//      recovery code. When TOTP is disabled only Passkey / recovery code
//      remain. Master password alone never unlocks; locking logs out.
// GET  /api/auth/status -> AuthStatus
// POST /api/setup/start {setupToken?} -> {setupId, totpSecret, otpauthUrl}
// POST /api/setup/passkey/options {setupId} -> {publicKey: PublicKeyCredentialCreationOptionsJSON}
// POST /api/setup/passkey/verify {setupId, credential} -> {ok:true, prfEnabled:boolean}
//   (no PRF = stored as second-factor passkey)
// POST /api/setup/finish {setupId, totpCode, vault: VaultBlob, recoveryCodeHashes: string[],
//                         prfWraps?: {credentialId: string, prf: PrfWrappedKey}[]} -> {ok:true} + session cookie
// POST /api/auth/totp {code} -> {ok:true} + cookie
// POST /api/auth/recovery {code} -> {ok:true} + cookie
// POST /api/auth/passkey/options {mode:'direct'|'second'} -> {publicKey: ...}
//   direct: only PRF passkeys + evalByCredential salts; second: all passkeys, plain assertion
// POST /api/auth/passkey/verify {credential, mode} -> direct: {ok:true, prfWrappedKey} + cookie;
//   second: {ok:true} + cookie
// POST /api/auth/logout {reason?:'manual'|'idle'|'logout'|'stale_session'} -> {ok:true} (lock = logout)
// GET  /api/vault -> {version:number, blob:VaultBlob}
// PUT  /api/vault {version:number, blob:VaultBlob} -> {version:number} | 409 {error:'version_conflict', version}
// Settings (auth required):
// GET  /api/settings -> SettingsInfo
// POST /api/settings/passkey/options {replaceId?} / POST /api/settings/passkey/verify {credential, name?, prf?: PrfWrappedKey}
//   (no prf = second-factor passkey; prf on an existing credential upgrades it to direct login)
// POST /api/settings/passkey/delete {id}
// POST /api/settings/totp/reset/start {} -> {totpSecret, otpauthUrl}
// POST /api/settings/totp/reset/finish {code}
// POST /api/settings/totp/disable {}
// POST /api/settings/recovery/regenerate {recoveryCodeHashes: string[]}
// GET  /api/settings/audit -> {events: AuditEvent[]}
export interface AuthStatus {
  initialized: boolean;
  authenticated: boolean;
  totpEnabled: boolean;
  passkeyCount: number;
  /** Passkeys with a PRF wrapped vault key, i.e. able to log in directly. */
  passkeyDirectCount: number;
  setupTokenRequired: boolean;
  authSecretConfigured: boolean;
}
export interface SettingsInfo {
  totpEnabled: boolean;
  passkeys: { id: string; name: string; createdAt: number; lastUsedAt: number; directLogin: boolean }[];
  recoveryCodesRemaining: number;
  authSecretConfigured: boolean;
}
export interface AuditEvent { ts: number; event: string; ip: string; detail: string }

// ---------- SSH session API ----------
// POST /api/ssh/session (auth) -> {sessionId, ticket}
// WS   /api/ssh/ws?session=<id>&ticket=<t>
//   client -> server: binary = terminal input
//                     JSON {type:'connect', host, port, username, authMethod, password?, privateKey?, cols, rows, term, expectedFingerprint?}
//                     JSON {type:'resize', cols, rows}
//                     JSON {type:'fingerprint', accept:boolean}
//                     JSON {type:'disconnect'}
//   server -> client: binary = terminal output
//                     JSON {type:'fingerprint', fingerprint, hostKeyType, known:boolean}
//                     JSON {type:'ready', sftpPath:string}  // path+query for SFTP WS attach
//                     JSON {type:'error', message}
//                     JSON {type:'closed', message?}
// WS   /api/sftp/ws?session=<id>&token=<attachToken>  (see SftpClientMessage)
export interface ConnectMessage {
  type: 'connect';
  host: string; port: number; username: string;
  authMethod: 'password' | 'publickey';
  password?: string; privateKey?: string;
  cols: number; rows: number; term: string;
  expectedFingerprint?: string;
}

// ---------- SFTP WS protocol ----------
// client -> server JSON requests carry {id, op, ...}; binary frames are upload chunks.
// server -> client JSON replies carry {id, ok, ...} or {id, ok:false, error, code?};
// download data arrives as binary frames between {id, op:'downloadStart'} and {id, op:'downloadDone'}.
export type SftpClientMessage =
  | { id: string; op: 'init' }
  | { id: string; op: 'list'; path: string }
  | { id: string; op: 'stat'; path: string }
  | { id: string; op: 'mkdir'; path: string }
  | { id: string; op: 'rmdir'; path: string }
  | { id: string; op: 'remove'; path: string }
  | { id: string; op: 'rename'; from: string; to: string }
  | { id: string; op: 'createFile'; path: string }
  | { id: string; op: 'readText'; path: string }
  | { id: string; op: 'writeText'; path: string; contentBase64: string; expectedMtime: number; expectedSize: number; force?: boolean }
  | { id: string; op: 'uploadStart'; path: string; size: number; overwrite: boolean }
  | { id: string; op: 'uploadFinish' }
  | { id: string; op: 'uploadCancel' }
  | { id: string; op: 'download'; path: string }
  | { id: string; op: 'downloadCancel' };

export interface SftpEntry {
  name: string;
  kind: 'file' | 'directory' | 'symlink' | 'other';
  size: number;
  mtime: number; // seconds
  permissions: number; // raw mode bits incl. type
}

export const MAX_EDIT_BYTES = 2 * 1024 * 1024;
export const MAX_TRANSFER_BYTES = 64 * 1024 * 1024;
