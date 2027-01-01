// Unit tests for Passkey PRF direct-unlock wrapping and vault format
// compatibility. The PRF output is simulated with fixed bytes — real
// authenticator PRF can only be exercised with a browser + passkey.
// Run with: node --test --experimental-strip-types tests/prf.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  createVault,
  decryptPayload,
  newPrfSalt,
  rewrapForNewPassword,
  unlockWithPassword,
  unlockWithRecoveryKey,
  unwrapVaultKeyWithPrf,
  wrapVaultKeyWithPrf,
  VaultDecryptError,
} from '../frontend/src/crypto.ts';
import type { VaultBlob } from '../src/shared/protocol.ts';

const CRED_ID = 'dGVzdC1jcmVkZW50aWFsLWlk'; // base64url-looking id
const PRF_OUTPUT = new Uint8Array(32).fill(0x42);
const DATA = { hosts: [], settings: { idleLockMinutes: 30, autoConnectFromLink: false } };

test('PRF wrap/unwrap round-trip recovers the vault key', async () => {
  const vaultKeyRaw = crypto.getRandomValues(new Uint8Array(32));
  const salt = newPrfSalt();
  const wrapped = await wrapVaultKeyWithPrf(PRF_OUTPUT, salt, CRED_ID, vaultKeyRaw);
  assert.equal(Buffer.from(wrapped.salt, 'base64').length, 32);
  // 32-byte key + 16-byte GCM tag.
  assert.equal(Buffer.from(wrapped.data, 'base64').length, 48);
  const recovered = await unwrapVaultKeyWithPrf(PRF_OUTPUT, CRED_ID, wrapped);
  assert.deepEqual(recovered, vaultKeyRaw);
});

test('wrong PRF output fails to unwrap', async () => {
  const vaultKeyRaw = crypto.getRandomValues(new Uint8Array(32));
  const wrapped = await wrapVaultKeyWithPrf(PRF_OUTPUT, newPrfSalt(), CRED_ID, vaultKeyRaw);
  const wrong = new Uint8Array(32).fill(0x43);
  await assert.rejects(
    unwrapVaultKeyWithPrf(wrong, CRED_ID, wrapped),
    VaultDecryptError,
  );
});

test('wrapped key is bound to its credential id', async () => {
  const vaultKeyRaw = crypto.getRandomValues(new Uint8Array(32));
  const wrapped = await wrapVaultKeyWithPrf(PRF_OUTPUT, newPrfSalt(), CRED_ID, vaultKeyRaw);
  await assert.rejects(
    unwrapVaultKeyWithPrf(PRF_OUTPUT, 'b3RoZXItY3JlZGVudGlhbA', wrapped),
    VaultDecryptError,
  );
});

test('tampered wrapped key fails to unwrap', async () => {
  const vaultKeyRaw = crypto.getRandomValues(new Uint8Array(32));
  const wrapped = await wrapVaultKeyWithPrf(PRF_OUTPUT, newPrfSalt(), CRED_ID, vaultKeyRaw);
  const data = Buffer.from(wrapped.data, 'base64');
  data[0] ^= 0xff;
  await assert.rejects(
    unwrapVaultKeyWithPrf(PRF_OUTPUT, CRED_ID, { ...wrapped, data: data.toString('base64') }),
    VaultDecryptError,
  );
});

test('PRF-unwrapped key decrypts a vault created for master password', async () => {
  const created = await createVault('correct horse battery staple', DATA);
  const wrapped = await wrapVaultKeyWithPrf(
    PRF_OUTPUT, newPrfSalt(), CRED_ID, created.vaultKeyRaw);
  const recovered = await unwrapVaultKeyWithPrf(PRF_OUTPUT, CRED_ID, wrapped);
  const data = await decryptPayload(created.blob, recovered);
  assert.deepEqual(data.hosts, []);
  assert.equal(data.settings.idleLockMinutes, 30);
});

test('changing the master password keeps the vault key, so PRF wraps stay valid', async () => {
  const created = await createVault('old master password', DATA);
  const wrapped = await wrapVaultKeyWithPrf(
    PRF_OUTPUT, newPrfSalt(), CRED_ID, created.vaultKeyRaw);
  const rewrapped = await rewrapForNewPassword(
    created.blob, created.vaultKeyRaw, 'new master password', DATA);
  // Old password no longer works, new one does, recovery key untouched.
  await assert.rejects(unlockWithPassword(rewrapped, 'old master password'), VaultDecryptError);
  const byPassword = await unlockWithPassword(rewrapped, 'new master password');
  assert.deepEqual(byPassword.vaultKeyRaw, created.vaultKeyRaw);
  const byRecovery = await unlockWithRecoveryKey(rewrapped, created.recoveryKey);
  assert.deepEqual(byRecovery.vaultKeyRaw, created.vaultKeyRaw);
  // The PRF wrap made before the password change still unwraps the key.
  const byPrf = await unwrapVaultKeyWithPrf(PRF_OUTPUT, CRED_ID, wrapped);
  assert.deepEqual(byPrf, created.vaultKeyRaw);
});

test('legacy format-1 vault blob (pre-PRF deployment) still unlocks', async () => {
  // A blob exactly as v1 wrote it: no PRF fields anywhere.
  const created = await createVault('legacy master password', DATA);
  const legacyBlob = JSON.parse(JSON.stringify(created.blob)) as VaultBlob;
  assert.equal(legacyBlob.format, 1);
  assert.deepEqual(
    Object.keys(legacyBlob).sort(),
    ['format', 'kdf', 'payload', 'recoveryKdfSalt', 'recoveryWrappedKey', 'wrappedKey'],
  );
  const unlocked = await unlockWithPassword(legacyBlob, 'legacy master password');
  assert.deepEqual(unlocked.vaultKeyRaw, created.vaultKeyRaw);
  assert.deepEqual(unlocked.data.hosts, []);
});
