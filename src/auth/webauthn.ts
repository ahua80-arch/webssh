// Self-written WebAuthn verification (no library): CBOR attestation-object
// parsing, COSE public-key parsing (ES256 / EdDSA / RS256), "none"
// attestation checks and assertion signature verification via WebCrypto.
//
// All binary fields on the wire are base64url JSON, following the WebAuthn
// JSON serialization convention (challenge, id, rawId,
// response.clientDataJSON, response.attestationObject /
// response.authenticatorData, response.signature, response.userHandle).

import { decodeCbor, decodeCborExact, type CborValue } from './cbor.ts';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  constantTimeEqual,
  sha256,
  utf8Decode,
  utf8Encode,
} from './util.ts';

export const COSE_ALG_ES256 = -7;
export const COSE_ALG_EDDSA = -8;
export const COSE_ALG_RS256 = -257;

export interface StoredPublicKey {
  alg: number;
  jwk: JsonWebKey;
}

export class WebAuthnError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WebAuthnError';
  }
}

function fail(message: string): never {
  throw new WebAuthnError(message);
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    fail('malformed credential');
  }
  return value as Record<string, unknown>;
}

function b64urlField(record: Record<string, unknown>, field: string): Uint8Array {
  const value = record[field];
  if (typeof value !== 'string' || value.length === 0) fail(`missing ${field}`);
  try {
    return base64UrlToBytes(value);
  } catch {
    fail(`invalid ${field}`);
  }
}

interface ClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
}

function parseClientData(bytes: Uint8Array): ClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode(bytes));
  } catch {
    fail('invalid clientDataJSON');
  }
  const record = asRecord(parsed);
  if (
    typeof record.type !== 'string' ||
    typeof record.challenge !== 'string' ||
    typeof record.origin !== 'string'
  ) {
    fail('invalid clientDataJSON');
  }
  return {
    type: record.type,
    challenge: record.challenge,
    origin: record.origin,
    crossOrigin: typeof record.crossOrigin === 'boolean' ? record.crossOrigin : undefined,
  };
}

/**
 * Extract the challenge (base64url) from a credential JSON without trusting
 * anything else in it. The server uses this to look up and consume the
 * stored one-time challenge before full verification.
 */
export function credentialChallenge(credential: unknown): string {
  const record = asRecord(credential);
  const response = asRecord(record.response);
  const clientData = parseClientData(b64urlField(response, 'clientDataJSON'));
  return clientData.challenge;
}

/** Credential id (base64url) claimed by a credential JSON. */
export function credentialIdOf(credential: unknown): string {
  const record = asRecord(credential);
  const rawId = b64urlField(record, 'rawId');
  if (typeof record.id === 'string' && record.id !== bytesToBase64Url(rawId)) {
    fail('credential id mismatch');
  }
  return bytesToBase64Url(rawId);
}

function checkClientData(
  clientData: ClientData,
  expectedType: string,
  expectedChallengeB64Url: string,
  expectedOrigin: string,
): void {
  if (clientData.type !== expectedType) fail('unexpected clientData type');
  let presented: Uint8Array;
  let expected: Uint8Array;
  try {
    presented = base64UrlToBytes(clientData.challenge);
    expected = base64UrlToBytes(expectedChallengeB64Url);
  } catch {
    fail('invalid challenge encoding');
  }
  if (!constantTimeEqual(presented, expected)) fail('challenge mismatch');
  if (clientData.origin !== expectedOrigin) fail('origin mismatch');
  if (clientData.crossOrigin === true) fail('cross-origin ceremony rejected');
}

interface AuthData {
  rpIdHash: Uint8Array;
  userPresent: boolean;
  userVerified: boolean;
  attestedCredentialData: boolean;
  extensionData: boolean;
  signCount: number;
  rest: Uint8Array; // bytes after the 37-byte header
}

function parseAuthData(authData: Uint8Array): AuthData {
  if (authData.length < 37) fail('authenticatorData too short');
  const flags = authData[32];
  const signCount =
    authData[33] * 0x1000000 + ((authData[34] << 16) | (authData[35] << 8) | authData[36]);
  return {
    rpIdHash: authData.subarray(0, 32),
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    attestedCredentialData: (flags & 0x40) !== 0,
    extensionData: (flags & 0x80) !== 0,
    signCount,
    rest: authData.subarray(37),
  };
}

async function checkAuthDataCommon(
  parsed: AuthData,
  rpId: string,
  requireAttested: boolean,
): Promise<void> {
  const expectedHash = await sha256(utf8Encode(rpId));
  if (!constantTimeEqual(parsed.rpIdHash, expectedHash)) fail('rpIdHash mismatch');
  if (!parsed.userPresent) fail('user presence flag not set');
  // This deployment's second factor is only meaningful with user
  // verification (PIN / biometric); a bare touch is not enough.
  if (!parsed.userVerified) fail('user verification flag not set');
  if (requireAttested && !parsed.attestedCredentialData) {
    fail('attested credential data missing');
  }
}

/**
 * Parse a COSE_Key map into a storable {alg, jwk} pair.
 * Supports ES256 (EC2 P-256), EdDSA (OKP Ed25519) and RS256 (RSA).
 */
export function coseKeyToStoredPublicKey(cose: CborValue): StoredPublicKey {
  if (!(cose instanceof Map)) fail('COSE key is not a map');
  const get = (key: number): CborValue | undefined => cose.get(key);
  const kty = get(1);
  const alg = get(3);
  if (typeof alg !== 'number') fail('COSE key missing alg');

  const bytesField = (key: number, expectedLength?: number): Uint8Array => {
    const value = get(key);
    if (!(value instanceof Uint8Array)) fail('COSE key field missing');
    if (expectedLength !== undefined && value.length !== expectedLength) {
      fail('COSE key field has wrong length');
    }
    return value;
  };

  if (alg === COSE_ALG_ES256) {
    if (kty !== 2) fail('ES256 key must be EC2');
    if (get(-1) !== 1) fail('ES256 curve must be P-256');
    const x = bytesField(-2, 32);
    const y = bytesField(-3, 32);
    return {
      alg,
      jwk: { kty: 'EC', crv: 'P-256', x: bytesToBase64Url(x), y: bytesToBase64Url(y) },
    };
  }
  if (alg === COSE_ALG_EDDSA) {
    if (kty !== 1) fail('EdDSA key must be OKP');
    if (get(-1) !== 6) fail('EdDSA curve must be Ed25519');
    const x = bytesField(-2, 32);
    return { alg, jwk: { kty: 'OKP', crv: 'Ed25519', x: bytesToBase64Url(x) } };
  }
  if (alg === COSE_ALG_RS256) {
    if (kty !== 3) fail('RS256 key must be RSA');
    const n = bytesField(-1);
    const e = bytesField(-2);
    if (n.length < 256 || n.length > 512) fail('RSA modulus size out of range');
    if (e.length === 0 || e.length > 8) fail('RSA exponent size out of range');
    return {
      alg,
      jwk: { kty: 'RSA', n: bytesToBase64Url(n), e: bytesToBase64Url(e) },
    };
  }
  fail(`unsupported COSE alg ${alg}`);
}

export interface AttestationResult {
  credentialId: string; // base64url
  publicKey: StoredPublicKey;
  signCount: number;
}

/**
 * Verify a registration credential with attestation format "none".
 * The challenge must be the one the server issued for this ceremony; the
 * caller is responsible for consuming it (one-time use) before calling.
 */
export async function verifyAttestation(options: {
  credential: unknown;
  expectedChallenge: string; // base64url
  expectedOrigin: string;
  rpId: string;
}): Promise<AttestationResult> {
  const record = asRecord(options.credential);
  if (record.type !== 'public-key') fail('credential type is not public-key');
  const rawId = b64urlField(record, 'rawId');
  const response = asRecord(record.response);
  const clientDataBytes = b64urlField(response, 'clientDataJSON');
  const clientData = parseClientData(clientDataBytes);
  checkClientData(clientData, 'webauthn.create', options.expectedChallenge, options.expectedOrigin);

  const attestationObject = b64urlField(response, 'attestationObject');
  let attestation: CborValue;
  try {
    attestation = decodeCborExact(attestationObject);
  } catch {
    fail('invalid attestationObject');
  }
  if (!(attestation instanceof Map)) fail('attestationObject is not a map');
  if (attestation.get('fmt') !== 'none') fail('only attestation format "none" is accepted');
  const authDataBytes = attestation.get('authData');
  if (!(authDataBytes instanceof Uint8Array)) fail('attestation authData missing');

  const parsed = parseAuthData(authDataBytes);
  await checkAuthDataCommon(parsed, options.rpId, true);

  // Attested credential data: aaguid(16) | credIdLen(2, BE) | credId | COSE key
  const rest = parsed.rest;
  if (rest.length < 18) fail('attested credential data too short');
  const credIdLength = (rest[16] << 8) | rest[17];
  if (credIdLength === 0 || rest.length < 18 + credIdLength) {
    fail('attested credential id truncated');
  }
  const credentialIdBytes = rest.subarray(18, 18 + credIdLength);
  if (!constantTimeEqual(credentialIdBytes, rawId)) {
    fail('credential id does not match attested credential data');
  }
  const coseBytes = rest.subarray(18 + credIdLength);
  let coseKey: CborValue;
  try {
    // Trailing bytes after the COSE key are authenticator extensions.
    coseKey = decodeCbor(coseBytes).value;
  } catch {
    fail('invalid COSE public key');
  }
  const publicKey = coseKeyToStoredPublicKey(coseKey);
  // Make sure the runtime can actually use this key (algorithm support and,
  // for EC keys, a valid curve point) before accepting the registration;
  // otherwise the owner could register a passkey that can never log in.
  try {
    await importVerifyKey(publicKey);
  } catch {
    fail('public key cannot be imported');
  }
  return {
    credentialId: bytesToBase64Url(credentialIdBytes),
    publicKey,
    signCount: parsed.signCount,
  };
}

/** Convert an ASN.1 DER ECDSA signature to the raw r||s form WebCrypto wants. */
export function derEcdsaSignatureToRaw(der: Uint8Array, partLength = 32): Uint8Array {
  let offset = 0;
  const readByte = (): number => {
    if (offset >= der.length) fail('malformed ECDSA signature');
    return der[offset++];
  };
  if (readByte() !== 0x30) fail('malformed ECDSA signature');
  let sequenceLength = readByte();
  if (sequenceLength & 0x80) {
    const lengthBytes = sequenceLength & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 2) fail('malformed ECDSA signature');
    sequenceLength = 0;
    for (let i = 0; i < lengthBytes; i++) {
      sequenceLength = (sequenceLength << 8) | readByte();
    }
  }
  if (offset + sequenceLength !== der.length) fail('malformed ECDSA signature');

  const readInteger = (): Uint8Array => {
    if (readByte() !== 0x02) fail('malformed ECDSA signature');
    const length = readByte();
    if (length === 0 || offset + length > der.length) fail('malformed ECDSA signature');
    let bytes = der.subarray(offset, offset + length);
    offset += length;
    // Strip sign padding; the remaining value must fit the curve order size.
    while (bytes.length > 1 && bytes[0] === 0x00) bytes = bytes.subarray(1);
    if (bytes.length > partLength) fail('ECDSA signature component too large');
    const out = new Uint8Array(partLength);
    out.set(bytes, partLength - bytes.length);
    return out;
  };

  const r = readInteger();
  const s = readInteger();
  if (offset !== der.length) fail('malformed ECDSA signature');
  return concatBytes(r, s);
}

type VerifyAlgorithm = Parameters<SubtleCrypto['verify']>[0];

async function importVerifyKey(stored: StoredPublicKey): Promise<{
  key: CryptoKey;
  algorithm: VerifyAlgorithm;
}> {
  if (stored.alg === COSE_ALG_ES256) {
    const key = await crypto.subtle.importKey(
      'jwk',
      stored.jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    return { key, algorithm: { name: 'ECDSA', hash: 'SHA-256' } };
  }
  if (stored.alg === COSE_ALG_EDDSA) {
    const key = await crypto.subtle.importKey('jwk', stored.jwk, { name: 'Ed25519' }, false, [
      'verify',
    ]);
    return { key, algorithm: { name: 'Ed25519' } };
  }
  if (stored.alg === COSE_ALG_RS256) {
    const key = await crypto.subtle.importKey(
      'jwk',
      stored.jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    return { key, algorithm: { name: 'RSASSA-PKCS1-v1_5' } };
  }
  fail(`unsupported stored alg ${stored.alg}`);
}

export interface AssertionResult {
  signCount: number;
}

/**
 * Verify a login assertion against a previously registered public key.
 * Signature input is authenticatorData || SHA-256(clientDataJSON).
 */
export async function verifyAssertion(options: {
  credential: unknown;
  publicKey: StoredPublicKey;
  storedSignCount: number;
  expectedChallenge: string; // base64url
  expectedOrigin: string;
  rpId: string;
  expectedUserHandle?: Uint8Array | null;
}): Promise<AssertionResult> {
  const record = asRecord(options.credential);
  if (record.type !== 'public-key') fail('credential type is not public-key');
  const response = asRecord(record.response);
  const clientDataBytes = b64urlField(response, 'clientDataJSON');
  const clientData = parseClientData(clientDataBytes);
  checkClientData(clientData, 'webauthn.get', options.expectedChallenge, options.expectedOrigin);

  if (typeof response.userHandle === 'string' && response.userHandle.length > 0) {
    if (options.expectedUserHandle) {
      let presented: Uint8Array;
      try {
        presented = base64UrlToBytes(response.userHandle);
      } catch {
        fail('invalid userHandle');
      }
      if (!constantTimeEqual(presented, options.expectedUserHandle)) {
        fail('userHandle mismatch');
      }
    }
  }

  const authDataBytes = b64urlField(response, 'authenticatorData');
  const parsed = parseAuthData(authDataBytes);
  await checkAuthDataCommon(parsed, options.rpId, false);
  if (parsed.attestedCredentialData) fail('unexpected attested credential data in assertion');

  // Clone detection: when both counters are non-zero the new one must be
  // strictly greater. Authenticators that always report 0 are exempt.
  if (
    (options.storedSignCount !== 0 || parsed.signCount !== 0) &&
    parsed.signCount <= options.storedSignCount
  ) {
    fail('signCount did not increase');
  }

  const signatureBytes = b64urlField(response, 'signature');
  const signedData = concatBytes(authDataBytes, await sha256(clientDataBytes));
  const { key, algorithm } = await importVerifyKey(options.publicKey);
  const signature =
    options.publicKey.alg === COSE_ALG_ES256
      ? derEcdsaSignatureToRaw(signatureBytes, 32)
      : signatureBytes;
  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      algorithm,
      key,
      signature as BufferSource,
      signedData as BufferSource,
    );
  } catch {
    fail('signature verification error');
  }
  if (!valid) fail('signature verification failed');
  return { signCount: parsed.signCount };
}
