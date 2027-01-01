// Minimal structural typing for WebCrypto.
//
// The SSH code runs on Cloudflare Workers and on Node >= 22, whose
// SubtleCrypto typings differ (and neither fully describes X25519 / Ed25519
// in every lib version). We therefore talk to crypto.subtle through this
// narrow interface and keep algorithm parameters as plain objects.

export interface CryptoKeyLike {
  readonly type: string;
  readonly algorithm: { name: string };
}

export interface SubtleLike {
  generateKey(
    algorithm: Record<string, unknown>,
    extractable: boolean,
    usages: string[],
  ): Promise<{ publicKey: CryptoKeyLike; privateKey: CryptoKeyLike }>;
  importKey(
    format: string,
    keyData: Uint8Array | Record<string, unknown>,
    algorithm: Record<string, unknown> | string,
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKeyLike>;
  exportKey(format: string, key: CryptoKeyLike): Promise<ArrayBuffer | Record<string, unknown>>;
  sign(
    algorithm: Record<string, unknown> | string,
    key: CryptoKeyLike,
    data: Uint8Array,
  ): Promise<ArrayBuffer>;
  verify(
    algorithm: Record<string, unknown> | string,
    key: CryptoKeyLike,
    signature: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;
  digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer>;
  deriveBits(
    algorithm: Record<string, unknown>,
    key: CryptoKeyLike,
    length: number,
  ): Promise<ArrayBuffer>;
  encrypt(
    algorithm: Record<string, unknown>,
    key: CryptoKeyLike,
    data: Uint8Array,
  ): Promise<ArrayBuffer>;
  decrypt(
    algorithm: Record<string, unknown>,
    key: CryptoKeyLike,
    data: Uint8Array,
  ): Promise<ArrayBuffer>;
}

export const subtle: SubtleLike = crypto.subtle as unknown as SubtleLike;

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest('SHA-256', data));
}

export async function digestBytes(algorithm: string, data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest(algorithm, data));
}
