// Recovery-code hashing conventions.
//
// The client generates recovery codes and sends only their SHA-256 hashes
// (64 hex chars) at setup / regeneration time; the server stores the hashes
// and never sees the codes until one is presented at login. To be forgiving
// about how the owner transcribes a code (case, grouping hyphens/spaces),
// login hashes several normalizations of the presented code and accepts a
// match against any stored hash. The client should hash the canonical form
// produced by normalizeRecoveryCode().

import { sha256Hex } from './util.ts';

export function isRecoveryCodeHash(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-fA-F]{64}$/.test(value);
}

/** Canonical form: trimmed, upper-case, grouping separators removed. */
export function normalizeRecoveryCode(code: string): string {
  return code.trim().toUpperCase().replace(/[\s-]/g, '');
}

/**
 * Candidate SHA-256 hex hashes for a presented code, covering the canonical
 * normalization plus the raw trimmed / upper-cased spellings, so codes hashed
 * by the client in any of those forms still match.
 */
export async function recoveryCodeHashCandidates(code: string): Promise<string[]> {
  const forms = new Set<string>([
    normalizeRecoveryCode(code),
    code.trim(),
    code.trim().toUpperCase(),
    code.trim().toLowerCase(),
    normalizeRecoveryCode(code).toLowerCase(),
  ]);
  forms.delete('');
  const hashes: string[] = [];
  for (const form of forms) hashes.push(await sha256Hex(form));
  return hashes;
}
