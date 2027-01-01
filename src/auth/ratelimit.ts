// Pure rate-limit / lockout logic for authentication attempts.
//
// Policy: 5 consecutive failures lock the (IP, method) pair for 5 minutes;
// each further failure after a lock expires doubles the lock, capped at
// 1 hour. A success clears the counter. Failures older than the decay
// window no longer count as "consecutive", so a handful of typos spread
// over days never locks the owner out.

export interface AttemptState {
  count: number;
  lockedUntil: number; // epoch ms, 0 when not locked
  updatedAt: number; // epoch ms of the last recorded failure
}

export const FAILURE_THRESHOLD = 5;
export const BASE_LOCK_MS = 5 * 60 * 1000;
export const MAX_LOCK_MS = 60 * 60 * 1000;
export const DECAY_MS = 60 * 60 * 1000;

/** Lock duration for a given consecutive-failure count (0 below threshold). */
export function lockDurationMs(failureCount: number): number {
  if (failureCount < FAILURE_THRESHOLD) return 0;
  const doublings = failureCount - FAILURE_THRESHOLD;
  return Math.min(BASE_LOCK_MS * 2 ** doublings, MAX_LOCK_MS);
}

/** Forget stale failures: unlocked and untouched for longer than DECAY_MS. */
export function normalizeAttempt(state: AttemptState, now: number): AttemptState {
  if (state.lockedUntil > now) return state;
  if (state.count > 0 && now - state.updatedAt > DECAY_MS) {
    return { count: 0, lockedUntil: 0, updatedAt: state.updatedAt };
  }
  return state;
}

export function isLocked(state: AttemptState, now: number): boolean {
  return state.lockedUntil > now;
}

export function retryAfterSeconds(state: AttemptState, now: number): number {
  return Math.max(0, Math.ceil((state.lockedUntil - now) / 1000));
}

/**
 * Record one failed attempt. Callers must check isLocked() first and reject
 * locked attempts without recording them, so an attacker cannot extend a
 * lock indefinitely by hammering during the lock window.
 */
export function recordFailure(state: AttemptState, now: number): AttemptState {
  const base = normalizeAttempt(state, now);
  const count = base.count + 1;
  const duration = lockDurationMs(count);
  return {
    count,
    lockedUntil: duration > 0 ? now + duration : 0,
    updatedAt: now,
  };
}

export function emptyAttempt(): AttemptState {
  return { count: 0, lockedUntil: 0, updatedAt: 0 };
}
