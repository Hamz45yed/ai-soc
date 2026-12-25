export interface LoginThrottleOptions {
  /** Failed attempts allowed inside the window before locking. */
  maxAttempts: number;
  windowMs: number;
  lockoutMs: number;
}

export interface ThrottleState {
  limited: boolean;
  retryAfterSeconds: number;
  remaining: number;
}

interface Entry {
  failures: number;
  firstFailureAt: number;
  lockedUntil: number;
}

function clamp(value: unknown, fallback: number, min: number, max: number): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(Math.round(n), min), max);
}

export function resolveLoginThrottleOptions(
  env: Record<string, string | undefined>,
): LoginThrottleOptions {
  return {
    maxAttempts: clamp(env.SABLE_LOGIN_MAX_ATTEMPTS, 5, 1, 100),
    windowMs: clamp(env.SABLE_LOGIN_WINDOW_SECONDS, 900, 1, 86_400) * 1000,
    lockoutMs: clamp(env.SABLE_LOGIN_LOCKOUT_SECONDS, 900, 1, 86_400) * 1000,
  };
}

/**
 * In-memory repeated-failure limiter for login (and setup-code) attempts.
 * Keyed by caller + username so one account or source cannot be hammered.
 */
export class LoginThrottle {
  private readonly entries = new Map<string, Entry>();

  constructor(
    private readonly options: LoginThrottleOptions,
    private readonly now: () => number = Date.now,
  ) {}

  private current(key: string, at: number): Entry | null {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.lockedUntil > at) return entry;
    if (entry.lockedUntil > 0 && entry.lockedUntil <= at) {
      this.entries.delete(key);
      return null;
    }
    if (at - entry.firstFailureAt > this.options.windowMs) {
      this.entries.delete(key);
      return null;
    }
    return entry;
  }

  check(key: string): ThrottleState {
    const at = this.now();
    const entry = this.current(key, at);
    if (entry && entry.lockedUntil > at) {
      return {
        limited: true,
        retryAfterSeconds: Math.max(1, Math.ceil((entry.lockedUntil - at) / 1000)),
        remaining: 0,
      };
    }
    const failures = entry?.failures ?? 0;
    return {
      limited: false,
      retryAfterSeconds: 0,
      remaining: Math.max(0, this.options.maxAttempts - failures),
    };
  }

  recordFailure(key: string): ThrottleState {
    const at = this.now();
    const existing = this.current(key, at);
    const entry: Entry =
      existing && existing.lockedUntil <= at
        ? existing
        : { failures: 0, firstFailureAt: at, lockedUntil: 0 };
    entry.failures += 1;
    if (entry.failures >= this.options.maxAttempts) {
      entry.lockedUntil = at + this.options.lockoutMs;
    }
    this.entries.set(key, entry);
    if (this.entries.size > 5000) this.prune(at);
    return this.check(key);
  }

  reset(key: string): void {
    this.entries.delete(key);
  }

  private prune(at: number): void {
    for (const [key, entry] of this.entries) {
      if (entry.lockedUntil > 0 && entry.lockedUntil <= at) this.entries.delete(key);
      else if (at - entry.firstFailureAt > this.options.windowMs) this.entries.delete(key);
    }
  }
}
