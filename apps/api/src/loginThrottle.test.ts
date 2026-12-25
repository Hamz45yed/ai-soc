import { describe, expect, it } from "vitest";
import { LoginThrottle, resolveLoginThrottleOptions } from "./loginThrottle.js";

describe("login throttle", () => {
  it("locks after the configured number of failures and unlocks after the lockout", () => {
    let now = 1_000_000;
    const throttle = new LoginThrottle(
      { maxAttempts: 3, windowMs: 60_000, lockoutMs: 30_000 },
      () => now,
    );
    const key = "login|127.0.0.1|maya";
    expect(throttle.check(key)).toMatchObject({ limited: false, remaining: 3 });
    expect(throttle.recordFailure(key)).toMatchObject({ limited: false, remaining: 2 });
    expect(throttle.recordFailure(key)).toMatchObject({ limited: false, remaining: 1 });
    const locked = throttle.recordFailure(key);
    expect(locked.limited).toBe(true);
    expect(locked.retryAfterSeconds).toBe(30);
    expect(throttle.check(key).limited).toBe(true);

    now += 29_000;
    expect(throttle.check(key).limited).toBe(true);
    now += 1_000;
    expect(throttle.check(key)).toMatchObject({ limited: false, remaining: 3 });
  });

  it("resets on success and expires failures outside the window", () => {
    let now = 5_000_000;
    const throttle = new LoginThrottle(
      { maxAttempts: 2, windowMs: 10_000, lockoutMs: 60_000 },
      () => now,
    );
    const key = "login|127.0.0.1|maya";
    throttle.recordFailure(key);
    throttle.reset(key);
    expect(throttle.check(key).remaining).toBe(2);
    throttle.recordFailure(key);
    now += 10_001;
    expect(throttle.check(key).remaining).toBe(2);
  });

  it("clamps environment limits and parses defaults", () => {
    expect(resolveLoginThrottleOptions({})).toEqual({
      maxAttempts: 5,
      windowMs: 900_000,
      lockoutMs: 900_000,
    });
    expect(
      resolveLoginThrottleOptions({
        SABLE_LOGIN_MAX_ATTEMPTS: "999",
        SABLE_LOGIN_WINDOW_SECONDS: "0",
        SABLE_LOGIN_LOCKOUT_SECONDS: "bogus",
      }),
    ).toEqual({ maxAttempts: 100, windowMs: 1000, lockoutMs: 900_000 });
  });
});
