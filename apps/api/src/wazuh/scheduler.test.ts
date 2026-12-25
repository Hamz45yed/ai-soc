import { afterEach, describe, expect, it, vi } from "vitest";
import { startAutoSync } from "./scheduler.js";

describe("auto sync scheduler", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("runs on a timer, skips overlapping ticks and stops cleanly", async () => {
    vi.useFakeTimers();
    let release: (() => void) | null = null;
    const run = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          release = resolve;
        }),
    );
    const handle = startAutoSync({ intervalMs: 1000, initialDelayMs: 0, run });

    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(1);

    // Ticks while the first run is still in flight must be skipped.
    await vi.advanceTimersByTimeAsync(3500);
    expect(run).toHaveBeenCalledTimes(1);

    release!();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(1000);
    expect(run).toHaveBeenCalledTimes(2);

    handle.stop();
    release!();
    await vi.advanceTimersByTimeAsync(5000);
    expect(run).toHaveBeenCalledTimes(2);
  });

  it("reports errors without stopping later runs", async () => {
    vi.useFakeTimers();
    const errors: unknown[] = [];
    const run = vi.fn().mockRejectedValueOnce(new Error("Wazuh offline")).mockResolvedValue(undefined);
    const handle = startAutoSync({
      intervalMs: 1000,
      initialDelayMs: 0,
      run,
      onError: (error) => errors.push(error),
    });
    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(1);
    expect(errors).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1000);
    expect(run).toHaveBeenCalledTimes(2);
    expect(errors).toHaveLength(1);
    handle.stop();
  });
});
