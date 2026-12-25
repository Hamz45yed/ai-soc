export interface AutoSyncOptions {
  intervalMs: number;
  run: () => Promise<unknown>;
  /** Delay before the first run. Set to null to wait one full interval. */
  initialDelayMs?: number | null;
  onError?: (error: unknown) => void;
}

export interface AutoSyncHandle {
  stop: () => void;
  trigger: () => Promise<void>;
}

/**
 * Runs `sync` on a timer without overlapping: if one run is still going when
 * the next tick fires, that tick is skipped. Timers are unref'd so the process
 * can still exit cleanly.
 */
export function startAutoSync(options: AutoSyncOptions): AutoSyncHandle {
  let running = false;
  let stopped = false;

  const trigger = async (): Promise<void> => {
    if (running || stopped) return;
    running = true;
    try {
      await options.run();
    } catch (error) {
      if (options.onError) options.onError(error);
      else console.error("[auto-sync] failed:", error instanceof Error ? error.message : error);
    } finally {
      running = false;
    }
  };

  const interval = setInterval(() => {
    void trigger();
  }, options.intervalMs);
  interval.unref?.();

  const delay = options.initialDelayMs === undefined ? 0 : options.initialDelayMs;
  let initial: NodeJS.Timeout | undefined;
  if (delay !== null) {
    initial = setTimeout(() => {
      void trigger();
    }, Math.max(0, delay));
    initial.unref?.();
  }

  return {
    stop() {
      stopped = true;
      clearInterval(interval);
      if (initial) clearTimeout(initial);
    },
    trigger,
  };
}
