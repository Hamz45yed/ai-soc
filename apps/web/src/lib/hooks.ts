import { useCallback, useEffect, useRef, useState, type DependencyList } from "react";

interface AsyncState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  errorStatus: number | null;
}

/**
 * Small fetch helper with stale-response protection and a manual reload().
 * `deps` controls automatic re-fetching; `refreshToken` is an extra trigger.
 */
export function useAsync<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  deps: DependencyList,
  refreshToken: number | string = 0,
) {
  const [state, setState] = useState<AsyncState<T>>({ data: null, loading: true, error: null, errorStatus: null });
  const [nonce, setNonce] = useState(0);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    setState((previous) => ({ data: previous.data, loading: true, error: null, errorStatus: null }));
    loaderRef
      .current(controller.signal)
      .then((data) => {
        if (!active) return;
        setState({ data, loading: false, error: null, errorStatus: null });
      })
      .catch((error: unknown) => {
        if (!active) return;
        if (error instanceof DOMException && error.name === "AbortError") return;
        const message = error instanceof Error ? error.message : "Something went wrong while loading data.";
        const status =
          typeof error === "object" && error !== null && "status" in error && typeof (error as { status: unknown }).status === "number"
            ? (error as { status: number }).status
            : null;
        setState((previous) => ({ data: previous.data, loading: false, error: message, errorStatus: status }));
      });
    return () => {
      active = false;
      controller.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, refreshToken, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  const setData = useCallback((updater: T | ((previous: T | null) => T | null)) => {
    setState((previous) => ({
      ...previous,
      data: typeof updater === "function" ? (updater as (p: T | null) => T | null)(previous.data) : updater,
    }));
  }, []);

  return { ...state, reload, setData };
}

/** Re-renders periodically so relative timestamps stay fresh. */
export function useMinuteTick(intervalMs = 30_000): number {
  const [tick, setTick] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setTick(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return tick;
}

/** Debounces a fast-changing value. */
export function useDebounced<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(id);
  }, [value, delayMs]);
  return debounced;
}
