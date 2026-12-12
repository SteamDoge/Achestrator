import { useCallback, useEffect, useRef, useState } from "react";
import { toHostError, type HostError } from "./ipc";

export interface Remote<T> {
  /** Last good data; kept while later refreshes fail so the UI can show it with its age. */
  data: T | undefined;
  error: HostError | undefined;
  /** When `data` was last confirmed. */
  updatedAt: Date | undefined;
  loading: boolean;
  reload: () => Promise<void>;
}

/**
 * Loads `fetcher` now, whenever `deps` change and every `intervalMs` (if given). Responses that
 * arrive after a newer request started are dropped.
 */
export function useRemote<T>(
  fetcher: () => Promise<T>,
  deps: readonly unknown[],
  intervalMs?: number,
): Remote<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<HostError>();
  const [updatedAt, setUpdatedAt] = useState<Date>();
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  const fetcherRef = useRef(fetcher);
  useEffect(() => {
    fetcherRef.current = fetcher;
  });

  // State is only set after the await, so calling this from an effect does not render
  // synchronously.
  const load = useCallback(async () => {
    const mine = ++seq.current;
    try {
      const v = await fetcherRef.current();
      if (mine !== seq.current) return;
      setData(v);
      setError(undefined);
      setUpdatedAt(new Date());
    } catch (e) {
      if (mine !== seq.current) return;
      setError(toHostError(e));
    } finally {
      if (mine === seq.current) setLoading(false);
    }
  }, []);

  const reload = useCallback(async () => {
    setLoading(true);
    await load();
  }, [load]);

  useEffect(() => {
    void load();
    if (!intervalMs) return;
    const id = window.setInterval(() => void load(), intervalMs);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load, intervalMs, ...deps]);

  return { data, error, updatedAt, loading, reload };
}

/** Runs an action, tracking `busy` and the last error; refuses to start while busy. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<HostError>();
  const busyRef = useRef(false);
  const run = useCallback(async <R,>(fn: () => Promise<R>): Promise<R | undefined> => {
    if (busyRef.current) return undefined;
    busyRef.current = true;
    setBusy(true);
    setError(undefined);
    try {
      return await fn();
    } catch (e) {
      setError(toHostError(e));
      return undefined;
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, []);
  return { busy, error, setError, run };
}
