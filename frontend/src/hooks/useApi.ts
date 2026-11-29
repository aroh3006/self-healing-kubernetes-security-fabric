import { DependencyList, useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../services/api";
import { useLive } from "./useLive";

export interface ApiState<T> {
  data: T | null;
  loading: boolean;
  error: ApiError | null;
  reload: () => void;
}

/** Loads data and reloads when any listed live topic fires. */
export function useApi<T>(fn: () => Promise<T>, deps: DependencyList = [], topics: string[] = []): ApiState<T> {
  const { ticks } = useLive();
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | null>(null);
  const [nonce, setNonce] = useState(0);
  const seq = useRef(0);
  const liveKey = topics.map((t) => ticks[t] ?? 0).join(",");

  useEffect(() => {
    const id = ++seq.current;
    setError(null);
    fn()
      .then((d) => {
        if (id === seq.current) {
          setData(d);
          setLoading(false);
        }
      })
      .catch((e) => {
        if (id === seq.current) {
          setError(e instanceof ApiError ? e : new ApiError(0, "unknown", String(e)));
          setLoading(false);
        }
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce, liveKey]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { data, loading, error, reload };
}
