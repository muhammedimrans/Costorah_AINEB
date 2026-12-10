import { useCallback, useEffect, useRef, useState } from 'react';
import { SignedOut } from './api.ts';

/** Load data now and every `every` ms; `reload()` after a change. A signed-out answer goes back to the sign-in page. */
export function usePoll<T>(load: () => Promise<T>, deps: unknown[], every: number, onSignedOut: () => void) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [at, setAt] = useState<number | null>(null);
  const fn = useRef(load);
  fn.current = load;
  const reload = useCallback(() => {
    fn.current()
      .then((d) => {
        setData(d);
        setError(null);
        setAt(Date.now());
      })
      .catch((e) => (e instanceof SignedOut ? onSignedOut() : setError(e)));
  }, [onSignedOut]);
  useEffect(() => {
    reload();
    if (!every) return;
    const t = setInterval(reload, every);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { data, error, reload, at };
}
