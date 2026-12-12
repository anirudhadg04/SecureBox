import { useEffect, useState } from 'react';
import { api } from '../../services/api';

let cached: Promise<boolean> | null = null;

/** Asks the server once per page load; on failure assumes available (the server still refuses if not). */
function fetchPasswordResetAvailable(): Promise<boolean> {
  if (!cached) {
    cached = api
      .getCapabilities()
      .then((c) => c.passwordResetEmail !== false)
      .catch(() => {
        cached = null;
        return true;
      });
  }
  return cached;
}

/**
 * Whether this site can email password-reset links. `null` while unknown. When it is `false` the
 * UI must not offer or promise an email reset.
 */
export function usePasswordResetAvailable(): boolean | null {
  const [available, setAvailable] = useState<boolean | null>(null);
  useEffect(() => {
    let alive = true;
    fetchPasswordResetAvailable().then((v) => {
      if (alive) setAvailable(v);
    });
    return () => {
      alive = false;
    };
  }, []);
  return available;
}
