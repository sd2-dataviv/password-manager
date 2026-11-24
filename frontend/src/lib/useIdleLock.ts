import { useEffect, useRef } from 'react';

const ACTIVITY_EVENTS = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart'] as const;
const HEARTBEAT_MS = 60_000;
const CHECK_MS = 5_000;

/**
 * Calls `onIdle` after `timeoutMs` without user activity. While the user is active,
 * calls `onHeartbeat` about once a minute so the server-side session stays alive.
 */
export function useIdleLock(timeoutMs: number, onIdle: () => void, onHeartbeat: () => void) {
  const callbacks = useRef({ onIdle, onHeartbeat });
  callbacks.current = { onIdle, onHeartbeat };

  useEffect(() => {
    let lastActivity = Date.now();
    let lastHeartbeat = Date.now();
    const markActive = () => {
      lastActivity = Date.now();
    };
    ACTIVITY_EVENTS.forEach((e) => window.addEventListener(e, markActive, { passive: true }));

    const timer = window.setInterval(() => {
      const now = Date.now();
      if (now - lastActivity >= timeoutMs) {
        callbacks.current.onIdle();
      } else if (now - lastActivity < HEARTBEAT_MS && now - lastHeartbeat >= HEARTBEAT_MS) {
        lastHeartbeat = now;
        callbacks.current.onHeartbeat();
      }
    }, CHECK_MS);

    return () => {
      ACTIVITY_EVENTS.forEach((e) => window.removeEventListener(e, markActive));
      window.clearInterval(timer);
    };
  }, [timeoutMs]);
}
