import { useEffect, useRef, useState } from "react";
import { getPipelineStatus, PipelineStatusMap, StageStatus } from "../api/client";

export type { PipelineStatusMap, StageStatus };

export const INITIAL_STATUS: PipelineStatusMap = {
  ingest: "idle",
  correlate: "idle",
  classify: "idle",
  narrate: "idle",
};

const POLL_INTERVAL_MS = 1500;
// Tolerate transient errors / "not yet persisted" 404s before giving up.
const MAX_CONSECUTIVE_ERRORS = 8;
// Hard safety cap so we don't poll forever if the backend goes silent.
const MAX_POLL_DURATION_MS = 5 * 60 * 1000;

function isTerminal(s: PipelineStatusMap): boolean {
  return Object.values(s).every((v) => v === "done" || v === "idle") &&
    s.narrate === "done";
}

function hasError(s: PipelineStatusMap): boolean {
  return Object.values(s).some((v) => v === "error");
}

export function usePipelineStatus(correlationId: string | null) {
  const [status, setStatus] = useState<PipelineStatusMap>(INITIAL_STATUS);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  function stopPolling() {
    if (intervalRef.current !== null) {
      clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
  }

  useEffect(() => {
    if (!correlationId) {
      setStatus(INITIAL_STATUS);
      return;
    }

    let consecutiveErrors = 0;
    const startedAt = Date.now();

    async function poll() {
      // Safety: bail out after MAX_POLL_DURATION_MS regardless of state.
      if (Date.now() - startedAt > MAX_POLL_DURATION_MS) {
        stopPolling();
        return;
      }

      try {
        const next = await getPipelineStatus(correlationId!);
        consecutiveErrors = 0;
        setStatus(next);
        if (isTerminal(next) || hasError(next)) stopPolling();
      } catch {
        // Backend may return 404 until the orchestrator persists the first
        // status record. Keep polling through transient errors; only mark a
        // running stage as "error" after several consecutive failures.
        consecutiveErrors += 1;
        if (consecutiveErrors >= MAX_CONSECUTIVE_ERRORS) {
          setStatus((prev) => {
            const runningKey = (Object.keys(prev) as (keyof PipelineStatusMap)[]).find(
              (k) => prev[k] === "running"
            );
            if (!runningKey) return prev;
            return { ...prev, [runningKey]: "error" as StageStatus };
          });
          stopPolling();
        }
      }
    }

    poll();
    intervalRef.current = setInterval(poll, POLL_INTERVAL_MS);
    return stopPolling;
  }, [correlationId]);

  return status;
}
