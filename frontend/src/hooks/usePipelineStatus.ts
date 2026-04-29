import { useEffect, useRef, useState } from "react";
import { getPipelineStatus, PipelineStatusMap, StageStatus } from "../api/client";

export type { PipelineStatusMap, StageStatus };

export const INITIAL_STATUS: PipelineStatusMap = {
  ingest: "idle",
  correlate: "idle",
  classify: "idle",
  narrate: "idle",
};

const POLL_INTERVAL_MS = 2000;
// How many "not found yet" (404) retries before giving up — orchestrate can take ~2 min.
const MAX_NOT_FOUND_RETRIES = 90; // 90 × 2s = 3 minutes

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
  const notFoundCount = useRef(0);

  function stopPolling() {
    if (intervalRef.current !== null) {
      clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
  }

  useEffect(() => {
    if (!correlationId) {
      setStatus(INITIAL_STATUS);
      notFoundCount.current = 0;
      return;
    }

    notFoundCount.current = 0;

    async function poll() {
      try {
        const next = await getPipelineStatus(correlationId!);
        notFoundCount.current = 0;
        setStatus(next);
        if (isTerminal(next) || hasError(next)) stopPolling();
      } catch (err) {
        const isNotFound = err instanceof Error && err.message.includes("404");
        if (isNotFound && notFoundCount.current < MAX_NOT_FOUND_RETRIES) {
          // Orchestrate hasn't written status yet — keep polling.
          notFoundCount.current += 1;
          return;
        }
        // Real error or timeout: mark the currently-running stage (if any) as error.
        stopPolling();
        setStatus((prev) => {
          const runningKey = (Object.keys(prev) as (keyof PipelineStatusMap)[]).find(
            (k) => prev[k] === "running"
          );
          if (!runningKey) return prev;
          return { ...prev, [runningKey]: "error" as StageStatus };
        });
      }
    }

    poll();
    intervalRef.current = setInterval(poll, POLL_INTERVAL_MS);
    return stopPolling;
  }, [correlationId]);

  return status;
}
