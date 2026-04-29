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

    async function poll() {
      try {
        const next = await getPipelineStatus(correlationId!);
        setStatus(next);
        if (isTerminal(next) || hasError(next)) stopPolling();
      } catch {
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
