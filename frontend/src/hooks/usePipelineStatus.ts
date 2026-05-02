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
const MAX_POLL_DURATION_MS = 10 * 60 * 1000;
// Per-stage staleness: if a stage stays "running" longer than this, surface an error.
const STAGE_TIMEOUT_MS: Record<keyof PipelineStatusMap, number> = {
  ingest:    2 * 60 * 1000,  //  2 min — synchronous HTTP + Blob write
  correlate: 4 * 60 * 1000,  //  4 min — Gremlin writes + optional LLM reasoning
  classify:  6 * 60 * 1000,  //  6 min — GPT-4o RAG classification (retried 2×)
  narrate:   6 * 60 * 1000,  //  6 min — GPT-4o narrative generation (retried 2×)
};

const STAGE_ORDER: (keyof PipelineStatusMap)[] = ["ingest", "correlate", "classify", "narrate"];

// Module-level maps keyed by correlationId so timers persist across component
// remounts (page navigation, React StrictMode double-invocation, etc.).
// Without this, the staleness timeout resets every time the Dashboard unmounts
// and remounts, creating an infinite "running" display when the backend is stuck.
const _stageStartedAt = new Map<string, Partial<Record<keyof PipelineStatusMap, number>>>();
const _pollStartedAt = new Map<string, number>();

function isTerminal(s: PipelineStatusMap): boolean {
  return Object.values(s).every((v) => v === "done" || v === "idle") &&
    s.narrate === "done";
}

function hasError(s: PipelineStatusMap): boolean {
  return Object.values(s).some((v) => v === "error");
}

/**
 * Optimistically promote the stage *after* the latest "done" stage to "running"
 * if it's still "idle". The backend pipeline is strictly sequential and starts
 * the next step immediately, so any "idle" gap here is purely poll-cadence
 * latency (1.5s poll + persist round-trip). This makes the UI feel instant.
 */
function advanceIdleAfterDone(s: PipelineStatusMap): PipelineStatusMap {
  // If any stage errored, don't speculate further.
  if (hasError(s)) return s;
  for (let i = 0; i < STAGE_ORDER.length - 1; i++) {
    const cur = STAGE_ORDER[i];
    const nxt = STAGE_ORDER[i + 1];
    if (s[cur] === "done" && s[nxt] === "idle") {
      return { ...s, [nxt]: "running" as StageStatus };
    }
  }
  return s;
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
      // Clear module-level tracking so a fresh run starts clean.
      _stageStartedAt.delete("__prev__");
      _pollStartedAt.delete("__prev__");
      return;
    }

    // Initialise module-level tracking for this correlationId if not already set.
    if (!_pollStartedAt.has(correlationId)) {
      _pollStartedAt.set(correlationId, Date.now());
    }
    if (!_stageStartedAt.has(correlationId)) {
      _stageStartedAt.set(correlationId, {});
    }

    let consecutiveErrors = 0;
    // Guard against stale async poll() calls resolving after the effect is
    // cleaned up (e.g. user cancelled mid-poll). Without this, an in-flight
    // poll can overwrite the INITIAL_STATUS reset with stale "running" data,
    // leaving the UI stuck even after clicking Cancel.
    let cancelled = false;

    async function poll() {
      if (cancelled) return;

      const pollStart = _pollStartedAt.get(correlationId!)!;
      const stageStart = _stageStartedAt.get(correlationId!)!;

      // Hard safety cap — mark the stuck stage as error so the UI unfreezes.
      if (Date.now() - pollStart > MAX_POLL_DURATION_MS) {
        setStatus((prev) => {
          const runningKey = (Object.keys(prev) as (keyof PipelineStatusMap)[]).find(
            (k) => prev[k] === "running"
          );
          return runningKey ? { ...prev, [runningKey]: "error" as StageStatus } : prev;
        });
        stopPolling();
        return;
      }

      try {
        const next = await getPipelineStatus(correlationId!);
        if (cancelled) return;
        consecutiveErrors = 0;

        // Track when each stage first becomes "running".
        (Object.keys(next) as (keyof PipelineStatusMap)[]).forEach((k) => {
          if (next[k] === "running" && stageStart[k] === undefined) {
            stageStart[k] = Date.now();
          } else if (next[k] !== "running") {
            delete stageStart[k];
          }
        });

        // Per-stage staleness check — surface an error rather than hanging forever.
        const stalledKey = (Object.keys(next) as (keyof PipelineStatusMap)[]).find(
          (k) =>
            next[k] === "running" &&
            stageStart[k] !== undefined &&
            Date.now() - stageStart[k]! > STAGE_TIMEOUT_MS[k]
        );
        if (stalledKey) {
          setStatus({ ...next, [stalledKey]: "error" as StageStatus });
          stopPolling();
          return;
        }

        const advanced = advanceIdleAfterDone(next);
        setStatus(advanced);
        if (isTerminal(advanced) || hasError(advanced)) stopPolling();
      } catch {
        if (cancelled) return;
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
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [correlationId]);

  return status;
}
