import { useEffect, useRef, useState } from "react";
import { NavLink } from "react-router-dom";
import { getContainmentPlan, getTimeline, ingestLogs, orchestrate } from "../../api/client";
import { INITIAL_STATUS, PipelineStatusMap } from "../../hooks/usePipelineStatus";
import demoEvents from "../../mock/demo-events.json";

const STAGES = ["ingest", "correlate", "classify", "narrate"] as const;

const STATUS_LABEL: Record<string, string> = {
  idle: "–",
  running: "running…",
  done: "done",
  error: "error",
};

const STATUS_CLASS: Record<string, string> = {
  idle: "text-gray-100",
  running: "text-yellow-400 animate-pulse",
  done: "text-green-400",
  error: "text-red-400",
};

const STEP_ICON: Record<string, string> = {
  idle: "○",
  running: "◉",
  done: "✓",
  error: "✗",
};

interface DashboardProps {
  onIncidentReady: (incidentId: string) => void;
  // Lifted from App so the pipeline keeps polling when the user navigates
  // to other tabs while a run is in progress.
  correlationId: string | null;
  setCorrelationId: (id: string | null) => void;
  pipelineStatus: PipelineStatusMap;
}

export default function Dashboard({
  onIncidentReady,
  correlationId,
  setCorrelationId,
  pipelineStatus,
}: DashboardProps) {
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  // Idempotency guard: prevents StrictMode double-mount from firing the pipeline twice.
  const submittedRef = useRef(false);

  async function submitEvents(events: unknown[], sourceSystem: string) {
    if (submittedRef.current) return;
    submittedRef.current = true;
    setError(null);
    setCorrelationId(null);
    setSubmitting(true);
    try {
      const result = await ingestLogs({ source_system: sourceSystem, events });
      setCorrelationId(result.correlation_id);

      // Derive incident_id immediately (deterministic) so nav links update without waiting for pipeline.
      const incidentId = "INC-" + result.correlation_id.substring(0, 8).toUpperCase();
      onIncidentReady(incidentId);

      // Fire-and-forget: start the analysis pipeline. Status polling handles progress display.
      // Suppress timeout errors — orchestrate runs 45-90s but the pipeline continues in the
      // backend regardless of whether the HTTP connection is still open.
      orchestrate(result.correlation_id).catch((err) => {
        const isTimeout = String(err).toLowerCase().includes("timed out") ||
          String(err).toLowerCase().includes("timeout");
        if (!isTimeout) {
          setError(`Pipeline failed to start: ${String(err)}`);
        }
      });
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
      submittedRef.current = false;
    }
  }

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const events = JSON.parse(text) as unknown[];
      await submitEvents(events, "Manual");
    } catch (err) {
      setError(`Failed to parse file: ${String(err)}`);
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function handleLoadDemo() {
    await submitEvents(demoEvents, "WindowsSecurity");
  }

  function handleReset() {
    setCorrelationId(null);
    setError(null);
  }

  const isRunning = Object.values(pipelineStatus).some((s) => s === "running");
  const isDone = pipelineStatus.narrate === "done";
  const hasError = Object.values(pipelineStatus).some((s) => s === "error");
  const isIdle = pipelineStatus === INITIAL_STATUS || Object.values(pipelineStatus).every((s) => s === "idle");

  // Verify that timeline data is actually available before showing "Pipeline complete".
  const [dataReady, setDataReady] = useState(false);
  const dataCheckRef = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    if (!isDone || !correlationId) {
      setDataReady(false);
      if (dataCheckRef.current) { clearInterval(dataCheckRef.current); dataCheckRef.current = null; }
      return;
    }
    const incidentId = "INC-" + correlationId.substring(0, 8).toUpperCase();
    function check() {
      getTimeline(incidentId)
        .then(() => {
          setDataReady(true);
          if (dataCheckRef.current) { clearInterval(dataCheckRef.current); dataCheckRef.current = null; }
          // Prefetch containment plan in the background so the GPT-4o call happens
          // now (while user reads Timeline) instead of when they click the tab.
          getContainmentPlan(incidentId).catch(() => { /* non-fatal — tab will retry */ });
        })
        .catch(() => { /* keep polling */ });
    }
    check();
    dataCheckRef.current = setInterval(check, 1500);
    return () => { if (dataCheckRef.current) { clearInterval(dataCheckRef.current); dataCheckRef.current = null; } };
  }, [isDone, correlationId]);

  return (
    <div className="max-w-2xl space-y-6">
      <h1 className="text-2xl font-bold htb-accent uppercase tracking-wider">Dashboard</h1>

      {/* Log upload */}
      <section className="border border-htb-border rounded p-4 space-y-3">
        <h2 className="font-semibold text-gray-100">Upload log file</h2>
        <input
          ref={fileInputRef}
          type="file"
          accept=".json"
          disabled={submitting || isRunning}
          onChange={handleFileUpload}
          className="text-sm text-gray-100 file:mr-3 file:py-1.5 file:px-3 file:rounded file:border-0 file:bg-htb-green file:text-htb-bg file:font-semibold hover:file:bg-[#B6FF1F] file:cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
        />
        <p className="text-xs text-gray-100">
          JSON array of raw log events. See <code>data/demo-scenario/</code> for the expected format.
        </p>
      </section>

      {/* Scenario selector */}
      <section className="border border-htb-border rounded p-4 space-y-3">
        <h2 className="font-semibold text-gray-100">Or load a pre-built scenario</h2>
        <div className="flex gap-3 items-center flex-wrap">
          <button
            onClick={handleLoadDemo}
            disabled={submitting || isRunning}
            className="htb-btn-primary disabled:opacity-40 focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
          >
            {submitting ? (
              <>
                <span className="animate-spin inline-block w-3 h-3 border border-htb-bg border-t-transparent rounded-full" />
                Loading…
              </>
            ) : (
              <>▶ RDP Lateral Movement (demo)</>
            )}
          </button>
          {correlationId && !isIdle && (
            <button
              onClick={handleReset}
              className="htb-btn-ghost focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
            >
              Reset
            </button>
          )}
        </div>
        <p className="text-xs text-gray-100">
          Loads the RDP lateral movement attack scenario: initial access → execution → credential
          dump → lateral movement → exfiltration.
        </p>
      </section>

      {/* Pipeline status */}
      <section className="border border-htb-border rounded p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold text-gray-100">Pipeline status</h2>
          {correlationId && (
            <span className="text-xs text-gray-100 font-mono">
              {correlationId}
            </span>
          )}
        </div>

        <ol className="space-y-2">
          {STAGES.map((stage, i) => {
            const s = pipelineStatus[stage];
            return (
              <li key={stage} className="flex items-center gap-3 text-sm">
                <span className={`w-4 text-center ${STATUS_CLASS[s]}`}>{STEP_ICON[s]}</span>
                <span className="w-6 text-htb-muted text-xs">{i + 1}.</span>
                <span className="w-20 capitalize text-gray-100">{stage}</span>
                <span className={STATUS_CLASS[s]}>{STATUS_LABEL[s]}</span>
              </li>
            );
          })}
        </ol>

        {correlationId && isIdle && !submitting && (
          <p className="text-yellow-400 text-sm animate-pulse">
            ◉ Starting pipeline… waiting for orchestrator to begin.
          </p>
        )}
        {isDone && dataReady && (
          <div className="space-y-2">
            <p className="text-green-400 text-sm pt-1">
              ✓ Pipeline complete — navigate to Timeline or MITRE Heatmap to review results.
            </p>
            <NavLink
              to={`/incidents/${"INC-" + (correlationId ?? "").substring(0, 8).toUpperCase()}/report`}
              className="inline-block px-4 py-1.5 bg-green-800 hover:bg-green-700 rounded text-sm text-green-100 transition-colors focus:outline-none focus:ring-2 focus:ring-green-500 focus:ring-offset-1 focus:ring-offset-htb-bg"
            >
              View Report →
            </NavLink>
          </div>
        )}
        {isDone && !dataReady && (
          <p className="text-yellow-400 text-sm pt-1 animate-pulse">
            ◉ Pipeline complete — indexing graph data, Timeline will be ready shortly…
          </p>
        )}
        {hasError && (
          <p className="text-red-400 text-sm pt-1">
            A pipeline stage failed. Check backend logs or reload the scenario.
          </p>
        )}
        {isIdle && !correlationId && (
          <p className="text-htb-muted text-sm">No pipeline running. Upload a file or load a scenario above.</p>
        )}
      </section>

      {error && (
        <div className="border border-red-700 rounded p-3 text-red-400 text-sm">{error}</div>
      )}
    </div>
  );
}
