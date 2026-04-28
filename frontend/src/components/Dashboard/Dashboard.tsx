import { useRef, useState } from "react";
import { NavLink } from "react-router-dom";
import { ingestLogs, orchestrate } from "../../api/client";
import { usePipelineStatus, INITIAL_STATUS } from "../../hooks/usePipelineStatus";
import demoEvents from "../../mock/demo-events.json";

const STAGES = ["ingest", "correlate", "classify", "narrate"] as const;

const STATUS_LABEL: Record<string, string> = {
  idle: "–",
  running: "running…",
  done: "done",
  error: "error",
};

const STATUS_CLASS: Record<string, string> = {
  idle: "text-gray-500",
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
}

export default function Dashboard({ onIncidentReady }: DashboardProps) {
  const [correlationId, setCorrelationId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const pipelineStatus = usePipelineStatus(correlationId);

  async function submitEvents(events: unknown[], sourceSystem: string) {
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
      orchestrate(result.correlation_id).catch((err) => {
        console.warn("orchestrate call failed (pipeline may still run server-side):", err);
      });
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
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

  return (
    <div className="max-w-2xl space-y-6">
      <h1 className="text-2xl font-bold text-blue-400">Dashboard</h1>

      {/* Log upload */}
      <section className="border border-zinc-700 rounded p-4 space-y-3">
        <h2 className="font-semibold text-gray-300">Upload log file</h2>
        <input
          ref={fileInputRef}
          type="file"
          accept=".json"
          disabled={submitting || isRunning}
          onChange={handleFileUpload}
          className="text-sm text-gray-400 file:mr-3 file:py-1 file:px-3 file:rounded file:border-0 file:bg-blue-700 file:text-white hover:file:bg-blue-600 disabled:opacity-40 disabled:cursor-not-allowed"
        />
        <p className="text-xs text-gray-500">
          JSON array of raw log events. See <code>data/demo-scenario/</code> for the expected format.
        </p>
      </section>

      {/* Scenario selector */}
      <section className="border border-zinc-700 rounded p-4 space-y-3">
        <h2 className="font-semibold text-gray-300">Or load a pre-built scenario</h2>
        <div className="flex gap-3 items-center flex-wrap">
          <button
            onClick={handleLoadDemo}
            disabled={submitting || isRunning}
            className="inline-flex items-center gap-2 px-4 py-1.5 bg-blue-800 hover:bg-blue-700 disabled:opacity-40 rounded text-sm transition-colors ring-1 ring-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-400 focus:ring-offset-1 focus:ring-offset-zinc-950"
          >
            {submitting ? (
              <>
                <span className="animate-spin inline-block w-3 h-3 border border-white border-t-transparent rounded-full" />
                Loading…
              </>
            ) : (
              <>▶ RDP Lateral Movement (demo)</>
            )}
          </button>
          {correlationId && !isIdle && (
            <button
              onClick={handleReset}
              className="px-3 py-1.5 bg-zinc-700 hover:bg-zinc-600 rounded text-sm transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-1 focus:ring-offset-zinc-950"
            >
              Reset
            </button>
          )}
        </div>
        <p className="text-xs text-gray-500">
          Loads the RDP lateral movement attack scenario: initial access → execution → credential
          dump → lateral movement → exfiltration.
        </p>
      </section>

      {/* Pipeline status */}
      <section className="border border-zinc-700 rounded p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold text-gray-300">Pipeline status</h2>
          {correlationId && (
            <span className="text-xs text-gray-500 font-mono">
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
                <span className="w-6 text-gray-600 text-xs">{i + 1}.</span>
                <span className="w-20 capitalize text-gray-300">{stage}</span>
                <span className={STATUS_CLASS[s]}>{STATUS_LABEL[s]}</span>
              </li>
            );
          })}
        </ol>

        {isDone && (
          <div className="space-y-2">
            <p className="text-green-400 text-sm pt-1">
              Pipeline complete — navigate to Timeline or MITRE Heatmap to review results.
            </p>
            <NavLink
              to={`/incidents/${"INC-" + (correlationId ?? "").substring(0, 8).toUpperCase()}/report`}
              className="inline-block px-4 py-1.5 bg-green-800 hover:bg-green-700 rounded text-sm text-green-100 transition-colors focus:outline-none focus:ring-2 focus:ring-green-500 focus:ring-offset-1 focus:ring-offset-zinc-950"
            >
              View Report →
            </NavLink>
          </div>
        )}
        {hasError && (
          <p className="text-red-400 text-sm pt-1">
            A pipeline stage failed. Check backend logs or reload the scenario.
          </p>
        )}
        {isIdle && !correlationId && (
          <p className="text-gray-600 text-sm">No pipeline running. Upload a file or load a scenario above.</p>
        )}
      </section>

      {error && (
        <div className="border border-red-700 rounded p-3 text-red-400 text-sm">{error}</div>
      )}
    </div>
  );
}
