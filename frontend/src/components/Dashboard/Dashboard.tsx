import { useEffect, useRef, useState } from "react";
import { NavLink } from "react-router-dom";
import { ingestLogs, orchestrate, setMockScenario } from "../../api/client";
import { INITIAL_STATUS, PipelineStatusMap } from "../../hooks/usePipelineStatus";
import demoEvents from "../../mock/demo-events.json";
import phishingDemoEvents from "../../mock/phishing-demo-events.json";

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
  const [submittingSource, setSubmittingSource] = useState<"file" | "rdp" | "phishing" | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  // Idempotency guard: prevents StrictMode double-mount from firing the pipeline twice.
  const submittedRef = useRef(false);
  // Lets us abort the in-flight POST /orchestrate request when the user cancels.
  const orchestrateAbortRef = useRef<AbortController | null>(null);

  async function submitEvents(events: unknown[], sourceSystem: string, source: "file" | "rdp" | "phishing") {
    if (submittedRef.current) return;
    submittedRef.current = true;
    setError(null);
    setCorrelationId(null);
    setSubmitting(true);
    setSubmittingSource(source);
    try {
      const result = await ingestLogs({ source_system: sourceSystem, events });
      setCorrelationId(result.correlation_id);

      // Derive incident_id immediately (deterministic) so nav links update without waiting for pipeline.
      const incidentId = "INC-" + result.correlation_id.substring(0, 8).toUpperCase();
      onIncidentReady(incidentId);

      // Fire-and-forget: start the analysis pipeline. Status polling handles progress display.
      // Do NOT .catch() here — orchestrate() is a true fire-and-forget; errors surface
      // via the status polling as an "error" stage, not as a banner on this page.
      const controller = new AbortController();
      orchestrateAbortRef.current = controller;
      orchestrate(result.correlation_id, controller.signal);
    } catch (err) {
      setError(String(err));
      setSubmittingSource(null);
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
      await submitEvents(events, "", "file");
    } catch (err) {
      setError(`Failed to parse file: ${String(err)}`);
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function handleLoadRdpDemo() {
    setMockScenario("rdp");
    await submitEvents(demoEvents, "WindowsSecurity", "rdp");
  }

  async function handleLoadPhishingDemo() {
    setMockScenario("phishing");
    await submitEvents(phishingDemoEvents, "WindowsSecurity", "phishing");
  }

  function handleReset() {
    // Abort the in-flight orchestrate request (best-effort — backend may keep
    // running until its own timeout; no server-side cancel endpoint exists).
    orchestrateAbortRef.current?.abort();
    orchestrateAbortRef.current = null;
    submittedRef.current = false;
    setSubmitting(false);
    setSubmittingSource(null);
    setCorrelationId(null);
    setError(null);
  }

  const isRunning = Object.values(pipelineStatus).some((s) => s === "running");
  const isDone = pipelineStatus.narrate === "done";
  const hasError = Object.values(pipelineStatus).some((s) => s === "error");

  // Clear the active source once the pipeline finishes or errors.
  useEffect(() => {
    if (isDone || hasError) setSubmittingSource(null);
  }, [isDone, hasError]);
  const isIdle = pipelineStatus === INITIAL_STATUS || Object.values(pipelineStatus).every((s) => s === "idle");

  // Show ingest=running from the moment the user submits until the polled
  // status reports something other than "idle" for that stage. Without this,
  // the ingest row flickers idle→done because the upload/POST /ingest finishes
  // before the first GET /ingest/status poll returns.
  const ingestPendingPoll = !!correlationId && pipelineStatus.ingest === "idle";
  const showIngestRunning = submitting || ingestPendingPoll;
  const displayStatus: PipelineStatusMap = showIngestRunning
    ? { ...pipelineStatus, ingest: "running" }
    : pipelineStatus;
  // "In progress" = either pre-correlation_id submit phase, or the polling
  // hook reports any stage as running, or we still have an unfinished run.
  const inProgress = submitting || isRunning || (!!correlationId && !isDone && !hasError);

  return (
    <div className="max-w-2xl space-y-6">
      <h1 className="text-2xl font-bold htb-accent uppercase tracking-wider">Dashboard</h1>

      {/* Log upload */}
      <section className="border border-htb-border rounded p-4 space-y-3">
        <h2 className="font-semibold text-gray-100">Upload log file</h2>
        <div className="flex items-center gap-3">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json"
            disabled={inProgress}
            onChange={handleFileUpload}
            className="hidden"
          />
          <button
            type="button"
            disabled={inProgress}
            onClick={() => fileInputRef.current?.click()}
            className="htb-btn-primary disabled:opacity-40 focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
          >
            {submittingSource === "file" ? (
              <>
                <span className="animate-spin inline-block w-3 h-3 border border-htb-bg border-t-transparent rounded-full" />
                Running…
              </>
            ) : (
              <>Choose File</>
            )}
          </button>
        </div>
        <p className="text-xs text-gray-100">
          JSON array of raw log events. Source system is detected automatically. See <code>data/demo-scenario/raw/</code> for examples.
        </p>
      </section>

      {/* Scenario selector */}
      <section className="border border-htb-border rounded p-4 space-y-4">
        <h2 className="font-semibold text-gray-100">Or load a pre-built scenario</h2>
        <div className="flex flex-col gap-4">

          {/* RDP scenario */}
          <div className="flex-1 space-y-2">
            <button
              onClick={handleLoadRdpDemo}
              disabled={inProgress}
              className="htb-btn-primary disabled:opacity-40 focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
            >
              {submittingSource === "rdp" ? (
                <>
                  <span className="animate-spin inline-block w-3 h-3 border border-htb-bg border-t-transparent rounded-full" />
                  Running…
                </>
              ) : (
                <>▶ RDP Lateral Movement (demo)</>
              )}
            </button>
            <p className="text-xs text-gray-100">
              5-stage RDP intrusion: valid-account access → PowerShell execution → LSASS
              credential dump → lateral movement to database server → data exfiltration.
            </p>
          </div>
          <div className="h-2" />
          {/* Phishing scenario */}
          <div className="flex-1 space-y-2">
            <button
              onClick={handleLoadPhishingDemo}
              disabled={inProgress}
              className="htb-btn-primary disabled:opacity-40 focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
            >
              {submittingSource === "phishing" ? (
                <>
                  <span className="animate-spin inline-block w-3 h-3 border border-htb-bg border-t-transparent rounded-full" />
                  Running…
                </>
              ) : (
                <>▶ Phishing + Macro Execution (demo)</>
              )}
            </button>
            <p className="text-xs text-gray-100">
              5-stage phishing chain: spearphishing attachment → macro stager download →
              scheduled task persistence → Finance share discovery → cloud exfiltration.
            </p>
          </div>

        </div>

        {(inProgress || (correlationId && !isIdle)) && (
          <button
            onClick={handleReset}
            className={
              inProgress
                ? "px-3 py-1.5 rounded text-xs font-semibold uppercase tracking-wider bg-red-900/40 text-red-300 border border-red-700 hover:bg-red-900/70 hover:text-red-100 transition-colors focus:outline-none focus:ring-2 focus:ring-red-500 focus:ring-offset-1 focus:ring-offset-htb-bg"
                : "htb-btn-ghost focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
            }
          >
            {inProgress ? "Cancel" : "Reset"}
          </button>
        )}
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
            const s = displayStatus[stage];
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

        {isDone && (
          <div className="space-y-2">
            <p className="text-green-400 text-sm pt-1">
              Pipeline complete — navigate to Timeline or MITRE Heatmap to review results.
            </p>
            <NavLink
              to={`/incidents/${"INC-" + (correlationId ?? "").substring(0, 8).toUpperCase()}/report`}
              className="inline-block px-4 py-1.5 bg-green-800 hover:bg-green-700 rounded text-sm text-green-100 transition-colors focus:outline-none focus:ring-2 focus:ring-green-500 focus:ring-offset-1 focus:ring-offset-htb-bg"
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
          <p className="text-htb-muted text-sm">No pipeline running. Upload a file or load a scenario above.</p>
        )}
      </section>

      {error && (
        <div className="border border-red-700 rounded p-3 text-red-400 text-sm">{error}</div>
      )}
    </div>
  );
}
