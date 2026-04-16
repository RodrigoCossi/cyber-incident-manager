// TODO: S1-C2 - Build Dashboard view: log upload, scenario selector, pipeline status
import { useState } from "react";
import { ingestLogs } from "../../api/client";

interface PipelineStatus {
  ingest: "idle" | "running" | "done" | "error";
  correlate: "idle" | "running" | "done" | "error";
  classify: "idle" | "running" | "done" | "error";
  narrate: "idle" | "running" | "done" | "error";
}

const INITIAL_STATUS: PipelineStatus = {
  ingest: "idle",
  correlate: "idle",
  classify: "idle",
  narrate: "idle",
};

const statusColor: Record<string, string> = {
  idle: "text-gray-500",
  running: "text-yellow-400 animate-pulse",
  done: "text-green-400",
  error: "text-red-400",
};

export default function Dashboard() {
  const [status, setStatus] = useState<PipelineStatus>(INITIAL_STATUS);
  const [correlationId, setCorrelationId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setStatus({ ...INITIAL_STATUS, ingest: "running" });
    try {
      const text = await file.text();
      const events = JSON.parse(text);
      const result = await ingestLogs(events);
      setCorrelationId(result.correlation_id);
      setStatus({ ingest: "done", correlate: "running", classify: "idle", narrate: "idle" });
      // TODO: S2-B3 — Poll orchestrator status for correlate → classify → narrate
    } catch (err) {
      setError(String(err));
      setStatus((s) => ({ ...s, ingest: "error" }));
    }
  }

  return (
    <div className="max-w-2xl space-y-6">
      <h1 className="text-2xl font-bold text-blue-400">Dashboard</h1>

      {/* Log upload */}
      <div className="border border-gray-700 rounded p-4 space-y-3">
        <h2 className="font-semibold text-gray-300">Upload Log File</h2>
        <input
          type="file"
          accept=".json"
          onChange={handleUpload}
          className="text-sm text-gray-400 file:mr-3 file:py-1 file:px-3 file:rounded file:border-0 file:bg-blue-700 file:text-white hover:file:bg-blue-600"
        />
        <p className="text-xs text-gray-500">
          Accepts a JSON array of raw log events. See <code>data/demo-scenario/</code> for examples.
        </p>
      </div>

      {/* Scenario selector — TODO: S1-C2 */}
      <div className="border border-gray-700 rounded p-4 space-y-2">
        <h2 className="font-semibold text-gray-300">Or load demo scenario</h2>
        <button className="px-4 py-1.5 bg-gray-700 rounded text-sm hover:bg-gray-600">
          RDP Lateral Movement (demo)
        </button>
        <p className="text-xs text-gray-500">TODO: S1-C2 — wire up scenario pre-loader</p>
      </div>

      {/* Pipeline status */}
      <div className="border border-gray-700 rounded p-4 space-y-2">
        <h2 className="font-semibold text-gray-300">Pipeline Status</h2>
        {correlationId && (
          <p className="text-xs text-gray-500">Correlation ID: <code>{correlationId}</code></p>
        )}
        {(["ingest", "correlate", "classify", "narrate"] as const).map((step) => (
          <div key={step} className="flex items-center gap-3 text-sm">
            <span className="w-24 capitalize text-gray-400">{step}</span>
            <span className={statusColor[status[step]]}>{status[step]}</span>
          </div>
        ))}
      </div>

      {error && (
        <div className="border border-red-700 rounded p-3 text-red-400 text-sm">{error}</div>
      )}
    </div>
  );
}
