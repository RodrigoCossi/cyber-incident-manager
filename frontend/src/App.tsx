import { useState, useEffect, useCallback, lazy, Suspense } from "react";
import { Routes, Route, NavLink, useNavigate } from "react-router-dom";
import Dashboard from "./components/Dashboard/Dashboard";
import { usePipelineStatus } from "./hooks/usePipelineStatus";
import { clearCache } from "./api/client";

// Lazy-load route components so the initial bundle only includes Dashboard.
// Each tab chunk is fetched on first navigation (~50–150 ms once, then cached by browser).
const Timeline = lazy(() => import("./components/Timeline/Timeline"));
const MitreHeatmap = lazy(() => import("./components/MitreHeatmap/MitreHeatmap"));
const IrChat = lazy(() => import("./components/IrChat/IrChat"));
const ContainmentPanel = lazy(() => import("./components/ContainmentPanel/ContainmentPanel"));
const ReportDownload = lazy(() => import("./components/ReportDownload/ReportDownload"));
const ErrorBoundary = lazy(() => import("./components/ErrorBoundary"));

const STORAGE_KEY = "cyberim_active_incident_id";
const CORRELATION_KEY = "cyberim_active_correlation_id";
const FALLBACK_INCIDENT_ID = "INC-DEMO-001";

export default function App() {
  const navigate = useNavigate();
  const [activeIncidentId, setActiveIncidentId] = useState<string>(
    () => localStorage.getItem(STORAGE_KEY) ?? FALLBACK_INCIDENT_ID
  );

  // Lifted to App so pipeline polling survives tab navigation. The backend
  // /orchestrate call is fire-and-forget, but we still need to keep polling
  // status while the user is on Timeline / MITRE / etc.
  const [activeCorrelationId, setActiveCorrelationId] = useState<string | null>(
    () => localStorage.getItem(CORRELATION_KEY)
  );
  const pipelineStatus = usePipelineStatus(activeCorrelationId);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, activeIncidentId);
  }, [activeIncidentId]);

  useEffect(() => {
    if (activeCorrelationId) localStorage.setItem(CORRELATION_KEY, activeCorrelationId);
    else localStorage.removeItem(CORRELATION_KEY);
  }, [activeCorrelationId]);

  /** Reset to a clean slate — wipes localStorage + in-memory cache, navigates to Dashboard. */
  const handleNewIncident = useCallback(() => {
    localStorage.removeItem(STORAGE_KEY);
    localStorage.removeItem(CORRELATION_KEY);
    clearCache();
    setActiveIncidentId(FALLBACK_INCIDENT_ID);
    setActiveCorrelationId(null);
    navigate("/");
  }, [navigate]);

  const isPipelineRunning = Object.values(pipelineStatus).some((s) => s === "running");

  const navItems = [
    { path: "/", label: "Dashboard" },
    { path: `/incidents/${activeIncidentId}/timeline`, label: "Timeline" },
    { path: `/incidents/${activeIncidentId}/heatmap`, label: "MITRE Heatmap" },
    { path: `/incidents/${activeIncidentId}/chat`, label: "IR Assistant" },
    { path: `/incidents/${activeIncidentId}/containment`, label: "Containment" },
    { path: `/incidents/${activeIncidentId}/report`, label: "Report" },
  ];

  return (
    <div className="min-h-screen bg-black text-gray-200 font-mono">
      <nav className="bg-htb-bg border-b border-htb-border px-6 py-3 flex flex-wrap gap-x-6 gap-y-2 items-center text-sm fixed top-0 left-0 right-0 z-30">
        <span className="font-bold tracking-widest mr-4 htb-accent">
          <span className="text-htb-green">{"<"}</span>CyberIM<span className="text-htb-green">{"/>"}</span>
        </span>
        {navItems.map(({ path, label }) => (
          <NavLink
            key={path}
            to={path}
            end={path === "/"}
            className={({ isActive }) =>
              isActive
                ? "text-htb-green border-b border-htb-green pb-0.5 transition-colors duration-150 uppercase tracking-wider text-xs"
                : "text-htb-muted hover:text-gray-100 transition-colors duration-150 uppercase tracking-wider text-xs"
            }
          >
            {label}
          </NavLink>
        ))}
        <span className="ml-auto flex items-center gap-3 text-[10px] text-htb-muted">
          {isPipelineRunning && (
            <span className="flex items-center gap-1.5 text-yellow-400">
              <span className="inline-block w-2 h-2 rounded-full bg-yellow-400 animate-pulse" />
              PIPELINE RUNNING
            </span>
          )}
          <button
            onClick={handleNewIncident}
            title="Clear current incident and start fresh"
            className="uppercase tracking-wider text-[10px] text-htb-muted hover:text-htb-green border border-htb-border hover:border-htb-green px-2 py-0.5 rounded transition-colors duration-150"
          >
            New Incident
          </button>
          <span className="hidden md:inline">
            <span className="inline-block w-2 h-2 rounded-full bg-htb-green mr-1.5 shadow-htb-glow animate-pulse" />
            AGENT ONLINE
          </span>
        </span>
      </nav>

      <main className="p-6 pt-[52px]">
        <Suspense fallback={<div className="text-htb-muted text-sm pt-8">Loading…</div>}>
          <Routes>
            <Route
              path="/"
              element={
                <Dashboard
                  onIncidentReady={setActiveIncidentId}
                  correlationId={activeCorrelationId}
                  setCorrelationId={setActiveCorrelationId}
                  pipelineStatus={pipelineStatus}
                />
              }
            />
            <Route
              path="/incidents/:id/timeline"
              element={<Timeline incidentId={activeIncidentId} pipelineRunning={isPipelineRunning} />}
            />
            <Route path="/incidents/:id/heatmap" element={<MitreHeatmap incidentId={activeIncidentId} />} />
            <Route path="/incidents/:id/chat" element={<IrChat incidentId={activeIncidentId} />} />
            <Route path="/incidents/:id/containment" element={<ContainmentPanel incidentId={activeIncidentId} />} />
            <Route path="/incidents/:id/report" element={<ReportDownload incidentId={activeIncidentId} />} />
          </Routes>
        </Suspense>
      </main>
    </div>
  );
}
