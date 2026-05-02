import { useState, useEffect, useRef } from "react";
import { Routes, Route, NavLink } from "react-router-dom";
import Dashboard from "./components/Dashboard/Dashboard";
import Timeline from "./components/Timeline/Timeline";
import MitreHeatmap from "./components/MitreHeatmap/MitreHeatmap";
import IrChat from "./components/IrChat/IrChat";
import ContainmentPanel from "./components/ContainmentPanel/ContainmentPanel";
import ReportDownload from "./components/ReportDownload/ReportDownload";
import ErrorBoundary from "./components/ErrorBoundary";
import { usePipelineStatus } from "./hooks/usePipelineStatus";
import {
  getTimeline,
  getNarrative,
  getClassification,
  getContainmentPlan,
} from "./api/client";

const STORAGE_KEY = "cyberim_active_incident_id";
const FALLBACK_INCIDENT_ID = "INC-DEMO-001";

export default function App() {
  // Keep the last viewed incident id so direct nav links survive a refresh.
  const [activeIncidentId, setActiveIncidentId] = useState<string>(
    () => localStorage.getItem(STORAGE_KEY) ?? FALLBACK_INCIDENT_ID
  );

  // Pipeline state is intentionally NOT restored from localStorage — a stale
  // correlation_id from a previous session would cause the backend to report
  // "all stages done" the moment the app loads, which is misleading. The
  // pipeline only runs after the user uploads logs or clicks the demo button.
  const [activeCorrelationId, setActiveCorrelationId] = useState<string | null>(null);
  const pipelineStatus = usePipelineStatus(activeCorrelationId);
  const classifyPrefetchedRef = useRef<string | null>(null);
  const narratePrefetchedRef = useRef<string | null>(null);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, activeIncidentId);
  }, [activeIncidentId]);

  // Split prefetch into two waves based on actual data dependencies:
  //
  //   Wave 1 — after classify:done  → Timeline, Heatmap, Containment
  //     All three only need the MITRE classification written by the classify
  //     step. They do NOT need the narrative, so there's no reason to wait.
  //     Containment fires its GPT-4o call here and caches the result, so the
  //     tab is instant by the time narrate finishes.
  //
  //   Wave 2 — after narrate:done   → Narrative (Report tab)
  //     The narrative is only written during the narrate step.
  const isClassifyDone = pipelineStatus.classify === "done";
  const isNarrateDone  = pipelineStatus.narrate  === "done";

  useEffect(() => {
    if (!isClassifyDone || classifyPrefetchedRef.current === activeIncidentId) return;
    classifyPrefetchedRef.current = activeIncidentId;
    const id = activeIncidentId;
    Promise.allSettled([
      getTimeline(id),
      getClassification(id),
      getContainmentPlan(id),
    ]).then(() => {
      console.debug("[prefetch wave-1] timeline + classification + containment cached for", id);
    });
  }, [isClassifyDone, activeIncidentId]);

  useEffect(() => {
    if (!isNarrateDone || narratePrefetchedRef.current === activeIncidentId) return;
    narratePrefetchedRef.current = activeIncidentId;
    const id = activeIncidentId;
    getNarrative(id).then(() => {
      console.debug("[prefetch wave-2] narrative cached for", id);
    }).catch(() => {/* each page handles its own error state */});
  }, [isNarrateDone, activeIncidentId]);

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
          <span className="hidden md:inline">
            <span className="inline-block w-2 h-2 rounded-full bg-htb-green mr-1.5 shadow-htb-glow animate-pulse" />
            AGENT ONLINE
          </span>
        </span>
      </nav>

      <main className="p-6 pt-[52px]">
        <ErrorBoundary>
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
        </ErrorBoundary>
      </main>
    </div>
  );
}
