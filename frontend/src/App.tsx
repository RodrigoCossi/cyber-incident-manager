import { useState, useEffect } from "react";
import { Routes, Route, NavLink } from "react-router-dom";
import Dashboard from "./components/Dashboard/Dashboard";
import Timeline from "./components/Timeline/Timeline";
import MitreHeatmap from "./components/MitreHeatmap/MitreHeatmap";
import IrChat from "./components/IrChat/IrChat";
import ContainmentPanel from "./components/ContainmentPanel/ContainmentPanel";
import ReportDownload from "./components/ReportDownload/ReportDownload";
import ErrorBoundary from "./components/ErrorBoundary";

const STORAGE_KEY = "cyberim_active_incident_id";
const FALLBACK_INCIDENT_ID = "INC-DEMO-001";

export default function App() {
  const [activeIncidentId, setActiveIncidentId] = useState<string>(
    () => localStorage.getItem(STORAGE_KEY) ?? FALLBACK_INCIDENT_ID
  );

  // Persist every change so the correct incident survives page refreshes
  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, activeIncidentId);
  }, [activeIncidentId]);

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
        <span className="ml-auto text-[10px] text-htb-muted hidden md:inline">
          <span className="inline-block w-2 h-2 rounded-full bg-htb-green mr-1.5 shadow-htb-glow animate-pulse" />
          AGENT ONLINE
        </span>
      </nav>

      <main className="p-6 pt-[52px]">
        <ErrorBoundary>
          <Routes>
            <Route path="/" element={<Dashboard onIncidentReady={setActiveIncidentId} />} />
            <Route path="/incidents/:id/timeline" element={<Timeline incidentId={activeIncidentId} />} />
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
