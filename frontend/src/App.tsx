import { useState, useEffect } from "react";
import { Routes, Route, NavLink } from "react-router-dom";
import Dashboard from "./components/Dashboard/Dashboard";
import Timeline from "./components/Timeline/Timeline";
import MitreHeatmap from "./components/MitreHeatmap/MitreHeatmap";
import IrChat from "./components/IrChat/IrChat";
import ContainmentPanel from "./components/ContainmentPanel/ContainmentPanel";
import ReportDownload from "./components/ReportDownload/ReportDownload";

const STORAGE_KEY = "cyberim_active_incident_id";
// Real incident known to have a narrative in Cosmos DB (used when localStorage is empty)
const FALLBACK_INCIDENT_ID = "INC-D5C6674B";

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
    <div className="min-h-screen bg-gray-950 text-gray-100 font-mono">
      <nav className="bg-gray-900 border-b border-gray-700 px-6 py-3 flex gap-6 text-sm">
        <span className="font-bold text-blue-400 mr-4">CyberIM</span>
        {navItems.map(({ path, label }) => (
          <NavLink
            key={path}
            to={path}
            end={path === "/"}
            className={({ isActive }) =>
              isActive ? "text-blue-400 underline" : "text-gray-400 hover:text-gray-100"
            }
          >
            {label}
          </NavLink>
        ))}
      </nav>

      <main className="p-6">
        <Routes>
          <Route path="/" element={<Dashboard onIncidentReady={setActiveIncidentId} />} />
          <Route path="/incidents/:id/timeline" element={<Timeline incidentId={activeIncidentId} />} />
          <Route path="/incidents/:id/heatmap" element={<MitreHeatmap incidentId={activeIncidentId} />} />
          <Route path="/incidents/:id/chat" element={<IrChat incidentId={activeIncidentId} />} />
          <Route path="/incidents/:id/containment" element={<ContainmentPanel incidentId={activeIncidentId} />} />
          <Route path="/incidents/:id/report" element={<ReportDownload incidentId={activeIncidentId} />} />
        </Routes>
      </main>
    </div>
  );
}
