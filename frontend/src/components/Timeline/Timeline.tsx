// TODO: S1-C3 - Build Timeline View: chronological events, MITRE color coding
import { useEffect, useState } from "react";
import { getTimeline, TimelineEvent } from "../../api/client";

const tacticColor: Record<string, string> = {
  "initial-access": "bg-red-800",
  execution: "bg-orange-700",
  "credential-access": "bg-yellow-700",
  "lateral-movement": "bg-purple-700",
  exfiltration: "bg-pink-800",
  default: "bg-gray-700",
};

interface Props {
  incidentId: string;
}

export default function Timeline({ incidentId }: Props) {
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [selected, setSelected] = useState<TimelineEvent | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getTimeline(incidentId)
      .then(setEvents)
      .finally(() => setLoading(false));
  }, [incidentId]);

  if (loading) return <p className="text-gray-500 text-sm">Loading timeline…</p>;

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-blue-400">Timeline</h1>
      <p className="text-xs text-gray-500">Incident: {incidentId}</p>

      <div className="space-y-2">
        {events.map((evt) => {
          const tactic = evt.mitre_tactic?.toLowerCase().replace(/ /g, "-") ?? "default";
          const color = tacticColor[tactic] ?? tacticColor.default;
          return (
            <button
              key={evt.event_id}
              onClick={() => setSelected(evt === selected ? null : evt)}
              className={`w-full text-left rounded p-3 border border-gray-700 hover:border-blue-500 ${
                selected?.event_id === evt.event_id ? "border-blue-500" : ""
              }`}
            >
              <div className="flex items-center gap-3 text-sm">
                <span className="text-gray-500 w-44 shrink-0">{evt.timestamp}</span>
                <span className={`px-2 py-0.5 rounded text-xs ${color}`}>
                  {evt.mitre_tactic ?? evt.event_type}
                </span>
                <span className="text-gray-300 truncate">
                  {evt.description ?? `${evt.source_system} — ${evt.event_type}`}
                </span>
                <span
                  className={`ml-auto text-xs px-1.5 py-0.5 rounded ${
                    evt.severity === "critical"
                      ? "bg-red-700"
                      : evt.severity === "high"
                      ? "bg-orange-700"
                      : evt.severity === "medium"
                      ? "bg-yellow-700"
                      : "bg-gray-700"
                  }`}
                >
                  {evt.severity}
                </span>
              </div>

              {selected?.event_id === evt.event_id && (
                <div className="mt-3 text-xs text-gray-400 space-y-1 border-t border-gray-700 pt-2">
                  <p><span className="text-gray-500">event_id:</span> {evt.event_id}</p>
                  <p><span className="text-gray-500">technique:</span> {evt.mitre_technique ?? "—"}</p>
                  <p><span className="text-gray-500">confidence:</span> {evt.confidence ?? "—"}</p>
                  {evt.entities && (
                    <p><span className="text-gray-500">entities:</span> {JSON.stringify(evt.entities)}</p>
                  )}
                  {evt.tags && evt.tags.length > 0 && (
                    <p><span className="text-gray-500">tags:</span> {evt.tags.join(", ")}</p>
                  )}
                </div>
              )}
            </button>
          );
        })}
      </div>

      {events.length === 0 && (
        <p className="text-gray-500 text-sm">No events found. Upload logs from the Dashboard first.</p>
      )}
    </div>
  );
}
