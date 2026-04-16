// TODO: S2-C1 - Build MITRE Heatmap: ATT&CK matrix visualization, confidence color intensity
import { useEffect, useState } from "react";
import { getNarrative, MitreTimelineEntry } from "../../api/client";

interface Props {
  incidentId: string;
}

const TACTICS_ORDER = [
  "Reconnaissance",
  "Resource Development",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
];

function confidenceToBg(confidence: number): string {
  if (confidence >= 0.8) return "bg-red-600";
  if (confidence >= 0.5) return "bg-orange-600";
  if (confidence > 0) return "bg-yellow-700";
  return "bg-gray-800";
}

export default function MitreHeatmap({ incidentId }: Props) {
  const [entries, setEntries] = useState<MitreTimelineEntry[]>([]);
  const [selected, setSelected] = useState<MitreTimelineEntry | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getNarrative(incidentId)
      .then((n) => setEntries(n.mitre_timeline))
      .finally(() => setLoading(false));
  }, [incidentId]);

  const byTactic = new Map<string, MitreTimelineEntry[]>();
  for (const e of entries) {
    const t = e.tactic;
    if (!byTactic.has(t)) byTactic.set(t, []);
    byTactic.get(t)!.push(e);
  }

  if (loading) return <p className="text-gray-500 text-sm">Loading MITRE heatmap…</p>;

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold text-blue-400">MITRE ATT&CK Heatmap</h1>
      <p className="text-xs text-gray-500">
        Color intensity = confidence. Click a technique to see details.
      </p>

      <div className="grid grid-cols-7 gap-2">
        {TACTICS_ORDER.map((tactic) => {
          const techs = byTactic.get(tactic) ?? [];
          return (
            <div key={tactic} className="space-y-1">
              <div className="text-xs font-semibold text-gray-400 truncate" title={tactic}>
                {tactic}
              </div>
              {techs.length === 0 ? (
                <div className="h-8 rounded bg-gray-800 text-xs text-gray-600 flex items-center justify-center">
                  —
                </div>
              ) : (
                techs.map((e) => (
                  <button
                    key={e.technique_id}
                    onClick={() => setSelected(selected?.technique_id === e.technique_id ? null : e)}
                    className={`w-full h-8 rounded text-xs text-white truncate px-1 ${confidenceToBg(
                      e.confidence
                    )} hover:opacity-80`}
                    title={`${e.technique_id} — ${e.technique_name} (${Math.round(e.confidence * 100)}%)`}
                  >
                    {e.technique_id}
                  </button>
                ))
              )}
            </div>
          );
        })}
      </div>

      {selected && (
        <div className="border border-blue-700 rounded p-4 text-sm space-y-1">
          <p className="font-semibold text-blue-300">
            {selected.technique_id} — {selected.technique_name}
          </p>
          <p className="text-gray-400">{selected.description}</p>
          <p className="text-gray-500">
            Confidence:{" "}
            <span className="text-white">{Math.round(selected.confidence * 100)}%</span>
          </p>
          <p className="text-gray-500">
            Timestamp: <span className="text-white">{selected.timestamp}</span>
          </p>
        </div>
      )}

      {entries.length === 0 && (
        <p className="text-gray-500 text-sm">
          No MITRE data available. Run the full pipeline first.
        </p>
      )}
    </div>
  );
}
