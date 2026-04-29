import { useEffect, useRef, useState } from "react";
import {
  getNarrative,
  getClassification,
  MitreTimelineEntry,
  ClassificationStep,
  SigmaRuleMatch,
} from "../../api/client";

// All 14 ATT&CK tactics in order, keyed with kebab-case to match API data
const TACTIC_DEFS: Array<{ key: string; label: string; short: string; headerColor: string }> = [
  { key: "reconnaissance",        label: "Reconnaissance",       short: "Recon",       headerColor: "text-gray-200 border-gray-600" },
  { key: "resource-development",  label: "Resource Development",  short: "Res Dev",     headerColor: "text-gray-200 border-gray-600" },
  { key: "initial-access",        label: "Initial Access",        short: "Init Access", headerColor: "text-red-400 border-red-700" },
  { key: "execution",             label: "Execution",             short: "Exec",        headerColor: "text-orange-400 border-orange-700" },
  { key: "persistence",           label: "Persistence",           short: "Persist",     headerColor: "text-teal-400 border-teal-700" },
  { key: "privilege-escalation",  label: "Privilege Escalation",  short: "Priv Esc",    headerColor: "text-green-400 border-green-700" },
  { key: "defense-evasion",       label: "Defense Evasion",       short: "Def Evasion", headerColor: "text-lime-400 border-lime-700" },
  { key: "credential-access",     label: "Credential Access",     short: "Cred Access", headerColor: "text-yellow-400 border-yellow-700" },
  { key: "discovery",             label: "Discovery",             short: "Discovery",   headerColor: "text-sky-400 border-sky-700" },
  { key: "lateral-movement",      label: "Lateral Movement",      short: "Lat Move",    headerColor: "text-purple-400 border-purple-700" },
  { key: "collection",            label: "Collection",            short: "Collection",  headerColor: "text-indigo-400 border-indigo-700" },
  { key: "command-and-control",   label: "Command & Control",     short: "C2",          headerColor: "text-violet-400 border-violet-700" },
  { key: "exfiltration",          label: "Exfiltration",          short: "Exfil",       headerColor: "text-pink-400 border-pink-700" },
  { key: "impact",                label: "Impact",                short: "Impact",      headerColor: "text-rose-400 border-rose-700" },
];

function confidenceBg(confidence: number): string {
  if (confidence >= 0.8) return "bg-red-600 hover:bg-red-500";
  if (confidence >= 0.5) return "bg-orange-500 hover:bg-orange-400";
  if (confidence > 0)    return "bg-yellow-600 hover:bg-yellow-500";
  return "bg-gray-700 hover:bg-gray-600";
}

function confidenceText(confidence: number): string {
  if (confidence >= 0.8) return "text-green-400";
  if (confidence >= 0.5) return "text-yellow-400";
  return "text-red-400";
}

// Internal merged type combining narrative + classification data for the detail panel
interface HeatmapEntry {
  technique_id: string;
  technique_name: string;
  tactic: string;
  confidence: number;
  description: string;
  timestamp: string;
  rationale?: string;
  missing_evidence?: string[];
  sigma_matches?: SigmaRuleMatch[];
}

function formatTimestamp(iso: string): string {
  const d = new Date(iso);
  return (
    d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }) +
    " UTC · " +
    d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" })
  );
}

function ConfidenceBar({ value }: { value: number }) {
  const pct = Math.round(value * 100);
  const barColor = value >= 0.8 ? "bg-green-500" : value >= 0.5 ? "bg-yellow-500" : "bg-red-500";
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1.5 bg-gray-700 rounded-full overflow-hidden">
        <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-xs text-gray-200 w-8 text-right font-mono">{pct}%</span>
    </div>
  );
}

interface Props {
  incidentId: string;
}

export default function MitreHeatmap({ incidentId }: Props) {
  const [entries, setEntries] = useState<HeatmapEntry[]>([]);
  const [selected, setSelected] = useState<HeatmapEntry | null>(null);
  const [overallConfidence, setOverallConfidence] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notReady, setNotReady] = useState(false);
  const retryRef = useRef<ReturnType<typeof setInterval> | null>(null);

  function stopRetry() {
    if (retryRef.current !== null) { clearInterval(retryRef.current); retryRef.current = null; }
  }

  useEffect(() => {
    setLoading(true);
    setError(null);
    setNotReady(false);
    stopRetry();

    async function load() {
      try {
        const [narrative, classification] = await Promise.all([
          getNarrative(incidentId),
          getClassification(incidentId),
        ]);

        stopRetry();
        setNotReady(false);
        setOverallConfidence(classification.overall_confidence);

        // Index classification steps by technique_id for O(1) lookup
        const stepByTechnique = new Map<string, ClassificationStep>();
        for (const step of classification.steps) {
          stepByTechnique.set(step.technique_id, step);
        }

        // Associate sigma rules with techniques via evidence_event_id overlap
        const sigmaByTechnique = new Map<string, SigmaRuleMatch[]>();
        for (const rule of (classification.sigma_rule_matches ?? [])) {
          for (const [techId, step] of stepByTechnique.entries()) {
            if (rule.matched_event_ids.some((id) => step.evidence_event_ids?.includes(id))) {
              if (!sigmaByTechnique.has(techId)) sigmaByTechnique.set(techId, []);
              sigmaByTechnique.get(techId)!.push(rule);
            }
          }
        }

        const merged: HeatmapEntry[] = narrative.mitre_timeline.map(
          (n: MitreTimelineEntry) => {
            const step = stepByTechnique.get(n.technique_id);
            // Normalize tactic to kebab-case ("Initial Access" → "initial-access")
            const tactic = n.tactic.toLowerCase().replace(/\s+/g, "-");
            return {
              technique_id: n.technique_id,
              technique_name: n.technique_name,
              tactic,
              confidence: n.confidence,
              description: n.description,
              timestamp: n.timestamp,
              rationale: step?.rationale,
              missing_evidence: step?.missing_evidence,
              sigma_matches: sigmaByTechnique.get(n.technique_id),
            };
          }
        );

        setEntries(merged);
        setLoading(false);
      } catch (err) {
        const is404 = err instanceof Error && err.message.includes("404");
        if (is404) {
          setNotReady(true);
          setLoading(false);
          if (retryRef.current === null) retryRef.current = setInterval(load, 2000);
        } else {
          stopRetry();
          setError("Failed to load MITRE heatmap data.");
          setLoading(false);
        }
      }
    }
    load();
    return stopRetry;
  }, [incidentId]);

  // Group by tactic key (already kebab-case from API)
  const byTactic = new Map<string, HeatmapEntry[]>();
  for (const e of entries) {
    if (!byTactic.has(e.tactic)) byTactic.set(e.tactic, []);
    byTactic.get(e.tactic)!.push(e);
  }

  if (loading) {
    return (
      <div className="space-y-4 animate-pulse">
        <div className="h-8 w-56 bg-htb-surface-2 rounded" />
        <div className="h-4 w-72 bg-htb-surface-2 rounded" />
        <div className="h-28 bg-htb-surface-2 rounded mt-4" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="text-red-400 border border-red-800 rounded p-4 text-sm">{error}</div>
    );
  }

  if (notReady) {
    return (
      <div className="border border-htb-border rounded p-6 text-center space-y-3">
        <p className="text-yellow-400 text-sm animate-pulse">
          ◉ Pipeline is still processing — waiting for narrate step to complete…
        </p>
        <p className="text-htb-muted text-xs">Heatmap will load automatically. This usually takes 1–3 minutes.</p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold htb-accent uppercase tracking-wider">MITRE ATT&amp;CK Heatmap</h1>
          <p className="text-xs text-gray-100 mt-0.5">Incident {incidentId}</p>
        </div>
        {overallConfidence !== null && (
          <div className="text-right">
            <p className="text-xs text-gray-100">Overall confidence</p>
            <p className={`text-2xl font-bold font-mono ${confidenceText(overallConfidence)}`}>
              {Math.round(overallConfidence * 100)}%
            </p>
          </div>
        )}
      </div>

      {/* Summary stats */}
      <div className="flex flex-wrap gap-3 text-xs text-gray-200">
        <span>
          <span className="text-white font-semibold">{entries.length}</span>{" "}
          technique{entries.length !== 1 ? "s" : ""} detected
        </span>
        <span className="text-gray-700">·</span>
        <span>
          <span className="text-white font-semibold">{byTactic.size}</span>{" "}
          tactic{byTactic.size !== 1 ? "s" : ""} covered
        </span>
        <span className="text-gray-700">·</span>
        <span>Click a cell to drill down</span>
      </div>

      {/* ATT&CK Matrix */}
      <div className="overflow-x-auto pb-1">
        <div style={{ minWidth: "1260px" }}>
          {/* Tactic header row */}
          <div className="grid grid-cols-14 gap-1" style={{ display: "grid", gridTemplateColumns: "repeat(14, minmax(86px, 1fr))", gap: "4px" }}>
            {TACTIC_DEFS.map((td) => {
              const detected = byTactic.has(td.key);
              return (
                <div
                  key={td.key}
                  className={`text-center py-1.5 px-1 border-b-2 text-xs font-semibold leading-tight ${
                    detected ? td.headerColor : "text-gray-700 border-gray-800"
                  }`}
                  title={td.label}
                >
                  {td.label}
                </div>
              );
            })}
          </div>

          {/* Technique cells row */}
          <div
            className="mt-1"
            style={{ display: "grid", gridTemplateColumns: "repeat(14, minmax(86px, 1fr))", gap: "4px" }}
          >
            {TACTIC_DEFS.map((td) => {
              const techs = byTactic.get(td.key) ?? [];
              if (techs.length === 0) {
                return (
                  <div
                    key={td.key}
                    className="rounded bg-black border border-htb-border/30 flex items-center justify-center text-gray-700 text-xs"
                    style={{ minHeight: "72px" }}
                  >
                    —
                  </div>
                );
              }
              return (
                <div key={td.key} className="space-y-1">
                  {techs.map((e) => {
                    const isSelected = selected?.technique_id === e.technique_id;
                    return (
                      <button
                        key={e.technique_id}
                        onClick={() => setSelected(isSelected ? null : e)}
                        className={`w-full rounded text-white px-1.5 py-2 text-left transition-all focus:outline-none focus:ring-2 focus:ring-blue-300 focus:ring-offset-1 focus:ring-offset-htb-bg ${confidenceBg(
                          e.confidence
                        )} ${isSelected ? "ring-2 ring-white ring-offset-1 ring-offset-htb-bg" : ""}`}
                        style={{ minHeight: "72px" }}
                        title={`${e.technique_id} — ${e.technique_name} (${Math.round(e.confidence * 100)}%)`}
                      >
                        <div className="font-mono font-bold text-xs leading-tight">{e.technique_id}</div>
                        <div className="text-xs mt-0.5 leading-snug opacity-90 break-words">{e.technique_name}</div>
                        <div className="font-mono text-xs mt-1.5 opacity-80">{Math.round(e.confidence * 100)}%</div>
                      </button>
                    );
                  })}
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Legend */}
      <div className="flex flex-wrap gap-4 text-xs text-gray-100">
        <span className="flex items-center gap-1.5">
          <span className="w-3.5 h-3.5 rounded bg-red-600 inline-block shrink-0" />
          High ≥80%
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-3.5 h-3.5 rounded bg-orange-500 inline-block shrink-0" />
          Medium ≥50%
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-3.5 h-3.5 rounded bg-yellow-600 inline-block shrink-0" />
          Low &lt;50%
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-3.5 h-3.5 rounded bg-htb-surface-2 border border-htb-border inline-block shrink-0" />
          Not detected
        </span>
      </div>

      {/* Drill-down detail panel */}
      {selected && (
        <div className="border border-htb-green/40 bg-htb-surface rounded-lg p-5 space-y-4">
          {/* Technique header */}
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="font-mono font-bold text-blue-300 text-lg leading-tight">
                {selected.technique_id}
              </p>
              <p className="text-white font-semibold text-base mt-0.5">{selected.technique_name}</p>
              <p className="text-gray-100 text-xs mt-0.5 capitalize">
                {selected.tactic.replace(/-/g, " ")}
              </p>
            </div>
            <div className="text-right shrink-0">
              <p className={`text-2xl font-bold font-mono ${confidenceText(selected.confidence)}`}>
                {Math.round(selected.confidence * 100)}%
              </p>
              <p className="text-xs text-gray-100">confidence</p>
            </div>
          </div>

          {/* Confidence bar */}
          <ConfidenceBar value={selected.confidence} />

          {/* Detection description */}
          <div>
            <p className="text-gray-200 text-xs font-semibold uppercase tracking-wider mb-1">Detection</p>
            <p className="text-gray-200 text-sm">{selected.description}</p>
          </div>

          {/* Rationale from classification agent */}
          {selected.rationale && (
            <div>
              <p className="text-gray-200 text-xs font-semibold uppercase tracking-wider mb-1">
                Analyst Rationale
              </p>
              <p className="text-gray-100 text-xs leading-relaxed">{selected.rationale}</p>
            </div>
          )}

          {/* Evidence gaps */}
          {selected.missing_evidence && selected.missing_evidence.length > 0 && (
            <div>
              <p className="text-yellow-400 text-xs font-semibold uppercase tracking-wider mb-1.5">
                Evidence Gaps
              </p>
              <ul className="space-y-1.5">
                {selected.missing_evidence.map((m, i) => (
                  <li key={i} className="flex gap-2 text-xs text-yellow-300/80 leading-snug">
                    <span className="text-yellow-600 shrink-0 mt-px">▲</span>
                    {m}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Sigma rules matched */}
          {selected.sigma_matches && selected.sigma_matches.length > 0 && (
            <div>
              <p className="text-gray-200 text-xs font-semibold uppercase tracking-wider mb-1.5">
                Sigma Rules Matched
              </p>
              <div className="space-y-1">
                {selected.sigma_matches.map((r) => (
                  <div key={r.rule_id} className="flex items-baseline gap-2 text-xs">
                    <span className="font-mono text-green-400 shrink-0">{r.rule_id}</span>
                    <span className="text-htb-muted">—</span>
                    <span className="text-gray-100">{r.title}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Timestamp footer */}
          <div className="text-xs text-htb-muted border-t border-gray-800 pt-2">
            First observed:{" "}
            <span className="text-gray-200 font-mono">{formatTimestamp(selected.timestamp)}</span>
          </div>
        </div>
      )}

      {/* Empty state */}
      {entries.length === 0 && (
        <p className="text-gray-100 text-sm py-10 text-center">
          No MITRE classifications yet. Run the full pipeline from the Dashboard first.
        </p>
      )}
    </div>
  );
}
