import { useCallback, useEffect, useState } from "react";
import { getTimeline, peekCache, cacheKeys, TimelineEvent } from "../../api/client";

// MITRE tactic display metadata
const TACTIC_META: Record<string, { color: string; dot: string; label: string }> = {
  "reconnaissance":        { color: "bg-gray-700",    dot: "bg-gray-400",   label: "Reconnaissance" },
  "resource-development":  { color: "bg-gray-700",    dot: "bg-gray-400",   label: "Resource Dev" },
  "initial-access":        { color: "bg-red-800",     dot: "bg-red-500",    label: "Initial Access" },
  "execution":             { color: "bg-orange-700",  dot: "bg-orange-400", label: "Execution" },
  "persistence":           { color: "bg-teal-700",    dot: "bg-teal-400",   label: "Persistence" },
  "privilege-escalation":  { color: "bg-green-800",   dot: "bg-green-400",  label: "Priv Escalation" },
  "defense-evasion":       { color: "bg-lime-800",    dot: "bg-lime-400",   label: "Defense Evasion" },
  "credential-access":     { color: "bg-yellow-700",  dot: "bg-yellow-400", label: "Credential Access" },
  "discovery":             { color: "bg-sky-700",     dot: "bg-sky-400",    label: "Discovery" },
  "lateral-movement":      { color: "bg-purple-700",  dot: "bg-purple-400", label: "Lateral Movement" },
  "collection":            { color: "bg-indigo-700",  dot: "bg-indigo-400", label: "Collection" },
  "command-and-control":   { color: "bg-violet-700",  dot: "bg-violet-400", label: "C2" },
  "exfiltration":          { color: "bg-pink-800",    dot: "bg-pink-400",   label: "Exfiltration" },
  "impact":                { color: "bg-rose-900",    dot: "bg-rose-500",   label: "Impact" },
};

const DEFAULT_META = { color: "bg-gray-700", dot: "bg-gray-500", label: "Noise" };

const SEVERITY_COLOR: Record<string, string> = {
  critical: "text-red-400 bg-red-900/40 border border-red-800",
  high:     "text-orange-400 bg-orange-900/40 border border-orange-800",
  medium:   "text-yellow-400 bg-yellow-900/40 border border-yellow-800",
  low:      "text-gray-200 bg-htb-surface-2 border border-htb-border",
};

type FilterTab = "all" | "attack" | "noise";

function formatTimestamp(iso: string | null): { date: string; time: string } {
  if (!iso) return { date: "Unknown", time: "—" };
  const d = new Date(iso);
  return {
    date: d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" }),
    time: d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }) + " UTC",
  };
}

function ConfidenceBar({ value }: { value: number }) {
  const pct = Math.round(value * 100);
  const barColor =
    value >= 0.8 ? "bg-green-500" : value >= 0.5 ? "bg-yellow-500" : "bg-red-500";
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1.5 bg-gray-700 rounded-full overflow-hidden">
        <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-xs text-gray-200 w-8 text-right">{pct}%</span>
    </div>
  );
}

function EventDetail({ evt }: { evt: TimelineEvent }) {
  const tactic = evt.mitre_tactic
    ?.replace(/([a-z])([A-Z])/g, "$1-$2") // split PascalCase
    .toLowerCase()
    .replace(/[\s_]+/g, "-");
  const meta = tactic ? (TACTIC_META[tactic] ?? DEFAULT_META) : DEFAULT_META;

  return (
    <div className="mt-3 pt-3 border-t border-htb-border space-y-3 text-xs">
      {/* MITRE classification */}
      <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
        <div>
          <p className="text-gray-100 mb-0.5">Tactic</p>
          <span className={`px-2 py-0.5 rounded text-xs ${meta.color}`}>{meta.label}</span>
        </div>
        <div>
          <p className="text-gray-100 mb-0.5">Technique</p>
          <span className="font-mono text-blue-300">{evt.mitre_technique ?? "—"}</span>
        </div>
        <div>
          <p className="text-gray-100 mb-0.5">Source</p>
          <span className="text-gray-100">{evt.source_system}</span>
        </div>
        <div>
          <p className="text-gray-100 mb-0.5">Event ID</p>
          <span className="font-mono text-gray-100">{evt.event_id}</span>
        </div>
      </div>

      {/* Confidence */}
      {evt.confidence !== undefined && (
        <div>
          <p className="text-gray-100 mb-1">Classification confidence</p>
          <ConfidenceBar value={evt.confidence} />
        </div>
      )}

      {/* Entities */}
      {evt.entities && Object.keys(evt.entities).length > 0 && (
        <div>
          <p className="text-gray-100 mb-1">Entities</p>
          <div className="grid grid-cols-2 gap-x-4 gap-y-0.5">
            {Object.entries(evt.entities).map(([k, v]) => (
              <div key={k} className="flex gap-1.5 min-w-0">
                <span className="text-gray-100 shrink-0">{k}:</span>
                <span className="text-gray-100 truncate font-mono">{v}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tags */}
      {evt.tags && evt.tags.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {evt.tags.map((t) => (
            <span key={t} className="px-1.5 py-0.5 bg-htb-surface-2 border border-gray-600 rounded font-mono text-gray-100">
              {t}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

interface Props {
  incidentId: string;
  /** True while the backend pipeline still has stages running. When set, a 404
   *  from the timeline endpoint is treated as "data not ready yet" and the
   *  component auto-retries every 3 s instead of locking into an error state. */
  pipelineRunning?: boolean;
}

export default function Timeline({ incidentId, pipelineRunning = false }: Props) {
  // Hydrate from in-memory cache so revisiting this tab is instant.
  const cached = peekCache<TimelineEvent[]>(cacheKeys.timeline(incidentId));
  const cachedSorted = cached
    ? [...cached].sort((a, b) => (a.timestamp ? new Date(a.timestamp).getTime() : Infinity) - (b.timestamp ? new Date(b.timestamp).getTime() : Infinity))
    : [];
  const [events, setEvents] = useState<TimelineEvent[]>(cachedSorted);
  const [selected, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState<FilterTab>("all");
  const [loading, setLoading] = useState(!cached);
  const [error, setError] = useState<string | null>(null);
  const [waitingForPipeline, setWaitingForPipeline] = useState(false);
  const [reloadCounter, setReloadCounter] = useState(0);

  const reload = useCallback(() => setReloadCounter((c) => c + 1), []);

  useEffect(() => {
    let cancelled = false;
    const hasCache = peekCache<TimelineEvent[]>(cacheKeys.timeline(incidentId)) !== undefined;
    // Only show the loading skeleton when we have nothing to display yet.
    if (!hasCache) setLoading(true);
    setError(null);
    setWaitingForPipeline(false);
    getTimeline(incidentId)
      .then((data) => {
        if (cancelled) return;
        // Sort chronologically
        const sorted = [...data].sort(
          (a, b) => (a.timestamp ? new Date(a.timestamp).getTime() : Infinity) - (b.timestamp ? new Date(b.timestamp).getTime() : Infinity)
        );
        setEvents(sorted);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        const status = (err as { status?: number })?.status;
        const msg = (err as Error)?.message ?? String(err);
        if (status === 404 && pipelineRunning) {
          // Pipeline still working — show a friendly waiting state and auto-retry.
          setWaitingForPipeline(true);
          setEvents([]);
        } else if (status === 404) {
          // No data yet for this incident. Most common reason: the user
          // landed on Timeline before running a pipeline. Don't show a red
          // error — show an empty state that points back to the Dashboard.
          setEvents([]);
          setError(null);
        } else {
          setError(`Failed to load timeline events. ${msg}`);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [incidentId, reloadCounter, pipelineRunning]);

  // Auto-retry every 3 s while the pipeline is still running and we don't have data.
  useEffect(() => {
    if (!waitingForPipeline || !pipelineRunning) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [waitingForPipeline, pipelineRunning, reload]);

  // When the pipeline finishes, force one final reload so we pick up the data.
  useEffect(() => {
    if (!pipelineRunning && waitingForPipeline) reload();
  }, [pipelineRunning, waitingForPipeline, reload]);

  const filtered = events.filter((e) => {
    if (filter === "attack") return !!e.mitre_tactic;
    if (filter === "noise") return !e.mitre_tactic;
    return true;
  });

  const attackCount = events.filter((e) => !!e.mitre_tactic).length;
  const noiseCount = events.length - attackCount;

  // Tactic legend entries (unique tactics in display order)
  const presentTactics = Array.from(
    new Set(events.filter((e) => e.mitre_tactic).map((e) => e.mitre_tactic!.toLowerCase().replace(/[\s_]+/g, "-")))
  );

  if (loading) {
    return (
      <div className="space-y-4 animate-pulse">
        <div className="h-8 w-48 bg-htb-surface-2 rounded" />
        {[...Array(4)].map((_, i) => (
          <div key={i} className="h-16 bg-htb-surface-2 rounded" />
        ))}
      </div>
    );
  }

  if (waitingForPipeline) {
    return (
      <div className="border border-yellow-800 bg-yellow-900/20 rounded p-4 text-sm space-y-2 max-w-2xl">
        <div className="flex items-center gap-2 text-yellow-300 font-semibold">
          <span className="inline-block w-2 h-2 rounded-full bg-yellow-400 animate-pulse" />
          Pipeline still running
        </div>
        <p className="text-gray-100">
          Timeline data isn't ready yet — the correlate &amp; classify stages must finish first.
          This page will refresh automatically every 3 seconds.
        </p>
        <button
          onClick={reload}
          className="mt-1 px-3 py-1 text-xs bg-htb-surface-2 hover:bg-htb-border rounded text-gray-100 transition-colors"
        >
          Reload now
        </button>
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-3 max-w-2xl">
        <div className="text-red-400 border border-red-800 rounded p-4 text-sm">{error}</div>
        <button
          onClick={reload}
          className="px-3 py-1.5 text-xs bg-htb-surface-2 hover:bg-htb-border rounded text-gray-100 transition-colors"
        >
          Reload
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold htb-accent uppercase tracking-wider">Timeline</h1>
          <p className="text-xs text-gray-100 mt-0.5">Incident {incidentId}</p>
        </div>
        <span className="text-xs text-gray-100">{events.length} events</span>
      </div>

      {/* Tactic legend */}
      {presentTactics.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {presentTactics.map((t) => {
            const m = TACTIC_META[t] ?? DEFAULT_META;
            return (
              <span key={t} className="flex items-center gap-1.5 text-xs text-gray-100">
                <span className={`w-2 h-2 rounded-full ${m.dot}`} />
                {m.label}
              </span>
            );
          })}
        </div>
      )}

      {/* Filter tabs */}
      <div className="flex gap-1 border-b border-htb-border pb-0">
        {(
          [
            { id: "all" as FilterTab, label: `All (${events.length})` },
            { id: "attack" as FilterTab, label: `Attack chain (${attackCount})` },
            { id: "noise" as FilterTab, label: `Noise (${noiseCount})` },
          ] as const
        ).map(({ id, label }) => (
          <button
            key={id}
            onClick={() => setFilter(id)}
            className={`px-4 py-2 text-sm border-b-2 transition-colors focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-inset ${
              filter === id
                ? "border-htb-green text-htb-green"
                : "border-transparent text-gray-100 hover:text-gray-100"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Timeline list */}
      {filtered.length === 0 ? (
        <p className="text-gray-100 text-sm">
          No events found. Upload logs from the Dashboard first.
        </p>
      ) : (
        <div className="relative">
          {/* Vertical connector line */}
          <div className="absolute left-[15px] top-3 bottom-3 w-px bg-gray-700" />

          <div className="space-y-1">
            {filtered.map((evt, idx) => {
              const tactic = evt.mitre_tactic
                ?.replace(/([a-z])([A-Z])/g, "$1-$2") // split PascalCase
                .toLowerCase()
                .replace(/[\s_]+/g, "-");
              const meta = tactic ? (TACTIC_META[tactic] ?? DEFAULT_META) : DEFAULT_META;
              const isSelected = selected === evt.event_id;
              const { date, time } = formatTimestamp(evt.timestamp);
              const isLastInChain =
                tactic &&
                idx < filtered.length - 1 &&
                !filtered[idx + 1].mitre_tactic;

              return (
                <div key={evt.event_id} className="relative pl-9">
                  {/* Tactic dot on timeline */}
                  <div
                    className={`absolute left-2.5 top-4 w-2.5 h-2.5 rounded-full border-2 border-gray-950 ${meta.dot}`}
                  />

                  {/* Separator after last attack event */}
                  {isLastInChain && (
                    <div className="absolute left-2 -bottom-3 text-xs text-htb-muted leading-none">
                      ···
                    </div>
                  )}

                  <button
                    onClick={() => setSelected(isSelected ? null : evt.event_id)}
                    className={`w-full text-left rounded-lg border p-3 transition-colors focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg ${
                      isSelected
                        ? "border-htb-green bg-htb-surface"
                        : "border-htb-border bg-htb-surface/50 hover:border-gray-600"
                    }`}
                  >
                    {/* Row */}
                    <div className="flex items-start gap-3 text-sm">
                      {/* Timestamp */}
                      <div className="shrink-0 w-36 text-right">
                        <p className="text-gray-100 font-mono text-xs leading-tight">{time}</p>
                        <p className="text-htb-muted text-xs leading-tight">{date}</p>
                      </div>

                      {/* Tactic badge */}
                      <span
                        className={`shrink-0 px-2 py-0.5 rounded text-xs mt-0.5 ${meta.color}`}
                      >
                        {meta.label}
                      </span>

                      {/* Description */}
                      <span className="text-gray-100 leading-snug flex-1 min-w-0">
                        {evt.description ?? `${evt.source_system} — ${evt.event_type}`}
                      </span>

                      {/* Right: severity + confidence */}
                      <div className="shrink-0 flex flex-col items-end gap-1">
                        <span
                          className={`text-xs px-1.5 py-0.5 rounded font-medium ${
                            SEVERITY_COLOR[evt.severity] ?? SEVERITY_COLOR.low
                          }`}
                        >
                          {evt.severity}
                        </span>
                        {evt.confidence !== undefined && (
                          <span
                            className={`text-xs font-mono ${
                              evt.confidence >= 0.8
                                ? "text-green-400"
                                : evt.confidence >= 0.5
                                ? "text-yellow-400"
                                : "text-gray-100"
                            }`}
                          >
                            {Math.round(evt.confidence * 100)}%
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Expanded detail */}
                    {isSelected && <EventDetail evt={evt} />}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
