import { useEffect, useState } from "react";
import {
  getContainmentPlan,
  patchContainmentAction,
  peekCache,
  cacheKeys,
  ContainmentAction,
  ContainmentPlan,
} from "../../api/client";

interface Props {
  incidentId: string;
}

interface AuditEntry {
  timestamp: string;
  actionId: string;
  actionName: string;
  target: string;
  decision: "approved" | "rejected";
}

const PRIORITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2 };

const PRIORITY_BADGE: Record<string, string> = {
  critical: "bg-red-900 text-red-300 border border-red-600",
  high:     "bg-orange-900 text-orange-300 border border-orange-600",
  medium:   "bg-yellow-900 text-yellow-300 border border-yellow-600",
};

const PRIORITY_BORDER: Record<string, string> = {
  critical: "border-red-800",
  high:     "border-orange-800",
  medium:   "border-yellow-800",
};

const ACTION_TYPE_LABELS: Record<string, string> = {
  isolate_host:              "Isolate Host",
  block_ip:                  "Block IP",
  reset_credentials:         "Reset Credentials",
  revoke_sessions:           "Revoke Sessions",
  adjust_conditional_access: "Adjust Conditional Access",
};

const ACTION_TYPE_ICONS: Record<string, string> = {
  isolate_host:              "⛔",
  block_ip:                  "🚫",
  reset_credentials:         "🔑",
  revoke_sessions:           "✂",
  adjust_conditional_access: "🛡",
};

function formatTs(iso: string): string {
  const d = new Date(iso);
  return (
    d.toLocaleTimeString("en-GB", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }) + " UTC"
  );
}

export default function ContainmentPanel({ incidentId }: Props) {
  // Hydrate from cache so tab navigation back here is instant.
  const cached = peekCache<ContainmentPlan>(cacheKeys.containment(incidentId));
  const cachedSorted = cached
    ? [...cached.actions].sort(
        (a, b) => (PRIORITY_ORDER[a.priority] ?? 9) - (PRIORITY_ORDER[b.priority] ?? 9)
      )
    : [];
  const [actions, setActions] = useState<ContainmentAction[]>(cachedSorted);
  const [loading, setLoading] = useState(!cached);
  const [error, setError] = useState<string | null>(null);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);
  const [deciding, setDeciding] = useState<string | null>(null);

  useEffect(() => {
    const hasCache = peekCache<ContainmentPlan>(cacheKeys.containment(incidentId)) !== undefined;
    if (!hasCache) setLoading(true);
    setError(null);
    getContainmentPlan(incidentId)
      .then((plan) => {
        const sorted = [...plan.actions].sort(
          (a, b) => (PRIORITY_ORDER[a.priority] ?? 9) - (PRIORITY_ORDER[b.priority] ?? 9)
        );
        setActions(sorted);
      })
      .catch((err: unknown) => {
        const status = (err as { status?: number })?.status;
        const msg = (err as Error)?.message ?? String(err);
        if (status === 422) {
          setError(
            "Classification step hasn't finished yet. Wait for the pipeline to complete on the Dashboard, then return to this tab."
          );
        } else if (status === 0) {
          setError(
            "Request timed out. Generating a containment plan calls GPT-4o and can take 10–20 seconds on the first load — please reload and try again."
          );
        } else if (status === 404) {
          setError(
            "Incident not found. Run the pipeline from the Dashboard first."
          );
        } else {
          setError(msg ?? "Failed to load containment plan");
        }
      })
      .finally(() => setLoading(false));
  }, [incidentId]);

  async function decide(action: ContainmentAction, decision: "approved" | "rejected") {
    setDeciding(action.action_id);
    try {
      await patchContainmentAction(incidentId, action.action_id, decision);
      setActions((prev) =>
        prev.map((a) => (a.action_id === action.action_id ? { ...a, status: decision } : a))
      );
      setAuditLog((log) => [
        {
          timestamp: new Date().toISOString(),
          actionId: action.action_id,
          actionName: ACTION_TYPE_LABELS[action.action_type] ?? action.action_type,
          target: action.target,
          decision,
        },
        ...log,
      ]);
    } finally {
      setDeciding(null);
    }
  }

  const pending  = actions.filter((a) => a.status === "pending").length;
  const approved = actions.filter((a) => a.status === "approved").length;
  const rejected = actions.filter((a) => a.status === "rejected").length;

  // ── Loading skeleton ────────────────────────────────────────────────────────

  if (loading) {
    return (
      <div className="space-y-4 max-w-2xl">
        <div className="flex items-center gap-3 text-sm text-yellow-300">
          <span className="inline-block w-2 h-2 rounded-full bg-yellow-400 animate-pulse" />
          <span>
            Generating containment plan with GPT-4o — first load can take 10–20 seconds.
            Subsequent loads are instant (cached).
          </span>
        </div>
        <div className="space-y-3 animate-pulse">
          <div className="h-7 bg-htb-border rounded w-48" />
          <div className="h-3 bg-htb-surface-2 rounded w-36" />
          <div className="h-10 bg-htb-surface-2 rounded" />
          {[1, 2, 3].map((i) => (
            <div key={i} className="border border-htb-border rounded p-4 bg-black space-y-2">
              <div className="flex justify-between">
                <div className="h-4 bg-htb-border rounded w-36" />
                <div className="h-5 bg-htb-border rounded w-16" />
              </div>
              <div className="h-3 bg-htb-surface-2 rounded w-52" />
              <div className="h-3 bg-htb-surface-2 rounded w-72" />
              <div className="h-3 bg-htb-surface-2 rounded w-64" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  // ── Error state ─────────────────────────────────────────────────────────────

  if (error) {
    return (
      <div className="max-w-2xl text-center py-10 space-y-2">
        <p className="text-red-400 font-semibold text-lg">Failed to load containment plan</p>
        <p className="text-gray-100 text-sm">{error}</p>
      </div>
    );
  }

  // ── Main render ─────────────────────────────────────────────────────────────

  return (
    <div className="space-y-4 max-w-2xl">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold htb-accent uppercase tracking-wider">Containment Plan</h1>
        <p className="text-xs text-gray-100 mt-0.5">Incident: {incidentId}</p>
      </div>

      {actions.length === 0 ? (
        <div className="border border-htb-border rounded p-10 bg-black text-center space-y-2">
          <p className="text-gray-200 font-medium">No containment plan generated</p>
          <p className="text-gray-100 text-sm">
            Run the full pipeline to generate AI-recommended containment actions.
          </p>
        </div>
      ) : (
        <>
          {/* Summary bar */}
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm border border-htb-border rounded px-4 py-2.5 bg-black">
            <span className="text-gray-200">{actions.length} actions total</span>
            <span className="text-gray-700">·</span>
            {pending  > 0 && <span className="text-yellow-400">{pending} pending review</span>}
            {approved > 0 && <span className="text-green-400">{approved} approved</span>}
            {rejected > 0 && <span className="text-red-400">{rejected} rejected</span>}
          </div>

          {/* Action cards */}
          <div className="space-y-3">
            {actions.map((action) => (
              <div
                key={action.action_id}
                className={`border rounded p-4 space-y-2.5 bg-htb-surface ${PRIORITY_BORDER[action.priority] ?? "border-htb-border"}`}
              >
                {/* Card header: icon + name + priority badge */}
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-base leading-none select-none">
                      {ACTION_TYPE_ICONS[action.action_type] ?? "•"}
                    </span>
                    <span className="font-semibold text-gray-100">
                      {ACTION_TYPE_LABELS[action.action_type] ?? action.action_type}
                    </span>
                  </div>
                  <span
                    className={`text-xs px-2 py-0.5 rounded-full font-medium uppercase tracking-wide shrink-0 ${
                      PRIORITY_BADGE[action.priority] ?? "bg-htb-surface-2 text-gray-200 border border-gray-600"
                    }`}
                  >
                    {action.priority}
                  </span>
                </div>

                {/* Target */}
                <p className="text-sm">
                  <span className="text-gray-100">Target: </span>
                  <span className="text-gray-200 font-mono text-xs">{action.target}</span>
                </p>

                {/* Rationale */}
                <p className="text-sm text-gray-100 leading-snug">{action.rationale}</p>

                {/* Impact */}
                <p className="text-xs text-gray-200">
                  <span className="text-htb-muted uppercase tracking-wide text-[10px] mr-1">Impact</span>
                  {action.estimated_impact}
                </p>

                {/* Rollback */}
                <p className="text-xs text-gray-100">
                  <span className="text-htb-muted uppercase tracking-wide text-[10px] mr-1">Rollback</span>
                  {action.rollback_procedure}
                </p>

                {/* Decision row */}
                {action.status === "pending" ? (
                  <div className="flex gap-2 pt-1">
                    <button
                      onClick={() => decide(action, "approved")}
                      disabled={deciding !== null}
                      className="px-3 py-1.5 text-xs font-medium bg-green-800 rounded hover:bg-green-700 disabled:opacity-50 transition-colors focus:outline-none focus:ring-2 focus:ring-green-500 focus:ring-offset-1 focus:ring-offset-htb-bg"
                    >
                      {deciding === action.action_id ? "…" : "Approve"}
                    </button>
                    <button
                      onClick={() => decide(action, "rejected")}
                      disabled={deciding !== null}
                      className="px-3 py-1.5 text-xs font-medium bg-red-900 rounded hover:bg-red-800 disabled:opacity-50 transition-colors focus:outline-none focus:ring-2 focus:ring-red-500 focus:ring-offset-1 focus:ring-offset-htb-bg"
                    >
                      {deciding === action.action_id ? "…" : "Reject"}
                    </button>
                  </div>
                ) : (
                  <div
                    className={`inline-flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full ${
                      action.status === "approved"
                        ? "bg-green-900 text-green-300 border border-green-700"
                        : "bg-red-900 text-red-300 border border-red-700"
                    }`}
                  >
                    <span>{action.status === "approved" ? "✓" : "✕"}</span>
                    <span className="uppercase tracking-wide">{action.status}</span>
                  </div>
                )}
              </div>
            ))}
          </div>

          {/* Audit log */}
          {auditLog.length > 0 && (
            <div className="border border-htb-border rounded p-3 space-y-1.5 bg-black">
              <h2 className="text-xs font-semibold text-gray-100 uppercase tracking-wider mb-2">
                Audit Log
              </h2>
              {auditLog.map((entry, i) => (
                <div key={i} className="flex items-start gap-2 text-xs font-mono">
                  <span className="text-htb-muted shrink-0">{formatTs(entry.timestamp)}</span>
                  <span
                    className={
                      entry.decision === "approved" ? "text-green-400 shrink-0" : "text-red-400 shrink-0"
                    }
                  >
                    {entry.decision.toUpperCase()}
                  </span>
                  <span className="text-gray-200 shrink-0">{entry.actionName}</span>
                  <span className="text-gray-100 truncate">→ {entry.target}</span>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
