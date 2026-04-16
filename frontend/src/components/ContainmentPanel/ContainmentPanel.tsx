// TODO: S3-C1 - Build Containment Panel: action cards, approve/reject, audit log
import { useEffect, useState } from "react";
import {
  getContainmentPlan,
  patchContainmentAction,
  ContainmentAction,
} from "../../api/client";

interface Props {
  incidentId: string;
}

const priorityColor: Record<string, string> = {
  critical: "border-red-600 text-red-400",
  high: "border-orange-600 text-orange-400",
  medium: "border-yellow-600 text-yellow-400",
};

const actionTypeLabel: Record<string, string> = {
  isolate_host: "Isolate Host",
  block_ip: "Block IP",
  reset_credentials: "Reset Credentials",
  revoke_sessions: "Revoke Sessions",
  adjust_conditional_access: "Adjust Conditional Access",
};

export default function ContainmentPanel({ incidentId }: Props) {
  const [actions, setActions] = useState<ContainmentAction[]>([]);
  const [loading, setLoading] = useState(true);
  const [auditLog, setAuditLog] = useState<string[]>([]);

  useEffect(() => {
    getContainmentPlan(incidentId)
      .then((plan) => setActions(plan.actions))
      .finally(() => setLoading(false));
  }, [incidentId]);

  async function decide(actionId: string, decision: "approved" | "rejected") {
    await patchContainmentAction(incidentId, actionId, decision);
    setActions((prev) =>
      prev.map((a) => (a.action_id === actionId ? { ...a, status: decision } : a))
    );
    setAuditLog((log) => [
      `${new Date().toISOString()} — ${actionId} ${decision.toUpperCase()}`,
      ...log,
    ]);
  }

  if (loading) return <p className="text-gray-500 text-sm">Loading containment plan…</p>;

  return (
    <div className="space-y-4 max-w-2xl">
      <h1 className="text-2xl font-bold text-blue-400">Containment Plan</h1>
      <p className="text-xs text-gray-500">Incident: {incidentId}</p>

      {actions.length === 0 && (
        <p className="text-gray-500 text-sm">
          No containment plan generated yet. Run the full pipeline first.
        </p>
      )}

      <div className="space-y-3">
        {actions.map((action) => (
          <div
            key={action.action_id}
            className={`border rounded p-4 space-y-2 ${priorityColor[action.priority] ?? "border-gray-700"}`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-gray-200">
                {actionTypeLabel[action.action_type] ?? action.action_type}
              </span>
              <span className="text-xs uppercase">{action.priority}</span>
            </div>
            <p className="text-sm text-gray-300">
              <span className="text-gray-500">Target:</span> {action.target}
            </p>
            <p className="text-sm text-gray-400">{action.rationale}</p>
            <p className="text-xs text-gray-500">
              Impact: {action.estimated_impact}
            </p>
            <p className="text-xs text-gray-600">
              Rollback: {action.rollback_procedure}
            </p>

            {action.status === "pending" ? (
              <div className="flex gap-2 pt-1">
                <button
                  onClick={() => decide(action.action_id, "approved")}
                  className="px-3 py-1 text-xs bg-green-800 rounded hover:bg-green-700"
                >
                  Approve
                </button>
                <button
                  onClick={() => decide(action.action_id, "rejected")}
                  className="px-3 py-1 text-xs bg-red-900 rounded hover:bg-red-800"
                >
                  Reject
                </button>
              </div>
            ) : (
              <p className={`text-xs font-semibold ${
                action.status === "approved" ? "text-green-400" : "text-red-400"
              }`}>
                {action.status.toUpperCase()}
              </p>
            )}
          </div>
        ))}
      </div>

      {auditLog.length > 0 && (
        <div className="border border-gray-700 rounded p-3 space-y-1">
          <h2 className="text-xs font-semibold text-gray-500 uppercase">Audit Log</h2>
          {auditLog.map((entry, i) => (
            <p key={i} className="text-xs text-gray-400 font-mono">
              {entry}
            </p>
          ))}
        </div>
      )}
    </div>
  );
}
