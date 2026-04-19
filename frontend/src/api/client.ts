// API client matching contracts/api/openapi.yaml
// Falls back to mock data when VITE_USE_MOCK=true or API is unreachable.

const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";
const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE_URL}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) throw new Error(`API error ${res.status}: ${path}`);
  return res.json() as Promise<T>;
}

// --- Ingest ---

export async function ingestLogs(rawEvents: unknown[]): Promise<{ correlation_id: string; accepted: number }> {
  if (USE_MOCK) return { correlation_id: "mock-cid-001", accepted: rawEvents.length };
  return apiFetch("/ingest", { method: "POST", body: JSON.stringify(rawEvents) });
}

// --- Timeline ---

export async function getTimeline(incidentId: string): Promise<TimelineEvent[]> {
  if (USE_MOCK) {
    const mod = await import("../../mock/timeline.json");
    return mod.default as unknown as TimelineEvent[];
  }
  return apiFetch(`/incidents/${incidentId}/timeline`);
}

// --- Narrative ---

export async function getNarrative(incidentId: string): Promise<NarrativeResponse> {
  if (USE_MOCK) {
    const mod = await import("../../mock/narrative.json");
    return mod.default as NarrativeResponse;
  }
  return apiFetch(`/incidents/${incidentId}/narrative`);
}

// --- IR Assistant chat ---

export async function sendChatMessage(
  incidentId: string,
  message: string
): Promise<ChatResponse> {
  if (USE_MOCK) {
    return {
      incident_id: incidentId,
      message,
      answer: "Mock answer: This is a stub response from the IR Assistant.",
      citations: [],
      confidence: 0.5,
    };
  }
  return apiFetch(`/incidents/${incidentId}/chat`, {
    method: "POST",
    body: JSON.stringify({ message }),
  });
}

// --- Containment ---

export async function getContainmentPlan(incidentId: string): Promise<ContainmentPlan> {
  if (USE_MOCK) {
    const mod = await import("../../mock/containment.json");
    return mod.default as ContainmentPlan;
  }
  return apiFetch(`/incidents/${incidentId}/containment`);
}

export async function patchContainmentAction(
  incidentId: string,
  actionId: string,
  decision: "approved" | "rejected"
): Promise<{ action_id: string; decision: string }> {
  if (USE_MOCK) return { action_id: actionId, decision };
  return apiFetch(`/incidents/${incidentId}/containment`, {
    method: "PATCH",
    body: JSON.stringify({ action_id: actionId, decision }),
  });
}

// --- Report ---

export function getReportUrl(incidentId: string): string {
  return `${BASE_URL}/incidents/${incidentId}/report`;
}

// --- Shared types (mirrors OpenAPI schemas) ---

export interface TimelineEvent {
  event_id: string;
  timestamp: string;
  source_system: string;
  event_type: string;
  severity: "low" | "medium" | "high" | "critical";
  entities?: Record<string, string>;
  tags?: string[];
  mitre_tactic?: string;
  mitre_technique?: string;
  confidence?: number;
  description?: string;
}

export interface NarrativeResponse {
  incident_id: string;
  generated_at: string;
  executive_summary: string;
  mitre_timeline: MitreTimelineEntry[];
  storyline: string;
  recommendations: string[];
}

export interface MitreTimelineEntry {
  timestamp: string;
  description: string;
  tactic: string;
  technique_id: string;
  technique_name: string;
  confidence: number;
}

export interface ChatResponse {
  incident_id: string;
  message: string;
  answer: string;
  citations: Citation[];
  confidence: number;
}

export interface Citation {
  event_id: string;
  description: string;
}

export interface ContainmentPlan {
  incident_id: string;
  generated_at: string;
  actions: ContainmentAction[];
}

export interface ContainmentAction {
  action_id: string;
  action_type: "isolate_host" | "block_ip" | "reset_credentials" | "revoke_sessions" | "adjust_conditional_access";
  priority: "critical" | "high" | "medium";
  target: string;
  rationale: string;
  estimated_impact: string;
  rollback_procedure: string;
  status: "pending" | "approved" | "rejected";
}
