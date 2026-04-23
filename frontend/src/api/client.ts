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

async function withMockFallback<T>(
  path: string,
  loadMock: () => Promise<T> | T,
  init?: RequestInit
): Promise<T> {
  if (USE_MOCK) return loadMock();

  try {
    return await apiFetch<T>(path, init);
  } catch (error) {
    console.warn(`Falling back to mock response for ${path}`, error);
    return await loadMock();
  }
}

// --- Ingest ---

export interface IngestRequest {
  source_system: string;
  events: unknown[];
}

export async function ingestLogs(req: IngestRequest): Promise<{ correlation_id: string; events_received: number; events_normalized: number }> {
  return withMockFallback(
    "/ingest",
    () => {
      const correlationId = `mock-cid-${Date.now()}`;
      _mockPipelineStartTimes.set(correlationId, Date.now());
      return {
        correlation_id: correlationId,
        events_received: req.events.length,
        events_normalized: req.events.length,
      };
    },
    { method: "POST", body: JSON.stringify(req) }
  );
}

// --- Pipeline status (polling) ---

export type PipelineStage = "ingest" | "correlate" | "classify" | "narrate";
export type StageStatus = "idle" | "running" | "done" | "error";
export type PipelineStatusMap = Record<PipelineStage, StageStatus>;

// Mock: tracks when each correlation_id was started so we can simulate stage progression.
const _mockPipelineStartTimes = new Map<string, number>();
const MOCK_STAGE_DURATIONS_MS = [2000, 3500, 4000, 2500]; // ingest, correlate, classify, narrate
const STAGES: PipelineStage[] = ["ingest", "correlate", "classify", "narrate"];

function _mockPipelineStatus(correlationId: string): PipelineStatusMap {
  const start = _mockPipelineStartTimes.get(correlationId);
  if (!start) return { ingest: "idle", correlate: "idle", classify: "idle", narrate: "idle" };
  const elapsed = Date.now() - start;
  let cumulative = 0;
  const result = { ingest: "idle", correlate: "idle", classify: "idle", narrate: "idle" } as PipelineStatusMap;
  for (let i = 0; i < STAGES.length; i++) {
    const stageDuration = MOCK_STAGE_DURATIONS_MS[i];
    if (elapsed < cumulative) break;
    if (elapsed < cumulative + stageDuration) {
      result[STAGES[i]] = "running";
      break;
    }
    result[STAGES[i]] = "done";
    cumulative += stageDuration;
  }
  return result;
}

export async function getPipelineStatus(correlationId: string): Promise<PipelineStatusMap> {
  return withMockFallback(`/ingest/status/${correlationId}`, () => _mockPipelineStatus(correlationId));
}

// --- Timeline ---

export async function getTimeline(incidentId: string): Promise<TimelineEvent[]> {
  return withMockFallback(`/incidents/${incidentId}/timeline`, async () => {
    const mod = await import("../../mock/timeline.json");
    return mod.default as unknown as TimelineEvent[];
  });
}

// --- Narrative ---

export async function getNarrative(incidentId: string): Promise<NarrativeResponse> {
  return withMockFallback(`/incidents/${incidentId}/narrative`, async () => {
    const mod = await import("../../mock/narrative.json");
    return mod.default as NarrativeResponse;
  });
}

// --- IR Assistant chat ---

export async function sendChatMessage(
  incidentId: string,
  message: string
): Promise<ChatResponse> {
  return withMockFallback(
    `/incidents/${incidentId}/chat`,
    () => ({
      incident_id: incidentId,
      message,
      answer: "Mock answer: This is a stub response from the IR Assistant.",
      citations: [],
      confidence: 0.5,
    }),
    {
      method: "POST",
      body: JSON.stringify({ message }),
    }
  );
}

// --- Containment ---

export async function getContainmentPlan(incidentId: string): Promise<ContainmentPlan> {
  return withMockFallback(`/incidents/${incidentId}/containment`, async () => {
    const mod = await import("../../mock/containment.json");
    return mod.default as ContainmentPlan;
  });
}

export async function patchContainmentAction(
  incidentId: string,
  actionId: string,
  decision: "approved" | "rejected"
): Promise<{ action_id: string; decision: string }> {
  return withMockFallback(
    `/incidents/${incidentId}/containment`,
    () => ({ action_id: actionId, decision }),
    {
      method: "PATCH",
      body: JSON.stringify({ action_id: actionId, decision }),
    }
  );
}

// --- Classification ---

export async function getClassification(incidentId: string): Promise<MitreClassificationOutput> {
  return withMockFallback(`/incidents/${incidentId}/classify`, async () => {
    const mod = await import("../../mock/classification.json");
    return mod.default as unknown as MitreClassificationOutput;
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

export interface ClassificationStep {
  step_id: number;
  tactic: string;
  technique_id: string;
  technique_name: string;
  confidence: number;
  evidence_event_ids: string[];
  missing_evidence: string[];
  rationale: string;
}

export interface SigmaRuleMatch {
  rule_id: string;
  title: string;
  matched_event_ids: string[];
}

export interface MitreClassificationOutput {
  incident_id: string;
  classification_timestamp: string;
  overall_confidence: number;
  steps: ClassificationStep[];
  sigma_rule_matches: SigmaRuleMatch[];
}
