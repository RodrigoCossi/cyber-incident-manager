// API client matching contracts/api/openapi.yaml
// Uses mock data only when VITE_USE_MOCK=true. With VITE_USE_MOCK=false,
// errors propagate so callers can show real error states.

const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";
const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

// --- Mock scenario selector ---
// Tracks which demo scenario is active so mock loaders return the right fixture files.
// Only relevant when USE_MOCK=true; ignored in production (backend is scenario-aware via incidentId).
type MockScenario = "rdp" | "phishing";
let _mockActiveScenario: MockScenario = "rdp";

export function setMockScenario(scenario: MockScenario): void {
  _mockActiveScenario = scenario;
}

// Hard timeout for any single backend request. Prevents the UI from hanging
// forever when the Functions host is cold-starting or a Cosmos query stalls.
// Containment generation runs GPT-4o synchronously on the first GET, which on
// a cold Functions host can take 20-40 s — keep this generous.
const REQUEST_TIMEOUT_MS = 60_000;

// In-memory cache of successful GET responses, keyed by full request path.
// Tab navigation (Timeline → MITRE → Timeline) becomes instant instead of
// re-running expensive Cosmos Gremlin queries on every mount.
const _getCache = new Map<string, unknown>();

/** Drop cached GETs for a specific incident. Call this when a new pipeline
 *  run produces fresh data so stale results aren't shown. */
export function invalidateIncidentCache(incidentId: string): void {
  for (const key of Array.from(_getCache.keys())) {
    if (key.includes(`/incidents/${incidentId}/`)) _getCache.delete(key);
  }
}

/** Synchronously read a cached GET response if present. Components use this
 *  as `useState` initial value so revisiting a tab is instant (no loading
 *  flash) when data has already been fetched in this session. */
export function peekCache<T = unknown>(path: string): T | undefined {
  return _getCache.get(path) as T | undefined;
}

// --- Cache key builders (single source of truth, mirrors the paths used by
// the GET helpers below). Components import these to call peekCache without
// hard-coding URL strings.
export const cacheKeys = {
  timeline:    (incidentId: string) => `/incidents/${incidentId}/timeline`,
  narrative:   (incidentId: string) => `/incidents/${incidentId}/narrative`,
  containment: (incidentId: string) => `/incidents/${incidentId}/containment`,
  classify:    (incidentId: string) => `/incidents/${incidentId}/classify`,
};

export class ApiError extends Error {
  constructor(public status: number, public path: string, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let res: Response;
  try {
    res = await fetch(`${BASE_URL}${path}`, {
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      ...init,
    });
  } catch (err) {
    if ((err as Error).name === "AbortError") {
      throw new ApiError(0, path, `Request timed out after ${REQUEST_TIMEOUT_MS / 1000}s`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }

  if (!res.ok) {
    // Try to surface the backend error body so callers can show useful messages.
    let detail = "";
    try {
      const body = await res.text();
      const parsed = body ? JSON.parse(body) : null;
      detail = parsed?.error ?? body ?? "";
    } catch {
      /* ignore body parse failures */
    }
    throw new ApiError(res.status, path, `API ${res.status} ${path}${detail ? ` — ${detail}` : ""}`);
  }
  const contentType = res.headers.get("Content-Type") ?? "";
  if (!contentType.includes("application/json")) {
    throw new ApiError(res.status, path, `Non-JSON response (${contentType}) from ${path}`);
  }
  return res.json() as Promise<T>;
}

interface MockFallbackOptions extends RequestInit {
  /** Cache successful real-API responses for this path (only valid for GETs). */
  useCache?: boolean;
}

async function withMockFallback<T>(
  path: string,
  loadMock: () => Promise<T> | T,
  init?: MockFallbackOptions
): Promise<T> {
  if (USE_MOCK) return loadMock();
  const { useCache, ...fetchInit } = init ?? {};
  const cacheable = useCache === true && (!fetchInit.method || fetchInit.method === "GET");
  if (cacheable && _getCache.has(path)) return _getCache.get(path) as T;
  const data = await apiFetch<T>(path, fetchInit);
  if (cacheable) _getCache.set(path, data);
  return data;
}

// --- Ingest ---

export interface IngestRequest {
  source_system: string;
  events: unknown[];
}

export async function ingestLogs(req: IngestRequest): Promise<{ correlation_id: string; events_received: number; events_normalized: number }> {
  // A new ingest invalidates *all* cached incident GETs — old data is stale.
  _getCache.clear();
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

// --- Orchestrate ---
// Fire-and-forget. Accepts an optional AbortSignal so the caller can cancel
// the in-flight HTTP request when the user hits "Cancel". Aborting only closes
// the client connection; the backend Function may continue running until it
// reaches its own timeout (no backend cancel endpoint exists today).
export function orchestrate(correlationId: string, signal?: AbortSignal): void {
  if (USE_MOCK) {
    // In mock mode, just record the start time so status polling simulates progress.
    _mockPipelineStartTimes.set(correlationId, Date.now());
    return;
  }
  // The orchestrator runs the full GPT-4o pipeline (60–180 s). We MUST NOT use
  // apiFetch here because its 60 s AbortController fires before the pipeline
  // finishes, surfacing a misleading "Pipeline failed to start" error even when
  // the backend succeeds. No timeout — status polling on
  // GET /ingest/status/{id} reports progress and catches real failures.
  fetch(`${BASE_URL}/orchestrate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ correlation_id: correlationId }),
    signal,
  }).catch((err) => {
    if ((err as { name?: string })?.name === "AbortError") return; // user-initiated cancel
    // Network-level failure (backend completely unreachable). Not actionable
    // from here — the status polling will transition to "error" state.
    console.warn("[orchestrate] fetch failed:", err);
  });
}

// --- Timeline ---

export async function getTimeline(incidentId: string): Promise<TimelineEvent[]> {
  return withMockFallback(
    `/incidents/${incidentId}/timeline`,
    async () => {
      if (_mockActiveScenario === "phishing") {
        const mod = await import("../../mock/phishing-timeline.json");
        return mod.default as unknown as TimelineEvent[];
      }
      const mod = await import("../../mock/timeline.json");
      return mod.default as unknown as TimelineEvent[];
    },
    { useCache: true }
  );
}

// --- Narrative ---

export async function getNarrative(incidentId: string): Promise<NarrativeResponse> {
  return withMockFallback(
    `/incidents/${incidentId}/narrative`,
    async () => {
      if (_mockActiveScenario === "phishing") {
        const mod = await import("../../mock/phishing-narrative.json");
        return mod.default as NarrativeResponse;
      }
      const mod = await import("../../mock/narrative.json");
      return mod.default as NarrativeResponse;
    },
    { useCache: true }
  );
}

// --- IR Assistant chat ---

export interface ConversationTurn {
  role: "user" | "assistant";
  content: string;
}

function _mockChatResponse(message: string): ChatResponse {
  const q = message.toLowerCase();

  // ── Phishing scenario responses ──────────────────────────────────────────
  if (_mockActiveScenario === "phishing") {
    if (q.includes("account") || q.includes("compromise") || q.includes("credential") || q.includes("user")) {
      return {
        incident_id: "INC-DEMO002",
        message,
        answer:
          "**One user account was directly involved in this incident:**\n\n" +
          "- **john.smith@acme.local** — The spearphishing email was addressed to this user (phish-001). Their credentials were used to access the Finance share (phish-004). The macro executed under their session context, meaning the stage2 payload ran with their user privileges.\n\n" +
          "There is no confirmed credential theft via LSASS or similar technique in this chain, but the stage2 payload (updater.exe) may have harvested credentials — sandbox analysis is pending.\n\n" +
          "Confidence: **confirmed** involvement of john.smith (0.93).",
        citations: [
          { event_id: "phish-001", description: "Spearphishing attachment opened by john.smith@acme.local" },
          { event_id: "phish-004", description: "Finance share accessed using john.smith credentials" },
        ],
        confidence: 0.91,
      };
    }

    if (q.includes("attack path") || q.includes("kill chain") || q.includes("initial access")) {
      return {
        incident_id: "INC-DEMO002",
        message,
        answer:
          "**Full attack path (MITRE ATT&CK chain):**\n\n" +
          "1. **Initial Access** — `john.smith` opened `Q2-Budget-Review.docm` from spearphishing domain [phish-001] — *T1566.001: Spearphishing Attachment* (0.93)\n" +
          "2. **Execution** — `WINWORD.EXE` spawned `cmd.exe → powershell.exe`, downloading stager from 185.243.96.12 [phish-002] — *T1204.002: Malicious File* (0.96)\n" +
          "3. **Persistence** — Scheduled task `WindowsUpdate` created to run `updater.exe` at ONLOGON [phish-003] — *T1053.005: Scheduled Task/Job* (0.88)\n" +
          "4. **Discovery** — Finance share `\\\\SRV-FILES-01\\Finance` enumerated [phish-004] — *T1083: File and Directory Discovery* (0.79)\n" +
          "5. **Exfiltration** — 127 MB HTTPS upload to typosquatted OneDrive domain [phish-005] — *T1567.002: Exfiltration to Cloud Storage* (0.82)\n\n" +
          "Total chain duration: **~12 minutes** (13:04 – 13:16 UTC).",
        citations: [
          { event_id: "phish-001", description: "Spearphishing attachment opened" },
          { event_id: "phish-002", description: "WINWORD.EXE macro spawned PowerShell stager" },
          { event_id: "phish-003", description: "Scheduled task WindowsUpdate created for persistence" },
          { event_id: "phish-004", description: "Finance share enumeration on SRV-FILES-01" },
          { event_id: "phish-005", description: "127 MB HTTPS exfiltration to typosquatted OneDrive domain" },
        ],
        confidence: 0.876,
      };
    }

    if (q.includes("persistence") || q.includes("scheduled") || q.includes("task") || q.includes("updater")) {
      return {
        incident_id: "INC-DEMO002",
        message,
        answer:
          "**Persistence mechanism (T1053.005 — Scheduled Task/Job):**\n\n" +
          "Event [phish-003] records creation of a scheduled task named `WindowsUpdate` via schtasks, pointing to `C:\\\\Users\\\\Public\\\\updater.exe` with an `ONLOGON` trigger.\n\n" +
          "**Why this is suspicious:**\n" +
          "- The task name `WindowsUpdate` mimics a legitimate Windows maintenance task to evade casual inspection\n" +
          "- `C:\\\\Users\\\\Public\\\\` is world-writable — a common attacker staging directory\n" +
          "- The ONLOGON trigger ensures the payload survives reboots and re-executes whenever any user logs in\n" +
          "- Sigma rule `SCHTASK-SUSPICIOUS-PATH` matched on the task executable path\n\n" +
          "**Recommended action:** Delete the task and submit `updater.exe` to sandbox analysis before re-imaging.",
        citations: [
          { event_id: "phish-003", description: "Scheduled task WindowsUpdate created — ONLOGON trigger, C:\\Users\\Public\\updater.exe" },
        ],
        confidence: 0.88,
      };
    }

    if (q.includes("evidence") || q.includes("missing") || q.includes("exfil") || q.includes("onedrive")) {
      return {
        incident_id: "INC-DEMO002",
        message,
        answer:
          "**Missing evidence for the exfiltration step (T1567.002 — confidence: 0.82):**\n\n" +
          "- **No DLP alert** — No Data Loss Prevention policy matched the upload; the content type and data sensitivity of the 127 MB payload are unknown\n" +
          "- **No process telemetry** — The firewall captured the outbound flow from WS-117, but there is no endpoint process record showing which process opened the HTTPS connection to 91.195.240.117\n" +
          "- **No staging artefacts observed** — There is a 4m38s gap between Finance share access and exfiltration; archiving or compression activity may have occurred outside sensor coverage\n\n" +
          "**To raise confidence**, collect: endpoint process telemetry from WS-117 for the 13:11–13:16 window, forensic review of temp/staging directories on WS-117, and DLP logs from the email gateway.",
        citations: [
          { event_id: "phish-005", description: "127 MB HTTPS upload to sharepoint-acme-files.onedrive-storage.net" },
          { event_id: "phish-004", description: "Finance share access 4 min before exfil" },
        ],
        confidence: 0.82,
      };
    }

    return {
      incident_id: "INC-DEMO002",
      message,
      answer:
        "Based on the incident graph, this incident involved a **5-stage phishing attack chain** spanning ~12 minutes, delivered to `john.smith@acme.local` on `WS-117` via a macro-enabled Word document.\n\n" +
        "Try asking:\n" +
        "- *What accounts were compromised?*\n" +
        "- *Show the attack path from initial access to exfiltration*\n" +
        "- *What evidence is missing for the exfiltration step?*\n" +
        "- *How did the attacker establish persistence?*",
      citations: [],
      confidence: 0.6,
    };
  }

  // ── RDP scenario responses ────────────────────────────────────────────────
  if (q.includes("account") || q.includes("compromise") || q.includes("credential")) {
    return {
      incident_id: "INC-DEMO-001",
      message,
      answer:
        "**Two accounts were compromised during this incident:**\n\n" +
        "- **svc-backup** (service account) — Used for the initial RDP login from external IP `203.0.113.47` [EVT-0001]. This account had excessive privileges inconsistent with a backup service role.\n" +
        "- **admin-ws042** (local administrator) — Credentials dumped from LSASS memory on `WS-042` [EVT-0023], subsequently used for lateral movement to `SRV-DB-01` [EVT-0031].\n\n" +
        "Confidence: **confirmed** for svc-backup (0.91), **likely** for admin-ws042 (0.76).",
      citations: [
        { event_id: "EVT-0001", description: "RDP authentication from 203.0.113.47 using svc-backup" },
        { event_id: "EVT-0023", description: "procdump.exe accessed LSASS process memory on WS-042" },
        { event_id: "EVT-0031", description: "RDP login to SRV-DB-01 using admin-ws042 credentials" },
      ],
      confidence: 0.88,
    };
  }

  if (
    q.includes("attack path") ||
    q.includes("kill chain") ||
    (q.includes("initial access") && q.includes("exfil"))
  ) {
    return {
      incident_id: "INC-DEMO-001",
      message,
      answer:
        "**Full attack path (MITRE ATT&CK chain):**\n\n" +
        "1. **Initial Access** — `svc-backup` authenticated via RDP from `203.0.113.47` [EVT-0001] — *T1078: Valid Accounts* (0.91)\n" +
        "2. **Execution** — `powershell.exe` spawned by `explorer.exe` with encoded command [EVT-0008] — *T1059.001: PowerShell* (0.87)\n" +
        "3. **Credential Access** — `procdump.exe` dumped LSASS memory on `WS-042` [EVT-0023] — *T1003.001: LSASS Memory* (0.95)\n" +
        "4. **Lateral Movement** — RDP pivot from `WS-042` to `SRV-DB-01` using dumped creds [EVT-0031] — *T1021.001: Remote Desktop Protocol* (0.82)\n" +
        "5. **Exfiltration** — 847 MB HTTPS transfer to `cdn-delivery-fast.net` [EVT-0047] — *T1041: Exfiltration Over C2 Channel* (0.73)\n\n" +
        "Total chain duration: **47 minutes** (14:23 – 15:10 UTC).",
      citations: [
        { event_id: "EVT-0001", description: "Initial RDP login from external IP" },
        { event_id: "EVT-0008", description: "Encoded PowerShell execution" },
        { event_id: "EVT-0023", description: "LSASS memory dump via procdump" },
        { event_id: "EVT-0031", description: "Lateral movement via RDP to SRV-DB-01" },
        { event_id: "EVT-0047", description: "847 MB HTTPS exfiltration to suspicious domain" },
      ],
      confidence: 0.85,
    };
  }

  if (q.includes("t1059") || q.includes("powershell") || q.includes("why was event") || q.includes("classified as")) {
    return {
      incident_id: "INC-DEMO-001",
      message,
      answer:
        "**Classification rationale for T1059.001 (PowerShell):**\n\n" +
        "Event [EVT-0008] was classified as T1059.001 based on three indicators:\n\n" +
        "- `powershell.exe` was spawned by `explorer.exe` — an unusual parent process; legitimate PowerShell typically originates from `cmd.exe` or task scheduler\n" +
        "- The command line contained a Base64-encoded payload (`-EncodedCommand JABjAG...`) consistent with obfuscation to evade logging\n" +
        "- Sigma rule `SIGMA-PS-ENCODED-CMD` (*Suspicious PowerShell Encoded Command*) matched on process command-line telemetry\n\n" +
        "**MITRE ATT&CK alignment:** Adversaries encode commands to bypass script block logging and evade signature-based detection.",
      citations: [
        { event_id: "EVT-0008", description: "powershell.exe -EncodedCommand JABjAG... spawned by explorer.exe" },
        { event_id: "EVT-0009", description: "Sigma rule SIGMA-PS-ENCODED-CMD matched" },
      ],
      confidence: 0.87,
    };
  }

  if (q.includes("evidence") || q.includes("missing") || q.includes("exfil")) {
    return {
      incident_id: "INC-DEMO-001",
      message,
      answer:
        "**Missing evidence for the exfiltration step (T1041 — confidence: 0.73):**\n\n" +
        "The classification is **likely** rather than confirmed because:\n\n" +
        "- **No DLP alert** — No Data Loss Prevention event was triggered; the type and sensitivity of exfiltrated data is unknown\n" +
        "- **No internal DNS log** — The domain `cdn-delivery-fast.net` resolved externally; we have the firewall flow [EVT-0047] but no internal resolver query to confirm origin\n" +
        "- **No file staging activity** — There is a 12-minute gap between the LSASS dump [EVT-0023] and the outbound transfer [EVT-0047]; file access logs on `SRV-DB-01` are not available\n\n" +
        "**To raise confidence**, collect: Windows file audit logs from `SRV-DB-01`, proxy/DNS logs for `cdn-delivery-fast.net`, and Defender for Endpoint DLP telemetry.",
      citations: [
        { event_id: "EVT-0047", description: "847 MB HTTPS transfer to cdn-delivery-fast.net" },
        { event_id: "EVT-0023", description: "LSASS dump on SRV-DB-01 (precedes exfil by 12 min)" },
      ],
      confidence: 0.73,
    };
  }

  return {
    incident_id: "INC-DEMO-001",
    message,
    answer:
      "Based on the incident graph, this incident involved a **5-stage attack chain** spanning 47 minutes, affecting hosts `WS-042` and `SRV-DB-01` via the compromised service account `svc-backup`.\n\n" +
      "Try asking:\n" +
      "- *What accounts were compromised?*\n" +
      "- *Show the attack path from initial access to exfiltration*\n" +
      "- *Why was event X classified as T1059.001?*\n" +
      "- *What evidence is missing for the exfiltration step?*",
    citations: [],
    confidence: 0.6,
  };
}

export async function sendChatMessage(
  incidentId: string,
  message: string,
  conversationHistory: ConversationTurn[] = []
): Promise<ChatResponse> {
  return withMockFallback(
    `/incidents/${incidentId}/chat`,
    () => _mockChatResponse(message),
    {
      method: "POST",
      body: JSON.stringify({
        message,
        conversation_history: conversationHistory.slice(-10),
      }),
    }
  );
}

// --- Containment ---

export async function getContainmentPlan(incidentId: string): Promise<ContainmentPlan> {
  return withMockFallback(
    `/incidents/${incidentId}/containment`,
    async () => {
      if (_mockActiveScenario === "phishing") {
        const mod = await import("../../mock/phishing-containment.json");
        return mod.default as ContainmentPlan;
      }
      const mod = await import("../../mock/containment.json");
      return mod.default as ContainmentPlan;
    },
    { useCache: true }
  );
}

export async function patchContainmentAction(
  incidentId: string,
  actionId: string,
  decision: "approved" | "rejected"
): Promise<{ action_id: string; decision: string }> {
  // Mutating the plan invalidates the cached GET for this incident.
  _getCache.delete(`/incidents/${incidentId}/containment`);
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
  return withMockFallback(
    `/incidents/${incidentId}/classify`,
    async () => {
      if (_mockActiveScenario === "phishing") {
        const mod = await import("../../mock/phishing-classification.json");
        return mod.default as unknown as MitreClassificationOutput;
      }
      const mod = await import("../../mock/classification.json");
      return mod.default as unknown as MitreClassificationOutput;
    },
    { useCache: true }
  );
}

// --- Report ---

export function getReportUrl(incidentId: string): string {
  return `${BASE_URL}/incidents/${incidentId}/report`;
}

/**
 * Download the incident report as a PDF Blob.
 *
 * In mock mode (VITE_USE_MOCK=true) the PDF is generated client-side from the
 * mock narrative + classification + containment fixtures, so the demo works
 * with no Azure Functions host running. Otherwise this hits the real
 * `/incidents/{id}/report` endpoint.
 */
export async function downloadReportBlob(incidentId: string): Promise<Blob> {
  if (USE_MOCK) {
    // Use the same API functions the portal uses so the PDF data is always identical.
    const [narrative, classification, containment] = await Promise.all([
      getNarrative(incidentId),
      getClassification(incidentId),
      getContainmentPlan(incidentId),
    ]);
    const { buildMockReportPdf } = await import("./mockPdf");
    return buildMockReportPdf({ incidentId, narrative, classification, containment });
  }
  const resp = await fetch(getReportUrl(incidentId));
  if (!resp.ok) {
    const text = await resp.text();
    let detail = text;
    try {
      detail = JSON.parse(text).error ?? text;
    } catch {
      // not JSON — use raw text
    }
    throw new Error(`${resp.status}: ${detail}`);
  }
  return resp.blob();
}

// --- Shared types (mirrors OpenAPI schemas) ---

export interface TimelineEvent {
  event_id: string;
  timestamp: string | null;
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
