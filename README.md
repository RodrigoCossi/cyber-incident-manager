<p align="center">
    <img src="assets/readme/header.svg" alt="Cyber Incident Manager header" width="100%" />
</p>

**Microsoft Agentic Industry Hackathon 2026**


Cyber Incident Manager is an agentic, AI-driven system that automates cybersecurity incident investigation. It ingests logs from SIEM, EDR, identity, cloud, and firewall sources; correlates events into a Unified Incident Graph; maps behaviors to MITRE ATT&CK; and generates human-readable threat narratives with an interactive "Ask the Incident" Q&A capability.

The MVP is scoped to two curated scenarios: an RDP lateral movement case (initial access → PowerShell execution → LSASS credential dump → RDP pivot → HTTPS exfiltration) and a phishing plus macro execution case, while remaining architected for production extensibility.

---

## How It Works

The system uses a small set of specialized agents to turn raw security logs into an incident story that analysts can review quickly.

1. Ingest normalizes logs from sources like SIEM, EDR, identity, cloud, and firewall systems into a unified event model.
2. Correlate links related events into attack chains, resolving entities and grouping behavior into meaningful incident sequences.
3. Classify maps the chain to MITRE ATT&CK techniques with AI Search and Azure OpenAI support.
4. Narrate and respond generate the executive summary, timeline, containment plan, and IR Assistant answers from the enriched incident graph.

This keeps the workflow explainable: raw logs come in, agents enrich them step by step, and the UI surfaces the results in a human-readable form.

---

## UI Walkthrough

Fast scan of the analyst flow from ingestion to reporting. Click any preview to open the full image.

| Screen | Why it matters | Preview |
|---|---|---|
| Dashboard | Entry point for uploading logs or loading scenarios and watching pipeline state. | <a href="screenshots/fullpage-real-browser/dashboard-fullpage.png"><img src="screenshots/fullpage-real-browser/dashboard-fullpage.png" alt="Dashboard" width="340" /></a> |
| Timeline (Expanded Event) | Shows event drill-down after selecting a timeline item. | <a href="screenshots/fullpage-real-browser/timeline-clicked-fullpage.png"><img src="screenshots/fullpage-real-browser/timeline-clicked-fullpage.png" alt="Timeline expanded event" width="340" /></a> |
| MITRE Heatmap (Technique Drill-down) | Evidence panel after selecting a specific MITRE technique. | <a href="screenshots/fullpage-real-browser/mitre-heatmap-clicked-fullpage.png"><img src="screenshots/fullpage-real-browser/mitre-heatmap-clicked-fullpage.png" alt="MITRE technique drill-down" width="340" /></a> |
| IR Assistant | Natural-language Q&A over correlated incident evidence. | <a href="screenshots/fullpage-real-browser/ir-assistant-fullpage.png"><img src="screenshots/fullpage-real-browser/ir-assistant-fullpage.png" alt="IR Assistant" width="340" /></a> |
| Containment Plan | Approval/rejection workflow for response recommendations. | <a href="screenshots/fullpage-real-browser/containment-fullpage.png"><img src="screenshots/fullpage-real-browser/containment-fullpage.png" alt="Containment Plan" width="340" /></a> |
| Incident Report | Executive summary output with timeline and recommendations. | <a href="screenshots/fullpage-real-browser/report-fullpage.png"><img src="screenshots/fullpage-real-browser/report-fullpage.png" alt="Incident Report" width="340" /></a> |

---

## Folder Structure

```
cyber-incident-manager/
│
├── README.md
├── .env.example
├── .gitignore
├── package.json                    # Root-level scripts (linting, deploy-all, etc.)
│
├── infra/                          # Dev A — Day 1 (S1-A1)
│   ├── main.bicep                  # All Azure resources
│   ├── parameters.dev.json
│   ├── parameters.prod.json
│   └── keyvault-seed.sh
│
├── contracts/                      # Shared Day 1 — all devs consume
│   ├── unified-event-model.schema.json      # UEM (S1-A2)
│   ├── graph-schema.json                    # Vertex/edge labels & properties
│   ├── mitre-classification-output.schema.json  # Section 8.3 output
│   ├── containment-plan.schema.json
│   └── api/
│       └── openapi.yaml                     # S1-C4 — all endpoint signatures
│
├── data/                           # Dev A (S1-A3)
│   ├── demo-scenario/
│   │   ├── windows-security.json
│   │   ├── sysmon.json
│   │   ├── defender-alerts.json
│   │   ├── firewall.json
│   │   └── entra-signin.json
│   ├── noise-events.json
│   └── ground-truth/               # Golden answers for eval
│       └── expected-classification.json
│
├── backend/                        # Azure Functions app (Python 3.11)
│   ├── host.json
│   ├── local.settings.json
│   ├── requirements.txt
│   │
│   ├── shared/                     # Shared utilities across all functions
│   │   ├── __init__.py
│   │   ├── uem.py                  # UEM validation, parsing helpers
│   │   ├── graph_client.py         # Cosmos DB Gremlin wrapper
│   │   ├── search_client.py        # Azure AI Search wrapper
│   │   ├── openai_client.py        # Azure OpenAI / AI Foundry SDK wrapper
│   │   └── config.py               # Env vars, Key Vault loading
│   │
│   ├── ingest/                     # Dev A (S1-A4)
│   │   ├── __init__.py
│   │   ├── function.json
│   │   ├── handler.py              # HTTP trigger: POST /ingest
│   │   └── parsers/
│   │       ├── __init__.py
│   │       ├── windows_security.py
│   │       ├── sysmon.py
│   │       ├── defender.py
│   │       └── firewall.py
│   │
│   ├── correlate/                  # Dev A (S2-A1 → S2-A3)
│   │   ├── __init__.py
│   │   ├── function.json
│   │   ├── handler.py
│   │   ├── entity_resolution.py    # Exact + fuzzy matching
│   │   ├── graph_builder.py        # Vertices & edges into Cosmos
│   │   ├── time_window.py          # Clustering algorithm
│   │   └── chain_reasoning.py      # LLM-based causal chain eval
│   │
│   ├── threat_analysis/            # Dev B (S2-B1)
│   │   ├── __init__.py
│   │   ├── function.json
│   │   ├── handler.py
│   │   └── prompts/
│   │       ├── system_message.txt
│   │       └── few_shot_examples.json
│   │
│   ├── narrative/                  # Dev B (S2-B2)
│   │   ├── __init__.py
│   │   ├── function.json
│   │   ├── handler.py
│   │   └── prompts/
│   │       └── narrative_system.txt
│   │
│   ├── orchestrator/               # Dev B (S2-B3)
│   │   ├── __init__.py
│   │   ├── function.json
│   │   └── handler.py              # Sequential pipeline: ingest→correlate→classify→narrate
│   │
│   ├── ir_assistant/               # Dev B (S3-B1)
│   │   ├── __init__.py
│   │   ├── function.json
│   │   ├── handler.py              # POST /incidents/{id}/chat
│   │   └── prompts/
│   │       └── assistant_system.txt
│   │
│   ├── containment/                # Dev A (S3-A3)
│   │   ├── __init__.py
│   │   ├── function.json
│   │   └── handler.py
│   │
│   └── report/                     # Dev B (S3-B3)
│       ├── __init__.py
│       ├── function.json
│       ├── handler.py
│       └── templates/
│           └── ir_report_template.html   # weasyprint template
│
├── knowledge-base/                 # Dev B (S1-B2, S1-B3)
│   ├── mitre/
│   │   ├── download_stix.py        # Fetches ATT&CK Enterprise JSON
│   │   └── extract_techniques.py   # Transforms to indexable format
│   ├── sigma/
│   │   ├── rules/                  # 50–100 Sigma rules (YAML → JSON)
│   │   └── convert_rules.py
│   └── index_to_search.py          # Indexes into Azure AI Search
│
├── frontend/                       # Dev C — React SPA
│   ├── package.json
│   ├── tailwind.config.js
│   ├── vite.config.ts
│   ├── public/
│   ├── src/
│   │   ├── main.tsx
│   │   ├── App.tsx
│   │   ├── api/                    # API client, matches openapi.yaml
│   │   │   └── client.ts
│   │   ├── components/
│   │   │   ├── Dashboard/          # S1-C2 — upload, scenario select, pipeline status
│   │   │   ├── Timeline/           # S1-C3 — chronological events, MITRE color coding
│   │   │   ├── MitreHeatmap/       # S2-C1 — ATT&CK matrix visualization
│   │   │   ├── IrChat/             # S2-C2 — chat UI, markdown rendering
│   │   │   ├── ContainmentPanel/   # S3-C1 — approve/reject action cards
│   │   │   └── ReportDownload/     # S3-C3
│   │   ├── hooks/
│   │   ├── types/                  # TypeScript types generated from contracts/
│   │   └── mock/                   # Mock data for parallel dev (permanent fallback)
│   │       ├── timeline.json
│   │       ├── classification.json
│   │       ├── narrative.json
│   │       └── containment.json
│   └── staticwebapp.config.json
│
├── tests/
│   ├── unit/
│   │   ├── test_parsers.py
│   │   ├── test_entity_resolution.py
│   │   ├── test_uem_validation.py
│   │   └── test_chain_reasoning.py
│   ├── integration/
│   │   └── test_pipeline_e2e.py    # S3-A1
│   └── eval/
│       └── mitre_accuracy.py       # Classification eval against ground truth
│
└── .github/
    └── workflows/
        ├── deploy-functions.yml
        └── deploy-frontend.yml
```

---

## Design Rationale

### `contracts/` as the single source of truth
The `contracts/` folder at the root is the most important structural decision. Since the execution plan requires interface contracts to be agreed on Day 1 so all three developers can work independently, having schemas and the OpenAPI spec in a single shared location means nobody has to dig through another dev's code to find the agreed interfaces. TypeScript types in the frontend can be generated from these schemas, and Python validation in the backend can reference them directly.

### `backend/` as a single Azure Functions app
The `backend/` folder is a single Azure Functions app with one subfolder per agent. This is simpler to deploy than separate Function apps while still keeping agent logic cleanly separated. The `shared/` module avoids duplicating Cosmos DB, AI Search, and OpenAI client setup across every agent. If AI Foundry orchestration runs into issues (flagged as a medium-risk mitigation in the MVP plan), the `orchestrator/handler.py` can fall back to direct sequential calls between these functions without restructuring the codebase.

### `data/` with ground-truth alongside demo logs
The `data/` folder pairs demo scenario logs with `ground-truth/` expected classifications. This supports the eval workflow — Dev B can run `tests/eval/mitre_accuracy.py` against known-good answers independently from whether the live pipeline is working yet. It also means the Threat Analysis Agent (S2-B1) can be developed and validated before the Correlation Agent (S2-A1 → S2-A3) is ready, which is critical given the dependency map.

### `frontend/mock/` as a permanent fallback
The `frontend/mock/` directory is a permanent fixture, not a temporary crutch. The risk mitigation plan explicitly calls for mock data as a fallback if the live pipeline fails during the demo, so this must be a first-class toggle in the API client layer rather than something developers swap out manually.

---

## Technology Stack

| Component | Service |
|-----------|---------|
| AI Orchestration | Microsoft AI Foundry (Azure AI Studio) |
| LLM Engine | Azure OpenAI (GPT-4o) |
| Graph Database | Azure Cosmos DB (Gremlin API) |
| Log Storage | Azure Data Explorer / Log Analytics |
| Knowledge Base | Azure AI Search (vector index) |
| Backend | Azure Functions (Python 3.11) |
| Frontend | React + Vite, hosted on Azure Static Web Apps |
| Auth | Microsoft Entra ID |
| CI/CD | GitHub Actions + Bicep IaC |

---

## Getting Started

### Prerequisites

Install the following tools before running any script:

```powershell
winget install Python.Python.3.11
winget install Microsoft.AzureCLI
winget install OpenJS.NodeJS_20
npm install -g azure-functions-core-tools@4
npm install -g @azure/static-web-apps-cli
az bicep install  # only needed for infra changes
```

> **First time only (ask Rodrigo):** You need the **Key Vault Secrets User** role on `cyber-incident-kv-dev` assigned to your Azure account before setup will complete.

### Windows quick start

Seven `.bat` scripts at the repo root cover every common workflow. Double-click or run from any terminal — each script explains what it does before doing anything.

| Script | When to run |
|--------|-------------|
| `First-Time-Setup.bat` | **Once** after cloning. Also re-run when a new team member joins, or when secrets/Azure login expire. Handles venv, npm install, `az login`, `generate-local-settings.ps1`. |
| `Deploy-Knowledge-Base.bat` | **Once** after first-time setup, then again only if MITRE upstream data changes or Sigma rules in `knowledge-base/sigma/rules/` are edited. Downloads STIX → extracts techniques → converts Sigma → uploads to Azure AI Search. |
| `Deploy-Clould.bat` | When **deploying code** to the shared Azure environment. Publishes backend to `cyber-incident-func-dev` and builds + deploys frontend to `cyber-incident-swa-dev`. Requires the SWA CLI. |
| `Start-Local.bat` | Anytime you want to run **UI-only with no Azure** (demos, offline, no Key Vault access). Sets `VITE_USE_MOCK=true` automatically. |
| `Start-Hybrid.bat` | **Daily dev workflow.** Starts `func start` (backend) and `npm run dev` (frontend) in two separate windows. Requires `local.settings.json`. |
| `Start-Cloud.bat` | For **cloud runtime monitoring**. Opens the deployed frontend in your browser and streams backend logs in the same terminal using Application Insights polling (auto-discovering the linked App Insights component). Does not deploy. |
| `Run-All-Tests.bat` | Before committing, before PRs, or on-demand. Runs unit tests (no Azure needed), integration tests, and MITRE accuracy eval. Skips Azure-dependent suites if `local.settings.json` is missing. |

**Typical first-day flow:**

```
1. First-Time-Setup.bat        ← venv + npm + az login + secrets
2. Deploy-Knowledge-Base.bat   ← index MITRE + Sigma into AI Search
3. Start-Hybrid.bat            ← open http://localhost:5173
```

### Manual setup (macOS / Linux, or advanced)

<details>
<summary>Expand for manual PowerShell / shell commands</summary>

```powershell
# 1. Azure login
az login --tenant baf5b083-4c53-493a-8af7-a6ae9812014c
az account set --subscription 7fd7ff58-e9f2-4046-bbde-1f079336a8a2

# 2. Python venv + dependencies
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS/Linux
pip install -r backend/requirements.txt

# 3. Frontend dependencies
cd frontend && npm install && cd ..

# 4. Pull secrets from Key Vault
.\scripts\generate-local-settings.ps1

# 5. Start backend + frontend
cd backend && func start         # Terminal 1
cd frontend && npm run dev       # Terminal 2
```

Frontend: `http://localhost:5173` · Backend: `http://localhost:7071`

</details>

### Azure resources (dev)

| Resource | Name |
|----------|------|
| Resource Group | `rg-cyber-incident-mvp` (East US 2) |
| Azure OpenAI | `cyber-incident-openai-dev` |
| Cosmos DB | `cyber-incident-cosmos-dev` |
| ADX Cluster | `cyberincidentadxdev` |
| AI Search | `cyber-incident-search-dev` (East US) |
| Function App | `cyber-incident-func-dev` |
| Static Web App | `cyber-incident-swa-dev` |
| Key Vault | `cyber-incident-kv-dev` |
| Storage | `cyberincidentsadev` |
