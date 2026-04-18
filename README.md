# Cyber Incident Manager

**Team RMB — Microsoft Agentic Industry Hackathon 2026**

An agentic, AI-driven system that automates cybersecurity incident investigation. It ingests logs from SIEM, EDR, identity, cloud, and firewall sources; correlates events into a Unified Incident Graph; maps behaviors to MITRE ATT&CK; and generates human-readable threat narratives with an interactive "Ask the Incident" Q&A capability.

The MVP is scoped to a single curated RDP lateral movement scenario (initial access → PowerShell execution → LSASS credential dump → RDP pivot → HTTPS exfiltration) but architected for production extensibility.

---

## Team

| Role | Name |
|------|------|
| Project Architect & Software Engineer | Rodrigo Cossi |
| Software Engineer | Mahdi Mansouri |
| Software Engineer | Bilel Fouadla |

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

## Developer Track Assignments

| Folder | Owner | Sprint Tasks |
|--------|-------|--------------|
| `infra/` | Dev A | S1-A1 |
| `contracts/` | Shared (Dev A owns UEM; Dev C owns OpenAPI) | S1-A2, S1-C4 |
| `data/` | Dev A | S1-A3 |
| `backend/ingest/` | Dev A | S1-A4 |
| `backend/correlate/` | Dev A | S2-A1, S2-A2, S2-A3 |
| `backend/shared/` | Dev A (primary), shared utility | — |
| `backend/threat_analysis/` | Dev B | S2-B1 |
| `backend/narrative/` | Dev B | S2-B2 |
| `backend/orchestrator/` | Dev B | S2-B3 |
| `backend/ir_assistant/` | Dev B | S3-B1 |
| `backend/containment/` | Dev A | S3-A3 |
| `backend/report/` | Dev B | S3-B3 |
| `knowledge-base/` | Dev B | S1-B2, S1-B3 |
| `frontend/` | Dev C | S1-C1 → S3-C4 |
| `tests/` | All devs | Continuous |
| `.github/workflows/` | Dev A (infra), Dev C (frontend) | Continuous |

---

## Critical Path

As defined in the MVP Execution Plan Section 5.1:

`S1-A1 → S1-A2 → S1-A3 → S1-A4 → S2-A1 → S2-A2 → S2-A3 → S2-B1 → S2-B3 → S3-A1`

Any delay in this chain delays the whole project. Parallel work streams (knowledge base, frontend with mock data, prompt engineering) are structured to proceed independently.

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

Install the following tools (Windows — adjust for macOS/Linux):

```powershell
winget install Python.Python.3.11
winget install Microsoft.AzureCLI
winget install Microsoft.AzureFunctionsCoreTool
winget install OpenJS.NodeJS_20
az bicep install  # (or see https://learn.microsoft.com/azure/azure-resource-manager/bicep/install)
```

- **Node.js 20+** is required for the frontend (React/Vite). If you already have Node.js, check with `node --version`.
- **Bicep CLI** is only required if you want to modify or redeploy infrastructure (infra/). Not needed for app-only development.

### 1. Azure login

```powershell
az login --tenant baf5b083-4c53-493a-8af7-a6ae9812014c
az account set --subscription 7fd7ff58-e9f2-4046-bbde-1f079336a8a2
```

> **First time only (ask Rodrigo):** You need the **Key Vault Secrets User** role assigned to your Azure account before step 4 will work.

### 2. Clone and install dependencies

```powershell
git clone <repo-url>
cd cyber-incident-manager

# Backend
cd backend
pip install -r requirements.txt
cd ..

# Frontend
cd frontend
npm install
cd ..
```

### 3. Provision infrastructure (first-time only, already done for `dev`)

```powershell
az deployment group create `
  --resource-group rg-cyber-incident-mvp `
  --template-file infra/main.bicep `
  --parameters infra/parameters.dev.json
```

### 4. Generate local settings

Pulls all secrets and endpoints from Azure Key Vault automatically — **no manual secret sharing**.

```powershell
.\scripts\generate-local-settings.ps1
```

This creates `backend/local.settings.json` (gitignored). Re-run any time secrets are rotated.

### 5. Run locally

```powershell
# Terminal 1 — Backend
cd backend
func start

# Terminal 2 — Frontend
cd frontend
npm run dev
```

Frontend runs on `http://localhost:5173`, backend on `http://localhost:7071`.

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

---

## License

Internal Capgemini project — Microsoft Agentic Industry Hackathon 2026 submission.