# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

### Backend (Azure Functions, Python 3.11)
```bash
# Install dependencies (from repo root or backend/)
pip install -r backend/requirements.txt

# Run locally (requires backend/local.settings.json — see Setup below)
cd backend && func start                  # all functions on http://localhost:7071

# Tests
python -m pytest tests/unit -v            # unit tests (no Azure required)
python -m pytest tests/integration -v     # requires live Azure resources
python tests/eval/mitre_accuracy.py       # MITRE classification accuracy vs ground truth
```

### Frontend (React + Vite)
```bash
cd frontend && npm install
npm run dev       # dev server on http://localhost:5173
npm run build     # type-check + production bundle
npm run lint      # ESLint, max-warnings 0
```

### Knowledge base (run once, or after data changes)
```bash
cd knowledge-base/mitre
python download_stix.py          # downloads enterprise-attack.json (~10 MB, skips if exists)
python extract_techniques.py     # produces techniques.json

cd knowledge-base/sigma
python convert_rules.py          # converts rules/*.yml → sigma_rules.json

cd knowledge-base
python index_to_search.py        # uploads both to Azure AI Search with embeddings
```

### Setup (first time)
```bash
az login --tenant baf5b083-4c53-493a-8af7-a6ae9812014c
az account set --subscription 7fd7ff58-e9f2-4046-bbde-1f079336a8a2
.\scripts\generate-local-settings.ps1    # pulls secrets from Key Vault → backend/local.settings.json
```

## Architecture

### `contracts/` is the single source of truth
All three dev tracks depend on `contracts/`. Field names in `contracts/api/openapi.yaml` are canonical — the TypeScript types in `frontend/src/api/client.ts` and the Python schemas in `backend/shared/uem.py` must match exactly. Before adding a field anywhere, add it to the contract first.

### `backend/` is one Azure Functions app, one subfolder per agent
Each agent (ingest, correlate, threat_analysis, narrative, orchestrator, ir_assistant, containment, report) is a separate subfolder with its own `handler.py` and `function.json`. All cross-cutting Azure SDK setup (Cosmos DB, AI Search, OpenAI, ADX, Blob) lives in `backend/shared/` and is never duplicated in handlers. If AI Foundry orchestration breaks, `orchestrator/handler.py` can fall back to direct sequential HTTP calls between functions — the architecture supports this without restructuring.

### Mock data is a permanent fallback, not a dev crutch
`frontend/src/api/client.ts` wraps every API call in `withMockFallback()`. If `VITE_USE_MOCK=true` or the API is unreachable, it imports from `frontend/src/mock/`. These JSON files must stay valid against `contracts/api/openapi.yaml` at all times — they are also the demo safety net. The mock pipeline timing is simulated via `_mockPipelineStartTimes` map and `MOCK_STAGE_DURATIONS_MS = [2000, 3500, 4000, 2500]` (ingest, correlate, classify, narrate ms).

### AI Search has two separate indices
`AZURE_SEARCH_INDEX_MITRE` (`mitre-techniques`) and `AZURE_SEARCH_INDEX_SIGMA` (`sigma-rules`) are defined in `backend/shared/config.py`. Both are populated by `knowledge-base/index_to_search.py` using `text-embedding-ada-002` embeddings. The `backend/shared/search_client.py` wrapper exposes `search_mitre()` and `search_sigma()` — the Threat Analysis Agent and IR Assistant both call these for RAG retrieval.

### MITRE classification output is strictly schema-validated
The output of the Threat Analysis Agent must conform to `contracts/mitre-classification-output.schema.json`. Technique IDs must match the pattern `T\d{4}(\.\d{3})?`. The ground truth for evaluation is at `data/ground-truth/expected-classification.json`.

### Pipeline flow and status tracking
The pipeline runs: ingest → correlate → classify → narrate. The frontend polls `GET /ingest/status/{correlationId}` (backed by `usePipelineStatus.ts` at 1.5 s intervals). The orchestrator at `POST /orchestrate` drives the full chain; each stage updates pipeline status so the Dashboard can reflect live progress.

### Azure resources (dev environment)
| Resource | Name |
|---|---|
| Resource Group | `rg-cyber-incident-mvp` (East US 2) |
| Azure OpenAI | `cyber-incident-openai-dev` |
| AI Search | `cyber-incident-search-dev` (East US) |
| Cosmos DB | `cyber-incident-cosmos-dev` |
| Function App | `cyber-incident-func-dev` |
| Key Vault | `cyber-incident-kv-dev` |

`backend/local.settings.json` is gitignored. Regenerate it with `.\scripts\generate-local-settings.ps1` — never create it manually or share secrets in chat.
