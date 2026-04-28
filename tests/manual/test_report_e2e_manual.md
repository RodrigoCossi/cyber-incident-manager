# Manual Test Plan — PDF Report Generation (S3-B3 / S3-C3)

Feature: `GET /api/incidents/{id}/report` — PDF generation Azure Function  
UI: Report tab in the CyberIM frontend (`/incidents/:id/report`)

---

## Prerequisites

| Requirement | How to verify |
|---|---|
| Python 3.11 virtual env | `backend/.venv311/bin/python --version` → `3.11.x` |
| Azure Functions Core Tools | `func --version` → `4.x` |
| `backend/local.settings.json` populated | File exists; `COSMOS_GREMLIN_ENDPOINT`, `BLOB_CONNECTION_STRING` non-empty |
| At least one incident with narrative in Cosmos DB | Run TC-02 or use a known ID (e.g. `INC-D5C6674B`) |
| Node.js / npm for frontend | `node --version` → `18+` |

---

## Setup

```bash
# Terminal 1 — Azure Functions host
cd backend
func start

# Terminal 2 — Frontend dev server
cd frontend
npm run dev

# Verify both are running
curl -s http://localhost:7071/api/incidents/INC-D5C6674B/report -o /dev/null -w "%{http_code}"
# Expected: 200
```

Open browser at **http://localhost:5173**

---

## TC-01 — Happy Path: Download PDF for a known incident

**Precondition:** `INC-D5C6674B` has a narrative in Cosmos DB (from prior pipeline run).

| Step | Action | Expected result |
|---|---|---|
| 1 | Navigate to `http://localhost:5173/incidents/INC-D5C6674B/report` | Page loads with "Incident Report" heading and `INC-D5C6674B` subtitle |
| 2 | Verify narrative preview loads | Executive Summary text visible; MITRE Timeline table shows ≥1 row; Recommendations list visible |
| 3 | Click **Download PDF Report** | Button changes to spinner + "Generating PDF…" |
| 4 | Wait for download | Browser download dialog appears with filename `IR-Report-INC-D5C6674B.pdf` |
| 5 | Open downloaded file in a PDF viewer | PDF opens; shows "CYBER INCIDENT RESPONSE REPORT"; incident ID `INC-D5C6674B` on cover page |
| 6 | Check PDF sections | All 7 sections present: Executive Summary, Incident Storyline, MITRE ATT&CK Chain, Sigma Rule Matches, Containment Actions, Recommendations, Report Metadata |

**Pass criteria:** PDF downloads, opens correctly, all sections present.

---

## TC-02 — Pipeline-generated incident

**Precondition:** None — generates a fresh incident.

| Step | Action | Expected result |
|---|---|---|
| 1 | Navigate to `http://localhost:5173/` (Dashboard) | Dashboard visible |
| 2 | Click **RDP Lateral Movement (demo)** | Button disabled; pipeline status shows "running…" on each stage |
| 3 | Wait for all 4 stages (ingest / correlate / classify / narrate) to show ✓ done | Takes ~60–120 seconds |
| 4 | Click **View Report →** green button | Redirects to `/incidents/INC-XXXXXXXX/report` |
| 5 | Verify narrative preview loads with real data | Not mock data — content reflects the RDP lateral movement scenario |
| 6 | Click **Download PDF Report** | PDF downloads with correct incident ID in filename |
| 7 | Open PDF | Storyline mentions RDP, svc_backup, LSASS dump, lateral movement |

**Pass criteria:** Green "View Report →" button appears on completion; PDF reflects real pipeline data.

---

## TC-03 — Error state: incident with no narrative

**Precondition:** Use an incident ID that does not exist in Cosmos DB.

| Step | Action | Expected result |
|---|---|---|
| 1 | Navigate to `http://localhost:5173/incidents/INC-DOESNOTEXIST/report` | Page loads |
| 2 | Wait for narrative preview | Yellow warning box appears: "Narrative preview unavailable" with explanation |
| 3 | Click **Download PDF Report** | Spinner shows briefly |
| 4 | Wait for error | Red "Download failed" banner appears with "422" status detail |
| 5 | Read error message | Shows guidance: "Ensure the pipeline has completed (narrate stage must be done)" |

**Pass criteria:** Clear error UI shown — no raw JSON downloaded, no silent failure.

---

## TC-04 — Blob Storage verification

**Precondition:** TC-01 or TC-02 completed successfully.

```bash
# Using Azure CLI
az storage blob show \
  --connection-string "$AZURE_BLOB_CONNECTION_STRING" \
  --container-name "ir-reports" \
  --name "INC-D5C6674B/report.pdf" \
  --query "{size:properties.contentLength, type:properties.contentSettings.contentType}"
```

| Check | Expected |
|---|---|
| Exit code | `0` (blob exists) |
| `type` | `"application/pdf"` |
| `size` | `> 3000` bytes |

Or run the automated test:

```bash
pytest tests/integration/test_report_e2e.py::TestReportBlobUpload -v -m e2e
```

**Pass criteria:** Blob exists in `ir-reports/{incident_id}/report.pdf` with correct content type and non-trivial size.

---

## TC-05 — Regression: automated E2E suite

```bash
# Requires func start in background
pytest tests/integration/test_report_e2e.py -v -m e2e
```

| Expected | Result |
|---|---|
| All 19 tests pass | ✅ |
| `TestReportHappyPath` (6) | HTTP 200, Content-Type, magic bytes, size, Content-Disposition |
| `TestReportErrorCases` (4) | 422 for missing, 3 known incidents all return valid PDFs |
| `TestReportBlobUpload` (2) | Blob exists, correct path and content type |
| `TestReportPdfContent` (7) | Incident ID in PDF, all 8 sections, MITRE techniques, non-empty sections |

---

## Pass / Fail Summary

| Test Case | Covers |
|---|---|
| TC-01 | UI happy path, narrative preview, PDF download, content |
| TC-02 | Full pipeline → dashboard link → report UI flow |
| TC-03 | Error UX: no narrative, download failure with readable error |
| TC-04 | Blob Storage persistence |
| TC-05 | Automated regression suite (19 E2E tests) |
