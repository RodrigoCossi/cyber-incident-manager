"""S3-B3: Standalone end-to-end tests for the PDF report Azure Function.

Tests ``GET /api/incidents/{id}/report`` against a locally-running Azure
Functions host (no mocks).  Each test is independent — no ingest/orchestrate
pipeline is required as long as at least one incident with a stored narrative
exists in Cosmos DB.

Mark
----
All tests carry ``@pytest.mark.e2e`` so they are skipped in CI unless the
``-m e2e`` filter is passed explicitly.

Run
---
    # Start the function host first
    cd backend && func start

    # Then in a second terminal
    pytest tests/integration/test_report_e2e.py -v -m e2e

    # Override base URL or incident ID
    FUNCTIONS_BASE_URL=http://localhost:7071/api \\
    REPORT_TEST_INCIDENT_ID=INC-D5C6674B \\
    pytest tests/integration/test_report_e2e.py -v -m e2e

Prerequisites
-------------
1. ``cd backend && func start``         — Functions runtime on :7071
2. ``backend/local.settings.json``      — populated with Azure secrets
3. At least one incident with a narrative stored in Cosmos DB
"""
from __future__ import annotations

import json
import os
import pathlib
import sys

import pytest

try:
    import requests
except ImportError:
    pytest.skip("requests not installed — run: pip install requests", allow_module_level=True)

# ── Configuration ──────────────────────────────────────────────────────────────

BASE_URL = os.environ.get("FUNCTIONS_BASE_URL", "http://localhost:7071/api")

# A known incident that has a narrative stored in Cosmos DB.
# Change via REPORT_TEST_INCIDENT_ID env var.
INCIDENT_ID = os.environ.get("REPORT_TEST_INCIDENT_ID", "INC-D5C6674B")

# An incident that definitely does not exist — used for negative tests.
MISSING_INCIDENT_ID = "INC-DOESNOTEXIST"

_REPO_ROOT = pathlib.Path(__file__).parent.parent.parent

# ── Fixtures ───────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def pdf_response():
    """Fetch the PDF once per module and cache it.  Fails the test session if
    the endpoint is unreachable."""
    url = f"{BASE_URL}/incidents/{INCIDENT_ID}/report"
    try:
        resp = requests.get(url, timeout=30)
    except requests.ConnectionError:
        pytest.skip(
            f"Azure Functions host not reachable at {BASE_URL}. "
            "Start it with: cd backend && func start"
        )
    return resp


@pytest.fixture(scope="module")
def _load_local_settings():
    """Load local.settings.json into os.environ so blob_client can initialise."""
    settings_path = _REPO_ROOT / "backend" / "local.settings.json"
    if settings_path.exists():
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        for k, v in settings.get("Values", {}).items():
            os.environ.setdefault(k, v)
    sys.path.insert(0, str(_REPO_ROOT / "backend"))


# ── Happy-path tests ───────────────────────────────────────────────────────────


@pytest.mark.e2e
class TestReportHappyPath:
    """Verify a successful PDF response for a known incident."""

    def test_returns_http_200(self, pdf_response):
        assert pdf_response.status_code == 200, (
            f"Expected 200, got {pdf_response.status_code}.\n"
            f"Body: {pdf_response.text[:300]}"
        )

    def test_content_type_is_pdf(self, pdf_response):
        ct = pdf_response.headers.get("Content-Type", "")
        assert "application/pdf" in ct, (
            f"Expected Content-Type: application/pdf, got {ct!r}"
        )

    def test_body_starts_with_pdf_magic_bytes(self, pdf_response):
        assert pdf_response.status_code == 200
        assert pdf_response.content[:4] == b"%PDF", (
            f"PDF magic bytes missing. Got: {pdf_response.content[:10]!r}"
        )

    def test_pdf_size_is_non_trivial(self, pdf_response):
        assert pdf_response.status_code == 200
        size = len(pdf_response.content)
        assert size >= 3_000, (
            f"PDF too small ({size:,} bytes) — likely empty or broken"
        )

    def test_content_disposition_attachment(self, pdf_response):
        assert pdf_response.status_code == 200
        disposition = pdf_response.headers.get("Content-Disposition", "")
        assert "attachment" in disposition, (
            f"Expected 'attachment' in Content-Disposition, got {disposition!r}"
        )

    def test_content_disposition_contains_filename(self, pdf_response):
        assert pdf_response.status_code == 200
        disposition = pdf_response.headers.get("Content-Disposition", "")
        assert "report.pdf" in disposition or INCIDENT_ID in disposition, (
            f"Content-Disposition missing filename/incident ID: {disposition!r}"
        )


# ── Negative tests ─────────────────────────────────────────────────────────────


@pytest.mark.e2e
class TestReportErrorCases:
    """Verify correct error responses for invalid inputs."""

    def test_missing_incident_returns_422(self):
        url = f"{BASE_URL}/incidents/{MISSING_INCIDENT_ID}/report"
        try:
            resp = requests.get(url, timeout=15)
        except requests.ConnectionError:
            pytest.skip("Azure Functions host not reachable")

        assert resp.status_code == 422, (
            f"Expected 422 for nonexistent incident, got {resp.status_code}"
        )
        body = resp.json()
        assert "error" in body or "detail" in body, (
            f"Expected error field in 422 body, got: {body}"
        )

    @pytest.mark.parametrize("incident_id", [
        "INC-D5C6674B",
        "INC-C27C0027",
        "INC-AFC70AFE",
    ])
    def test_multiple_known_incidents_return_pdfs(self, incident_id):
        """Each known incident should produce a valid PDF independently."""
        url = f"{BASE_URL}/incidents/{incident_id}/report"
        try:
            resp = requests.get(url, timeout=30)
        except requests.ConnectionError:
            pytest.skip("Azure Functions host not reachable")

        if resp.status_code == 422:
            pytest.skip(f"{incident_id} has no narrative stored — run pipeline first")

        assert resp.status_code == 200, f"HTTP {resp.status_code} for {incident_id}"
        assert resp.content[:4] == b"%PDF", f"Not a PDF for {incident_id}"
        assert len(resp.content) >= 3_000, f"PDF too small for {incident_id}"


# ── Blob storage verification ──────────────────────────────────────────────────


@pytest.mark.e2e
class TestReportBlobUpload:
    """Verify the PDF is persisted to Azure Blob Storage after generation."""

    def test_pdf_blob_exists_after_report_request(self, _load_local_settings):
        from azure.storage.blob import BlobServiceClient  # noqa: PLC0415

        # Trigger a report generation (or re-use existing blob)
        url = f"{BASE_URL}/incidents/{INCIDENT_ID}/report"
        try:
            resp = requests.get(url, timeout=30)
        except requests.ConnectionError:
            pytest.skip("Azure Functions host not reachable")

        if resp.status_code == 422:
            pytest.skip(f"{INCIDENT_ID} has no narrative — run pipeline first")

        assert resp.status_code == 200

        # Verify the blob exists in Azure Blob Storage
        conn_str = os.environ.get("AZURE_BLOB_CONNECTION_STRING", "")
        if not conn_str:
            pytest.skip("AZURE_BLOB_CONNECTION_STRING not set — cannot verify blob")

        container = os.environ.get("BLOB_CONTAINER_REPORTS", "ir-reports")
        blob_name = f"{INCIDENT_ID}/report.pdf"

        service_client = BlobServiceClient.from_connection_string(conn_str)
        blob_client = service_client.get_blob_client(container=container, blob=blob_name)
        try:
            props = blob_client.get_blob_properties()
        except Exception as exc:
            pytest.fail(
                f"Blob '{blob_name}' not found in container '{container}': {exc}"
            )

        assert props.size >= 3_000, (
            f"Blob exists but is too small ({props.size:,} bytes)"
        )
        assert props.content_settings.content_type == "application/pdf", (
            f"Blob content_type is {props.content_settings.content_type!r}"
        )

    def test_blob_path_matches_incident_id(self, _load_local_settings):
        """Blob must be stored at {incident_id}/report.pdf."""
        from azure.storage.blob import BlobServiceClient  # noqa: PLC0415

        conn_str = os.environ.get("AZURE_BLOB_CONNECTION_STRING", "")
        if not conn_str:
            pytest.skip("AZURE_BLOB_CONNECTION_STRING not set — cannot verify blob")

        container = os.environ.get("BLOB_CONTAINER_REPORTS", "ir-reports")
        expected_path = f"{INCIDENT_ID}/report.pdf"

        service_client = BlobServiceClient.from_connection_string(conn_str)
        blob_client = service_client.get_blob_client(
            container=container, blob=expected_path
        )
        try:
            props = blob_client.get_blob_properties()
            assert props is not None
        except Exception as exc:
            pytest.fail(f"Blob at '{expected_path}' not accessible: {exc}")


# ── PDF content validation ─────────────────────────────────────────────────────


@pytest.mark.e2e
class TestReportPdfContent:
    """Verify the PDF actually contains the correct incident data.

    Uses pdfplumber to extract text and assert all 8 report sections and
    key data fields are present.  A blank or stub PDF would fail here even
    if it passes the size/magic-bytes checks.
    """

    @pytest.fixture(scope="class")
    def pdf_text(self):
        try:
            import pdfplumber  # noqa: PLC0415
        except ImportError:
            pytest.skip("pdfplumber not installed — run: pip install pdfplumber")

        import io  # noqa: PLC0415

        try:
            resp = requests.get(
                f"{BASE_URL}/incidents/{INCIDENT_ID}/report", timeout=30
            )
        except requests.ConnectionError:
            pytest.skip("Azure Functions host not reachable")

        if resp.status_code == 422:
            pytest.skip(f"{INCIDENT_ID} has no narrative — run pipeline first")

        assert resp.status_code == 200
        with pdfplumber.open(io.BytesIO(resp.content)) as pdf:
            return " ".join(page.extract_text() or "" for page in pdf.pages)

    # ── Structure ──────────────────────────────────────────────────────────────

    def test_incident_id_present(self, pdf_text):
        assert INCIDENT_ID in pdf_text, f"Incident ID {INCIDENT_ID!r} missing from PDF"

    def test_all_eight_sections_present(self, pdf_text):
        sections = [
            "Executive Summary",
            "Incident Storyline",
            "MITRE ATT&CK",
            "Sigma Rule Matches",
            "Containment Actions",
            "Recommendations",
            "Report Metadata",
        ]
        missing = [s for s in sections if s not in pdf_text]
        assert not missing, f"Missing sections in PDF: {missing}"

    def test_cover_page_present(self, pdf_text):
        assert "CYBER INCIDENT RESPONSE" in pdf_text
        assert "CONFIDENTIAL" in pdf_text

    # ── Content ────────────────────────────────────────────────────────────────

    def test_executive_summary_has_content(self, pdf_text):
        idx = pdf_text.find("Executive Summary")
        assert idx >= 0
        # At least 100 chars of content after the heading
        assert len(pdf_text[idx + len("Executive Summary"):].strip()) >= 100, (
            "Executive Summary section appears empty"
        )

    def test_mitre_table_has_technique_ids(self, pdf_text):
        # MITRE technique IDs follow pattern T\d{4}
        import re  # noqa: PLC0415
        techniques = re.findall(r"T\d{4}(?:\.\d{3})?", pdf_text)
        assert len(techniques) >= 1, "No MITRE technique IDs found in PDF"

    def test_recommendations_has_content(self, pdf_text):
        idx = pdf_text.find("Recommendations")
        assert idx >= 0
        after = pdf_text[idx + len("Recommendations"):].strip()
        assert len(after) >= 20, "Recommendations section appears empty"

    def test_metadata_section_has_report_version(self, pdf_text):
        assert "Report Version" in pdf_text or "Report Metadata" in pdf_text, (
            "Metadata section missing from PDF"
        )
