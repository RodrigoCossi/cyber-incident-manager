"""
Azure Blob Storage client for the Ingestion and Correlation Agents.
Archives normalized UEM event batches and retrieves them by correlation_id.
"""
from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from typing import Any

from shared.config import settings

logger = logging.getLogger(__name__)

# Module-level singleton — BlobServiceClient is thread-safe and designed to be
# reused across calls. Avoids the ~150 ms connection setup on every read/write.
_blob_service_client: Any = None


def _get_blob_service():
    """Return a cached BlobServiceClient, creating it on first call."""
    global _blob_service_client
    if _blob_service_client is not None:
        return _blob_service_client
    if not settings.blob_connection_string:
        return None
    try:
        from azure.storage.blob import BlobServiceClient
        _blob_service_client = BlobServiceClient.from_connection_string(
            settings.blob_connection_string
        )
        logger.info("BlobServiceClient initialised (singleton)")
    except Exception as exc:
        logger.warning("BlobServiceClient init failed: %s", exc)
    return _blob_service_client


def write_batch(events: list[dict[str, Any]], correlation_id: str) -> str | None:
    """Upload a batch of UEM events to Blob Storage as a single JSON file.

    Blob path: raw-logs/{YYYY}/{MM}/{DD}/{correlation_id}.json

    Returns the blob URL on success, None if Blob is not configured or write fails.
    """
    client = _get_blob_service()
    if client is None:
        logger.warning("AZURE_BLOB_CONNECTION_STRING not configured — skipping Blob write")
        return None

    try:
        now = datetime.now(timezone.utc)
        blob_name = f"{now.year}/{now.month:02d}/{now.day:02d}/{correlation_id}.json"

        container = client.get_container_client(settings.blob_container_raw_logs)
        blob = container.get_blob_client(blob_name)

        payload = json.dumps(events, indent=2, default=str).encode("utf-8")
        blob.upload_blob(payload, overwrite=True, content_settings=None)

        url = blob.url
        logger.info("Blob: uploaded %d events → %s", len(events), url)
        return url

    except Exception as exc:
        logger.warning("Blob write failed (non-fatal): %s", exc)
        return None


def read_batch(correlation_id: str) -> list[dict[str, Any]]:
    """Download and return the UEM event batch for a given correlation_id.

    Uses direct date-prefixed lookup first (O(1)), then falls back to a 7-day
    scan window. Previously iterated ALL blobs via list_blobs() which timed
    out with >5,000 blobs.
    Returns [] if Blob Storage is unconfigured or the blob is not found.
    """
    client = _get_blob_service()
    if client is None:
        logger.warning("AZURE_BLOB_CONNECTION_STRING not configured — cannot read batch")
        return []

    try:
        container = client.get_container_client(settings.blob_container_raw_logs)

        # Try the last 7 days of date-prefixed paths (O(7) requests, not O(N) blobs).
        now = datetime.now(timezone.utc)
        for days_ago in range(7):
            from datetime import timedelta
            candidate_date = now - timedelta(days=days_ago)
            blob_name = (
                f"{candidate_date.year}/{candidate_date.month:02d}/"
                f"{candidate_date.day:02d}/{correlation_id}.json"
            )
            blob_client = container.get_blob_client(blob_name)
            if blob_client.exists():
                data = blob_client.download_blob().readall()
                events = json.loads(data)
                logger.info(
                    "Blob: read %d events for correlation_id=%s from %s",
                    len(events), correlation_id, blob_name,
                )
                return events

        logger.warning("No blob found for correlation_id=%s (checked last 7 days)", correlation_id)
        return []

    except Exception as exc:
        logger.warning("Blob read failed (non-fatal): %s", exc)
        return []


def upload_report(incident_id: str, pdf_bytes: bytes) -> str | None:
    """Upload a generated PDF IR report to the ir-reports Blob container.

    Blob path: ir-reports/{incident_id}/report.pdf

    Returns the blob URL on success, None if Blob is not configured or upload fails.
    """
    client = _get_blob_service()
    if client is None:
        logger.warning("AZURE_BLOB_CONNECTION_STRING not configured — skipping report upload")
        return None

    try:
        from azure.storage.blob import ContentSettings

        blob_name = f"{incident_id}/report.pdf"
        container = client.get_container_client(settings.blob_container_reports)
        blob = container.get_blob_client(blob_name)

        blob.upload_blob(
            pdf_bytes,
            overwrite=True,
            content_settings=ContentSettings(content_type="application/pdf"),
        )

        url = blob.url
        logger.info("Blob: uploaded PDF report for %s → %s", incident_id, url)
        return url

    except Exception as exc:
        logger.warning("Report upload failed (non-fatal): %s", exc)
        return None
