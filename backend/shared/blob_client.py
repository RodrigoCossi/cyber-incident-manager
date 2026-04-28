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


def write_batch(events: list[dict[str, Any]], correlation_id: str) -> str | None:
    """Upload a batch of UEM events to Blob Storage as a single JSON file.

    Blob path: raw-logs/{YYYY}/{MM}/{DD}/{correlation_id}.json

    Returns the blob URL on success, None if Blob is not configured or write fails.
    """
    if not settings.blob_connection_string:
        logger.warning("AZURE_BLOB_CONNECTION_STRING not configured — skipping Blob write")
        return None

    try:
        from azure.storage.blob import BlobServiceClient

        now = datetime.now(timezone.utc)
        blob_name = f"{now.year}/{now.month:02d}/{now.day:02d}/{correlation_id}.json"

        client = BlobServiceClient.from_connection_string(settings.blob_connection_string)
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

    Searches raw-logs/ for a blob named {correlation_id}.json regardless
    of the date prefix written by write_batch.
    Returns [] if Blob Storage is unconfigured or the blob is not found.
    """
    if not settings.blob_connection_string:
        logger.warning("AZURE_BLOB_CONNECTION_STRING not configured — cannot read batch")
        return []

    try:
        from azure.storage.blob import BlobServiceClient

        client = BlobServiceClient.from_connection_string(settings.blob_connection_string)
        container = client.get_container_client(settings.blob_container_raw_logs)

        target_suffix = f"/{correlation_id}.json"
        blob_item = next(
            (b for b in container.list_blobs()
             if b.name.endswith(target_suffix)),
            None,
        )

        if not blob_item:
            logger.warning("No blob found for correlation_id=%s", correlation_id)
            return []

        data = container.get_blob_client(blob_item.name).download_blob().readall()
        events = json.loads(data)
        logger.info(
            "Blob: read %d events for correlation_id=%s from %s",
            len(events), correlation_id, blob_item.name,
        )
        return events

    except Exception as exc:
        logger.warning("Blob read failed (non-fatal): %s", exc)
        return []


def upload_report(incident_id: str, pdf_bytes: bytes) -> str | None:
    """Upload a generated PDF IR report to the ir-reports Blob container.

    Blob path: ir-reports/{incident_id}/report.pdf

    Returns the blob URL on success, None if Blob is not configured or upload fails.
    """
    if not settings.blob_connection_string:
        logger.warning("AZURE_BLOB_CONNECTION_STRING not configured — skipping report upload")
        return None

    try:
        from azure.storage.blob import BlobServiceClient, ContentSettings

        blob_name = f"{incident_id}/report.pdf"
        client = BlobServiceClient.from_connection_string(settings.blob_connection_string)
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
