"""
Azure Blob Storage write client for the Ingestion Agent.
Archives normalized UEM event batches to the raw-logs container.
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
