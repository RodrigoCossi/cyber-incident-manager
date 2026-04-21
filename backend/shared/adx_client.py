"""
Azure Data Explorer (ADX) write client for the Ingestion Agent.
Writes normalized UEM events to the NormalizedEvents table using queued ingestion.
"""
from __future__ import annotations
import io
import json
import logging
from typing import Any

from shared.config import settings

logger = logging.getLogger(__name__)


def _get_ingest_client():
    """Build and return a KustoIngestClient using env-var credentials."""
    from azure.kusto.ingest import QueuedIngestClient, KustoConnectionStringBuilder

    cluster_ingest_uri = settings.adx_cluster_uri.replace(
        "https://", "https://ingest-", 1
    )

    if settings.adx_client_id and settings.adx_client_secret:
        kcsb = KustoConnectionStringBuilder.with_aad_application_key_authentication(
            cluster_ingest_uri,
            settings.adx_client_id,
            settings.adx_client_secret,
            settings.adx_tenant_id,
        )
    else:
        # Managed Identity (when running inside Azure Functions)
        from azure.identity import ManagedIdentityCredential
        credential = ManagedIdentityCredential()
        kcsb = KustoConnectionStringBuilder.with_token_provider(
            cluster_ingest_uri,
            lambda: credential.get_token("https://kusto.windows.net/.default").token,
        )

    return QueuedIngestClient(kcsb)


def write_events(events: list[dict[str, Any]]) -> int:
    """Ingest a list of UEM events into ADX NormalizedEvents table.

    Each event is serialized as a JSON line. Uses queued ingestion with
    JSON format mapping — column names match UEM field names exactly.

    Returns the number of events written.
    Logs a warning and returns 0 if ADX is not configured or unavailable.
    """
    if not settings.adx_cluster_uri:
        logger.warning("ADX_CLUSTER_URI not configured — skipping ADX write")
        return 0

    try:
        from azure.kusto.ingest import IngestionProperties, DataFormat

        client = _get_ingest_client()

        props = IngestionProperties(
            database=settings.adx_database,
            table=settings.adx_table_events,
            data_format=DataFormat.MULTIJSON,
        )

        # Serialize events as a JSON array (MULTIJSON accepts both arrays and NDJSON)
        payload = json.dumps(events, default=str)
        stream = io.BytesIO(payload.encode("utf-8"))

        client.ingest_from_stream(stream, ingestion_properties=props)
        logger.info("ADX: queued %d events for ingestion into %s.%s",
                    len(events), settings.adx_database, settings.adx_table_events)
        return len(events)

    except Exception as exc:
        logger.warning("ADX write failed (non-fatal): %s", exc)
        return 0
