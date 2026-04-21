"""Azure AI Search wrapper for RAG retrieval over MITRE techniques and Sigma rules.

S1-B3: Implements hybrid search (BM25 keyword + HNSW vector) over both indices.
Indices are populated by knowledge-base/index_to_search.py.

Usage:
    from shared.search_client import SearchClient
    client = SearchClient()
    results = client.search_mitre("lateral movement RDP", top=5)
    results = client.search_sigma("LSASS credential dumping", top=5)
"""
from __future__ import annotations

import logging
from typing import Any

from .config import settings

logger = logging.getLogger(__name__)

# Fields returned by each index (content_vector and id excluded intentionally)
_MITRE_SELECT = ["technique_id", "name", "tactic", "description", "detection", "data_sources"]
_SIGMA_SELECT = [
    "rule_id", "title", "description", "detection_logic",
    "mitre_techniques", "level", "log_source_product", "log_source_category",
]


class SearchClient:
    """Hybrid (keyword + vector) search over MITRE ATT&CK and Sigma rule indices.

    All methods are non-fatal: if Azure AI Search is unconfigured or unavailable,
    they log a warning and return an empty list / 0, matching the pattern in
    adx_client.py and blob_client.py.
    """

    def __init__(self) -> None:
        self._endpoint = settings.search_endpoint
        self._key = settings.search_key
        self._index_mitre = settings.search_index_mitre
        self._index_sigma = settings.search_index_sigma
        # All SDK clients are lazily initialised on first use
        self._client_mitre: Any = None
        self._client_sigma: Any = None
        self._oai: Any = None

    # ── Private helpers ────────────────────────────────────────────────────────

    def _configured(self) -> bool:
        return bool(self._endpoint and self._key)

    def _sdk_client(self, index_name: str) -> Any:
        from azure.core.credentials import AzureKeyCredential
        from azure.search.documents import SearchClient as _AzureSearchClient

        return _AzureSearchClient(
            endpoint=self._endpoint,
            index_name=index_name,
            credential=AzureKeyCredential(self._key),
        )

    def _mitre_client(self) -> Any:
        if self._client_mitre is None:
            self._client_mitre = self._sdk_client(self._index_mitre)
        return self._client_mitre

    def _sigma_client(self) -> Any:
        if self._client_sigma is None:
            self._client_sigma = self._sdk_client(self._index_sigma)
        return self._client_sigma

    def _embed(self, text: str) -> list[float]:
        if self._oai is None:
            from .openai_client import OpenAIClient
            self._oai = OpenAIClient()
        return self._oai.embed(text)

    def _hybrid_search(
        self,
        sdk_client: Any,
        query: str,
        top: int,
        select: list[str],
    ) -> list[dict[str, Any]]:
        """Run a hybrid BM25 + vector search and return plain dicts.

        Both legs run in parallel inside Azure AI Search (Reciprocal Rank Fusion).
        The `@search.score` key is preserved in each result dict so callers can
        rank or threshold results by relevance.
        """
        from azure.search.documents.models import VectorizedQuery

        vector = self._embed(query)
        vq = VectorizedQuery(
            vector=vector,
            k_nearest_neighbors=top,
            fields="content_vector",
        )
        results = sdk_client.search(
            search_text=query,
            vector_queries=[vq],
            top=top,
            select=select,
        )
        return [dict(r) for r in results]

    # ── Public API ─────────────────────────────────────────────────────────────

    def search_mitre(self, query: str, top: int = 5) -> list[dict[str, Any]]:
        """Hybrid semantic search over the MITRE ATT&CK technique index.

        Returns up to `top` technique documents ordered by relevance.
        Each dict contains: technique_id, name, tactic, description, detection,
        data_sources, @search.score.

        Returns [] (non-fatal) if AI Search is unconfigured or unreachable.
        """
        if not self._configured():
            logger.warning("AI Search not configured — returning empty MITRE results")
            return []
        try:
            return self._hybrid_search(self._mitre_client(), query, top, _MITRE_SELECT)
        except Exception as exc:
            logger.warning("search_mitre failed (non-fatal): %s", exc)
            return []

    def search_sigma(self, query: str, top: int = 5) -> list[dict[str, Any]]:
        """Hybrid semantic search over the Sigma rules index.

        Returns up to `top` rule documents ordered by relevance.
        Each dict contains: rule_id, title, description, detection_logic,
        mitre_techniques, level, log_source_product, log_source_category,
        @search.score.

        Returns [] (non-fatal) if AI Search is unconfigured or unreachable.
        """
        if not self._configured():
            logger.warning("AI Search not configured — returning empty Sigma results")
            return []
        try:
            return self._hybrid_search(self._sigma_client(), query, top, _SIGMA_SELECT)
        except Exception as exc:
            logger.warning("search_sigma failed (non-fatal): %s", exc)
            return []

    def index_documents(self, index_name: str, documents: list[dict[str, Any]]) -> int:
        """Batch-upload documents to an AI Search index.

        Used by knowledge-base/index_to_search.py as an alternative to calling
        the SDK directly. Each document must already have a populated `content_vector`
        field (the indexer handles embedding generation).

        Returns the number of successfully indexed documents (0 on any failure).
        """
        if not self._configured():
            logger.warning("AI Search not configured — skipping index_documents")
            return 0
        try:
            client = self._sdk_client(index_name)
            uploaded = 0
            batch_size = 500
            for i in range(0, len(documents), batch_size):
                batch = documents[i : i + batch_size]
                results = client.upload_documents(documents=batch)
                succeeded = sum(1 for r in results if r.succeeded)
                failed = len(batch) - succeeded
                if failed:
                    logger.warning(
                        "index_documents: %d/%d docs failed in batch starting at index %d",
                        failed, len(batch), i,
                    )
                uploaded += succeeded
            logger.info("Indexed %d documents into '%s'", uploaded, index_name)
            return uploaded
        except Exception as exc:
            logger.warning("index_documents failed (non-fatal): %s", exc)
            return 0
