"""Azure AI Search wrapper stub.

TODO: S1-B3 — Implement semantic retrieval for MITRE techniques and Sigma rules.
"""
from typing import Any
from .config import settings


class SearchClient:
    """Wrapper around Azure AI Search for RAG retrieval."""

    def __init__(self) -> None:
        # TODO: S1-B3 — Initialise azure-search-documents SearchClient
        self._endpoint = settings.search_endpoint
        self._key = settings.search_key

    def search_mitre(self, query: str, top: int = 5) -> list[dict[str, Any]]:
        """Semantic search over the MITRE ATT&CK technique index."""
        # TODO: S1-B3 — SearchClient(endpoint, index_mitre).search(query, top=top)
        raise NotImplementedError("SearchClient.search_mitre — TODO: S1-B3")

    def search_sigma(self, query: str, top: int = 5) -> list[dict[str, Any]]:
        """Semantic search over the Sigma rules index."""
        # TODO: S1-B3 — SearchClient(endpoint, index_sigma).search(query, top=top)
        raise NotImplementedError("SearchClient.search_sigma — TODO: S1-B3")

    def index_documents(self, index_name: str, documents: list[dict[str, Any]]) -> None:
        """Batch upload documents to an AI Search index."""
        # TODO: S1-B3 — SearchClient(endpoint, index_name).upload_documents(documents)
        raise NotImplementedError("SearchClient.index_documents — TODO: S1-B3")
