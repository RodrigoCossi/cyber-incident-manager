"""Index MITRE ATT&CK techniques and Sigma rules into Azure AI Search with vector embeddings.

S1-B3: Produces two searchable indices used by the Threat Analysis Agent and IR Assistant for RAG.

Indices created:
  - mitre-techniques  (env AZURE_SEARCH_INDEX_MITRE, default "mitre-techniques")
  - sigma-rules       (env AZURE_SEARCH_INDEX_SIGMA,  default "sigma-rules")

Prerequisites:
  Run in order before this script:
    python knowledge-base/mitre/download_stix.py
    python knowledge-base/mitre/extract_techniques.py
    python knowledge-base/sigma/convert_rules.py   (sigma_rules.json already present)

Usage:
    python knowledge-base/index_to_search.py               # index both
    python knowledge-base/index_to_search.py --mitre-only
    python knowledge-base/index_to_search.py --sigma-only
    python knowledge-base/index_to_search.py --dry-run     # validate without calling OpenAI or uploading
    python knowledge-base/index_to_search.py --no-recreate # incremental upload, skip index rebuild
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────────
_REPO_ROOT = Path(__file__).parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
_KB_DIR = Path(__file__).parent
_MITRE_TECHNIQUES = _KB_DIR / "mitre" / "techniques.json"
_SIGMA_RULES = _KB_DIR / "sigma" / "sigma_rules.json"

# ── Embedding ──────────────────────────────────────────────────────────────────
EMBEDDING_DIM = 1536          # text-embedding-ada-002
EMBED_BATCH = 50              # docs per OpenAI batch (rate-limit headroom)
EMBED_DELAY_SECS = 1.0        # sleep between embedding batches
UPLOAD_BATCH = 500            # docs per AI Search upload call

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
logger = logging.getLogger(__name__)


# ── Credential loading ─────────────────────────────────────────────────────────

def _load_credentials() -> None:
    """Inject Azure credentials from local.settings.json if not already in env.

    Must be called before sys.path is extended and before any import of backend.shared,
    because Settings evaluates os.getenv() at dataclass class-definition time (import time).
    Shell environment variables always take precedence.
    """
    required = [
        "AZURE_SEARCH_ENDPOINT", "AZURE_SEARCH_KEY",
        "AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_KEY",
    ]
    if all(os.environ.get(k) for k in required):
        return

    settings_path = _BACKEND_DIR / "local.settings.json"
    if not settings_path.exists():
        print(
            f"[warn] {settings_path} not found — relying on environment variables.\n"
            "       Run .\\scripts\\generate-local-settings.ps1 to generate it.",
            file=sys.stderr,
        )
        return

    data = json.loads(settings_path.read_text(encoding="utf-8"))
    values: dict[str, str] = data.get("Values", {})
    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = str(value)
    print(f"[creds] loaded from {settings_path.name}")


# ── Index schemas ──────────────────────────────────────────────────────────────

def _build_vector_search():
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        HnswParameters,
        VectorSearch,
        VectorSearchProfile,
    )

    return VectorSearch(
        algorithms=[
            HnswAlgorithmConfiguration(
                name="hnsw-algo",
                parameters=HnswParameters(
                    m=4,
                    ef_construction=400,
                    ef_search=500,
                    metric="cosine",
                ),
            )
        ],
        profiles=[
            VectorSearchProfile(
                name="hnsw-profile",
                algorithm_configuration_name="hnsw-algo",
            )
        ],
    )


def _mitre_fields():
    from azure.search.documents.indexes.models import (
        SearchField,
        SearchFieldDataType,
        SearchableField,
        SimpleField,
    )

    return [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True, filterable=True),
        SimpleField(name="technique_id", type=SearchFieldDataType.String, filterable=True, retrievable=True),
        SearchableField(name="name", type=SearchFieldDataType.String, retrievable=True),
        SearchField(
            name="tactic",
            type=SearchFieldDataType.Collection(SearchFieldDataType.String),
            searchable=False,
            filterable=True,
            facetable=True,
            retrievable=True,
        ),
        SearchableField(name="description", type=SearchFieldDataType.String, retrievable=True),
        SearchableField(name="detection", type=SearchFieldDataType.String, retrievable=True),
        SearchField(
            name="data_sources",
            type=SearchFieldDataType.Collection(SearchFieldDataType.String),
            searchable=False,
            filterable=True,
            retrievable=True,
        ),
        SearchField(
            name="content_vector",
            type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
            searchable=True,
            vector_search_dimensions=EMBEDDING_DIM,
            vector_search_profile_name="hnsw-profile",
        ),
    ]


def _sigma_fields():
    from azure.search.documents.indexes.models import (
        SearchField,
        SearchFieldDataType,
        SearchableField,
        SimpleField,
    )

    return [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True, filterable=True),
        SimpleField(name="rule_id", type=SearchFieldDataType.String, filterable=True, retrievable=True),
        SearchableField(name="title", type=SearchFieldDataType.String, retrievable=True),
        SearchableField(name="description", type=SearchFieldDataType.String, retrievable=True),
        SearchableField(name="detection_logic", type=SearchFieldDataType.String, retrievable=True),
        SimpleField(name="log_source_product", type=SearchFieldDataType.String, filterable=True, facetable=True, retrievable=True),
        SimpleField(name="log_source_category", type=SearchFieldDataType.String, filterable=True, facetable=True, retrievable=True),
        SimpleField(name="log_source_service", type=SearchFieldDataType.String, filterable=True, facetable=True, retrievable=True),
        SearchField(
            name="mitre_techniques",
            type=SearchFieldDataType.Collection(SearchFieldDataType.String),
            searchable=False,
            filterable=True,
            facetable=True,
            retrievable=True,
        ),
        SimpleField(name="level", type=SearchFieldDataType.String, filterable=True, facetable=True, retrievable=True),
        SimpleField(name="status", type=SearchFieldDataType.String, filterable=True, retrievable=True),
        SearchField(
            name="content_vector",
            type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
            searchable=True,
            vector_search_dimensions=EMBEDDING_DIM,
            vector_search_profile_name="hnsw-profile",
        ),
    ]


# ── Document preparation ───────────────────────────────────────────────────────

def _mitre_key(technique_id: str) -> str:
    """Sanitize MITRE technique ID for use as an Azure AI Search key field.
    Azure AI Search keys cannot contain dots: T1021.001 → T1021_001.
    """
    return technique_id.replace(".", "_")


def _prepare_mitre_doc(raw: dict) -> dict:
    return {
        "id": _mitre_key(raw["technique_id"]),
        "technique_id": raw["technique_id"],
        "name": raw.get("name", ""),
        "tactic": raw.get("tactic", []),
        "description": raw.get("description", ""),
        "detection": raw.get("detection", ""),
        "data_sources": raw.get("data_sources", []),
        "content_vector": None,
    }


def _mitre_embed_text(doc: dict) -> str:
    tactics = ", ".join(doc["tactic"]) if doc["tactic"] else "unknown"
    return (
        f"{doc['technique_id']} {doc['name']}. "
        f"Tactics: {tactics}. "
        f"{doc['description']} "
        f"Detection: {doc['detection']}"
    )


def _prepare_sigma_doc(raw: dict) -> dict:
    ls = raw.get("log_sources", {})
    return {
        "id": raw["rule_id"],
        "rule_id": raw["rule_id"],
        "title": raw.get("title", ""),
        "description": raw.get("description", ""),
        "detection_logic": raw.get("detection_logic", ""),
        "log_source_product": ls.get("product", ""),
        "log_source_category": ls.get("category", ""),
        "log_source_service": ls.get("service", ""),
        "mitre_techniques": raw.get("mitre_techniques", []),
        "level": raw.get("level", ""),
        "status": raw.get("status", ""),
        "content_vector": None,
    }


def _sigma_embed_text(doc: dict) -> str:
    techniques = ", ".join(doc["mitre_techniques"]) if doc["mitre_techniques"] else "none"
    return (
        f"{doc['title']}. "
        f"Techniques: {techniques}. "
        f"Product: {doc['log_source_product']}. "
        f"{doc['description']} "
        f"Detection logic: {doc['detection_logic']}"
    )


# ── Embedding and upload helpers ───────────────────────────────────────────────

def _embed_documents(
    docs: list[dict],
    oai_client,
    embed_text_fn,
    dry_run: bool,
) -> list[dict]:
    """Fill `content_vector` for each doc in-place. Returns the same list."""
    if dry_run:
        for doc in docs:
            doc["content_vector"] = [0.0] * EMBEDDING_DIM
        return docs

    total = len(docs)
    for i in range(0, total, EMBED_BATCH):
        batch = docs[i : i + EMBED_BATCH]
        for doc in batch:
            doc["content_vector"] = oai_client.embed(embed_text_fn(doc))
        batch_num = i // EMBED_BATCH + 1
        total_batches = (total + EMBED_BATCH - 1) // EMBED_BATCH
        print(f"  embedded batch {batch_num}/{total_batches} ({len(batch)} docs)")
        if i + EMBED_BATCH < total:
            time.sleep(EMBED_DELAY_SECS)

    return docs


def _upload_documents(search_client, docs: list[dict]) -> int:
    """Upload docs in batches. Returns count of successfully indexed docs."""
    uploaded = 0
    total_batches = (len(docs) + UPLOAD_BATCH - 1) // UPLOAD_BATCH
    for i in range(0, len(docs), UPLOAD_BATCH):
        batch = docs[i : i + UPLOAD_BATCH]
        results = search_client.upload_documents(documents=batch)
        batch_failed = [r for r in results if not r.succeeded]
        if batch_failed:
            logger.warning("%d docs failed to upload in batch %d", len(batch_failed), i // UPLOAD_BATCH + 1)
        succeeded = len(batch) - len(batch_failed)
        uploaded += succeeded
        print(f"  uploaded batch {i // UPLOAD_BATCH + 1}/{total_batches} ({succeeded}/{len(batch)} ok)")
    return uploaded


# ── Index management ───────────────────────────────────────────────────────────

def _recreate_index(index_client, index_name: str, fields, vector_search) -> None:
    from azure.search.documents.indexes.models import SearchIndex

    try:
        index_client.delete_index(index_name)
        print(f"[index] deleted existing index '{index_name}'")
    except Exception:
        pass  # index didn't exist yet — that's fine

    index = SearchIndex(name=index_name, fields=fields, vector_search=vector_search)
    index_client.create_or_update_index(index)
    print(f"[index] created '{index_name}' with {len(fields)} fields")


# ── Main indexing functions ────────────────────────────────────────────────────

def index_mitre(
    index_client,
    oai_client,
    settings,
    dry_run: bool,
    no_recreate: bool,
) -> int:
    if not _MITRE_TECHNIQUES.exists():
        print(
            f"[error] {_MITRE_TECHNIQUES} not found.\n"
            "        Run these first:\n"
            "          python knowledge-base/mitre/download_stix.py\n"
            "          python knowledge-base/mitre/extract_techniques.py",
            file=sys.stderr,
        )
        return 0

    raw_docs = json.loads(_MITRE_TECHNIQUES.read_text(encoding="utf-8"))
    print(f"[mitre] loaded {len(raw_docs)} techniques from {_MITRE_TECHNIQUES.name}")

    docs = [_prepare_mitre_doc(r) for r in raw_docs]

    if not no_recreate and not dry_run:
        vector_search = _build_vector_search()
        _recreate_index(index_client, settings.search_index_mitre, _mitre_fields(), vector_search)

    print(f"[mitre] embedding {len(docs)} docs (dry_run={dry_run}) ...")
    _embed_documents(docs, oai_client, _mitre_embed_text, dry_run=dry_run)

    if dry_run:
        print(f"[mitre] dry-run: would upload {len(docs)} docs to '{settings.search_index_mitre}'")
        return len(docs)

    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents import SearchClient as AzureSearchClient

    search_client = AzureSearchClient(
        endpoint=settings.search_endpoint,
        index_name=settings.search_index_mitre,
        credential=AzureKeyCredential(settings.search_key),
    )
    uploaded = _upload_documents(search_client, docs)
    print(f"[mitre] indexed {uploaded}/{len(docs)} techniques into '{settings.search_index_mitre}'")
    return uploaded


def index_sigma(
    index_client,
    oai_client,
    settings,
    dry_run: bool,
    no_recreate: bool,
) -> int:
    if not _SIGMA_RULES.exists():
        print(f"[error] {_SIGMA_RULES} not found. Run: python knowledge-base/sigma/convert_rules.py", file=sys.stderr)
        return 0

    raw_docs = json.loads(_SIGMA_RULES.read_text(encoding="utf-8"))
    print(f"[sigma] loaded {len(raw_docs)} rules from {_SIGMA_RULES.name}")

    docs = [_prepare_sigma_doc(r) for r in raw_docs]

    if not no_recreate and not dry_run:
        vector_search = _build_vector_search()
        _recreate_index(index_client, settings.search_index_sigma, _sigma_fields(), vector_search)

    print(f"[sigma] embedding {len(docs)} docs (dry_run={dry_run}) ...")
    _embed_documents(docs, oai_client, _sigma_embed_text, dry_run=dry_run)

    if dry_run:
        print(f"[sigma] dry-run: would upload {len(docs)} docs to '{settings.search_index_sigma}'")
        return len(docs)

    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents import SearchClient as AzureSearchClient

    search_client = AzureSearchClient(
        endpoint=settings.search_endpoint,
        index_name=settings.search_index_sigma,
        credential=AzureKeyCredential(settings.search_key),
    )
    uploaded = _upload_documents(search_client, docs)
    print(f"[sigma] indexed {uploaded}/{len(docs)} rules into '{settings.search_index_sigma}'")
    return uploaded


# ── Smoke tests ────────────────────────────────────────────────────────────────

_MITRE_SMOKE_TESTS = [
    {"query": "lateral movement using Remote Desktop Protocol", "expect_technique_id": "T1021.001"},
    {"query": "PowerShell execution and command obfuscation",   "expect_technique_id": "T1059.001"},
    {"query": "credential dumping from LSASS memory",          "expect_technique_id": "T1003.001"},
    {"query": "data exfiltration over command and control channel", "expect_technique_id": "T1041"},
    {"query": "valid account abuse initial access",            "expect_technique_id": "T1078"},
]

_SIGMA_SMOKE_TESTS = [
    {"query": "LSASS process memory dump credential theft",    "expect_title_contains": "LSASS"},
    {"query": "PowerShell encoded command obfuscation",        "expect_title_contains": "PowerShell"},
    {"query": "RDP remote desktop suspicious login",           "expect_mitre_technique": "T1021.001"},
    {"query": "Windows Defender disabled protection",          "expect_title_contains": "Defender"},
]


def _run_smoke_tests(settings, run_mitre: bool, run_sigma: bool) -> bool:
    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents import SearchClient as AzureSearchClient
    from azure.search.documents.models import VectorizedQuery

    sys.path.insert(0, str(_BACKEND_DIR))
    from shared.openai_client import OpenAIClient
    oai = OpenAIClient()

    def _hybrid_search(client, query: str, top: int = 5) -> list[dict]:
        vector = oai.embed(query)
        vq = VectorizedQuery(vector=vector, k_nearest_neighbors=top, fields="content_vector")
        return [dict(r) for r in client.search(search_text=query, vector_queries=[vq], top=top)]

    cred = AzureKeyCredential(settings.search_key)
    passed = failed = 0

    if run_mitre:
        client = AzureSearchClient(settings.search_endpoint, settings.search_index_mitre, cred)
        for test in _MITRE_SMOKE_TESTS:
            results = _hybrid_search(client, test["query"])
            found_ids = [r.get("technique_id") for r in results]
            if test["expect_technique_id"] in found_ids:
                print(f"  [PASS] MITRE '{test['query']}' -> {test['expect_technique_id']}")
                passed += 1
            else:
                print(f"  [FAIL] MITRE '{test['query']}' -- expected {test['expect_technique_id']}, got {found_ids}")
                failed += 1

    if run_sigma:
        client = AzureSearchClient(settings.search_endpoint, settings.search_index_sigma, cred)
        for test in _SIGMA_SMOKE_TESTS:
            results = _hybrid_search(client, test["query"])
            if "expect_title_contains" in test:
                match = any(test["expect_title_contains"].lower() in r.get("title", "").lower() for r in results)
                label = f"title contains '{test['expect_title_contains']}'"
            else:
                match = any(test["expect_mitre_technique"] in r.get("mitre_techniques", []) for r in results)
                label = f"mitre_techniques contains '{test['expect_mitre_technique']}'"
            if match:
                print(f"  [PASS] Sigma '{test['query']}' -> {label}")
                passed += 1
            else:
                titles = [r.get("title") for r in results]
                print(f"  [FAIL] Sigma '{test['query']}' -- {label} not found. Titles: {titles}")
                failed += 1

    print(f"\nSmoke tests: {passed} passed, {failed} failed")
    return failed == 0


# ── Entry point ────────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Index MITRE + Sigma into Azure AI Search (S1-B3)")
    p.add_argument("--mitre-only", action="store_true", help="Only index MITRE techniques")
    p.add_argument("--sigma-only", action="store_true", help="Only index Sigma rules")
    p.add_argument("--dry-run", action="store_true", help="Validate without calling OpenAI or uploading")
    p.add_argument("--no-recreate", action="store_true", help="Skip index rebuild -- incremental upload only")
    p.add_argument("--smoke-only", action="store_true", help="Skip indexing; run smoke tests against existing indices")
    return p.parse_args()


def main() -> None:
    args = _parse_args()

    # Credentials must be loaded before sys.path is extended and before any
    # import of backend.shared (Settings reads os.getenv at class-definition time).
    _load_credentials()

    sys.path.insert(0, str(_BACKEND_DIR))

    from shared.config import settings  # noqa: E402 (intentional late import)

    if not settings.search_endpoint:
        print("[error] AZURE_SEARCH_ENDPOINT is not set. See README setup steps.", file=sys.stderr)
        sys.exit(1)
    if not settings.search_key:
        print("[error] AZURE_SEARCH_KEY is not set. See README setup steps.", file=sys.stderr)
        sys.exit(1)

    run_mitre = not args.sigma_only
    run_sigma = not args.mitre_only

    if args.smoke_only:
        print("\n=== Smoke tests (existing indices) ===")
        ok = _run_smoke_tests(settings, run_mitre=run_mitre, run_sigma=run_sigma)
        sys.exit(0 if ok else 1)

    oai_client = None
    index_client = None

    if not args.dry_run:
        from azure.core.credentials import AzureKeyCredential
        from azure.search.documents.indexes import SearchIndexClient

        from shared.openai_client import OpenAIClient

        oai_client = OpenAIClient()
        index_client = SearchIndexClient(
            endpoint=settings.search_endpoint,
            credential=AzureKeyCredential(settings.search_key),
        )

    if run_mitre:
        print("\n=== MITRE ATT&CK techniques ===")
        index_mitre(index_client, oai_client, settings, dry_run=args.dry_run, no_recreate=args.no_recreate)

    if run_sigma:
        print("\n=== Sigma rules ===")
        index_sigma(index_client, oai_client, settings, dry_run=args.dry_run, no_recreate=args.no_recreate)

    if not args.dry_run:
        print("\n=== Smoke tests (waiting 5s for index propagation) ===")
        time.sleep(5)
        ok = _run_smoke_tests(settings, run_mitre=run_mitre, run_sigma=run_sigma)
        if not ok:
            sys.exit(1)

    print("\n[done]")


if __name__ == "__main__":
    main()
