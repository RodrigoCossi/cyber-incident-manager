"""Threat Analysis Agent — MITRE ATT&CK classification endpoint.

S1-B4: Prompt engineering, few-shot injection, RAG via Azure AI Search, GPT-4o call,
       JSON schema validation.
S2-B1: Cosmos DB event loading (body-less POST), MITRE label graph write-back,
       Classification vertex storage, GET endpoint for cached result retrieval.

POST /incidents/{id}/classify
  Body (optional): { "events": [...UEM events...] }
  If events are omitted the handler loads them from Blob Storage by resolving
  the incident's correlation_id from the Cosmos DB graph.

GET /incidents/{id}/classify
  Returns the Classification result stored by a prior POST call.
  Used by the Narrative Builder, IR Assistant, and Orchestrator.
"""
from __future__ import annotations

import json
import logging
import pathlib
from datetime import datetime, timezone
from typing import Any

import azure.functions as func
import jsonschema

bp = func.Blueprint()

logger = logging.getLogger(__name__)

# ── Prompt and schema loaded once at cold-start ────────────────────────────────

_PROMPTS_DIR = pathlib.Path(__file__).parent / "prompts"
# contracts/ is copied into backend/ for deployment; go up 2 levels (threat_analysis → backend → contracts)
_CONTRACTS_DIR = pathlib.Path(__file__).parent.parent / "contracts"

_SYSTEM_PROMPT: str = (_PROMPTS_DIR / "system_message.txt").read_text(encoding="utf-8")

_FEW_SHOT_EXAMPLES: list[dict[str, Any]] = json.loads(
    (_PROMPTS_DIR / "few_shot_examples.json").read_text(encoding="utf-8")
)

# Loaded lazily to avoid module-level crash if file is unexpectedly missing
_OUTPUT_SCHEMA: dict[str, Any] | None = None


def _get_output_schema() -> dict[str, Any]:
    global _OUTPUT_SCHEMA
    if _OUTPUT_SCHEMA is None:
        _OUTPUT_SCHEMA = json.loads(
            (_CONTRACTS_DIR / "mitre-classification-output.schema.json").read_text(encoding="utf-8")
        )
    return _OUTPUT_SCHEMA

# Build the few-shot message list once: alternating user/assistant turns
_FEW_SHOT_MESSAGES: list[dict[str, str]] = []
for ex in _FEW_SHOT_EXAMPLES:
    _FEW_SHOT_MESSAGES.append({"role": "user", "content": json.dumps(ex["user"])})
    _FEW_SHOT_MESSAGES.append({"role": "assistant", "content": json.dumps(ex["assistant"])})

# ── Helpers ────────────────────────────────────────────────────────────────────

def _extract_technique_hints(events: list[dict[str, Any]]) -> list[str]:
    """Collect MITRE technique IDs already tagged on events + keyword terms."""
    hints: set[str] = set()
    for ev in events:
        for tag in ev.get("tags", []):
            if isinstance(tag, str) and tag.startswith("T"):
                hints.add(tag)
    return list(hints)


def _build_search_query(events: list[dict[str, Any]]) -> str:
    """Build a search query string from high-severity event descriptions."""
    terms: list[str] = []
    for ev in events:
        if ev.get("severity") in ("high", "critical"):
            process = ev.get("entities", {}).get("process", "")
            event_type = ev.get("event_type", "")
            raw = ev.get("raw_data", {})
            cmd = raw.get("CommandLine", raw.get("cmdline", ""))
            if cmd:
                terms.append(cmd[:120])
            elif process:
                terms.append(f"{event_type} {process}")
    return " ".join(terms)[:500] if terms else "lateral movement credential dumping exfiltration"


def _format_rag_context(
    mitre_hits: list[dict[str, Any]],
    sigma_hits: list[dict[str, Any]],
) -> str:
    if not mitre_hits and not sigma_hits:
        return ""

    parts: list[str] = ["## MITRE ATT&CK Context (from knowledge base)\n"]
    for hit in mitre_hits:
        parts.append(
            f"- **{hit.get('technique_id')} — {hit.get('name')}** "
            f"(tactics: {', '.join(hit.get('tactic', []))})\n"
            f"  Detection: {str(hit.get('detection', ''))[:300]}\n"
        )

    if sigma_hits:
        parts.append("\n## Sigma Rule Context (from knowledge base)\n")
        for hit in sigma_hits:
            parts.append(
                f"- **{hit.get('title')}** (rule_id: {hit.get('rule_id')}, "
                f"level: {hit.get('level')})\n"
                f"  Detection logic: {str(hit.get('detection_logic', ''))[:200]}\n"
            )

    return "".join(parts)


def _build_user_message(
    incident_id: str,
    events: list[dict[str, Any]],
    rag_context: str,
) -> str:
    payload: dict[str, Any] = {
        "incident_id": incident_id,
        "events": events,
    }
    if rag_context:
        payload["rag_context"] = rag_context
    return json.dumps(payload)


def _validate_output(result: dict[str, Any]) -> None:
    """Raise jsonschema.ValidationError if the classification output is invalid."""
    jsonschema.validate(instance=result, schema=_get_output_schema())


def _stamp_timestamp(result: dict[str, Any], incident_id: str) -> dict[str, Any]:
    result["incident_id"] = incident_id
    result["classification_timestamp"] = datetime.now(timezone.utc).isoformat()
    return result


def _resolve_vertex_label(vertex: dict[str, Any]) -> str:
    """Robustly extract the label from a Gremlin elementMap vertex dict.

    Handles both string key "label" (some Gremlin serializers) and the
    gremlin_python T.label enum key (GraphSON 2.0 deserialization).
    """
    v = vertex.get("label")
    if v:
        return str(v)
    for key in vertex:
        if str(key).lower().endswith("label"):
            return str(vertex[key])
    return ""


# ── S2-B1: Cosmos DB / Blob event loading ─────────────────────────────────────

def _load_events_from_graph_and_blob(incident_id: str) -> list[dict[str, Any]]:
    """Load UEM events from Blob Storage by resolving correlation_id from the graph.

    The Correlation Agent stamps every entity vertex with correlation_id. We read
    any one vertex tagged with incident_id, extract its correlation_id, then call
    blob_client.read_batch() to retrieve the original normalised event list.

    Returns [] when the graph is unconfigured, the incident is not found, or Blob
    Storage is unavailable — all non-fatal so the caller can return a 404 instead.
    """
    from shared.graph_client import GraphClient
    from shared.blob_client import read_batch

    graph = GraphClient()
    try:
        vertices = graph.get_incident_chain(incident_id)
    finally:
        graph.close()

    if not vertices:
        logger.info("No graph vertices found for incident_id=%s", incident_id)
        return []

    correlation_id: str | None = None
    for v in vertices:
        cid = v.get("correlation_id")
        if cid:
            correlation_id = str(cid)
            break

    if not correlation_id:
        logger.warning("No correlation_id found on graph vertices for incident_id=%s", incident_id)
        return []

    logger.info(
        "Loading events from Blob for incident_id=%s (correlation_id=%s)",
        incident_id, correlation_id,
    )
    return read_batch(correlation_id)


# ── S2-B1: Graph write-back ────────────────────────────────────────────────────

def _write_mitre_labels_to_graph(
    incident_id: str,
    classification: dict[str, Any],
) -> None:
    """Write MITRE classification results back to the Cosmos DB graph.

    Two write operations:
      1. Upsert a Classification vertex with the full result JSON so downstream
         agents (Narrative Builder, IR Assistant, Orchestrator) can retrieve it
         via GET /incidents/{id}/classify without re-running the LLM.
      2. Stamp Chain vertices that share evidence_event_ids with the classified
         step's technique_id and tactic, augmenting the rule-based mitre_tags with
         LLM-derived labels for higher-fidelity graph traversal.

    Entirely non-fatal: any exception is logged and swallowed so classification
    results are always returned to the caller even when Cosmos DB is down.
    """
    from shared.graph_client import GraphClient

    graph = GraphClient()
    try:
        # 1 — Store full result as a Classification vertex
        graph.store_classification(incident_id, classification)

        # 2 — Build event_id → (technique_id, tactic) from classification steps
        event_technique: dict[str, tuple[str, str]] = {}
        for step in classification.get("steps", []):
            tid = step.get("technique_id", "")
            tac = step.get("tactic", "")
            for eid in step.get("evidence_event_ids", []):
                event_technique[eid] = (tid, tac)

        if not event_technique:
            return

        # 3 — Re-read vertices and stamp Chain vertices whose event_ids overlap
        vertices = graph.get_incident_chain(incident_id)
        for vertex in vertices:
            if _resolve_vertex_label(vertex).lower() != "chain":
                continue

            chain_vid = str(vertex.get("id") or "")
            if not chain_vid:
                continue

            chain_event_ids_raw = str(vertex.get("event_ids") or "")
            chain_event_ids = {
                e.strip() for e in chain_event_ids_raw.split(",") if e.strip()
            }

            techniques: list[str] = []
            tactics: list[str] = []
            for eid in chain_event_ids:
                if eid in event_technique:
                    tid, tac = event_technique[eid]
                    if tid and tid not in techniques:
                        techniques.append(tid)
                    if tac and tac not in tactics:
                        tactics.append(tac)

            if techniques:
                graph.upsert_vertex("Chain", {
                    "id": chain_vid,
                    "llm_mitre_techniques": ",".join(techniques),
                    "llm_mitre_tactics": ",".join(tactics),
                    "llm_overall_confidence": str(
                        classification.get("overall_confidence", 0.0)
                    ),
                })
                logger.debug(
                    "Stamped chain %s with LLM techniques: %s",
                    chain_vid, techniques,
                )
    except Exception as exc:
        logger.warning("Graph write-back failed (non-fatal): %s", exc)
    finally:
        graph.close()


# ── Core classification logic (importable by tests/eval) ──────────────────────

def classify_events(
    incident_id: str,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run MITRE classification on a UEM event list. Returns validated output dict.

    Used by both the HTTP handler and tests/eval/mitre_accuracy.py.
    Raises on OpenAI or validation failures — callers should handle.
    """
    from shared.openai_client import OpenAIClient
    from shared.search_client import SearchClient

    oai = OpenAIClient()
    search = SearchClient()

    hints = _extract_technique_hints(events)
    search_query = _build_search_query(events)

    # RAG: retrieve MITRE technique descriptions and Sigma rules
    if hints:
        mitre_query = " ".join(hints) + " " + search_query
    else:
        mitre_query = search_query

    mitre_hits = search.search_mitre(mitre_query, top=6)
    sigma_hits = search.search_sigma(search_query, top=5)
    rag_context = _format_rag_context(mitre_hits, sigma_hits)

    user_message = _build_user_message(incident_id, events, rag_context)

    raw = oai.chat(
        system_prompt=_SYSTEM_PROMPT,
        user_message=user_message,
        temperature=0.0,
        response_format={"type": "json_object"},
        few_shot_messages=_FEW_SHOT_MESSAGES,
    )

    result = json.loads(raw)
    result = _stamp_timestamp(result, incident_id)
    _validate_output(result)

    logger.info(
        "classify_events: incident=%s steps=%d overall_confidence=%.2f",
        incident_id,
        len(result.get("steps", [])),
        result.get("overall_confidence", 0.0),
    )
    return result


# ── HTTP handlers ──────────────────────────────────────────────────────────────

@bp.function_name("threat_analysis")
@bp.route(route="incidents/{id}/classify", methods=["POST"])
def threat_analysis(req: func.HttpRequest) -> func.HttpResponse:
    """POST /incidents/{id}/classify — Run MITRE ATT&CK classification on event chain."""
    from shared.validation import validate_incident_id
    err = validate_incident_id(req.route_params.get("id"))
    if err:
        return err
    incident_id = req.route_params.get("id")

    try:
        body = req.get_json()
    except ValueError:
        body = {}

    events: list[dict[str, Any]] = (body or {}).get("events", [])

    # S2-B1: load events from Cosmos DB graph + Blob when not supplied in body
    if not events:
        events = _load_events_from_graph_and_blob(incident_id)

    if not events:
        return func.HttpResponse(
            json.dumps({
                "error": (
                    f"No events found for incident {incident_id}. "
                    "Provide an 'events' array in the request body, or ensure the "
                    "incident exists in the graph (correlation must complete first)."
                )
            }),
            status_code=404,
            mimetype="application/json",
        )

    try:
        result = classify_events(incident_id, events)

        # S2-B1: write MITRE labels back to the graph (non-fatal)
        _write_mitre_labels_to_graph(incident_id, result)

        return func.HttpResponse(
            json.dumps(result),
            status_code=200,
            mimetype="application/json",
        )
    except jsonschema.ValidationError as exc:
        logger.error("Classification output failed schema validation: %s", exc.message)
        return func.HttpResponse(
            json.dumps({
                "error": "Classification output failed schema validation",
                "detail": exc.message,
            }),
            status_code=500,
            mimetype="application/json",
        )
    except Exception as exc:
        logger.exception("classify_events failed for incident_id=%s", incident_id)
        return func.HttpResponse(
            json.dumps({"error": str(exc)}),
            status_code=500,
            mimetype="application/json",
        )


@bp.function_name("threat_analysis_get")
@bp.route(route="incidents/{id}/classify", methods=["GET"])
def threat_analysis_get(req: func.HttpRequest) -> func.HttpResponse:
    """GET /incidents/{id}/classify — Retrieve stored MITRE classification result.

    Returns the MitreClassificationOutput previously stored by a POST call.
    Used by the Narrative Builder (S2-B2), IR Assistant (S3-B1), and the
    Orchestrator (S2-B3) to avoid redundant LLM calls.
    """
    incident_id = req.route_params.get("id", "unknown")

    from shared.graph_client import GraphClient

    graph = GraphClient()
    try:
        result = graph.get_classification(incident_id)
    finally:
        graph.close()

    if result is None:
        return func.HttpResponse(
            json.dumps({"error": f"No classification found for incident {incident_id}"}),
            status_code=404,
            mimetype="application/json",
        )

    return func.HttpResponse(
        json.dumps(result),
        status_code=200,
        mimetype="application/json",
    )
