"""Threat Analysis Agent — MITRE ATT&CK classification endpoint.

S1-B4: Prompt engineering, few-shot injection, RAG via Azure AI Search, GPT-4o call,
       JSON schema validation.
S2-B1: Will add AI Foundry agent wiring + Cosmos DB graph write-back.

POST /incidents/{id}/classify
Body: { "events": [...UEM events...] }
      or omit body to classify from Cosmos DB (S2-B1).
"""
from __future__ import annotations

import json
import logging
import pathlib
from datetime import datetime, timezone
from typing import Any

import azure.functions as func
import jsonschema

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)

logger = logging.getLogger(__name__)

# ── Prompt and schema loaded once at cold-start ────────────────────────────────

_PROMPTS_DIR = pathlib.Path(__file__).parent / "prompts"
_CONTRACTS_DIR = pathlib.Path(__file__).parent.parent.parent / "contracts"

_SYSTEM_PROMPT: str = (_PROMPTS_DIR / "system_message.txt").read_text(encoding="utf-8")

_FEW_SHOT_EXAMPLES: list[dict[str, Any]] = json.loads(
    (_PROMPTS_DIR / "few_shot_examples.json").read_text(encoding="utf-8")
)

_OUTPUT_SCHEMA: dict[str, Any] = json.loads(
    (_CONTRACTS_DIR / "mitre-classification-output.schema.json").read_text(encoding="utf-8")
)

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
    jsonschema.validate(instance=result, schema=_OUTPUT_SCHEMA)


def _stamp_timestamp(result: dict[str, Any], incident_id: str) -> dict[str, Any]:
    result["incident_id"] = incident_id
    result["classification_timestamp"] = datetime.now(timezone.utc).isoformat()
    return result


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


# ── HTTP handler ───────────────────────────────────────────────────────────────

@app.function_name("threat_analysis")
@app.route(route="incidents/{id}/classify", methods=["POST"])
def threat_analysis(req: func.HttpRequest) -> func.HttpResponse:
    """POST /incidents/{id}/classify — Run MITRE ATT&CK classification on event chain."""
    incident_id = req.route_params.get("id", "unknown")

    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse(
            json.dumps({"error": "Request body must be valid JSON"}),
            status_code=400,
            mimetype="application/json",
        )

    events: list[dict[str, Any]] = body.get("events", [])
    if not events:
        # S2-B1 will add Cosmos DB retrieval here when events are omitted
        return func.HttpResponse(
            json.dumps({"error": "Request body must contain a non-empty 'events' array"}),
            status_code=400,
            mimetype="application/json",
        )

    try:
        result = classify_events(incident_id, events)
        return func.HttpResponse(
            json.dumps(result),
            status_code=200,
            mimetype="application/json",
        )
    except jsonschema.ValidationError as exc:
        logger.error("Classification output failed schema validation: %s", exc.message)
        return func.HttpResponse(
            json.dumps({"error": "Classification output failed schema validation", "detail": exc.message}),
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
