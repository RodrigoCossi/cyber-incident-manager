"""Narrative Builder Agent — S2-B2.

GET /incidents/{id}/narrative

Flow:
  1. Return cached NarrativeResponse from graph if already generated.
  2. Load MITRE classification from graph (written by Threat Analysis Agent).
  3. If no stored classification → 422 (caller must run POST /classify first).
  4. Call GPT-4o with narrative_system.txt as system prompt.
  5. Validate the 4-output JSON structure.
  6. Cache narrative in graph via store_narrative().
  7. Return NarrativeResponse JSON.
"""
from __future__ import annotations

import json
import logging
import pathlib
from datetime import datetime, timezone
from typing import Any

import azure.functions as func

bp = func.Blueprint()

logger = logging.getLogger(__name__)

_PROMPTS_DIR = pathlib.Path(__file__).parent / "prompts"
_SYSTEM_PROMPT: str = (_PROMPTS_DIR / "narrative_system.txt").read_text(encoding="utf-8")

_REQUIRED_FIELDS = ("executive_summary", "mitre_timeline", "storyline", "recommendations")


# ── Pure helpers (importable by tests without Azure) ──────────────────────────

def _build_user_message(incident_id: str, classification: dict[str, Any]) -> str:
    """Serialize the MITRE classification as the user turn for the narrative prompt."""
    return json.dumps({"incident_id": incident_id, "classification": classification})


def _validate_narrative(result: dict[str, Any]) -> None:
    """Raise ValueError if any required narrative field is absent or mistyped."""
    missing = [f for f in _REQUIRED_FIELDS if f not in result]
    if missing:
        raise ValueError(f"Narrative response missing required fields: {missing}")
    if not isinstance(result["mitre_timeline"], list):
        raise ValueError("'mitre_timeline' must be a JSON array")
    if not isinstance(result["recommendations"], list):
        raise ValueError("'recommendations' must be a JSON array")
    for entry in result["mitre_timeline"]:
        if not isinstance(entry, dict):
            raise ValueError("Each mitre_timeline entry must be a JSON object")
        required_entry_fields = ("timestamp", "description", "tactic", "technique_id",
                                 "technique_name", "confidence")
        for field in required_entry_fields:
            if field not in entry:
                raise ValueError(f"mitre_timeline entry missing field: {field!r}")


def _stamp_narrative(result: dict[str, Any], incident_id: str) -> dict[str, Any]:
    """Inject incident_id and generated_at into the result dict."""
    result["incident_id"] = incident_id
    result.setdefault("generated_at", datetime.now(timezone.utc).isoformat())
    return result


# ── Core narrative generation (importable by tests/eval) ──────────────────────

def generate_narrative(
    incident_id: str,
    classification: dict[str, Any],
    _oai: Any = None,
) -> dict[str, Any]:
    """Generate an incident narrative from a MITRE classification. Returns validated dict.

    Raises ValueError on validation failure, RuntimeError on LLM/JSON errors.
    Pass _oai to inject a mock OpenAIClient in tests instead of live Azure calls.
    """
    if _oai is None:
        from shared.openai_client import OpenAIClient
        _oai = OpenAIClient()
    oai = _oai
    user_message = _build_user_message(incident_id, classification)

    raw = oai.chat(
        system_prompt=_SYSTEM_PROMPT,
        user_message=user_message,
        temperature=0.3,
        response_format={"type": "json_object"},
    )

    try:
        result = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"LLM returned non-JSON narrative: {exc}") from exc

    result = _stamp_narrative(result, incident_id)
    _validate_narrative(result)

    logger.info(
        "generate_narrative: incident=%s timeline_steps=%d storyline_len=%d",
        incident_id,
        len(result.get("mitre_timeline", [])),
        len(result.get("storyline", "")),
    )
    return result


# ── HTTP handler ───────────────────────────────────────────────────────────────

@bp.function_name("narrative")
@bp.route(route="incidents/{id}/narrative", methods=["GET"])
def narrative(req: func.HttpRequest) -> func.HttpResponse:
    """GET /incidents/{id}/narrative — Return auto-generated attacker narrative."""
    from shared.validation import validate_incident_id
    err = validate_incident_id(req.route_params.get("id"))
    if err:
        return err
    incident_id = req.route_params.get("id")

    from shared.graph_client import GraphClient

    graph = GraphClient()
    try:
        # 1. Return cached narrative if already generated
        cached = graph.get_narrative(incident_id)
        if cached:
            logger.info("Returning cached narrative for %s", incident_id)
            return func.HttpResponse(
                json.dumps(cached),
                status_code=200,
                mimetype="application/json",
                headers={"Cache-Control": "private, max-age=300"},
            )

        # 2. Load stored classification (written by Threat Analysis Agent)
        classification = graph.get_classification(incident_id)
    finally:
        graph.close()

    if classification is None:
        return func.HttpResponse(
            json.dumps({
                "error": (
                    f"No classification found for incident {incident_id!r}. "
                    "Run POST /incidents/{id}/classify before requesting the narrative."
                )
            }),
            status_code=404,
            mimetype="application/json",
        )

    # 3. Generate narrative via GPT-4o
    try:
        result = generate_narrative(incident_id, classification)
    except ValueError as exc:
        logger.error("Narrative validation failed for %s: %s", incident_id, exc)
        return func.HttpResponse(
            json.dumps({"error": "Narrative output failed validation", "detail": str(exc)}),
            status_code=500,
            mimetype="application/json",
        )
    except Exception as exc:
        logger.exception("generate_narrative failed for incident_id=%s", incident_id)
        return func.HttpResponse(
            json.dumps({"error": str(exc)}),
            status_code=500,
            mimetype="application/json",
        )

    # 4. Cache in graph (non-fatal) and return
    try:
        graph2 = GraphClient()
        graph2.store_narrative(incident_id, result)
        graph2.close()
    except Exception as exc:
        logger.warning("Failed to cache narrative for %s (non-fatal): %s", incident_id, exc)

    return func.HttpResponse(
        json.dumps(result),
        status_code=200,
        mimetype="application/json",
        headers={"Cache-Control": "private, max-age=300"},
    )
