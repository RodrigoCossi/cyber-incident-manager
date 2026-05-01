"""Containment Planner Agent — S3-A3.

GET  /incidents/{id}/containment  — Retrieve (or generate) the containment plan.
PATCH /incidents/{id}/containment — Approve or reject a containment action.

GET flow:
  1. Return cached ContainmentPlan from graph if already generated.
  2. Load MITRE classification from graph (written by Threat Analysis Agent).
  3. If no stored classification → 422 (caller must run POST /classify first).
  4. Call GPT-4o with containment_system.txt as system prompt.
  5. Validate the output structure.
  6. Cache plan in graph via store_containment().
  7. Return ContainmentPlan JSON.

PATCH flow:
  1. Load existing ContainmentPlan from graph → 404 if not found.
  2. Find action by action_id → 404 if not found.
  3. Update status, approved_by, approved_at.
  4. Persist updated plan via store_containment().
  5. Return a decision payload with incident_id, action_id, decision, approved_by, and approved_at.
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
_SYSTEM_PROMPT: str = (_PROMPTS_DIR / "containment_system.txt").read_text(encoding="utf-8")

_ALLOWED_TYPES = {"isolate_host", "block_ip", "reset_credentials", "revoke_sessions", "adjust_conditional_access"}
_ALLOWED_PRIORITIES = {"critical", "high", "medium"}
_REQUIRED_ACTION_FIELDS = ("action_id", "action_type", "priority", "target", "rationale", "estimated_impact", "rollback_procedure")


# ── Pure helpers (importable by tests without Azure) ──────────────────────────

def _build_user_message(incident_id: str, classification: dict[str, Any]) -> str:
    """Serialize the MITRE classification as the user turn for the containment prompt."""
    return json.dumps({"incident_id": incident_id, "classification": classification})


def _validate_containment_plan(result: dict[str, Any]) -> None:
    """Raise ValueError if the GPT-4o output does not match the containment plan schema."""
    if not isinstance(result, dict):
        raise ValueError(f"Containment response must be a JSON object, got {type(result).__name__}")
    if "actions" not in result:
        raise ValueError("Containment response missing required field: 'actions'")
    actions = result["actions"]
    if not isinstance(actions, list):
        raise ValueError("'actions' must be a JSON array")
    if not 3 <= len(actions) <= 7:
        raise ValueError(f"Containment plan must contain between 3 and 7 actions (got {len(actions)})")
    for i, action in enumerate(actions):
        if not isinstance(action, dict):
            raise ValueError(f"Action[{i}] must be a JSON object, got {type(action).__name__}")
        missing = [f for f in _REQUIRED_ACTION_FIELDS if f not in action]
        if missing:
            raise ValueError(f"Action[{i}] missing required fields: {missing}")
        if action["action_type"] not in _ALLOWED_TYPES:
            raise ValueError(f"Action[{i}] has invalid action_type: '{action['action_type']}'")
        if action["priority"] not in _ALLOWED_PRIORITIES:
            raise ValueError(f"Action[{i}] has invalid priority: '{action['priority']}'")


# ── HTTP handlers ─────────────────────────────────────────────────────────────

@bp.function_name("containment_get")
@bp.route(route="incidents/{id}/containment", methods=["GET"])
def containment_get(req: func.HttpRequest) -> func.HttpResponse:
    """GET /incidents/{id}/containment — Retrieve the generated containment plan."""
    from shared.validation import validate_incident_id
    err = validate_incident_id(req.route_params.get("id"))
    if err:
        return err
    incident_id = req.route_params.get("id")

    from shared.graph_client import GraphClient
    from shared.openai_client import OpenAIClient

    graph = None
    try:
        graph = GraphClient()

        # 1. Return cached plan immediately
        cached = graph.get_containment(incident_id)
        if cached:
            logger.info("Returning cached containment plan for %s", incident_id)
            return func.HttpResponse(
                json.dumps(cached),
                status_code=200,
                mimetype="application/json",
                headers={"Cache-Control": "private, max-age=300"},
            )

        # 2. Load MITRE classification
        classification = graph.get_classification(incident_id)
        if classification is None:
            return func.HttpResponse(
                json.dumps({"error": "No classification found. Run POST /classify first.", "incident_id": incident_id}),
                status_code=422,
                mimetype="application/json",
            )

        # 3. Call GPT-4o
        user_message = _build_user_message(incident_id, classification)
        raw = OpenAIClient().chat(
            system_prompt=_SYSTEM_PROMPT,
            user_message=user_message,
            temperature=0.2,
            response_format={"type": "json_object"},
        )
        result: dict[str, Any] = json.loads(raw)

        # 4. Validate
        _validate_containment_plan(result)

        # 5. Enrich with incident_id and generated_at (fallback if GPT omitted it)
        result["incident_id"] = incident_id
        if not result.get("generated_at"):
            result["generated_at"] = datetime.now(timezone.utc).isoformat()

        # 6. Set default status on any action missing it
        for action in result["actions"]:
            action.setdefault("status", "pending")

        # 7. Cache — reuse the already-open graph connection
        graph.store_containment(incident_id, result)

    except (json.JSONDecodeError, ValueError) as exc:
        logger.error("Containment plan validation failed for %s: %s", incident_id, exc)
        return func.HttpResponse(
            json.dumps({"error": f"Invalid containment plan from LLM: {exc}", "incident_id": incident_id}),
            status_code=500,
            mimetype="application/json",
        )
    except Exception as exc:
        logger.exception("Unexpected error generating containment plan for %s", incident_id)
        return func.HttpResponse(
            json.dumps({"error": str(exc), "incident_id": incident_id}),
            status_code=500,
            mimetype="application/json",
        )
    finally:
        if graph is not None:
            try:
                graph.close()
            except Exception:
                pass

    return func.HttpResponse(
        json.dumps(result),
        status_code=200,
        mimetype="application/json",
        headers={"Cache-Control": "private, max-age=300"},
    )


@bp.function_name("containment_patch")
@bp.route(route="incidents/{id}/containment", methods=["PATCH"])
def containment_patch(req: func.HttpRequest) -> func.HttpResponse:
    """PATCH /incidents/{id}/containment — Approve or reject a containment action."""
    from shared.validation import validate_incident_id
    err = validate_incident_id(req.route_params.get("id"))
    if err:
        return err
    incident_id = req.route_params.get("id")

    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse(
            json.dumps({"error": "Request body must be valid JSON"}),
            status_code=400,
            mimetype="application/json",
        )

    action_id = body.get("action_id")
    decision = body.get("decision")
    # Read analyst identity from header — not from request body (prevents impersonation).
    # Falls back to body field then "analyst" for local dev / environments without identity headers.
    approved_by = (
        req.headers.get("X-MS-CLIENT-PRINCIPAL-NAME")
        or req.headers.get("X-Analyst-Id")
        or str(body.get("approved_by") or "analyst").strip()
        or "analyst"
    )

    if len(approved_by) > 256:
        return func.HttpResponse(
            json.dumps({"error": "approved_by must be 256 characters or fewer"}),
            status_code=400,
            mimetype="application/json",
        )

    if not action_id or decision not in ("approved", "rejected"):
        return func.HttpResponse(
            json.dumps({"error": "action_id and decision ('approved'|'rejected') are required"}),
            status_code=400,
            mimetype="application/json",
        )

    from shared.graph_client import GraphClient

    graph = None
    try:
        graph = GraphClient()
        plan = graph.get_containment(incident_id)
        if plan is None:
            return func.HttpResponse(
                json.dumps({"error": "No containment plan found for this incident.", "incident_id": incident_id}),
                status_code=404,
                mimetype="application/json",
            )

        approved_at = datetime.now(timezone.utc).isoformat()
        updated_action = graph.update_containment_action(
            incident_id=incident_id,
            action_id=action_id,
            decision=decision,
            approved_by=approved_by,
            approved_at=approved_at,
        )
    except Exception as exc:
        logger.exception("Error updating containment action for %s", incident_id)
        return func.HttpResponse(
            json.dumps({"error": str(exc), "incident_id": incident_id}),
            status_code=500,
            mimetype="application/json",
        )
    finally:
        if graph is not None:
            try:
                graph.close()
            except Exception:
                pass

    if updated_action is None:
        return func.HttpResponse(
            json.dumps({"error": f"Action '{action_id}' not found in containment plan.", "incident_id": incident_id}),
            status_code=404,
            mimetype="application/json",
        )

    logger.info("Containment action %s %s for incident %s", action_id, decision, incident_id)
    return func.HttpResponse(
        json.dumps({
            "incident_id": incident_id,
            "action_id": action_id,
            "decision": decision,
            "approved_by": approved_by,
            "approved_at": approved_at,
        }),
        status_code=200,
        mimetype="application/json",
    )

