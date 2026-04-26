"""IR Assistant Agent — S3-B1.

POST /incidents/{id}/chat — Send a natural-language question to the IR Assistant.

Flow:
  1. Parse request: incident_id (route), message + conversation_history (body).
  2. Load incident chain from graph (all vertices tagged with incident_id).
  3. Load MITRE classification from graph.
  4. If neither chain nor classification exists → 404 (incident unknown).
  5. RAG: search MITRE ATT&CK + Sigma knowledge base for question-relevant context.
  6. Build conversational user message containing incident context + RAG snippets.
  7. Call GPT-4o with system prompt + conversation_history + user message (free-text mode).
  8. Extract [EVT-NNN] citation references from the LLM answer.
  9. Derive answer confidence from overall classification confidence.
 10. Return ChatResponse {incident_id, message, answer, citations, confidence}.
"""
from __future__ import annotations

import json
import logging
import pathlib
import re
from typing import Any

import azure.functions as func

bp = func.Blueprint()

logger = logging.getLogger(__name__)

_PROMPTS_DIR = pathlib.Path(__file__).parent / "prompts"
_SYSTEM_PROMPT: str = (_PROMPTS_DIR / "assistant_system.txt").read_text(encoding="utf-8")

# Matches [EVT-001], [evt-042], [EVT-0001] — case-insensitive
_CITATION_RE = re.compile(r"\[([Ee][Vv][Tt]-\d+)\]")

_MAX_CHAIN_VERTICES = 50  # cap context size for large incident graphs
_MAX_RAG_HITS = 3         # MITRE hits + Sigma hits each


# ── Pure helpers (importable by tests without Azure) ──────────────────────────

def _build_user_message(
    incident_id: str,
    question: str,
    chain: list[dict[str, Any]],
    classification: dict[str, Any] | None,
    rag_context: list[dict[str, Any]],
) -> str:
    """Serialize incident context + analyst question as the user turn for the assistant prompt."""
    payload: dict[str, Any] = {
        "incident_id": incident_id,
        "question": question,
        "incident_chain": chain[:_MAX_CHAIN_VERTICES],
        "classification": classification or {},
        "knowledge_base": rag_context,
    }
    return json.dumps(payload, default=str)


def _extract_citations(answer: str, chain: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Extract [EVT-NNN] references from the LLM answer and build Citation objects.

    Each citation is matched back to a vertex in the incident chain for its description.
    Duplicates are deduplicated; order of first appearance is preserved.
    """
    seen: set[str] = set()
    citations: list[dict[str, str]] = []

    for match in _CITATION_RE.finditer(answer):
        event_id = match.group(1).lower()  # normalise → evt-001
        if event_id in seen:
            continue
        seen.add(event_id)

        description = ""
        for vertex in chain:
            vid = str(vertex.get("id", "")).lower()
            if vid == event_id:
                description = str(
                    vertex.get("description", vertex.get("event_type", ""))
                )
                break

        citations.append({"event_id": event_id, "description": description})

    return citations


def _derive_confidence(classification: dict[str, Any] | None) -> float:
    """Return overall classification confidence, falling back to 0.5 when unavailable."""
    if not classification:
        return 0.5
    try:
        return float(classification.get("overall_confidence", 0.5))
    except (TypeError, ValueError):
        return 0.5


# ── HTTP handler ──────────────────────────────────────────────────────────────

@bp.function_name("ir_assistant")
@bp.route(route="incidents/{id}/chat", methods=["POST"])
def ir_assistant(req: func.HttpRequest) -> func.HttpResponse:
    """POST /incidents/{id}/chat — Send a natural-language question to the IR Assistant."""
    incident_id = req.route_params.get("id")
    if not incident_id:
        return func.HttpResponse(
            json.dumps({"error": "incident id is required"}),
            status_code=400,
            mimetype="application/json",
        )

    try:
        body = req.get_json()
    except ValueError:
        return func.HttpResponse(
            json.dumps({"error": "Request body must be valid JSON"}),
            status_code=400,
            mimetype="application/json",
        )

    message = (body.get("message") or "").strip()
    if not message:
        return func.HttpResponse(
            json.dumps({"error": "message field is required"}),
            status_code=400,
            mimetype="application/json",
        )

    # conversation_history: [{role, content}, ...] — kept by frontend (last 10 turns)
    conversation_history: list[dict[str, str]] = body.get("conversation_history") or []

    from shared.graph_client import GraphClient
    from shared.openai_client import OpenAIClient
    from shared.search_client import SearchClient

    graph = None
    try:
        graph = GraphClient()

        # 1. Load incident data from graph
        chain = graph.get_incident_chain(incident_id)
        classification = graph.get_classification(incident_id)

        # 2. Incident unknown if graph has no record of it
        if not chain and classification is None:
            return func.HttpResponse(
                json.dumps({
                    "error": f"Incident '{incident_id}' not found.",
                    "incident_id": incident_id,
                }),
                status_code=404,
                mimetype="application/json",
            )

        # 3. RAG: retrieve question-relevant MITRE + Sigma context
        search = SearchClient()
        mitre_hits = search.search_mitre(message, top=_MAX_RAG_HITS)
        sigma_hits = search.search_sigma(message, top=_MAX_RAG_HITS)
        rag_context = (
            [{"source": "mitre", **h} for h in mitre_hits]
            + [{"source": "sigma", **h} for h in sigma_hits]
        )

        # 4. Build user message with full incident + knowledge-base context
        user_message = _build_user_message(
            incident_id=incident_id,
            question=message,
            chain=chain,
            classification=classification,
            rag_context=rag_context,
        )

        # 5. Call GPT-4o — free-text mode (no response_format constraint)
        #    Conversation history is passed as few_shot_messages so prior turns
        #    appear between the system prompt and the current question.
        raw_answer = OpenAIClient().chat(
            system_prompt=_SYSTEM_PROMPT,
            user_message=user_message,
            temperature=0.3,
            few_shot_messages=conversation_history or None,
        )

        # 6. Post-process
        citations = _extract_citations(raw_answer, chain)
        confidence = _derive_confidence(classification)

    except Exception as exc:
        logger.exception("IR Assistant error for incident %s", incident_id)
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

    logger.info(
        "IR Assistant answered for %s: %d citation(s), confidence=%.2f",
        incident_id,
        len(citations),
        confidence,
    )
    return func.HttpResponse(
        json.dumps({
            "incident_id": incident_id,
            "message": message,
            "answer": raw_answer,
            "citations": citations,
            "confidence": confidence,
        }),
        status_code=200,
        mimetype="application/json",
    )
