"""Unit tests for S3-B1: IR Assistant Agent."""
import json
from unittest.mock import MagicMock, patch

import pytest

from backend.ir_assistant.handler import (
    _build_user_message,
    _derive_confidence,
    _extract_citations,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_CLASSIFICATION = {
    "incident_id": "INC-TEST01",
    "classification_timestamp": "2026-04-26T10:00:00Z",
    "overall_confidence": 0.87,
    "steps": [
        {
            "step_id": 1,
            "tactic": "initial-access",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "confidence": 0.91,
            "evidence_event_ids": ["evt-001"],
            "missing_evidence": [],
            "rationale": "Service account used from external IP.",
        },
        {
            "step_id": 2,
            "tactic": "execution",
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "confidence": 0.88,
            "evidence_event_ids": ["evt-002"],
            "missing_evidence": [],
            "rationale": "Encoded PowerShell from explorer.exe.",
        },
    ],
    "sigma_rule_matches": [],
}

_CHAIN = [
    {
        "id": "evt-001",
        "incident_id": "INC-TEST01",
        "event_type": "authentication",
        "description": "RDP login from 185.220.101.45 as svc-backup",
    },
    {
        "id": "evt-002",
        "incident_id": "INC-TEST01",
        "event_type": "process_creation",
        "description": "Encoded PowerShell launched from explorer.exe",
    },
    {
        "id": "evt-003",
        "incident_id": "INC-TEST01",
        "event_type": "process_creation",
        "description": "procdump.exe accessed LSASS memory",
    },
]

_RAG_CONTEXT = [
    {"source": "mitre", "technique_id": "T1078", "name": "Valid Accounts", "tactic": "initial-access"},
    {"source": "sigma", "rule_id": "sigma-rdp-001", "title": "RDP Brute Force"},
]

_ANSWER_WITH_CITATIONS = (
    "The service account svc-backup authenticated from an external IP [EVT-001]. "
    "A PowerShell command was then executed [EVT-002]. "
    "LSASS was dumped shortly after [EVT-003]."
)

_ANSWER_NO_CITATIONS = "No relevant events were found in the incident graph."


# ---------------------------------------------------------------------------
# _build_user_message
# ---------------------------------------------------------------------------

class TestBuildUserMessage:
    def test_output_is_valid_json(self):
        msg = _build_user_message("INC-001", "What happened?", _CHAIN, _CLASSIFICATION, _RAG_CONTEXT)
        parsed = json.loads(msg)
        assert isinstance(parsed, dict)

    def test_contains_all_required_keys(self):
        msg = _build_user_message("INC-001", "What happened?", _CHAIN, _CLASSIFICATION, _RAG_CONTEXT)
        parsed = json.loads(msg)
        assert parsed["incident_id"] == "INC-001"
        assert parsed["question"] == "What happened?"
        assert "incident_chain" in parsed
        assert "classification" in parsed
        assert "knowledge_base" in parsed

    def test_incident_chain_included(self):
        msg = _build_user_message("INC-001", "Q?", _CHAIN, _CLASSIFICATION, _RAG_CONTEXT)
        parsed = json.loads(msg)
        assert len(parsed["incident_chain"]) == 3
        assert parsed["incident_chain"][0]["id"] == "evt-001"

    def test_none_classification_becomes_empty_dict(self):
        msg = _build_user_message("INC-001", "Q?", _CHAIN, None, [])
        parsed = json.loads(msg)
        assert parsed["classification"] == {}

    def test_chain_capped_at_max_vertices(self):
        big_chain = [{"id": f"evt-{i:03d}", "incident_id": "INC-001"} for i in range(100)]
        msg = _build_user_message("INC-001", "Q?", big_chain, None, [])
        parsed = json.loads(msg)
        assert len(parsed["incident_chain"]) == 50

    def test_rag_context_included(self):
        msg = _build_user_message("INC-001", "Q?", [], None, _RAG_CONTEXT)
        parsed = json.loads(msg)
        assert len(parsed["knowledge_base"]) == 2
        assert parsed["knowledge_base"][0]["source"] == "mitre"

    def test_empty_inputs_produce_valid_json(self):
        msg = _build_user_message("INC-X", "", [], None, [])
        parsed = json.loads(msg)
        assert parsed["incident_chain"] == []
        assert parsed["knowledge_base"] == []


# ---------------------------------------------------------------------------
# _extract_citations
# ---------------------------------------------------------------------------

class TestExtractCitations:
    def test_extracts_all_event_ids(self):
        citations = _extract_citations(_ANSWER_WITH_CITATIONS, _CHAIN)
        event_ids = [c["event_id"] for c in citations]
        assert "evt-001" in event_ids
        assert "evt-002" in event_ids
        assert "evt-003" in event_ids

    def test_citation_order_matches_appearance_in_answer(self):
        citations = _extract_citations(_ANSWER_WITH_CITATIONS, _CHAIN)
        assert citations[0]["event_id"] == "evt-001"
        assert citations[1]["event_id"] == "evt-002"
        assert citations[2]["event_id"] == "evt-003"

    def test_description_populated_from_chain(self):
        citations = _extract_citations(_ANSWER_WITH_CITATIONS, _CHAIN)
        c = next(c for c in citations if c["event_id"] == "evt-001")
        assert "svc-backup" in c["description"]

    def test_no_citations_when_no_brackets(self):
        citations = _extract_citations(_ANSWER_NO_CITATIONS, _CHAIN)
        assert citations == []

    def test_deduplicates_repeated_event_ids(self):
        answer = "First [EVT-001], then again [EVT-001], then [evt-001]."
        citations = _extract_citations(answer, _CHAIN)
        assert len(citations) == 1
        assert citations[0]["event_id"] == "evt-001"

    def test_case_insensitive_matching(self):
        answer = "Event [evt-002] and event [EVT-002]."
        citations = _extract_citations(answer, _CHAIN)
        assert len(citations) == 1
        assert citations[0]["event_id"] == "evt-002"

    def test_empty_description_when_event_not_in_chain(self):
        answer = "Unknown event [EVT-999] caused issues."
        citations = _extract_citations(answer, [])
        assert len(citations) == 1
        assert citations[0]["event_id"] == "evt-999"
        assert citations[0]["description"] == ""

    def test_empty_answer_returns_empty_list(self):
        assert _extract_citations("", _CHAIN) == []

    def test_event_type_used_when_description_missing(self):
        chain = [{"id": "evt-001", "incident_id": "INC-001", "event_type": "authentication"}]
        citations = _extract_citations("Login detected [EVT-001].", chain)
        assert citations[0]["description"] == "authentication"


# ---------------------------------------------------------------------------
# _derive_confidence
# ---------------------------------------------------------------------------

class TestDeriveConfidence:
    def test_returns_classification_overall_confidence(self):
        assert _derive_confidence(_CLASSIFICATION) == pytest.approx(0.87)

    def test_returns_0_5_when_classification_is_none(self):
        assert _derive_confidence(None) == pytest.approx(0.5)

    def test_returns_0_5_when_key_missing(self):
        assert _derive_confidence({}) == pytest.approx(0.5)

    def test_returns_0_5_on_invalid_value(self):
        assert _derive_confidence({"overall_confidence": "bad"}) == pytest.approx(0.5)

    def test_handles_zero_confidence(self):
        assert _derive_confidence({"overall_confidence": 0.0}) == pytest.approx(0.0)

    def test_handles_full_confidence(self):
        assert _derive_confidence({"overall_confidence": 1.0}) == pytest.approx(1.0)


# ---------------------------------------------------------------------------
# HTTP handler helpers
# ---------------------------------------------------------------------------

def _make_request(incident_id=None, body=None):
    """Build a mock HttpRequest for the POST handler."""
    req = MagicMock()
    req.route_params = {"id": incident_id} if incident_id else {}
    if body is None:
        req.get_json.return_value = {}
    elif isinstance(body, Exception):
        req.get_json.side_effect = body
    else:
        req.get_json.return_value = body
    return req


def _make_graph(chain=None, classification=None):
    """Return a GraphClient mock with preset return values."""
    graph = MagicMock()
    graph.get_incident_chain.return_value = chain if chain is not None else _CHAIN
    graph.get_classification.return_value = classification
    return graph


def _make_search(mitre=None, sigma=None):
    """Return a SearchClient mock with preset return values."""
    search = MagicMock()
    search.search_mitre.return_value = mitre or []
    search.search_sigma.return_value = sigma or []
    return search


# ---------------------------------------------------------------------------
# HTTP handler — request validation
# ---------------------------------------------------------------------------

class TestIRAssistantRequestValidation:
    def test_missing_incident_id_returns_400(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request(incident_id=None, body={"message": "Hi"})
        resp = ir_assistant(req)
        assert resp.status_code == 400
        assert "incident_id" in json.loads(resp.get_body())["error"]

    def test_invalid_json_body_returns_400(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-A1B2C3D4", body=ValueError("bad json"))
        resp = ir_assistant(req)
        assert resp.status_code == 400
        assert "JSON" in json.loads(resp.get_body())["error"]

    def test_missing_message_returns_400(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-A1B2C3D4", body={})
        resp = ir_assistant(req)
        assert resp.status_code == 400
        assert "message" in json.loads(resp.get_body())["error"]

    def test_blank_message_returns_400(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-A1B2C3D4", body={"message": "   "})
        resp = ir_assistant(req)
        assert resp.status_code == 400
        assert "message" in json.loads(resp.get_body())["error"]


# ---------------------------------------------------------------------------
# HTTP handler — 404 when incident not found
# ---------------------------------------------------------------------------

class TestIRAssistantNotFound:
    def test_returns_404_when_no_chain_and_no_classification(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-UNKNOWN", body={"message": "What happened?"})
        mock_graph = _make_graph(chain=[], classification=None)

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient"), \
             patch("shared.openai_client.OpenAIClient"):
            resp = ir_assistant(req)

        assert resp.status_code == 404
        body = json.loads(resp.get_body())
        assert "not found" in body["error"].lower()
        assert body["incident_id"] == "INC-UNKNOWN"

    def test_proceeds_when_chain_exists_but_no_classification(self):
        """Incident is known (chain exists) even without a classification yet."""
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-001", body={"message": "What happened?"})
        mock_graph = _make_graph(chain=_CHAIN, classification=None)
        mock_oai = MagicMock()
        mock_oai.chat.return_value = "No classification yet."

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient", return_value=_make_search()), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai):
            resp = ir_assistant(req)

        assert resp.status_code == 200

    def test_proceeds_when_classification_exists_but_no_chain(self):
        """Classification stored but chain vertices missing — still a valid incident."""
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-001", body={"message": "What happened?"})
        mock_graph = _make_graph(chain=[], classification=_CLASSIFICATION)
        mock_oai = MagicMock()
        mock_oai.chat.return_value = "Classified but no chain available."

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient", return_value=_make_search()), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai):
            resp = ir_assistant(req)

        assert resp.status_code == 200


# ---------------------------------------------------------------------------
# HTTP handler — successful response
# ---------------------------------------------------------------------------

class TestIRAssistantSuccess:
    _UNSET = object()

    def _run(self, message="What accounts were compromised?", history=None, chain=_UNSET, classification=_UNSET, answer=None):
        from backend.ir_assistant.handler import ir_assistant
        body = {"message": message}
        if history is not None:
            body["conversation_history"] = history
        req = _make_request("INC-TEST01", body=body)
        mock_graph = _make_graph(
            chain=_CHAIN if chain is self._UNSET else chain,
            classification=_CLASSIFICATION if classification is self._UNSET else classification,
        )
        mock_oai = MagicMock()
        mock_oai.chat.return_value = answer or _ANSWER_WITH_CITATIONS

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient", return_value=_make_search()), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai):
            return ir_assistant(req), mock_oai, mock_graph

    def test_returns_200(self):
        resp, _, _ = self._run()
        assert resp.status_code == 200

    def test_response_contains_all_required_fields(self):
        resp, _, _ = self._run()
        body = json.loads(resp.get_body())
        for field in ("incident_id", "message", "answer", "citations", "confidence"):
            assert field in body, f"Missing field: {field}"

    def test_incident_id_echoed(self):
        resp, _, _ = self._run()
        assert json.loads(resp.get_body())["incident_id"] == "INC-TEST01"

    def test_message_echoed(self):
        resp, _, _ = self._run(message="What accounts?")
        assert json.loads(resp.get_body())["message"] == "What accounts?"

    def test_message_stripped(self):
        resp, _, _ = self._run(message="  trimmed  ")
        assert json.loads(resp.get_body())["message"] == "trimmed"

    def test_answer_is_llm_output(self):
        resp, _, _ = self._run(answer="The attacker used svc-backup [EVT-001].")
        body = json.loads(resp.get_body())
        assert "svc-backup" in body["answer"]

    def test_citations_extracted_from_answer(self):
        resp, _, _ = self._run(answer=_ANSWER_WITH_CITATIONS)
        body = json.loads(resp.get_body())
        event_ids = [c["event_id"] for c in body["citations"]]
        assert "evt-001" in event_ids
        assert "evt-002" in event_ids
        assert "evt-003" in event_ids

    def test_confidence_from_classification(self):
        resp, _, _ = self._run()
        body = json.loads(resp.get_body())
        assert body["confidence"] == pytest.approx(0.87)

    def test_confidence_defaults_to_0_5_without_classification(self):
        resp, _, _ = self._run(classification=None)
        body = json.loads(resp.get_body())
        assert body["confidence"] == pytest.approx(0.5)

    def test_citations_empty_when_no_brackets(self):
        resp, _, _ = self._run(answer=_ANSWER_NO_CITATIONS)
        body = json.loads(resp.get_body())
        assert body["citations"] == []

    def test_conversation_history_passed_to_llm(self):
        history = [
            {"role": "user", "content": "Hello"},
            {"role": "assistant", "content": "Hi, how can I help?"},
        ]
        resp, mock_oai, _ = self._run(history=history)
        assert resp.status_code == 200
        call_kwargs = mock_oai.chat.call_args
        assert call_kwargs.kwargs.get("few_shot_messages") == history

    def test_no_history_passes_none_to_llm(self):
        resp, mock_oai, _ = self._run()
        call_kwargs = mock_oai.chat.call_args
        assert call_kwargs.kwargs.get("few_shot_messages") is None

    def test_graph_not_closed_after_success(self):
        """Shared singleton must never be closed."""
        resp, _, mock_graph = self._run()
        mock_graph.close.assert_not_called()

    def test_search_called_with_question(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-TEST01", body={"message": "lateral movement?"})
        mock_graph = _make_graph()
        mock_oai = MagicMock()
        mock_oai.chat.return_value = "No lateral movement found."
        mock_search = _make_search()

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient", return_value=mock_search), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai):
            ir_assistant(req)

        mock_search.search_mitre.assert_called_once_with("lateral movement?", top=3)
        mock_search.search_sigma.assert_called_once_with("lateral movement?", top=3)


# ---------------------------------------------------------------------------
# HTTP handler — error paths
# ---------------------------------------------------------------------------

class TestIRAssistantErrors:
    def test_returns_500_on_llm_failure(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-001", body={"message": "What happened?"})
        mock_graph = _make_graph()
        mock_oai = MagicMock()
        mock_oai.chat.side_effect = RuntimeError("OpenAI rate limit exceeded")

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient", return_value=_make_search()), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai):
            resp = ir_assistant(req)

        assert resp.status_code == 500
        body = json.loads(resp.get_body())
        assert "incident_id" in body

    def test_graph_not_closed_on_llm_failure(self):
        """Shared singleton must never be closed."""
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-001", body={"message": "Hi"})
        mock_graph = _make_graph()
        mock_oai = MagicMock()
        mock_oai.chat.side_effect = RuntimeError("boom")

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient", return_value=_make_search()), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai):
            ir_assistant(req)

        mock_graph.close.assert_not_called()

    def test_returns_500_on_graph_failure(self):
        from backend.ir_assistant.handler import ir_assistant
        req = _make_request("INC-001", body={"message": "Hi"})
        mock_graph = MagicMock()
        mock_graph.get_incident_chain.side_effect = ConnectionError("Gremlin unavailable")

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.search_client.SearchClient"), \
             patch("shared.openai_client.OpenAIClient"):
            resp = ir_assistant(req)

        assert resp.status_code == 500
