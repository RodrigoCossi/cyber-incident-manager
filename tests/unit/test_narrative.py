"""Unit tests for S2-B2: Narrative Builder Agent pure helper functions."""
import json
from unittest.mock import MagicMock

import pytest

from backend.narrative.handler import (
    _build_user_message,
    _stamp_narrative,
    _validate_narrative,
    generate_narrative,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_CLASSIFICATION = {
    "incident_id": "INC-TEST01",
    "classification_timestamp": "2026-04-23T10:00:00Z",
    "overall_confidence": 0.90,
    "steps": [
        {
            "step_id": 1,
            "tactic": "initial-access",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "confidence": 0.91,
            "evidence_event_ids": ["evt-001"],
            "missing_evidence": [],
            "rationale": "Service account used from Tor exit node.",
        }
    ],
    "sigma_rule_matches": [
        {"rule_id": "WIN-T1078", "title": "External RDP", "matched_event_ids": ["evt-001"]}
    ],
}

_VALID_NARRATIVE = {
    "incident_id": "INC-TEST01",
    "generated_at": "2026-04-23T10:01:00Z",
    "executive_summary": "An attacker gained access via a compromised service account.",
    "mitre_timeline": [
        {
            "timestamp": "2026-04-23T08:02:00Z",
            "description": "RDP login from Tor exit node",
            "tactic": "initial-access",
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "confidence": 0.91,
        }
    ],
    "storyline": "At 08:02 UTC the attacker logged in [evt-001].",
    "recommendations": ["CRITICAL: Isolate WS-042 immediately."],
}


# ---------------------------------------------------------------------------
# _build_user_message
# ---------------------------------------------------------------------------

class TestBuildUserMessage:
    def test_contains_incident_id(self):
        msg = _build_user_message("INC-ABC", _CLASSIFICATION)
        payload = json.loads(msg)
        assert payload["incident_id"] == "INC-ABC"

    def test_contains_classification(self):
        msg = _build_user_message("INC-ABC", _CLASSIFICATION)
        payload = json.loads(msg)
        assert "classification" in payload
        assert payload["classification"]["overall_confidence"] == 0.90

    def test_output_is_valid_json(self):
        msg = _build_user_message("INC-X", _CLASSIFICATION)
        parsed = json.loads(msg)  # must not raise
        assert isinstance(parsed, dict)

    def test_empty_classification_allowed(self):
        msg = _build_user_message("INC-Y", {})
        payload = json.loads(msg)
        assert payload["classification"] == {}


# ---------------------------------------------------------------------------
# _stamp_narrative
# ---------------------------------------------------------------------------

class TestStampNarrative:
    def test_injects_incident_id(self):
        result = _stamp_narrative({"executive_summary": "x"}, "INC-123")
        assert result["incident_id"] == "INC-123"

    def test_preserves_existing_generated_at(self):
        original_ts = "2026-01-01T00:00:00Z"
        result = _stamp_narrative({"generated_at": original_ts}, "INC-X")
        assert result["generated_at"] == original_ts

    def test_sets_generated_at_when_absent(self):
        result = _stamp_narrative({}, "INC-X")
        assert "generated_at" in result
        assert "T" in result["generated_at"]  # ISO 8601 format

    def test_returns_same_dict(self):
        d = {"foo": "bar"}
        returned = _stamp_narrative(d, "INC-X")
        assert returned is d


# ---------------------------------------------------------------------------
# _validate_narrative ΓÇö valid cases
# ---------------------------------------------------------------------------

class TestValidateNarrativeValid:
    def test_valid_narrative_does_not_raise(self):
        _validate_narrative(_VALID_NARRATIVE)  # must not raise

    def test_empty_timeline_allowed(self):
        narr = {**_VALID_NARRATIVE, "mitre_timeline": []}
        _validate_narrative(narr)

    def test_empty_recommendations_allowed(self):
        narr = {**_VALID_NARRATIVE, "recommendations": []}
        _validate_narrative(narr)


# ---------------------------------------------------------------------------
# _validate_narrative ΓÇö invalid cases
# ---------------------------------------------------------------------------

class TestValidateNarrativeInvalid:
    def test_missing_executive_summary(self):
        narr = {k: v for k, v in _VALID_NARRATIVE.items() if k != "executive_summary"}
        with pytest.raises(ValueError, match="executive_summary"):
            _validate_narrative(narr)

    def test_missing_mitre_timeline(self):
        narr = {k: v for k, v in _VALID_NARRATIVE.items() if k != "mitre_timeline"}
        with pytest.raises(ValueError, match="mitre_timeline"):
            _validate_narrative(narr)

    def test_missing_storyline(self):
        narr = {k: v for k, v in _VALID_NARRATIVE.items() if k != "storyline"}
        with pytest.raises(ValueError, match="storyline"):
            _validate_narrative(narr)

    def test_missing_recommendations(self):
        narr = {k: v for k, v in _VALID_NARRATIVE.items() if k != "recommendations"}
        with pytest.raises(ValueError, match="recommendations"):
            _validate_narrative(narr)

    def test_timeline_not_list(self):
        narr = {**_VALID_NARRATIVE, "mitre_timeline": "should-be-list"}
        with pytest.raises(ValueError, match="array"):
            _validate_narrative(narr)

    def test_recommendations_not_list(self):
        narr = {**_VALID_NARRATIVE, "recommendations": "should-be-list"}
        with pytest.raises(ValueError, match="array"):
            _validate_narrative(narr)

    def test_timeline_entry_not_dict(self):
        narr = {**_VALID_NARRATIVE, "mitre_timeline": ["not-a-dict"]}
        with pytest.raises(ValueError, match="object"):
            _validate_narrative(narr)

    def test_timeline_entry_missing_technique_id(self):
        entry = {k: v for k, v in _VALID_NARRATIVE["mitre_timeline"][0].items()
                 if k != "technique_id"}
        narr = {**_VALID_NARRATIVE, "mitre_timeline": [entry]}
        with pytest.raises(ValueError, match="technique_id"):
            _validate_narrative(narr)

    def test_timeline_entry_missing_confidence(self):
        entry = {k: v for k, v in _VALID_NARRATIVE["mitre_timeline"][0].items()
                 if k != "confidence"}
        narr = {**_VALID_NARRATIVE, "mitre_timeline": [entry]}
        with pytest.raises(ValueError, match="confidence"):
            _validate_narrative(narr)


# ---------------------------------------------------------------------------
# generate_narrative ΓÇö mocked OpenAI
# ---------------------------------------------------------------------------

class TestGenerateNarrative:
    def _make_oai_mock(self, response: dict) -> MagicMock:
        mock = MagicMock()
        mock.chat.return_value = json.dumps(response)
        return mock

    def test_returns_valid_narrative(self):
        llm_response = {
            "executive_summary": "Attack summary.",
            "mitre_timeline": [
                {
                    "timestamp": "2026-04-23T08:02:00Z",
                    "description": "RDP login",
                    "tactic": "initial-access",
                    "technique_id": "T1078",
                    "technique_name": "Valid Accounts",
                    "confidence": 0.91,
                }
            ],
            "storyline": "The attacker logged in [evt-001].",
            "recommendations": ["CRITICAL: Isolate host."],
        }
        result = generate_narrative("INC-TEST01", _CLASSIFICATION, _oai=self._make_oai_mock(llm_response))

        assert result["incident_id"] == "INC-TEST01"
        assert result["executive_summary"] == "Attack summary."
        assert len(result["mitre_timeline"]) == 1
        assert result["mitre_timeline"][0]["technique_id"] == "T1078"
        assert "generated_at" in result

    def test_calls_openai_with_system_prompt(self):
        llm_response = {
            "executive_summary": "s",
            "mitre_timeline": [
                {
                    "timestamp": "2026-04-23T08:02:00Z",
                    "description": "d",
                    "tactic": "t",
                    "technique_id": "T1078",
                    "technique_name": "n",
                    "confidence": 0.9,
                }
            ],
            "storyline": "prose",
            "recommendations": [],
        }
        mock_oai = self._make_oai_mock(llm_response)
        generate_narrative("INC-X", _CLASSIFICATION, _oai=mock_oai)

        mock_oai.chat.assert_called_once()
        _, call_kwargs = mock_oai.chat.call_args
        assert "system_prompt" in call_kwargs

    def test_raises_on_invalid_json_from_llm(self):
        mock_oai = MagicMock()
        mock_oai.chat.return_value = "this is not json {"

        with pytest.raises(RuntimeError, match="non-JSON"):
            generate_narrative("INC-X", _CLASSIFICATION, _oai=mock_oai)

    def test_raises_on_missing_fields(self):
        llm_response = {"executive_summary": "only this field"}
        with pytest.raises(ValueError, match="missing required fields"):
            generate_narrative("INC-X", _CLASSIFICATION, _oai=self._make_oai_mock(llm_response))

    def test_stamps_generated_at_from_llm_if_provided(self):
        ts = "2026-04-23T10:00:00+00:00"
        llm_response = {
            "generated_at": ts,
            "executive_summary": "s",
            "mitre_timeline": [
                {
                    "timestamp": "2026-04-23T08:02:00Z",
                    "description": "d",
                    "tactic": "t",
                    "technique_id": "T1078",
                    "technique_name": "n",
                    "confidence": 0.9,
                }
            ],
            "storyline": "prose",
            "recommendations": [],
        }
        result = generate_narrative("INC-X", _CLASSIFICATION, _oai=self._make_oai_mock(llm_response))
        assert result["generated_at"] == ts
