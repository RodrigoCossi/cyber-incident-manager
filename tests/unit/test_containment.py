"""Unit tests for S3-A3: Containment Planner Agent."""
import json
from unittest.mock import MagicMock, patch

import pytest

from backend.containment.handler import (
    _build_user_message,
    _validate_containment_plan,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_CLASSIFICATION = {
    "incident_id": "INC-TEST01",
    "classification_timestamp": "2026-04-26T10:00:00Z",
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
            "rationale": "Service account used from external IP.",
        },
        {
            "step_id": 2,
            "tactic": "credential-access",
            "technique_id": "T1003.001",
            "technique_name": "LSASS Memory",
            "confidence": 0.95,
            "evidence_event_ids": ["evt-003"],
            "missing_evidence": [],
            "rationale": "procdump.exe accessed LSASS.",
        },
    ],
    "sigma_rule_matches": [],
}

_VALID_PLAN = {
    "incident_id": "INC-TEST01",
    "generated_at": "2026-04-26T10:01:00Z",
    "actions": [
        {
            "action_id": "act-001",
            "action_type": "isolate_host",
            "priority": "critical",
            "target": "WS-042",
            "rationale": "Initial access point [evt-001]. Must isolate before further spread.",
            "estimated_impact": "WS-042 will be offline; notify user.",
            "rollback_procedure": "Remove isolation policy after forensic image taken.",
            "status": "pending",
        },
        {
            "action_id": "act-002",
            "action_type": "reset_credentials",
            "priority": "critical",
            "target": "svc-backup",
            "rationale": "Compromised account used for initial access [evt-001].",
            "estimated_impact": "Backup jobs will fail until credentials are rotated.",
            "rollback_procedure": "Re-configure backup service with new credentials.",
            "status": "pending",
        },
        {
            "action_id": "act-003",
            "action_type": "block_ip",
            "priority": "high",
            "target": "185.220.101.0/24",
            "rationale": "C2 egress observed in [evt-003]. Block at perimeter.",
            "estimated_impact": "Outbound traffic to that range dropped.",
            "rollback_procedure": "Remove firewall rule once IOC confirmed stale.",
            "status": "pending",
        },
    ],
}

# Minimal 3-action list re-used in per-action validation tests so the bounds
# check passes before the per-action check is reached.
_PAD_ACTIONS = _VALID_PLAN["actions"][1:]  # 2 known-good actions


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
        parsed = json.loads(msg)
        assert isinstance(parsed, dict)

    def test_empty_classification_allowed(self):
        msg = _build_user_message("INC-Y", {})
        payload = json.loads(msg)
        assert payload["classification"] == {}


# ---------------------------------------------------------------------------
# _validate_containment_plan — valid cases
# ---------------------------------------------------------------------------

class TestValidateContainmentPlanValid:
    def test_valid_plan_does_not_raise(self):
        _validate_containment_plan(_VALID_PLAN)  # must not raise

    def test_all_action_types_accepted(self):
        for atype in ("isolate_host", "block_ip", "reset_credentials",
                      "revoke_sessions", "adjust_conditional_access"):
            plan = {
                "actions": [
                    {
                        "action_id": "act-001",
                        "action_type": atype,
                        "priority": "high",
                        "target": "test",
                        "rationale": "reason",
                        "estimated_impact": "impact",
                        "rollback_procedure": "rollback",
                    },
                    *_PAD_ACTIONS,
                ]
            }
            _validate_containment_plan(plan)  # must not raise

    def test_all_priority_levels_accepted(self):
        for priority in ("critical", "high", "medium"):
            plan = {
                "actions": [
                    {
                        "action_id": "act-001",
                        "action_type": "block_ip",
                        "priority": priority,
                        "target": "1.2.3.4",
                        "rationale": "reason",
                        "estimated_impact": "impact",
                        "rollback_procedure": "rollback",
                    },
                    *_PAD_ACTIONS,
                ]
            }
            _validate_containment_plan(plan)  # must not raise


# ---------------------------------------------------------------------------
# _validate_containment_plan — invalid cases
# ---------------------------------------------------------------------------

class TestValidateContainmentPlanInvalid:
    def test_missing_actions_key(self):
        with pytest.raises(ValueError, match="actions"):
            _validate_containment_plan({})

    def test_actions_not_list(self):
        with pytest.raises(ValueError, match="array"):
            _validate_containment_plan({"actions": "should-be-list"})

    def test_empty_actions_list(self):
        with pytest.raises(ValueError, match="between 3 and 7"):
            _validate_containment_plan({"actions": []})

    def test_too_few_actions(self):
        with pytest.raises(ValueError, match="between 3 and 7"):
            _validate_containment_plan({"actions": _VALID_PLAN["actions"][:2]})

    def test_exactly_3_actions_accepted(self):
        _validate_containment_plan({"actions": _VALID_PLAN["actions"]})  # must not raise

    def test_exactly_7_actions_accepted(self):
        seven = (_VALID_PLAN["actions"] * 3)[:7]
        _validate_containment_plan({"actions": seven})  # must not raise

    def test_too_many_actions(self):
        with pytest.raises(ValueError, match="between 3 and 7"):
            _validate_containment_plan({"actions": _VALID_PLAN["actions"] * 3})  # 9 actions

    def test_action_missing_required_field(self):
        bad = {k: v for k, v in _VALID_PLAN["actions"][0].items() if k != "rationale"}
        with pytest.raises(ValueError, match="rationale"):
            _validate_containment_plan({"actions": [bad, *_PAD_ACTIONS]})

    def test_invalid_action_type(self):
        bad = {**_VALID_PLAN["actions"][0], "action_type": "delete_everything"}
        with pytest.raises(ValueError, match="invalid action_type"):
            _validate_containment_plan({"actions": [bad, *_PAD_ACTIONS]})

    def test_invalid_priority(self):
        bad = {**_VALID_PLAN["actions"][0], "priority": "low"}
        with pytest.raises(ValueError, match="invalid priority"):
            _validate_containment_plan({"actions": [bad, *_PAD_ACTIONS]})


# ---------------------------------------------------------------------------
# graph_client helpers — store / get / update_containment_action
# ---------------------------------------------------------------------------

class TestGraphClientContainmentMethods:
    def _make_graph(self, submit_results=None):
        """Return a GraphClient with _submit mocked."""
        from backend.shared.graph_client import GraphClient
        graph = GraphClient.__new__(GraphClient)
        graph._client = None
        graph._submit = MagicMock(return_value=submit_results or [])
        graph.upsert_vertex = MagicMock()
        return graph

    def test_get_containment_returns_none_when_missing(self):
        graph = self._make_graph(submit_results=[])
        result = graph.get_containment("INC-X")
        assert result is None

    def test_get_containment_decodes_stored_json(self):
        stored = {"incident_id": "INC-X", "actions": [], "generated_at": "2026-01-01T00:00:00Z"}
        # values('result_json') returns the raw JSON string directly (not wrapped in a dict)
        graph = self._make_graph(submit_results=[json.dumps(stored)])
        result = graph.get_containment("INC-X")
        assert result == stored

    def test_store_containment_calls_upsert_vertex(self):
        graph = self._make_graph()
        graph.store_containment("INC-X", _VALID_PLAN)
        graph.upsert_vertex.assert_called_once()
        call_args = graph.upsert_vertex.call_args[0]
        assert call_args[0] == "ContainmentPlan"
        props = call_args[1]
        assert props["id"] == "containment-INC-X"
        assert props["incident_id"] == "INC-X"

    def test_update_containment_action_approve(self):
        import copy
        graph = self._make_graph()
        graph.get_containment = MagicMock(return_value=copy.deepcopy(_VALID_PLAN))
        graph.store_containment = MagicMock()

        updated = graph.update_containment_action("INC-TEST01", "act-001", "approved",
                                                   approved_by="analyst", approved_at="2026-04-26T12:00:00Z")
        assert updated is not None
        assert updated["action_id"] == "act-001"
        assert updated["status"] == "approved"
        assert updated["approved_by"] == "analyst"
        graph.store_containment.assert_called_once()

    def test_update_containment_action_missing_action_id(self):
        import copy
        graph = self._make_graph()
        graph.get_containment = MagicMock(return_value=copy.deepcopy(_VALID_PLAN))
        graph.store_containment = MagicMock()

        result = graph.update_containment_action("INC-TEST01", "act-999", "approved")
        assert result is None
        graph.store_containment.assert_not_called()

    def test_update_containment_action_no_plan(self):
        graph = self._make_graph()
        graph.get_containment = MagicMock(return_value=None)

        result = graph.update_containment_action("INC-TEST01", "act-001", "approved")
        assert result is None


# ---------------------------------------------------------------------------
# HTTP handler — GET /incidents/{id}/containment
# ---------------------------------------------------------------------------

def _make_get_request(incident_id=None):
    """Build a mock HttpRequest for the GET handler."""
    req = MagicMock()
    req.route_params = {"id": incident_id} if incident_id else {}
    req.headers.get.return_value = None
    return req


def _make_patch_request(incident_id=None, body=None):
    """Build a mock HttpRequest for the PATCH handler."""
    req = MagicMock()
    req.route_params = {"id": incident_id} if incident_id else {}
    req.headers.get.return_value = None
    if body is None:
        req.get_json.return_value = {}
    elif isinstance(body, Exception):
        req.get_json.side_effect = body
    else:
        req.get_json.return_value = body
    return req


class TestContainmentGetHandler:
    def test_get_missing_incident_id(self):
        from backend.containment.handler import containment_get
        req = _make_get_request(incident_id=None)
        resp = containment_get(req)
        assert resp.status_code == 400
        assert "incident_id" in json.loads(resp.get_body())["error"]

    def test_get_returns_cached_plan(self):
        from backend.containment.handler import containment_get
        req = _make_get_request("INC-A1B2C3D4")
        mock_graph = MagicMock()
        mock_graph.get_containment.return_value = _VALID_PLAN

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.openai_client.OpenAIClient") as mock_oai:
            resp = containment_get(req)

        assert resp.status_code == 200
        body = json.loads(resp.get_body())
        assert body["incident_id"] == "INC-A1B2C3D4"
        mock_oai.assert_not_called()

    def test_get_returns_422_when_no_classification(self):
        from backend.containment.handler import containment_get
        req = _make_get_request("INC-A1B2C3D4")
        mock_graph = MagicMock()
        mock_graph.get_containment.return_value = None
        mock_graph.get_classification.return_value = None

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph):
            resp = containment_get(req)

        assert resp.status_code == 422
        assert "classify" in json.loads(resp.get_body())["error"].lower()

    def test_get_generates_new_plan(self):
        from backend.containment.handler import containment_get
        req = _make_get_request("INC-A1B2C3D4")
        mock_graph = MagicMock()
        mock_graph.get_containment.return_value = None
        mock_graph.get_classification.return_value = _CLASSIFICATION

        mock_oai_instance = MagicMock()
        mock_oai_instance.chat.return_value = json.dumps(_VALID_PLAN)

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai_instance):
            resp = containment_get(req)

        assert resp.status_code == 200
        body = json.loads(resp.get_body())
        assert "actions" in body
        assert body["incident_id"] == "INC-A1B2C3D4"
        mock_graph.store_containment.assert_called_once()

    def test_get_returns_500_on_invalid_llm_output(self):
        from backend.containment.handler import containment_get
        req = _make_get_request("INC-A1B2C3D4")
        mock_graph = MagicMock()
        mock_graph.get_containment.return_value = None
        mock_graph.get_classification.return_value = _CLASSIFICATION

        mock_oai_instance = MagicMock()
        mock_oai_instance.chat.return_value = "not valid json {"

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph), \
             patch("shared.openai_client.OpenAIClient", return_value=mock_oai_instance):
            resp = containment_get(req)

        assert resp.status_code == 500
        mock_graph.store_containment.assert_not_called()


# ---------------------------------------------------------------------------
# HTTP handler — PATCH /incidents/{id}/containment
# ---------------------------------------------------------------------------

class TestContainmentPatchHandler:
    def test_patch_missing_incident_id(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request(incident_id=None, body={"action_id": "act-001", "decision": "approved"})
        resp = containment_patch(req)
        assert resp.status_code == 400
        assert "incident_id" in json.loads(resp.get_body())["error"]

    def test_patch_invalid_json_body(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request("INC-A1B2C3D4", body=ValueError("bad json"))
        resp = containment_patch(req)
        assert resp.status_code == 400
        assert "JSON" in json.loads(resp.get_body())["error"]

    def test_patch_invalid_decision(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request("INC-A1B2C3D4", body={"action_id": "act-001", "decision": "maybe"})
        resp = containment_patch(req)
        assert resp.status_code == 400

    def test_patch_missing_action_id(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request("INC-A1B2C3D4", body={"decision": "approved"})
        resp = containment_patch(req)
        assert resp.status_code == 400

    def test_patch_approved_by_too_long(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request("INC-A1B2C3D4", body={
            "action_id": "act-001",
            "decision": "approved",
            "approved_by": "x" * 257,
        })
        resp = containment_patch(req)
        assert resp.status_code == 400
        assert "approved_by" in json.loads(resp.get_body())["error"]

    def test_patch_plan_not_found(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request("INC-A1B2C3D4", body={"action_id": "act-001", "decision": "approved"})
        mock_graph = MagicMock()
        mock_graph.get_containment.return_value = None

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph):
            resp = containment_patch(req)

        assert resp.status_code == 404
        assert "containment plan" in json.loads(resp.get_body())["error"].lower()

    def test_patch_action_not_found(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request("INC-A1B2C3D4", body={"action_id": "act-999", "decision": "approved"})
        mock_graph = MagicMock()
        mock_graph.update_containment_action.return_value = None

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph):
            resp = containment_patch(req)

        assert resp.status_code == 404
        assert "act-999" in json.loads(resp.get_body())["error"]

    def test_patch_approves_action(self):
        from backend.containment.handler import containment_patch
        req = _make_patch_request("INC-A1B2C3D4", body={
            "action_id": "act-001",
            "decision": "approved",
            "approved_by": "analyst",
        })
        import copy
        updated_action = {**copy.deepcopy(_VALID_PLAN["actions"][0]), "status": "approved", "approved_by": "analyst"}
        mock_graph = MagicMock()
        mock_graph.update_containment_action.return_value = updated_action

        with patch("shared.graph_client.get_shared_graph", return_value=mock_graph):
            resp = containment_patch(req)

        assert resp.status_code == 200
        body = json.loads(resp.get_body())
        assert body["action_id"] == "act-001"
        assert body["decision"] == "approved"
        assert body["approved_by"] == "analyst"
        assert "approved_at" in body
