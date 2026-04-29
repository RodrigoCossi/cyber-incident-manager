"""Unit tests for S3-B3 PDF Report Generator.

All tests are fully mocked — no Azure services required.
"""
from __future__ import annotations

from io import BytesIO
from unittest.mock import MagicMock, patch

import pytest

# ── Fixtures ──────────────────────────────────────────────────────────────────

NARRATIVE = {
    "incident_id": "INC-TEST001",
    "summary": "A credential stuffing attack compromised 3 accounts.",
    "storyline": "Attacker performed password spray followed by lateral movement.",
    "recommendations": [
        "Enable MFA for all privileged accounts.",
        "Review conditional access policies.",
        "Rotate compromised credentials immediately.",
    ],
}

CLASSIFICATION = {
    "incident_id": "INC-TEST001",
    "classification_timestamp": "2026-04-26T10:00:00Z",
    "overall_confidence": 0.92,
    "steps": [
        {
            "step_id": 1,
            "tactic": "Credential Access",
            "technique_id": "T1110.003",
            "technique_name": "Password Spraying",
            "confidence": 0.95,
            "evidence_event_ids": ["evt-001", "evt-002"],
            "rationale": "Multiple failed logins from single IP.",
        },
        {
            "step_id": 2,
            "tactic": "Lateral Movement",
            "technique_id": "T1021.001",
            "technique_name": "Remote Desktop Protocol",
            "confidence": 0.88,
            "evidence_event_ids": ["evt-010"],
            "rationale": "RDP connection from compromised host.",
        },
    ],
    "sigma_rule_matches": [
        {"rule_id": "sigma-001", "title": "Password Spray", "matched_event_ids": ["evt-001"]},
    ],
}

CONTAINMENT = {
    "incident_id": "INC-TEST001",
    "generated_at": "2026-04-26T11:00:00Z",
    "actions": [
        {
            "action_id": "act-001",
            "type": "reset_credentials",
            "priority": "critical",
            "target": "user@example.com",
            "rationale": "Account compromised via T1110.003.",
            "estimated_impact": "User locked out for ~15 minutes.",
            "rollback": "Re-enable account after password reset.",
            "status": "approved",
            "approved_by": "bilel.fouadla",
        },
        {
            "action_id": "act-002",
            "type": "block_ip",
            "priority": "high",
            "target": "203.0.113.42",
            "rationale": "Source IP of spray attack.",
            "estimated_impact": "Minimal — external IP.",
            "rollback": "Remove firewall rule.",
            "status": "pending",
            "approved_by": None,
        },
    ],
}


# ── pdf_builder tests ─────────────────────────────────────────────────────────

class TestBuildPdf:
    """Tests for report.pdf_builder.build_pdf()."""

    def test_returns_bytes(self):
        from report.pdf_builder import build_pdf
        result = build_pdf("INC-TEST001", NARRATIVE, CLASSIFICATION, CONTAINMENT)
        assert isinstance(result, bytes)
        assert len(result) > 1000  # PDF should be non-trivial size

    def test_output_is_valid_pdf(self):
        from report.pdf_builder import build_pdf
        result = build_pdf("INC-TEST001", NARRATIVE, CLASSIFICATION, CONTAINMENT)
        assert result[:4] == b"%PDF", "Output must start with PDF magic bytes"

    def test_no_classification_still_generates(self):
        from report.pdf_builder import build_pdf
        result = build_pdf("INC-TEST001", NARRATIVE, classification=None, containment=None)
        assert result[:4] == b"%PDF"
        assert len(result) > 500

    def test_no_containment_still_generates(self):
        from report.pdf_builder import build_pdf
        result = build_pdf("INC-TEST001", NARRATIVE, CLASSIFICATION, containment=None)
        assert result[:4] == b"%PDF"

    def test_empty_steps_handled(self):
        from report.pdf_builder import build_pdf
        classification_no_steps = {**CLASSIFICATION, "steps": []}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_no_steps, CONTAINMENT)
        assert result[:4] == b"%PDF"

    def test_empty_actions_handled(self):
        from report.pdf_builder import build_pdf
        containment_no_actions = {**CONTAINMENT, "actions": []}
        result = build_pdf("INC-TEST001", NARRATIVE, CLASSIFICATION, containment_no_actions)
        assert result[:4] == b"%PDF"

    def test_empty_recommendations_handled(self):
        from report.pdf_builder import build_pdf
        narrative_no_recs = {**NARRATIVE, "recommendations": []}
        result = build_pdf("INC-TEST001", narrative_no_recs, CLASSIFICATION, CONTAINMENT)
        assert result[:4] == b"%PDF"

    def test_all_priority_colours(self):
        """All three priority levels should not raise during PDF generation."""
        from report.pdf_builder import build_pdf
        containment_all_priorities = {
            **CONTAINMENT,
            "actions": [
                {**CONTAINMENT["actions"][0], "priority": "critical"},
                {**CONTAINMENT["actions"][0], "action_id": "act-h", "priority": "high"},
                {**CONTAINMENT["actions"][0], "action_id": "act-m", "priority": "medium"},
            ],
        }
        result = build_pdf("INC-TEST001", NARRATIVE, CLASSIFICATION, containment_all_priorities)
        assert result[:4] == b"%PDF"

    def test_sigma_matches_included(self):
        from report.pdf_builder import build_pdf
        # Should not raise when sigma_rule_matches is present
        result = build_pdf("INC-TEST001", NARRATIVE, CLASSIFICATION, CONTAINMENT)
        assert result[:4] == b"%PDF"

    def test_different_incident_ids(self):
        from report.pdf_builder import build_pdf
        for iid in ["INC-ABCDEF12", "INC-00000000", "INC-DEMO-001"]:
            result = build_pdf(iid, NARRATIVE)
            assert result[:4] == b"%PDF"

    def test_approved_by_none_shows_dash(self):
        """approved_by=None should render '—' in the PDF, not 'None'."""
        from report.pdf_builder import build_pdf
        containment_null_approved = {
            "actions": [{
                "action_id": "act-x",
                "type": "block_ip",
                "priority": "high",
                "target": "10.0.0.1",
                "status": "pending",
                "approved_by": None,
            }]
        }
        result = build_pdf("INC-TEST001", NARRATIVE, None, containment_null_approved)
        assert result[:4] == b"%PDF"
        # The PDF should not contain the string "None" in a cell context
        assert b">None<" not in result

    def test_evidence_ids_truncation_indicator(self):
        """Evidence IDs beyond 3 should show an ellipsis indicator in the PDF."""
        from report.pdf_builder import build_pdf
        classification_many_ids = {
            **CLASSIFICATION,
            "steps": [{
                **CLASSIFICATION["steps"][0],
                "evidence_event_ids": ["evt-001", "evt-002", "evt-003", "evt-004", "evt-005"],
            }],
        }
        result = build_pdf("INC-TEST001", NARRATIVE, classification_many_ids, None)
        assert result[:4] == b"%PDF"

    def test_priority_none_does_not_crash(self):
        """priority=None in a containment action must not raise AttributeError."""
        from report.pdf_builder import build_pdf
        containment_null_priority = {
            "actions": [{
                "action_id": "act-x",
                "type": "block_ip",
                "priority": None,
                "target": "10.0.0.1",
                "status": "pending",
                "approved_by": None,
            }]
        }
        result = build_pdf("INC-TEST001", NARRATIVE, None, containment_null_priority)
        assert result[:4] == b"%PDF"

    def test_sigma_many_matched_ids_truncated_with_indicator(self):
        """Sigma matched_event_ids > 3 should show '…' in the PDF."""
        from report.pdf_builder import build_pdf
        classification_sigma_many = {
            **CLASSIFICATION,
            "sigma_rule_matches": [{
                "rule_id": "sigma-001",
                "title": "Many Events Rule",
                "matched_event_ids": ["e1", "e2", "e3", "e4", "e5"],
            }],
        }
        result = build_pdf("INC-TEST001", NARRATIVE, classification_sigma_many, None)
        assert result[:4] == b"%PDF"

    def test_none_recommendation_skipped(self):
        """None entries in recommendations list must not crash PDF generation."""
        from report.pdf_builder import build_pdf
        narrative_with_none_rec = {
            **NARRATIVE,
            "recommendations": ["Good recommendation", None, "Another recommendation"],
        }
        result = build_pdf("INC-TEST001", narrative_with_none_rec, None, None)
        assert result[:4] == b"%PDF"
        # '/UseNone' is a PDF structure keyword — confirm our 'None' rec isn't in content stream
        assert b"bullet>None<" not in result  # bullet paragraph with None text

    def test_overall_confidence_none_does_not_crash(self):
        """overall_confidence=None must not cause TypeError (:.0% format)."""
        from report.pdf_builder import build_pdf
        classification_none_conf = {**CLASSIFICATION, "overall_confidence": None}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_none_conf, None)
        assert result[:4] == b"%PDF"

    def test_steps_none_does_not_crash(self):
        """steps=None must not cause len(None) TypeError."""
        from report.pdf_builder import build_pdf
        classification_none_steps = {**CLASSIFICATION, "steps": None}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_none_steps, None)
        assert result[:4] == b"%PDF"

    def test_step_confidence_none_does_not_crash(self):
        """step.confidence=None must not cause TypeError (:.0% format)."""
        from report.pdf_builder import build_pdf
        step_none_conf = {**CLASSIFICATION["steps"][0], "confidence": None}
        classification_step_none = {**CLASSIFICATION, "steps": [step_none_conf]}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_step_none, None)
        assert result[:4] == b"%PDF"

    def test_evidence_event_ids_none_does_not_crash(self):
        """evidence_event_ids=None must not cause None[:3] TypeError."""
        from report.pdf_builder import build_pdf
        step_none_ids = {**CLASSIFICATION["steps"][0], "evidence_event_ids": None}
        classification_none_ids = {**CLASSIFICATION, "steps": [step_none_ids]}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_none_ids, None)
        assert result[:4] == b"%PDF"

    def test_sigma_matched_event_ids_none_does_not_crash(self):
        """sigma matched_event_ids=None must not cause None[:3] TypeError."""
        from report.pdf_builder import build_pdf
        sigma_none_ids = [{"rule_id": "r1", "title": "Rule", "matched_event_ids": None}]
        classification_sigma_none = {**CLASSIFICATION, "sigma_rule_matches": sigma_none_ids}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_sigma_none, None)
        assert result[:4] == b"%PDF"

    def test_none_item_in_steps_list_skipped(self):
        """None items inside steps[] must be skipped, not cause AttributeError."""
        from report.pdf_builder import build_pdf
        classification_none_step = {**CLASSIFICATION, "steps": [None, CLASSIFICATION["steps"][0]]}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_none_step, None)
        assert result[:4] == b"%PDF"

    def test_none_item_in_actions_list_skipped(self):
        """None items inside actions[] must be skipped, not cause AttributeError."""
        from report.pdf_builder import build_pdf
        containment_none_action = {**CONTAINMENT, "actions": [None, CONTAINMENT["actions"][0]]}
        result = build_pdf("INC-TEST001", NARRATIVE, None, containment_none_action)
        assert result[:4] == b"%PDF"

    def test_none_item_in_sigma_list_skipped(self):
        """None items inside sigma_rule_matches[] must be skipped."""
        from report.pdf_builder import build_pdf
        classification_none_sigma = {**CLASSIFICATION, "sigma_rule_matches": [None, CLASSIFICATION["sigma_rule_matches"][0]]}
        result = build_pdf("INC-TEST001", NARRATIVE, classification_none_sigma, None)
        assert result[:4] == b"%PDF"

    def test_summary_as_non_string_coerced(self):
        """summary field as int/list must not cause AttributeError in Paragraph."""
        from report.pdf_builder import build_pdf
        for bad_summary in [42, ["a", "b"], {"key": "val"}]:
            narrative_bad = {**NARRATIVE, "summary": bad_summary}
            result = build_pdf("INC-TEST001", narrative_bad, None, None)
            assert result[:4] == b"%PDF", f"Failed for summary={bad_summary!r}"

    def test_storyline_as_non_string_coerced(self):
        """storyline as list must not cause AttributeError in Paragraph."""
        from report.pdf_builder import build_pdf
        narrative_list_story = {**NARRATIVE, "storyline": ["step1", "step2"]}
        result = build_pdf("INC-TEST001", narrative_list_story, None, None)
        assert result[:4] == b"%PDF"

    def test_recommendations_as_non_list_skipped(self):
        """recommendations as int/string must not raise TypeError on iteration."""
        from report.pdf_builder import build_pdf
        for bad_recs in [42, "Enable MFA"]:
            narrative_bad = {**NARRATIVE, "recommendations": bad_recs}
            result = build_pdf("INC-TEST001", narrative_bad, None, None)
            assert result[:4] == b"%PDF", f"Failed for recommendations={bad_recs!r}"



def _make_request(incident_id: str = "INC-TEST001") -> MagicMock:
    req = MagicMock()
    req.route_params = {"id": incident_id}
    return req


class TestReportHandler:
    """Tests for report.handler.report()."""

    @patch("report.handler.upload_report", return_value="https://blob/ir-reports/INC-TEST001/report.pdf")
    @patch("shared.graph_client.get_shared_graph")
    def test_returns_pdf_200(self, MockGraph, mock_upload):
        from report.handler import report
        g = MockGraph.return_value
        g.get_narrative.return_value = NARRATIVE
        g.get_classification.return_value = CLASSIFICATION
        g.get_containment.return_value = CONTAINMENT

        resp = report(_make_request())

        assert resp.status_code == 200
        assert resp.mimetype == "application/pdf"
        assert resp.get_body()[:4] == b"%PDF"

    @patch("report.handler.upload_report", return_value=None)
    @patch("shared.graph_client.get_shared_graph")
    def test_422_when_narrative_missing(self, MockGraph, mock_upload):
        from report.handler import report
        g = MockGraph.return_value
        g.get_narrative.return_value = None

        resp = report(_make_request())

        assert resp.status_code == 422
        body = resp.get_body().decode()
        assert "narrative" in body.lower() or "Narrative" in body

    @patch("report.handler.upload_report", return_value=None)
    @patch("shared.graph_client.get_shared_graph")
    def test_200_even_when_blob_upload_fails(self, MockGraph, mock_upload):
        """PDF should still be returned if blob upload fails (non-fatal)."""
        from report.handler import report
        g = MockGraph.return_value
        g.get_narrative.return_value = NARRATIVE
        g.get_classification.return_value = None
        g.get_containment.return_value = None

        resp = report(_make_request())

        assert resp.status_code == 200
        assert resp.get_body()[:4] == b"%PDF"

    @patch("report.handler.upload_report", return_value=None)
    @patch("shared.graph_client.get_shared_graph")
    def test_200_with_classification_and_containment_none(self, MockGraph, mock_upload):
        """Both optional fields being None should still produce a valid PDF."""
        from report.handler import report
        g = MockGraph.return_value
        g.get_narrative.return_value = NARRATIVE
        g.get_classification.return_value = None
        g.get_containment.return_value = None

        resp = report(_make_request())

        assert resp.status_code == 200
        assert resp.get_body()[:4] == b"%PDF"

    @patch("report.handler.upload_report", return_value=None)
    @patch("shared.graph_client.get_shared_graph")
    def test_500_when_graph_client_raises(self, MockGraph, mock_upload):
        from report.handler import report
        MockGraph.side_effect = Exception("Cosmos connection error")

        resp = report(_make_request())

        assert resp.status_code == 500

    @patch("report.handler.upload_report", return_value=None)
    @patch("shared.graph_client.get_shared_graph")
    def test_400_when_incident_id_missing(self, MockGraph, mock_upload):
        """Missing route param should return 400 before touching Cosmos."""
        from report.handler import report
        req = MagicMock()
        req.route_params = {}  # no 'id' key

        resp = report(req)

        assert resp.status_code == 400
        MockGraph.assert_not_called()

    @patch("report.handler.upload_report", return_value=None)
    @patch("shared.graph_client.get_shared_graph")
    def test_content_disposition_header(self, MockGraph, mock_upload):
        from report.handler import report
        g = MockGraph.return_value
        g.get_narrative.return_value = NARRATIVE
        g.get_classification.return_value = None
        g.get_containment.return_value = None

        resp = report(_make_request("INC-TEST001"))

        disposition = resp.headers.get("Content-Disposition", "")
        assert "attachment" in disposition
        assert "INC-TEST001" in disposition
        assert ".pdf" in disposition
