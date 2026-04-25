"""S3-A1: End-to-end pipeline integration tests.

Verifies the full ingest→correlate→classify→narrate pipeline using the curated
demo scenario dataset.  All Azure I/O is mocked — no live cloud resources are
required for CI.

Structure
---------
TestDemoDatasetLoading              — dataset integrity checks
TestFullPipelineWithMockedAzure     — run_full_pipeline() with injected mocks
TestMitreClassificationSchemaContract — output validated against contracts/ schema
TestGroundTruthCoverage             — expected techniques present, noise absent
TestEntityResolutionIntegration     — real entity_resolution.py logic (no mocks)
TestTimeWindowClusteringIntegration — real time_window.py logic (no mocks)
TestPipelineStatusTransitions       — _persist_status call sequence
TestErrorHandlingAndRetry           — retry behaviour and error propagation
"""
from __future__ import annotations

import json
import pathlib
import re
import time
from collections import defaultdict
from unittest.mock import MagicMock, patch

import pytest

# ── Paths ──────────────────────────────────────────────────────────────────────

_REPO_ROOT   = pathlib.Path(__file__).parent.parent.parent
_DEMO_DIR    = _REPO_ROOT / "data" / "demo-scenario"
_NOISE_PATH  = _REPO_ROOT / "data" / "noise-events.json"
_GT_PATH     = _REPO_ROOT / "data" / "ground-truth" / "expected-classification.json"
_SCHEMA_PATH = _REPO_ROOT / "contracts" / "mitre-classification-output.schema.json"

# ── Backend imports (conftest adds backend/ to sys.path) ───────────────────────

from shared.uem import validate_batch
from correlate.entity_resolution import resolve_entities
from correlate.time_window import cluster_events, detect_chains
from backend.orchestrator.pipeline import (
    _with_retry,
    _persist_status,
    run_classify,
    run_narrate,
    run_full_pipeline,
)

# ── Constants ──────────────────────────────────────────────────────────────────

_CORRELATION_ID = "aabbccdd-1111-2222-3333-444455556666"
_INCIDENT_ID    = "INC-AABBCCDD"

# Core techniques that must appear in every correct classification of the demo scenario.
_EXPECTED_TECHNIQUES = {
    "T1078",     # Valid Accounts — initial access
    "T1059.001", # PowerShell — execution
    "T1003.001", # LSASS Memory — credential access
    "T1021.001", # Remote Desktop Protocol — lateral movement
    "T1041",     # Exfiltration Over C2 Channel
    "T1071.001", # Web Protocols — C2
}

# ── Data loaders ───────────────────────────────────────────────────────────────

def _load_demo_events() -> list[dict]:
    events: list[dict] = []
    for src in sorted(_DEMO_DIR.glob("*.json")):
        events.extend(json.loads(src.read_text(encoding="utf-8")))
    return events


def _load_noise_events() -> list[dict]:
    return json.loads(_NOISE_PATH.read_text(encoding="utf-8"))


def _load_ground_truth() -> dict[str, dict]:
    gt = json.loads(_GT_PATH.read_text(encoding="utf-8"))
    return {c["event_id"]: c for c in gt["classifications"]}


# ── Module-scoped fixtures ─────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def demo_events() -> list[dict]:
    return _load_demo_events()


@pytest.fixture(scope="module")
def noise_events() -> list[dict]:
    return _load_noise_events()


@pytest.fixture(scope="module")
def all_events(demo_events, noise_events) -> list[dict]:
    return demo_events + noise_events


@pytest.fixture(scope="module")
def ground_truth() -> dict[str, dict]:
    return _load_ground_truth()


@pytest.fixture(scope="module")
def gt_attack_ids(ground_truth) -> set[str]:
    return {eid for eid, e in ground_truth.items() if e["is_attack_event"]}


@pytest.fixture(scope="module")
def gt_noise_ids(ground_truth) -> set[str]:
    return {eid for eid, e in ground_truth.items() if not e["is_attack_event"]}


@pytest.fixture(scope="module")
def mitre_schema() -> dict:
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def mock_classification(demo_events) -> dict:
    """Structurally-valid MitreClassificationOutput covering all expected techniques."""
    # Use first few attack event IDs as representative evidence references.
    attack_ids = [e["event_id"] for e in demo_events[:6]]
    technique_rows = [
        (1, "initial-access",      "T1078",     "Valid Accounts",                     0.91),
        (2, "execution",           "T1059.001", "PowerShell",                         0.90),
        (3, "credential-access",   "T1003.001", "LSASS Memory",                       0.95),
        (4, "lateral-movement",    "T1021.001", "Remote Desktop Protocol",            0.92),
        (5, "exfiltration",        "T1041",     "Exfiltration Over C2 Channel",       0.90),
        (6, "command-and-control", "T1071.001", "Web Protocols",                      0.85),
        (7, "defense-evasion",     "T1218.003", "Signed Binary Proxy: Certutil",      0.80),
    ]
    return {
        "incident_id": _INCIDENT_ID,
        "classification_timestamp": "2026-04-26T10:00:00Z",
        "overall_confidence": 0.906,
        "steps": [
            {
                "step_id": sid,
                "tactic": tactic,
                "technique_id": tid,
                "technique_name": tname,
                "confidence": conf,
                "evidence_event_ids": attack_ids,
                "missing_evidence": [],
                "rationale": f"{tid} detected from log evidence.",
            }
            for sid, tactic, tid, tname, conf in technique_rows
        ],
        "sigma_rule_matches": [
            {
                "rule_id": "rule-ps-enc-001",
                "title": "Encoded PowerShell Execution",
                "matched_event_ids": attack_ids[:2],
            },
        ],
    }


@pytest.fixture(scope="module")
def mock_narrative() -> dict:
    return {
        "incident_id": _INCIDENT_ID,
        "generated_at": "2026-04-26T10:01:00Z",
        "executive_summary": (
            "An attacker gained initial access via RDP using compromised svc_backup "
            "credentials from a Tor exit node (185.220.101.45). Encoded PowerShell was "
            "executed for post-exploitation, LSASS memory was dumped using procdump64.exe, "
            "lateral movement to SRV-DB-01 occurred via RDP, and data was exfiltrated "
            "over HTTPS to the domain cdn-delivery-fast.net."
        ),
        "mitre_timeline": [
            {
                "timestamp": "2026-04-19T08:00:00Z",
                "tactic": "initial-access",
                "technique_id": "T1078",
                "description": "Successful RDP login via svc_backup from Tor exit node",
                "confidence": 0.91,
            },
            {
                "timestamp": "2026-04-19T08:05:00Z",
                "tactic": "execution",
                "technique_id": "T1059.001",
                "description": "Encoded PowerShell launched from explorer.exe",
                "confidence": 0.90,
            },
            {
                "timestamp": "2026-04-19T08:10:00Z",
                "tactic": "credential-access",
                "technique_id": "T1003.001",
                "description": "LSASS memory dump via procdump64.exe",
                "confidence": 0.95,
            },
        ],
        "storyline": (
            "## Attack Storyline\n\n"
            "At 08:00 UTC, the attacker authenticated via RDP from 185.220.101.45 "
            "(a known Tor exit node) using the compromised svc_backup service account "
            "(event: ws-0003-4624-rdp-initial, confidence: 0.91). ..."
        ),
        "recommendations": [
            "CRITICAL: Isolate WS-042 and SRV-DB-01 immediately to prevent further lateral movement.",
            "HIGH: Reset credentials for svc_backup and all accounts observed in the attack chain.",
            "HIGH: Block the exfiltration domain cdn-delivery-fast.net at the firewall and DNS level.",
            "MEDIUM: Disable legacy authentication in Entra ID to close the MFA bypass vector.",
        ],
    }


def _make_correlate_result() -> dict:
    """Synthetic correlate result compatible with run_full_pipeline's expectations."""
    return {
        "incident_id": _INCIDENT_ID,
        "vertices_created": 42,
        "edges_created": 67,
        "chains_detected": 5,
        "llm_chains_detected": 0,
        "entity_summary": {
            "User": 3, "Host": 3, "IP": 4, "Process": 18, "File": 3, "Alert": 5,
        },
        "events_processed": 56,
    }


# ===========================================================================
# TestDemoDatasetLoading
# ===========================================================================

class TestDemoDatasetLoading:
    """Verify the demo dataset files are intact and UEM-valid."""

    def test_five_source_files_present(self):
        files = list(_DEMO_DIR.glob("*.json"))
        assert len(files) == 5, (
            f"Expected 5 demo-scenario source files, got {len(files)}: {[f.name for f in files]}"
        )

    def test_all_source_files_loaded(self, demo_events):
        assert len(demo_events) >= 40, (
            f"Expected ≥40 demo attack events across all source files, got {len(demo_events)}"
        )

    def test_noise_events_loaded(self, noise_events):
        assert len(noise_events) >= 15, (
            f"Expected ≥15 noise/benign events, got {len(noise_events)}"
        )

    def test_all_events_have_required_uem_fields(self, all_events):
        errors = validate_batch(all_events)
        assert not errors, (
            f"UEM schema validation failed on {len(errors)} event(s):\n"
            + "\n".join(
                f"  [{e['index']}] event_id={e['event_id']!r}: {e['error']}"
                for e in errors[:5]
            )
        )

    def test_no_duplicate_event_ids(self, all_events):
        seen: dict[str, int] = {}
        for evt in all_events:
            eid = evt["event_id"]
            seen[eid] = seen.get(eid, 0) + 1
        duplicates = {eid: count for eid, count in seen.items() if count > 1}
        assert not duplicates, f"Duplicate event_ids found: {duplicates}"

    def test_attack_events_present_in_demo_files(self, demo_events, gt_attack_ids):
        demo_ids = {e["event_id"] for e in demo_events}
        missing = gt_attack_ids - demo_ids
        assert not missing, (
            f"{len(missing)} ground-truth attack event(s) not found in demo files: "
            + str(sorted(missing)[:10])
        )

    def test_noise_events_present_in_noise_file(self, noise_events, gt_noise_ids):
        noise_ids = {e["event_id"] for e in noise_events}
        missing = gt_noise_ids - noise_ids
        assert not missing, (
            f"{len(missing)} ground-truth noise event(s) not found in noise file: "
            + str(sorted(missing)[:10])
        )


# ===========================================================================
# TestFullPipelineWithMockedAzure
# ===========================================================================

class TestFullPipelineWithMockedAzure:
    """run_full_pipeline() with all Azure I/O replaced by lightweight mocks.

    Events are supplied via the events= kwarg so Blob Storage is never touched.
    _persist_status is patched to suppress Cosmos DB calls.
    """

    def _pipeline_patches(self, mock_classification, mock_narrative):
        return {
            "mock_correlate": MagicMock(return_value=_make_correlate_result()),
            "mock_classify":  MagicMock(return_value=mock_classification),
            "mock_narrate":   MagicMock(return_value=mock_narrative),
        }

    def _run(self, all_events, mock_classification, mock_narrative):
        m = self._pipeline_patches(mock_classification, mock_narrative)
        with patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify",  m["mock_classify"]), \
             patch("backend.orchestrator.pipeline.run_narrate",   m["mock_narrate"]), \
             patch("backend.orchestrator.pipeline._persist_status"):
            return run_full_pipeline(_CORRELATION_ID, events=all_events)

    def test_pipeline_completes_with_status_completed(
        self, all_events, mock_classification, mock_narrative
    ):
        result = self._run(all_events, mock_classification, mock_narrative)
        assert result["status"] == "completed"

    def test_all_stages_show_done_in_final_status(
        self, all_events, mock_classification, mock_narrative
    ):
        result = self._run(all_events, mock_classification, mock_narrative)
        status = result["pipeline_status"]
        for stage in ("ingest", "correlate", "classify", "narrate"):
            assert status[stage] == "done", f"Stage {stage!r} is {status[stage]!r}, not 'done'"

    def test_incident_id_matches_correlation_id_prefix(
        self, all_events, mock_classification, mock_narrative
    ):
        result = self._run(all_events, mock_classification, mock_narrative)
        expected = "INC-" + _CORRELATION_ID[:8].upper()
        assert result["incident_id"] == expected

    def test_timing_ms_present_for_all_stages(
        self, all_events, mock_classification, mock_narrative
    ):
        result = self._run(all_events, mock_classification, mock_narrative)
        for key in ("correlate", "classify", "narrate", "total"):
            assert key in result["timing_ms"], f"Missing timing key: {key!r}"
            assert isinstance(result["timing_ms"][key], int), (
                f"timing_ms[{key!r}] should be int, got {type(result['timing_ms'][key])}"
            )

    def test_events_count_in_result(self, all_events, mock_classification, mock_narrative):
        result = self._run(all_events, mock_classification, mock_narrative)
        assert result["events_processed"] == len(all_events)

    def test_blob_load_skipped_when_events_provided(
        self, all_events, mock_classification, mock_narrative
    ):
        mock_load = MagicMock()
        m = self._pipeline_patches(mock_classification, mock_narrative)
        with patch("backend.orchestrator.pipeline.load_events",   mock_load), \
             patch("backend.orchestrator.pipeline.run_correlate", m["mock_correlate"]), \
             patch("backend.orchestrator.pipeline.run_classify",  m["mock_classify"]), \
             patch("backend.orchestrator.pipeline.run_narrate",   m["mock_narrate"]), \
             patch("backend.orchestrator.pipeline._persist_status"):
            run_full_pipeline(_CORRELATION_ID, events=all_events)
        mock_load.assert_not_called()


# ===========================================================================
# TestMitreClassificationSchemaContract
# ===========================================================================

class TestMitreClassificationSchemaContract:
    """Validate the mock_classification fixture against the contracts/ JSON schema."""

    def test_output_validates_against_schema(self, mock_classification, mitre_schema):
        try:
            import jsonschema
        except ImportError:
            pytest.skip("jsonschema not installed — skipping schema validation")
        jsonschema.validate(instance=mock_classification, schema=mitre_schema)

    def test_technique_ids_match_pattern(self, mock_classification):
        pattern = re.compile(r"^T\d{4}(\.\d{3})?$")
        for step in mock_classification["steps"]:
            tid = step["technique_id"]
            assert pattern.match(tid), (
                f"technique_id {tid!r} does not match required pattern T####(.###)?"
            )

    def test_confidence_values_in_range(self, mock_classification):
        assert 0.0 <= mock_classification["overall_confidence"] <= 1.0
        for step in mock_classification["steps"]:
            conf = step["confidence"]
            assert 0.0 <= conf <= 1.0, (
                f"Step {step['technique_id']!r} confidence {conf} is out of [0, 1] range"
            )

    def test_required_top_level_fields_present(self, mock_classification):
        for field in ("incident_id", "classification_timestamp", "overall_confidence", "steps"):
            assert field in mock_classification, f"Required top-level field {field!r} missing"

    def test_each_step_has_required_fields(self, mock_classification):
        required = (
            "step_id", "tactic", "technique_id", "technique_name",
            "confidence", "evidence_event_ids",
        )
        for step in mock_classification["steps"]:
            for field in required:
                assert field in step, (
                    f"Step for {step.get('technique_id')!r} is missing required field {field!r}"
                )

    def test_sigma_rule_matches_is_a_list(self, mock_classification):
        assert isinstance(mock_classification.get("sigma_rule_matches"), list)

    def test_step_ids_are_integers(self, mock_classification):
        for step in mock_classification["steps"]:
            assert isinstance(step["step_id"], int), (
                f"step_id must be int, got {type(step['step_id'])}"
            )


# ===========================================================================
# TestGroundTruthCoverage
# ===========================================================================

class TestGroundTruthCoverage:
    """Verify mock_classification covers expected techniques and excludes noise events."""

    def _predicted_techniques(self, classification: dict) -> set[str]:
        return {step["technique_id"] for step in classification.get("steps", [])}

    def _all_cited_event_ids(self, classification: dict) -> set[str]:
        ids: set[str] = set()
        for step in classification.get("steps", []):
            ids.update(step.get("evidence_event_ids", []))
        return ids

    def test_all_expected_core_techniques_present(self, mock_classification):
        predicted = self._predicted_techniques(mock_classification)
        missing = _EXPECTED_TECHNIQUES - predicted
        assert not missing, (
            f"Expected MITRE techniques not present in classification: {sorted(missing)}"
        )

    def test_overall_confidence_above_threshold(self, mock_classification):
        conf = mock_classification["overall_confidence"]
        assert conf >= 0.80, f"overall_confidence {conf:.2f} is below 0.80 threshold"

    def test_no_noise_events_cited_in_classification(self, mock_classification, gt_noise_ids):
        cited = self._all_cited_event_ids(mock_classification)
        wrongly_cited = cited & gt_noise_ids
        assert not wrongly_cited, (
            f"Noise/benign events incorrectly cited as evidence: {sorted(wrongly_cited)}"
        )

    def test_narrative_has_all_required_fields(self, mock_narrative):
        for field in ("incident_id", "executive_summary", "storyline",
                      "mitre_timeline", "recommendations"):
            assert field in mock_narrative, f"Narrative missing required field: {field!r}"

    def test_narrative_content_is_non_empty(self, mock_narrative):
        assert len(mock_narrative["executive_summary"]) > 50, "executive_summary is too short"
        assert len(mock_narrative["storyline"]) > 50, "storyline is too short"
        assert len(mock_narrative["recommendations"]) >= 1, "No recommendations provided"

    def test_narrative_timeline_has_mitre_entries(self, mock_narrative):
        timeline = mock_narrative["mitre_timeline"]
        assert len(timeline) >= 1, "mitre_timeline must have at least one entry"
        for entry in timeline:
            assert "technique_id" in entry
            assert "tactic" in entry


# ===========================================================================
# TestEntityResolutionIntegration
# ===========================================================================

class TestEntityResolutionIntegration:
    """Integration tests that exercise real entity_resolution.py logic.

    No Azure mocks required — resolve_entities() is pure Python.
    """

    @pytest.fixture(scope="class")
    def entity_map(self, all_events) -> dict:
        return resolve_entities(all_events)

    def test_entity_map_has_all_vertex_types(self, entity_map):
        for label in ("User", "Host", "IP", "Process", "File", "Alert"):
            assert label in entity_map, f"Entity type {label!r} missing from entity_map"

    def test_svc_backup_user_resolved(self, entity_map):
        assert "user-svc_backup" in entity_map["User"], (
            "Expected svc_backup user vertex (key: 'user-svc_backup'); "
            f"found: {sorted(entity_map['User'].keys())[:10]}"
        )

    def test_ws042_host_normalized_and_resolved(self, entity_map):
        assert "host-ws-042" in entity_map["Host"], (
            "Expected WS-042 → 'host-ws-042' after FQDN normalization; "
            f"found hosts: {sorted(entity_map['Host'].keys())}"
        )

    def test_srvdb01_host_resolved(self, entity_map):
        assert "host-srv-db-01" in entity_map["Host"], (
            "Expected SRV-DB-01 → 'host-srv-db-01' after normalization; "
            f"found hosts: {sorted(entity_map['Host'].keys())}"
        )

    def test_tor_exit_node_ip_resolved(self, entity_map):
        assert "ip-185.220.101.45" in entity_map["IP"], (
            "Expected Tor exit node IP vertex 'ip-185.220.101.45'; "
            f"found IPs: {sorted(entity_map['IP'].keys())[:10]}"
        )

    def test_process_vertices_from_process_creation_events(self, entity_map):
        assert len(entity_map["Process"]) >= 5, (
            f"Expected ≥5 process vertices, got {len(entity_map['Process'])}"
        )

    def test_alert_vertices_from_defender_events(self, entity_map):
        assert len(entity_map["Alert"]) >= 3, (
            f"Expected ≥3 Defender alert vertices, got {len(entity_map['Alert'])}"
        )

    def test_fqdn_normalized_to_same_vertex_as_short_name(self):
        """ws-042.acme.local and WS-042 must resolve to the same host vertex."""
        events_fqdn = [
            {
                "event_id": "_fqdn_test_1",
                "timestamp": "2026-01-01T00:00:00Z",
                "source_system": "Sysmon",
                "event_type": "process_creation",
                "severity": "medium",
                "entities": {"host": "ws-042.acme.local", "user": "alice"},
            }
        ]
        events_short = [
            {
                "event_id": "_fqdn_test_2",
                "timestamp": "2026-01-01T00:00:01Z",
                "source_system": "WindowsSecurity",
                "event_type": "authentication",
                "severity": "medium",
                "entities": {"host": "WS-042", "user": "alice"},
            }
        ]
        em_fqdn  = resolve_entities(events_fqdn)
        em_short = resolve_entities(events_short)
        assert set(em_fqdn["Host"].keys()) == set(em_short["Host"].keys()), (
            f"FQDN {set(em_fqdn['Host'].keys())} and short-name "
            f"{set(em_short['Host'].keys())} should resolve to the same vertex key"
        )

    def test_domain_decorated_username_normalized(self):
        """DOMAIN\\user and user@domain.com must resolve to the same user vertex."""
        events = [
            {
                "event_id": "_user_norm_1",
                "timestamp": "2026-01-01T00:00:00Z",
                "source_system": "WindowsSecurity",
                "event_type": "authentication",
                "severity": "low",
                "entities": {"user": "ACME\\svc_backup", "host": "WS-042"},
            },
            {
                "event_id": "_user_norm_2",
                "timestamp": "2026-01-01T00:00:01Z",
                "source_system": "EntraID",
                "event_type": "authentication",
                "severity": "low",
                "entities": {"user": "svc_backup@acme.com", "host": "WS-042"},
            },
        ]
        em = resolve_entities(events)
        user_keys = list(em["User"].keys())
        assert len(user_keys) == 1, (
            f"Expected 1 normalized user vertex, got {len(user_keys)}: {user_keys}"
        )
        assert user_keys[0] == "user-svc_backup"


# ===========================================================================
# TestTimeWindowClusteringIntegration
# ===========================================================================

class TestTimeWindowClusteringIntegration:
    """Integration tests that exercise real cluster_events() and detect_chains() logic.

    No Azure mocks required — both functions are pure Python.
    """

    @pytest.fixture(scope="class")
    def clusters(self, all_events):
        return cluster_events(all_events, window_seconds=300.0)

    @pytest.fixture(scope="class")
    def chains(self, clusters):
        return detect_chains(clusters)

    def test_clusters_are_produced(self, clusters):
        assert len(clusters) >= 1, "Expected at least one event cluster"

    def test_attack_events_form_large_clusters(self, clusters):
        max_size = max(len(c.events) for c in clusters)
        assert max_size >= 5, (
            f"Expected a cluster with ≥5 events; largest has {max_size}"
        )

    def test_chains_are_detected(self, chains):
        assert len(chains) >= 1, (
            "Expected at least one rule-based chain from the demo attack events"
        )

    def test_lsass_credential_dump_chain_detected(self, chains):
        types = {c.chain_type for c in chains}
        assert "lsass_credential_dump" in types, (
            f"Expected lsass_credential_dump chain; found: {sorted(types)}"
        )

    def test_powershell_encoded_command_chain_detected(self, chains):
        types = {c.chain_type for c in chains}
        assert "powershell_encoded_command" in types, (
            f"Expected powershell_encoded_command chain; found: {sorted(types)}"
        )

    def test_data_exfiltration_chain_detected(self, chains):
        types = {c.chain_type for c in chains}
        assert "data_exfiltration" in types, (
            f"Expected data_exfiltration chain; found: {sorted(types)}"
        )

    def test_rdp_lateral_movement_chain_detected(self, chains):
        types = {c.chain_type for c in chains}
        assert "rdp_lateral_movement" in types, (
            f"Expected rdp_lateral_movement chain; found: {sorted(types)}"
        )

    def test_all_chains_have_mitre_tags(self, chains):
        for chain in chains:
            assert chain.mitre_tags, f"Chain {chain.chain_type!r} has no MITRE tags"

    def test_rule_based_chains_have_high_confidence(self, chains):
        # data_exfiltration is designed at 0.9; all others use 1.0
        for chain in chains:
            assert chain.confidence >= 0.9, (
                f"Chain {chain.chain_type!r} has unexpectedly low confidence: {chain.confidence}"
            )

    def test_chains_reference_valid_event_ids(self, chains, all_events):
        all_ids = {e["event_id"] for e in all_events}
        for chain in chains:
            for eid in chain.event_ids:
                assert eid in all_ids, (
                    f"Chain {chain.chain_type!r} references unknown event_id: {eid!r}"
                )

    def test_noise_only_clusters_produce_no_chains(self, clusters, noise_events):
        """Clusters containing only noise/benign events must not generate attack chains."""
        noise_ids = {e["event_id"] for e in noise_events}
        noise_only = [
            c for c in clusters
            if c.events and all(e["event_id"] in noise_ids for e in c.events)
        ]
        for cluster in noise_only:
            false_chains = detect_chains([cluster])
            assert not false_chains, (
                f"Noise-only cluster unexpectedly produced chain(s): "
                f"{[c.chain_type for c in false_chains]}"
            )


# ===========================================================================
# TestPipelineStatusTransitions
# ===========================================================================

class TestPipelineStatusTransitions:
    """Verify that _persist_status is called with the correct status map at each stage."""

    def _run_and_capture(self, all_events, mock_classification, mock_narrative):
        captured: list[dict] = []

        def capture(cid, status_map, **_):
            captured.append(dict(status_map))

        with patch("backend.orchestrator.pipeline.run_correlate",
                   return_value=_make_correlate_result()), \
             patch("backend.orchestrator.pipeline.run_classify",
                   return_value=mock_classification), \
             patch("backend.orchestrator.pipeline.run_narrate",
                   return_value=mock_narrative), \
             patch("backend.orchestrator.pipeline._persist_status", side_effect=capture):
            run_full_pipeline(_CORRELATION_ID, events=all_events)

        return captured

    def test_initial_status_has_ingest_done(
        self, all_events, mock_classification, mock_narrative
    ):
        captured = self._run_and_capture(all_events, mock_classification, mock_narrative)
        assert captured[0]["ingest"] == "done"

    def test_correlate_transitions_running_before_done(
        self, all_events, mock_classification, mock_narrative
    ):
        captured = self._run_and_capture(all_events, mock_classification, mock_narrative)
        statuses = [s["correlate"] for s in captured]
        assert "running" in statuses and "done" in statuses
        running_idx = next(i for i, s in enumerate(statuses) if s == "running")
        done_idx    = next(i for i, s in enumerate(statuses) if s == "done")
        assert running_idx < done_idx

    def test_classify_transitions_running_before_done(
        self, all_events, mock_classification, mock_narrative
    ):
        captured = self._run_and_capture(all_events, mock_classification, mock_narrative)
        statuses = [s["classify"] for s in captured]
        assert "running" in statuses and "done" in statuses

    def test_narrate_transitions_running_before_done(
        self, all_events, mock_classification, mock_narrative
    ):
        captured = self._run_and_capture(all_events, mock_classification, mock_narrative)
        statuses = [s["narrate"] for s in captured]
        assert "running" in statuses and "done" in statuses

    def test_final_status_all_done(
        self, all_events, mock_classification, mock_narrative
    ):
        captured = self._run_and_capture(all_events, mock_classification, mock_narrative)
        assert captured[-1] == {
            "ingest": "done", "correlate": "done",
            "classify": "done", "narrate": "done",
        }

    def test_persist_called_seven_times_on_success(
        self, all_events, mock_classification, mock_narrative
    ):
        """initial + (running + done) × 3 stages = 7 _persist_status calls."""
        captured = self._run_and_capture(all_events, mock_classification, mock_narrative)
        assert len(captured) == 7, (
            f"Expected 7 _persist_status calls on a successful run, got {len(captured)}"
        )


# ===========================================================================
# TestErrorHandlingAndRetry
# ===========================================================================

class TestErrorHandlingAndRetry:
    """Test retry behaviour and error status propagation."""

    def test_correlate_failure_marks_status_error_and_raises(self, all_events):
        captured: list[dict] = []

        def capture(cid, status_map, **_):
            captured.append(dict(status_map))

        with patch("backend.orchestrator.pipeline.run_correlate",
                   side_effect=RuntimeError("Gremlin unavailable")), \
             patch("backend.orchestrator.pipeline._persist_status", side_effect=capture):
            with pytest.raises(RuntimeError, match="Correlate step failed"):
                run_full_pipeline(_CORRELATION_ID, events=all_events)

        assert captured[-1]["correlate"] == "error", (
            f"Expected last persisted correlate=error; got: {captured[-1]}"
        )

    def test_classify_failure_marks_status_error_and_raises(self, all_events):
        captured: list[dict] = []

        def capture(cid, status_map, **_):
            captured.append(dict(status_map))

        with patch("backend.orchestrator.pipeline.run_correlate",
                   return_value=_make_correlate_result()), \
             patch("backend.orchestrator.pipeline.run_classify",
                   side_effect=RuntimeError("OpenAI rate-limited")), \
             patch("time.sleep"), \
             patch("backend.orchestrator.pipeline._persist_status", side_effect=capture):
            with pytest.raises(RuntimeError, match="Classify step failed"):
                run_full_pipeline(_CORRELATION_ID, events=all_events)

        assert captured[-1]["classify"] == "error"

    def test_narrate_failure_marks_status_error_and_raises(
        self, all_events, mock_classification
    ):
        captured: list[dict] = []

        def capture(cid, status_map, **_):
            captured.append(dict(status_map))

        with patch("backend.orchestrator.pipeline.run_correlate",
                   return_value=_make_correlate_result()), \
             patch("backend.orchestrator.pipeline.run_classify",
                   return_value=mock_classification), \
             patch("backend.orchestrator.pipeline.run_narrate",
                   side_effect=RuntimeError("GPT-4o timeout")), \
             patch("time.sleep"), \
             patch("backend.orchestrator.pipeline._persist_status", side_effect=capture):
            with pytest.raises(RuntimeError, match="Narrate step failed"):
                run_full_pipeline(_CORRELATION_ID, events=all_events)

        assert captured[-1]["narrate"] == "error"

    def test_with_retry_retries_on_transient_failure(self, mock_classification):
        """_with_retry with backoff_base=0 retries instantly without sleeping."""
        call_count = 0

        def flaky():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise RuntimeError("Transient failure")
            return mock_classification

        result = _with_retry(flaky, "classify", max_retries=2, backoff_base=0)
        assert result == mock_classification
        assert call_count == 2

    def test_with_retry_raises_after_exhausting_all_attempts(self):
        fn = MagicMock(side_effect=RuntimeError("always fails"))
        with pytest.raises(RuntimeError, match="classify"):
            _with_retry(fn, "classify", max_retries=2, backoff_base=0)
        assert fn.call_count == 3  # 1 initial + 2 retries

    def test_run_classify_write_fn_not_called_on_classify_failure(self, all_events):
        """_write_fn must not be called when _classify_fn raises."""
        mock_classify_fn = MagicMock(side_effect=RuntimeError("Schema mismatch"))
        mock_write_fn    = MagicMock()

        with pytest.raises(RuntimeError, match="Schema mismatch"):
            run_classify(
                _INCIDENT_ID,
                all_events,
                _classify_fn=mock_classify_fn,
                _write_fn=mock_write_fn,
            )
        mock_write_fn.assert_not_called()

    def test_run_narrate_graph_store_failure_is_non_fatal(self):
        """graph.store_narrative() raising must not propagate out of run_narrate."""
        mock_narrative_fn = MagicMock(return_value={
            "incident_id": _INCIDENT_ID,
            "generated_at": "2026-04-26T00:00:00Z",
            "executive_summary": "Summary text.",
            "mitre_timeline": [],
            "storyline": "Storyline text.",
            "recommendations": ["Action 1"],
        })
        mock_graph = MagicMock()
        mock_graph.store_narrative.side_effect = Exception("Cosmos DB unavailable")

        result = run_narrate(
            _INCIDENT_ID,
            {"incident_id": _INCIDENT_ID, "steps": []},
            _narrate_fn=mock_narrative_fn,
            _graph=mock_graph,
        )
        assert result["executive_summary"] == "Summary text."

    def test_no_events_raises_value_error_before_pipeline_runs(self):
        """When Blob Storage returns nothing, ValueError surfaces before any stage runs."""
        with patch("backend.orchestrator.pipeline.load_events",
                   side_effect=ValueError("No events found in Blob Storage")):
            with pytest.raises(ValueError, match="No events found"):
                run_full_pipeline(_CORRELATION_ID)
