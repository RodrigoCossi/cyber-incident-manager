"""Unit tests for S2-A3: LLM chain-reasoning for ambiguous clusters."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from backend.correlate.chain_reasoning import (
    _build_user_message,
    _extract_anchor_vids,
    find_ambiguous_clusters,
    reason_ambiguous_clusters,
)
from backend.correlate.time_window import Chain, EventCluster

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_BASE_TS = datetime(2026, 4, 19, 8, 20, 0, tzinfo=timezone.utc)


def _ts(offset: int = 0) -> str:
    return (_BASE_TS + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _evt(
    event_type: str = "authentication",
    host: str = "WS-042",
    user: str = "alice",
    offset: int = 0,
    event_id: str | None = None,
) -> dict:
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": _ts(offset),
        "source_system": "WindowsSecurity",
        "event_type": event_type,
        "severity": "medium",
        "entities": {"host": host, "user": user},
        "raw_data": {"EventID": 4624},
    }


def _make_cluster(*events: dict) -> EventCluster:
    cluster = EventCluster(cluster_id=str(uuid.uuid4()))
    for evt in events:
        cluster.add(evt)
    return cluster


def _make_chain(*event_ids: str) -> Chain:
    return Chain(
        chain_id=str(uuid.uuid4()),
        chain_type="rule_based",
        event_ids=list(event_ids),
        confidence=1.0,
        rationale="Rule matched",
        mitre_tags=["T1078"],
        anchor_from="host-ws-042",
        anchor_to="host-ws-043",
    )


def _llm_response(
    is_attack_chain: bool = True,
    confidence: float = 0.75,
    chain_type: str = "anomalous_recon",
    mitre_tags: list | None = None,
    event_ids: list | None = None,
) -> str:
    return json.dumps({
        "is_attack_chain": is_attack_chain,
        "confidence": confidence,
        "chain_type": chain_type,
        "rationale": "Suspicious sequence of events detected.",
        "mitre_tags": mitre_tags or ["T1046"],
        "event_ids": event_ids or [],
    })


# ---------------------------------------------------------------------------
# find_ambiguous_clusters
# ---------------------------------------------------------------------------

class TestFindAmbiguousClusters:

    def test_returns_uncovered_cluster(self):
        """A cluster whose events appear in no rule chain is ambiguous."""
        e1 = _evt(offset=0)
        e2 = _evt(event_type="process_creation", offset=5)
        cluster = _make_cluster(e1, e2)
        # rule chain covers completely different events
        rule_chain = _make_chain(str(uuid.uuid4()), str(uuid.uuid4()))
        result = find_ambiguous_clusters([cluster], [rule_chain])
        assert result == [cluster]

    def test_excludes_cluster_covered_by_rule_chain(self):
        """A cluster whose events are in a rule chain is NOT ambiguous."""
        e1 = _evt(offset=0)
        e2 = _evt(event_type="process_creation", offset=5)
        cluster = _make_cluster(e1, e2)
        rule_chain = _make_chain(e1["event_id"], e2["event_id"])
        result = find_ambiguous_clusters([cluster], [rule_chain])
        assert result == []

    def test_excludes_partially_covered_cluster(self):
        """Even partial coverage (one shared event_id) marks the cluster as covered."""
        e1 = _evt(offset=0)
        e2 = _evt(event_type="network_connection", offset=10)
        cluster = _make_cluster(e1, e2)
        # Rule chain covers only e1, but that's enough
        rule_chain = _make_chain(e1["event_id"])
        result = find_ambiguous_clusters([cluster], [rule_chain])
        assert result == []

    def test_skips_single_event_clusters(self):
        """A cluster with only 1 event is never ambiguous — no causal chain possible."""
        cluster = _make_cluster(_evt(offset=0))
        result = find_ambiguous_clusters([cluster], [])
        assert result == []

    def test_empty_inputs(self):
        assert find_ambiguous_clusters([], []) == []

    def test_no_rule_chains_all_multi_event_clusters_ambiguous(self):
        """With no rule chains, every multi-event cluster is ambiguous."""
        c1 = _make_cluster(_evt(offset=0), _evt(event_type="process_creation", offset=5))
        c2 = _make_cluster(_evt(host="SRV-01", offset=0), _evt(host="SRV-01", offset=10))
        result = find_ambiguous_clusters([c1, c2], [])
        assert set(id(c) for c in result) == {id(c1), id(c2)}


# ---------------------------------------------------------------------------
# reason_ambiguous_clusters
# ---------------------------------------------------------------------------

class TestReasonAmbiguousClusters:

    def _mock_client(self, return_value: str) -> MagicMock:
        client = MagicMock()
        client.chat.return_value = return_value
        return client

    def test_empty_input_returns_empty_list(self):
        result = reason_ambiguous_clusters([])
        assert result == []

    def test_attack_chain_detected(self):
        """Valid high-confidence LLM response → Chain object returned."""
        e1 = _evt(offset=0)
        e2 = _evt(event_type="network_connection", offset=15)
        cluster = _make_cluster(e1, e2)
        client = self._mock_client(
            _llm_response(
                is_attack_chain=True,
                confidence=0.8,
                chain_type="recon_then_exfil",
                mitre_tags=["T1046", "T1041"],
                event_ids=[e1["event_id"], e2["event_id"]],
            )
        )
        result = reason_ambiguous_clusters([cluster], client=client)
        assert len(result) == 1
        chain = result[0]
        assert chain.chain_type == "recon_then_exfil"
        assert abs(chain.confidence - 0.8) < 1e-6
        assert "T1046" in chain.mitre_tags
        assert e1["event_id"] in chain.event_ids

    def test_not_attack_chain_returns_empty(self):
        """LLM flags is_attack_chain=false → no Chain."""
        cluster = _make_cluster(_evt(offset=0), _evt(event_type="file_operation", offset=10))
        client = self._mock_client(
            _llm_response(is_attack_chain=False, confidence=0.1)
        )
        result = reason_ambiguous_clusters([cluster], client=client)
        assert result == []

    def test_low_confidence_below_threshold_returns_empty(self):
        """confidence < 0.4 → Chain suppressed even if is_attack_chain=true."""
        cluster = _make_cluster(_evt(offset=0), _evt(event_type="file_operation", offset=10))
        client = self._mock_client(
            _llm_response(is_attack_chain=True, confidence=0.3)
        )
        result = reason_ambiguous_clusters([cluster], client=client)
        assert result == []

    def test_exactly_at_threshold_included(self):
        """confidence == 0.4 (the minimum) → Chain included."""
        cluster = _make_cluster(_evt(offset=0), _evt(event_type="file_operation", offset=10))
        client = self._mock_client(
            _llm_response(is_attack_chain=True, confidence=0.4, chain_type="borderline")
        )
        result = reason_ambiguous_clusters([cluster], client=client)
        assert len(result) == 1
        assert result[0].chain_type == "borderline"

    def test_invalid_json_logged_not_raised(self):
        """If LLM returns non-JSON, the error is logged and an empty list returned."""
        cluster = _make_cluster(_evt(offset=0), _evt(event_type="file_operation", offset=10))
        client = self._mock_client("this is not json")
        result = reason_ambiguous_clusters([cluster], client=client)
        assert result == []

    def test_llm_exception_per_cluster_does_not_abort(self):
        """An exception on cluster 1 does not prevent processing cluster 2."""
        e1 = _evt(host="WS-001", offset=0)
        e2 = _evt(host="WS-001", event_type="process_creation", offset=5)
        e3 = _evt(host="WS-002", offset=0)
        e4 = _evt(host="WS-002", event_type="network_connection", offset=8)

        cluster1 = _make_cluster(e1, e2)
        cluster2 = _make_cluster(e3, e4)

        call_count = 0

        def chat_side_effect(**kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise RuntimeError("Simulated OpenAI timeout")
            return _llm_response(is_attack_chain=True, confidence=0.7)

        client = MagicMock()
        client.chat.side_effect = chat_side_effect

        result = reason_ambiguous_clusters([cluster1, cluster2], client=client)
        assert len(result) == 1  # cluster2 succeeded
        assert call_count == 2   # both clusters were attempted

    def test_fallback_to_all_event_ids_when_llm_omits_them(self):
        """If LLM returns empty event_ids, all cluster events are used."""
        e1 = _evt(offset=0)
        e2 = _evt(event_type="process_creation", offset=5)
        cluster = _make_cluster(e1, e2)
        client = self._mock_client(
            _llm_response(is_attack_chain=True, confidence=0.6, event_ids=[])
        )
        result = reason_ambiguous_clusters([cluster], client=client)
        assert len(result) == 1
        chain = result[0]
        # Both cluster event IDs should be present
        assert e1["event_id"] in chain.event_ids
        assert e2["event_id"] in chain.event_ids


# ---------------------------------------------------------------------------
# _extract_anchor_vids
# ---------------------------------------------------------------------------

class TestExtractAnchorVids:

    def test_host_based_anchors(self):
        e1 = _evt(host="WS-001.acme.local", user="alice", offset=0)
        e2 = _evt(host="SRV-DB.acme.local", user="alice", offset=30)
        cluster = _make_cluster(e1, e2)
        anchor_from, anchor_to = _extract_anchor_vids(cluster)
        assert anchor_from == "host-ws-001"
        assert anchor_to == "host-srv-db"

    def test_distinct_anchors_when_same_entity(self):
        """When first and last events map to the same entity, suffix is added."""
        e1 = _evt(host="WS-042", offset=0)
        e2 = _evt(host="WS-042", offset=10)
        cluster = _make_cluster(e1, e2)
        anchor_from, anchor_to = _extract_anchor_vids(cluster)
        assert anchor_from != anchor_to


# ---------------------------------------------------------------------------
# _build_user_message
# ---------------------------------------------------------------------------

class TestBuildUserMessage:

    def test_returns_valid_json(self):
        e1 = _evt(offset=0)
        e2 = _evt(event_type="process_creation", offset=5)
        cluster = _make_cluster(e1, e2)
        msg = _build_user_message(cluster)
        parsed = json.loads(msg)
        assert parsed["event_count"] == 2
        assert len(parsed["events"]) == 2
        assert parsed["cluster_id"] == cluster.cluster_id
