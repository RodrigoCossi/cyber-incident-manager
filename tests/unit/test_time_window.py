"""Unit tests for S2-A2: time-window clustering and rule-based chain detection."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from backend.correlate.time_window import (
    Chain,
    EventCluster,
    _entity_keys,
    _parse_ts,
    cluster_events,
    detect_chains,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_BASE_TS = datetime(2026, 4, 19, 8, 20, 0, tzinfo=timezone.utc)


def _ts(offset_seconds: int = 0) -> str:
    return (_BASE_TS + timedelta(seconds=offset_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _auth(
    host: str = "WS-042",
    user: str = "svc_backup",
    ip_src: str = "185.220.101.45",
    offset: int = 0,
    event_id: str | None = None,
) -> dict:
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": _ts(offset),
        "event_type": "authentication",
        "severity": "medium",
        "source_system": "WindowsSecurity",
        "entities": {"user": user, "host": host, "ip_source": ip_src},
        "raw_data": {"EventID": 4624, "LogonType": 10},
    }


def _proc(
    host: str = "WS-042",
    user: str = "svc_backup",
    process: str = "powershell.exe",
    cmd: str = "powershell.exe",
    offset: int = 0,
    event_id: str | None = None,
) -> dict:
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": _ts(offset),
        "event_type": "process_creation",
        "severity": "high",
        "source_system": "Sysmon",
        "entities": {"user": user, "host": host, "process": process},
        "raw_data": {
            "EventID": 1,
            "CommandLine": cmd,
            "ParentProcessName": "explorer.exe",
        },
    }


def _net(
    host: str = "WS-042",
    ip_dst: str = "1.2.3.4",
    bytes_sent: int = 2_000_000,
    offset: int = 0,
    event_id: str | None = None,
) -> dict:
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": _ts(offset),
        "event_type": "network_connection",
        "severity": "high",
        "source_system": "Firewall",
        "entities": {"host": host, "ip_destination": ip_dst},
        "raw_data": {"bytes_sent": bytes_sent},
    }


# ---------------------------------------------------------------------------
# _parse_ts
# ---------------------------------------------------------------------------

class TestParseTs:
    def test_standard_utc(self):
        dt = _parse_ts("2026-04-19T08:20:00Z")
        assert dt is not None
        assert dt.year == 2026

    def test_with_microseconds(self):
        dt = _parse_ts("2026-04-19T08:20:00.123456Z")
        assert dt is not None

    def test_none_input(self):
        assert _parse_ts(None) is None

    def test_empty_string(self):
        assert _parse_ts("") is None

    def test_unknown_format(self):
        assert _parse_ts("not-a-date") is None


# ---------------------------------------------------------------------------
# _entity_keys
# ---------------------------------------------------------------------------

class TestEntityKeys:
    def test_host_normalised(self):
        evt = {"entities": {"host": "WS-042.acme.local"}}
        assert "host:ws-042" in _entity_keys(evt)

    def test_user_normalised(self):
        evt = {"entities": {"user": "DOMAIN\\svc_backup"}}
        assert "user:svc_backup" in _entity_keys(evt)

    def test_ip_fields(self):
        evt = {"entities": {"ip_source": "1.2.3.4", "ip_destination": "5.6.7.8"}}
        keys = _entity_keys(evt)
        assert "ip:1.2.3.4" in keys
        assert "ip:5.6.7.8" in keys

    def test_no_entities(self):
        assert _entity_keys({}) == set()
        assert _entity_keys({"entities": {}}) == set()


# ---------------------------------------------------------------------------
# cluster_events
# ---------------------------------------------------------------------------

class TestClusterEvents:
    def test_single_event_one_cluster(self):
        clusters = cluster_events([_auth(offset=0)])
        assert len(clusters) == 1
        assert len(clusters[0].events) == 1

    def test_two_shared_host_events_within_window(self):
        events = [_auth(offset=0), _proc(offset=10)]  # same host, 10 s apart
        clusters = cluster_events(events, window_seconds=300)
        assert len(clusters) == 1
        assert len(clusters[0].events) == 2

    def test_two_events_outside_window_split(self):
        events = [_auth(offset=0), _auth(host="WS-042", offset=400)]
        clusters = cluster_events(events, window_seconds=300)
        assert len(clusters) == 2

    def test_no_shared_entity_splits_clusters(self):
        # Different host, user, AND ip_source so no entity is shared
        e1 = _auth(host="HOST-A", user="alice", ip_src="1.1.1.1", offset=0)
        e2 = _auth(host="HOST-B", user="bob", ip_src="2.2.2.2", offset=5)
        clusters = cluster_events([e1, e2], window_seconds=300)
        assert len(clusters) == 2

    def test_events_sorted_by_timestamp(self):
        e_late = _auth(offset=100)
        e_early = _proc(offset=10)
        clusters = cluster_events([e_late, e_early], window_seconds=300)
        # Both share host WS-042, should merge
        assert len(clusters) == 1
        # First event in cluster should be the earlier one
        assert clusters[0].events[0]["timestamp"] < clusters[0].events[1]["timestamp"]

    def test_custom_window(self):
        events = [_auth(offset=0), _auth(offset=45)]  # same host, 45 s apart
        assert len(cluster_events(events, window_seconds=30)) == 2
        assert len(cluster_events(events, window_seconds=60)) == 1

    def test_empty_events(self):
        assert cluster_events([]) == []


# ---------------------------------------------------------------------------
# detect_chains — login_then_process
# ---------------------------------------------------------------------------

class TestRuleLoginThenProcess:
    def test_fires_within_30s(self):
        cluster = EventCluster(cluster_id="c1", events=[_auth(offset=0), _proc(offset=20)])
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "login_then_process" in types

    def test_no_fire_process_before_auth(self):
        cluster = EventCluster(cluster_id="c1", events=[_proc(offset=0), _auth(offset=10)])
        chains = detect_chains([cluster])
        login_chains = [c for c in chains if c.chain_type == "login_then_process"]
        assert not login_chains

    def test_no_fire_gap_exceeds_30s(self):
        cluster = EventCluster(cluster_id="c1", events=[_auth(offset=0), _proc(offset=60)])
        chains = detect_chains([cluster])
        login_chains = [c for c in chains if c.chain_type == "login_then_process"]
        assert not login_chains

    def test_no_fire_different_hosts(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(host="HOST-A", offset=0), _proc(host="HOST-B", offset=10)],
        )
        chains = detect_chains([cluster])
        login_chains = [c for c in chains if c.chain_type == "login_then_process"]
        assert not login_chains

    def test_mitre_tags_correct(self):
        cluster = EventCluster(cluster_id="c1", events=[_auth(offset=0), _proc(offset=5)])
        chains = detect_chains([cluster])
        login_chain = next(c for c in chains if c.chain_type == "login_then_process")
        assert "T1078" in login_chain.mitre_tags
        assert "T1059" in login_chain.mitre_tags
        assert login_chain.confidence == 1.0

    def test_anchor_vertices_correct(self):
        cluster = EventCluster(cluster_id="c1", events=[_auth(offset=0), _proc(offset=5)])
        chains = detect_chains([cluster])
        ltp = next(c for c in chains if c.chain_type == "login_then_process")
        assert ltp.anchor_from == "user-svc_backup"
        assert ltp.anchor_to == "host-ws-042"


# ---------------------------------------------------------------------------
# detect_chains — rdp_lateral_movement
# ---------------------------------------------------------------------------

class TestRuleRdpLateralMovement:
    def test_fires_same_user_two_hosts(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(host="WS-042", user="svc_backup", offset=0),
                _auth(host="SRV-DB-01", user="svc_backup", offset=60),
            ],
        )
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "rdp_lateral_movement" in types

    def test_no_fire_same_host_twice(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(host="WS-042", user="alice", offset=0),
                _auth(host="WS-042", user="alice", offset=30),
            ],
        )
        chains = detect_chains([cluster])
        lat_chains = [c for c in chains if c.chain_type == "rdp_lateral_movement"]
        assert not lat_chains

    def test_no_fire_different_users(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(host="WS-042", user="alice", offset=0),
                _auth(host="SRV-DB-01", user="bob", offset=30),
            ],
        )
        chains = detect_chains([cluster])
        lat_chains = [c for c in chains if c.chain_type == "rdp_lateral_movement"]
        assert not lat_chains

    def test_mitre_tag_and_confidence(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(host="WS-042", user="svc_backup", offset=0),
                _auth(host="SRV-DB-01", user="svc_backup", offset=60),
            ],
        )
        chains = detect_chains([cluster])
        lat = next(c for c in chains if c.chain_type == "rdp_lateral_movement")
        assert "T1021.001" in lat.mitre_tags
        assert lat.confidence == 1.0

    def test_fqdn_normalisation(self):
        """Hosts with and without FQDN suffix resolve to the same canonical name."""
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(host="WS-042.acme.local", user="svc_backup", offset=0),
                _auth(host="SRV-DB-01.acme.local", user="svc_backup", offset=60),
            ],
        )
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "rdp_lateral_movement" in types


# ---------------------------------------------------------------------------
# detect_chains — powershell_encoded_command
# ---------------------------------------------------------------------------

class TestRulePowershellEncoded:
    _ENC_CMD = "powershell.exe -NoP -NonI -W Hidden -Enc JABjAGwAaQBlAG4AdAAgAD0A"

    def test_fires_on_enc_flag(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _proc(process="powershell.exe", cmd=self._ENC_CMD, offset=5)],
        )
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "powershell_encoded_command" in types

    def test_fires_on_encodedcommand_flag(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(offset=0),
                _proc(
                    process="powershell.exe",
                    cmd="powershell.exe -EncodedCommand SGVsbG8gV29ybGQ=",
                    offset=5,
                ),
            ],
        )
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "powershell_encoded_command" in types

    def test_no_fire_plain_powershell(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _proc(process="powershell.exe", cmd="powershell.exe Get-Process", offset=5)],
        )
        chains = detect_chains([cluster])
        ps_chains = [c for c in chains if c.chain_type == "powershell_encoded_command"]
        assert not ps_chains

    def test_no_fire_non_powershell(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _proc(process="cmd.exe", cmd="cmd.exe /c dir", offset=5)],
        )
        chains = detect_chains([cluster])
        ps_chains = [c for c in chains if c.chain_type == "powershell_encoded_command"]
        assert not ps_chains

    def test_mitre_tag(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _proc(process="powershell.exe", cmd=self._ENC_CMD, offset=5)],
        )
        chains = detect_chains([cluster])
        ps = next(c for c in chains if c.chain_type == "powershell_encoded_command")
        assert "T1059.001" in ps.mitre_tags
        assert ps.confidence == 1.0


# ---------------------------------------------------------------------------
# detect_chains — lsass_credential_dump
# ---------------------------------------------------------------------------

class TestRuleLsassCredentialDump:
    def test_fires_on_procdump_process(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(offset=0),
                _proc(process="procdump.exe", cmd="procdump.exe -ma lsass.exe lsass.dmp", offset=5),
            ],
        )
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "lsass_credential_dump" in types

    def test_fires_on_lsass_target_in_cmd(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(offset=0),
                _proc(process="cmd.exe", cmd="tasklist | findstr lsass", offset=5),
            ],
        )
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "lsass_credential_dump" in types

    def test_no_fire_unrelated_process(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _proc(process="notepad.exe", cmd="notepad.exe", offset=5)],
        )
        chains = detect_chains([cluster])
        dump_chains = [c for c in chains if c.chain_type == "lsass_credential_dump"]
        assert not dump_chains

    def test_mitre_tag(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[
                _auth(offset=0),
                _proc(process="procdump.exe", cmd="procdump -ma lsass.exe lsass.dmp", offset=5),
            ],
        )
        chains = detect_chains([cluster])
        dump = next(c for c in chains if c.chain_type == "lsass_credential_dump")
        assert "T1003.001" in dump.mitre_tags
        assert dump.confidence == 1.0


# ---------------------------------------------------------------------------
# detect_chains — data_exfiltration
# ---------------------------------------------------------------------------

class TestRuleDataExfiltration:
    def test_fires_on_large_external_transfer(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _net(ip_dst="52.10.20.30", bytes_sent=52_000_000, offset=30)],
        )
        chains = detect_chains([cluster])
        types = [c.chain_type for c in chains]
        assert "data_exfiltration" in types

    def test_no_fire_small_transfer(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _net(ip_dst="1.2.3.4", bytes_sent=500, offset=5)],
        )
        chains = detect_chains([cluster])
        exfil = [c for c in chains if c.chain_type == "data_exfiltration"]
        assert not exfil

    def test_no_fire_internal_ip(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _net(ip_dst="10.0.1.99", bytes_sent=5_000_000, offset=5)],
        )
        chains = detect_chains([cluster])
        exfil = [c for c in chains if c.chain_type == "data_exfiltration"]
        assert not exfil

    def test_no_fire_192_168_ip(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _net(ip_dst="192.168.1.50", bytes_sent=5_000_000, offset=5)],
        )
        chains = detect_chains([cluster])
        exfil = [c for c in chains if c.chain_type == "data_exfiltration"]
        assert not exfil

    def test_confidence_below_1(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _net(ip_dst="1.2.3.4", bytes_sent=10_000_000, offset=5)],
        )
        chains = detect_chains([cluster])
        exfil = next(c for c in chains if c.chain_type == "data_exfiltration")
        assert exfil.confidence < 1.0
        assert "T1041" in exfil.mitre_tags

    def test_anchor_to_is_ip_vertex(self):
        cluster = EventCluster(
            cluster_id="c1",
            events=[_auth(offset=0), _net(ip_dst="5.6.7.8", bytes_sent=3_000_000, offset=5)],
        )
        chains = detect_chains([cluster])
        exfil = next(c for c in chains if c.chain_type == "data_exfiltration")
        assert exfil.anchor_to == "ip-5.6.7.8"


# ---------------------------------------------------------------------------
# detect_chains — general behaviour
# ---------------------------------------------------------------------------

class TestDetectChainsGeneral:
    def test_single_event_cluster_skipped(self):
        cluster = EventCluster(cluster_id="c1", events=[_auth(offset=0)])
        chains = detect_chains([cluster])
        assert chains == []

    def test_multiple_rules_fire_same_cluster(self):
        """A cluster with both a PowerShell encoded command AND lateral movement events."""
        enc_cmd = "powershell.exe -Enc JABjAGwAaQBlAG4AdA=="
        events = [
            _auth(host="WS-042", user="svc_backup", offset=0),
            _proc(host="WS-042", user="svc_backup", process="powershell.exe", cmd=enc_cmd, offset=10),
            _auth(host="SRV-DB-01", user="svc_backup", offset=120),
        ]
        cluster = EventCluster(cluster_id="c1", events=events)
        chains = detect_chains([cluster])
        types = {c.chain_type for c in chains}
        assert "powershell_encoded_command" in types
        assert "rdp_lateral_movement" in types

    def test_full_demo_scenario(self):
        """Smoke test: the demo scenario events produce the expected chain types."""
        events = [
            _auth(host="WS-042", user="svc_backup", ip_src="185.220.101.45", offset=0),
            _proc(
                host="WS-042", user="svc_backup", process="powershell.exe",
                cmd="powershell.exe -Enc JABjAGwAaQBlAG4AdA==", offset=20,
            ),
            _proc(
                host="WS-042", user="svc_backup", process="procdump.exe",
                cmd="procdump.exe -ma lsass.exe lsass.dmp", offset=60,
            ),
            _auth(host="SRV-DB-01", user="svc_backup", ip_src="10.0.1.42", offset=180),
            _net(host="WS-042", ip_dst="195.161.41.88", bytes_sent=52_428_800, offset=240),
        ]
        clusters = cluster_events(events, window_seconds=300)
        chains = detect_chains(clusters)
        types = {c.chain_type for c in chains}
        assert "powershell_encoded_command" in types
        assert "lsass_credential_dump" in types
        assert "rdp_lateral_movement" in types
        assert "data_exfiltration" in types


# ---------------------------------------------------------------------------
# apply_chain_edges — GRAPH_CHAIN_THRESHOLD (S3-A2)
# ---------------------------------------------------------------------------

class TestApplyChainEdgesThreshold:
    """apply_chain_edges() must write Chain vertices for all chains, but only write
    PART_OF_CHAIN edges for chains that meet GRAPH_CHAIN_THRESHOLD (0.6).
    """

    from unittest.mock import MagicMock

    def _make_chain(self, confidence: float) -> "Chain":
        return Chain(
            chain_id="test-chain-id",
            chain_type="lsass_credential_dump",
            event_ids=["evt-1"],
            confidence=confidence,
            rationale="test rationale",
            mitre_tags=["T1003.001"],
            anchor_from="host-ws-042",
            anchor_to="user-svc_backup",
        )

    def _mock_graph(self):
        from unittest.mock import MagicMock
        return MagicMock()

    def test_graph_chain_threshold_constant_is_0_6(self):
        from backend.correlate.time_window import GRAPH_CHAIN_THRESHOLD
        assert GRAPH_CHAIN_THRESHOLD == 0.6

    def test_high_confidence_chain_gets_part_of_chain_edge(self):
        from backend.correlate.time_window import apply_chain_edges, GRAPH_CHAIN_THRESHOLD
        graph = self._mock_graph()
        chain = self._make_chain(confidence=0.9)
        assert chain.confidence >= GRAPH_CHAIN_THRESHOLD

        count = apply_chain_edges([chain], graph, "INC-TEST", "corr-id")

        graph.upsert_edge.assert_called_once()
        assert count == 1

    def test_low_confidence_chain_skips_part_of_chain_edge(self):
        from backend.correlate.time_window import apply_chain_edges
        graph = self._mock_graph()
        chain = self._make_chain(confidence=0.5)

        count = apply_chain_edges([chain], graph, "INC-TEST", "corr-id")

        graph.upsert_edge.assert_not_called()
        assert count == 0

    def test_chain_vertex_always_written_regardless_of_confidence(self):
        from backend.correlate.time_window import apply_chain_edges
        graph = self._mock_graph()
        chain = self._make_chain(confidence=0.5)

        apply_chain_edges([chain], graph, "INC-TEST", "corr-id")

        graph.upsert_vertex.assert_called_once()

    def test_exfil_confidence_0_9_passes_threshold(self):
        """data_exfiltration chains (confidence=0.9) must still get PART_OF_CHAIN edges."""
        from backend.correlate.time_window import apply_chain_edges
        graph = self._mock_graph()
        chain = Chain(
            chain_id="exfil-id",
            chain_type="data_exfiltration",
            event_ids=["net-1"],
            confidence=0.9,
            rationale="50 MB to external IP",
            mitre_tags=["T1041"],
            anchor_from="host-ws-042",
            anchor_to="ip-1.2.3.4",
        )

        count = apply_chain_edges([chain], graph, "INC-TEST", "corr-id")

        graph.upsert_edge.assert_called_once()
        assert count == 1

    def test_exfil_bytes_threshold_is_module_constant(self):
        from backend.correlate.time_window import EXFIL_BYTES_THRESHOLD
        assert EXFIL_BYTES_THRESHOLD == 1_000_000
