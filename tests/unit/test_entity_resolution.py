"""Unit tests for backend.correlate.entity_resolution (S2-A1)."""
import pytest

from backend.correlate.entity_resolution import (
    resolve_entities,
    vertex_id_for,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

AUTH_EVENT = {
    "event_id": "evt-auth-001",
    "timestamp": "2026-04-18T08:02:11Z",
    "source_system": "WindowsSecurity",
    "event_type": "authentication",
    "severity": "high",
    "entities": {
        "user": "ACME\\svc-backup",
        "host": "WS-042.acme.local",
        "ip_source": "185.220.101.45",
    },
}

PROC_EVENT = {
    "event_id": "evt-proc-001",
    "timestamp": "2026-04-18T08:05:00Z",
    "source_system": "Sysmon",
    "event_type": "process_creation",
    "severity": "high",
    "entities": {
        "user": "svc-backup@acme.local",
        "host": "WS-042",
        "process": "powershell.exe",
    },
    "raw_data": {
        "ProcessId": 4892,
        "CommandLine": "powershell.exe -EncodedCommand abc123",
        "ParentProcessName": "explorer.exe",
    },
}

PARENT_PROC_EVENT = {
    "event_id": "evt-proc-000",
    "timestamp": "2026-04-18T07:58:00Z",
    "source_system": "Sysmon",
    "event_type": "process_creation",
    "severity": "low",
    "entities": {"host": "WS-042", "process": "explorer.exe"},
}

NET_EVENT = {
    "event_id": "evt-net-001",
    "timestamp": "2026-04-18T08:10:00Z",
    "source_system": "Firewall",
    "event_type": "network_connection",
    "severity": "critical",
    "entities": {
        "host": "WS-042.acme.local",
        "ip_destination": "104.21.77.214",
    },
}

FILE_EVENT = {
    "event_id": "evt-file-001",
    "timestamp": "2026-04-18T08:07:00Z",
    "source_system": "Sysmon",
    "event_type": "file_operation",
    "severity": "high",
    "entities": {
        "process": "procdump.exe",
        "host": "WS-042",
        "file": "C:\\Windows\\Temp\\lsass.dmp",
    },
}

ALERT_EVENT = {
    "event_id": "evt-alert-001",
    "timestamp": "2026-04-18T08:08:00Z",
    "source_system": "DefenderForEndpoint",
    "event_type": "alert",
    "severity": "critical",
    "entities": {"host": "WS-042"},
    "raw_data": {"AlertTitle": "Credential Dumping Detected"},
}

ALL_EVENTS = [AUTH_EVENT, PROC_EVENT, PARENT_PROC_EVENT, NET_EVENT, FILE_EVENT, ALERT_EVENT]


# ---------------------------------------------------------------------------
# resolve_entities — top-level structure
# ---------------------------------------------------------------------------

def test_resolve_returns_all_labels():
    result = resolve_entities(ALL_EVENTS)
    assert set(result.keys()) == {"User", "Host", "IP", "Process", "File", "Alert"}


def test_resolve_empty_events():
    result = resolve_entities([])
    assert all(len(v) == 0 for v in result.values())


# ---------------------------------------------------------------------------
# User entity
# ---------------------------------------------------------------------------

def test_user_domain_backslash_normalised():
    result = resolve_entities([AUTH_EVENT])
    users = result["User"]
    assert len(users) == 1
    vid, props = next(iter(users.items()))
    assert props["username"] == "svc-backup"
    assert vid == "user-svc-backup"


def test_user_at_notation_normalised():
    result = resolve_entities([PROC_EVENT])
    users = result["User"]
    assert len(users) == 1
    props = next(iter(users.values()))
    assert props["username"] == "svc-backup"


def test_same_user_different_notation_deduped():
    # AUTH uses ACME\\svc-backup; PROC uses svc-backup@acme.local → same canonical user
    result = resolve_entities([AUTH_EVENT, PROC_EVENT])
    assert len(result["User"]) == 1


# ---------------------------------------------------------------------------
# Host entity
# ---------------------------------------------------------------------------

def test_host_fqdn_stripped():
    result = resolve_entities([AUTH_EVENT])
    hosts = result["Host"]
    assert len(hosts) == 1
    props = next(iter(hosts.values()))
    assert props["hostname"] == "ws-042"


def test_same_host_short_and_fqdn_deduped():
    result = resolve_entities([AUTH_EVENT, PROC_EVENT])  # WS-042.acme.local vs WS-042
    assert len(result["Host"]) == 1


# ---------------------------------------------------------------------------
# IP entity
# ---------------------------------------------------------------------------

def test_external_ip_extracted():
    result = resolve_entities([AUTH_EVENT, NET_EVENT])
    ips = result["IP"]
    addresses = {p["address"] for p in ips.values()}
    assert "185.220.101.45" in addresses
    assert "104.21.77.214" in addresses


def test_external_ip_flagged():
    result = resolve_entities([AUTH_EVENT])
    ips = result["IP"]
    props = next(iter(ips.values()))
    assert props["is_external"] == "True"


def test_private_ip_not_flagged_external():
    private_evt = {
        **AUTH_EVENT,
        "entities": {"user": "alice", "host": "SRV-DB-01", "ip_source": "192.168.1.100"},
    }
    result = resolve_entities([private_evt])
    ips = result["IP"]
    props = next(iter(ips.values()))
    assert props["is_external"] == "False"


def test_duplicate_ip_deduped():
    result = resolve_entities([AUTH_EVENT, AUTH_EVENT])
    ips = result["IP"]
    assert len(ips) == 1


# ---------------------------------------------------------------------------
# Process entity
# ---------------------------------------------------------------------------

def test_process_extracted_for_process_creation():
    result = resolve_entities([PROC_EVENT])
    procs = result["Process"]
    assert len(procs) == 1
    props = next(iter(procs.values()))
    assert props["name"] == "powershell.exe"
    assert props["pid"] == "4892"


def test_process_not_extracted_for_auth_event():
    result = resolve_entities([AUTH_EVENT])
    assert len(result["Process"]) == 0


def test_two_different_processes_not_deduped():
    result = resolve_entities([PROC_EVENT, PARENT_PROC_EVENT])
    assert len(result["Process"]) == 2


# ---------------------------------------------------------------------------
# File entity
# ---------------------------------------------------------------------------

def test_file_extracted():
    result = resolve_entities([FILE_EVENT])
    files = result["File"]
    assert len(files) == 1
    props = next(iter(files.values()))
    assert props["path"] == "C:\\Windows\\Temp\\lsass.dmp"
    assert props["name"] == "lsass.dmp"


def test_file_not_extracted_for_non_file_events():
    result = resolve_entities([AUTH_EVENT, PROC_EVENT])
    assert len(result["File"]) == 0


# ---------------------------------------------------------------------------
# Alert entity
# ---------------------------------------------------------------------------

def test_alert_extracted():
    result = resolve_entities([ALERT_EVENT])
    alerts = result["Alert"]
    assert len(alerts) == 1
    props = next(iter(alerts.values()))
    assert props["title"] == "Credential Dumping Detected"
    assert props["severity"] == "critical"


# ---------------------------------------------------------------------------
# vertex_id_for helper
# ---------------------------------------------------------------------------

def test_vertex_id_for_user():
    assert vertex_id_for("user", "DOMAIN\\alice") == "user-alice"


def test_vertex_id_for_host():
    assert vertex_id_for("host", "SRV-DB-01.acme.local") == "host-srv-db-01"


def test_vertex_id_for_ip_source():
    assert vertex_id_for("ip_source", "10.0.0.5") == "ip-10.0.0.5"


def test_vertex_id_for_ip_destination():
    assert vertex_id_for("ip_destination", "8.8.8.8") == "ip-8.8.8.8"


def test_vertex_id_for_unknown_field_returns_none():
    assert vertex_id_for("domain", "acme.local") is None


def test_vertex_id_for_empty_value_returns_none():
    assert vertex_id_for("user", "") is None
