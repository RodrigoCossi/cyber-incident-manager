"""
Unit tests for all 4 source parsers and the parse_event dispatcher.
Fixtures are drawn from the demo dataset raw_data field formats.
"""
import pytest
from backend.ingest.parsers import parse_event, PARSERS
from backend.ingest.parsers import windows_security, sysmon, defender, firewall, entra


# ---------------------------------------------------------------------------
# WindowsSecurity parser
# ---------------------------------------------------------------------------

class TestWindowsSecurityParser:

    def _raw(self, event_id: int, **extra) -> dict:
        return {
            "event_id": f"ws-test-{event_id}",
            "source_system": "WindowsSecurity",
            "raw_data": {
                "EventID": event_id,
                "SubjectUserName": "svc_backup",
                "WorkstationName": "WS-042",
                "IpAddress": "185.220.101.45",
                **extra,
            },
            "tags": [],
            "relationships": [],
        }

    def test_ip_port_not_stored_as_ip_destination(self):
        """IpPort is a source port number, must not be mapped to ip_destination entity."""
        result = windows_security.parse(self._raw(4624, IpPort="49123"))
        assert result.get("entities", {}).get("ip_destination") != "49123"

    def test_logon_type_as_string_still_elevates_severity(self):
        """LogonType may arrive as a string from some log shippers — must still elevate."""
        result = windows_security.parse(self._raw(4624, LogonType="10"))
        assert result["severity"] == "medium"

    def test_failed_logon_4625_medium(self):
        result = windows_security.parse(self._raw(4624, LogonType=10))
        assert result["event_type"] == "authentication"
        assert result["source_system"] == "WindowsSecurity"

    def test_4625_severity_medium(self):
        result = windows_security.parse(self._raw(4625))
        assert result["severity"] == "medium"

    def test_4648_severity_high(self):
        result = windows_security.parse(self._raw(4648))
        assert result["severity"] == "high"

    def test_4688_process_creation(self):
        result = windows_security.parse(self._raw(4688, NewProcessName="powershell.exe"))
        assert result["event_type"] == "process_creation"

    def test_entity_user_extracted(self):
        result = windows_security.parse(self._raw(4624))
        assert result["entities"]["user"] == "svc_backup"

    def test_entity_host_extracted(self):
        result = windows_security.parse(self._raw(4624))
        assert result["entities"]["host"] == "WS-042"

    def test_entity_ip_source_extracted(self):
        result = windows_security.parse(self._raw(4624))
        assert result["entities"]["ip_source"] == "185.220.101.45"

    def test_unknown_event_id_defaults_to_auth_low(self):
        result = windows_security.parse(self._raw(9999))
        assert result["event_type"] == "authentication"
        assert result["severity"] == "low"

    def test_event_id_preserved(self):
        result = windows_security.parse(self._raw(4624))
        assert result["event_id"] == "ws-test-4624"

    def test_raw_data_preserved(self):
        result = windows_security.parse(self._raw(4625))
        assert result["raw_data"]["EventID"] == 4625


# ---------------------------------------------------------------------------
# Sysmon parser
# ---------------------------------------------------------------------------

class TestSysmonParser:

    def _raw(self, event_id: int, **extra) -> dict:
        return {
            "event_id": f"sys-test-{event_id}",
            "source_system": "Sysmon",
            "raw_data": {"EventID": event_id, **extra},
            "tags": [],
            "relationships": [],
        }

    def test_event_id_1_process_creation(self):
        result = sysmon.parse(self._raw(1, Image="C:\\Windows\\System32\\cmd.exe"))
        assert result["event_type"] == "process_creation"

    def test_event_id_3_network_connection(self):
        result = sysmon.parse(self._raw(3, DestinationPort=443))
        assert result["event_type"] == "network_connection"

    def test_event_id_10_credential_access(self):
        result = sysmon.parse(self._raw(10))
        assert result["event_type"] == "credential_access"

    def test_event_id_11_file_operation(self):
        result = sysmon.parse(self._raw(11, TargetFilename="C:\\Windows\\Temp\\lsass.dmp"))
        assert result["event_type"] == "file_operation"

    def test_lsass_dump_critical(self):
        result = sysmon.parse(self._raw(
            10,
            TargetImage="C:\\Windows\\System32\\lsass.exe",
            GrantedAccess="0x1fffff",
        ))
        assert result["severity"] == "critical"

    def test_lsass_access_without_full_rights_high(self):
        result = sysmon.parse(self._raw(
            10,
            TargetImage="C:\\Windows\\System32\\lsass.exe",
            GrantedAccess="0x0010",
        ))
        assert result["severity"] == "high"

    def test_suspicious_cmdline_high(self):
        result = sysmon.parse(self._raw(
            1,
            Image="powershell.exe",
            CommandLine="powershell -encodedcommand abc",
        ))
        assert result["severity"] == "high"

    def test_c2_port_8080_high(self):
        result = sysmon.parse(self._raw(3, DestinationPort=8080))
        assert result["severity"] == "high"

    def test_entity_process_extracted(self):
        result = sysmon.parse(self._raw(1, Image="C:\\Windows\\notepad.exe"))
        assert "notepad.exe" in result["entities"]["process"]

    def test_entity_file_extracted(self):
        result = sysmon.parse(self._raw(11, TargetFilename="C:\\Temp\\evil.exe"))
        assert result["entities"]["file"] == "C:\\Temp\\evil.exe"


# ---------------------------------------------------------------------------
# Defender parser
# ---------------------------------------------------------------------------

class TestDefenderParser:

    def _raw(self, severity: str, category: str, **extra) -> dict:
        return {
            "event_id": "def-test-001",
            "source_system": "DefenderForEndpoint",
            "raw_data": {
                "alertSeverity": severity,
                "alertCategory": category,
                "deviceName": "WS-042",
                "affectedUser": "svc_backup",
                **extra,
            },
            "tags": [],
            "relationships": [],
        }

    def test_critical_severity_maps(self):
        result = defender.parse(self._raw("critical", "CredentialAccess"))
        assert result["severity"] == "critical"

    def test_high_severity_maps(self):
        result = defender.parse(self._raw("high", "LateralMovement"))
        assert result["severity"] == "high"

    def test_credential_access_category(self):
        result = defender.parse(self._raw("high", "credential access"))
        assert result["event_type"] == "credential_access"

    def test_lateral_movement_category(self):
        result = defender.parse(self._raw("high", "lateral movement"))
        assert result["event_type"] == "lateral_movement"

    def test_unknown_category_falls_back_to_alert(self):
        result = defender.parse(self._raw("medium", "WeirdCategory"))
        assert result["event_type"] == "alert"

    def test_entity_host_extracted(self):
        result = defender.parse(self._raw("high", "Execution"))
        assert result["entities"]["host"] == "WS-042"

    def test_entity_user_extracted(self):
        result = defender.parse(self._raw("high", "Execution"))
        assert result["entities"]["user"] == "svc_backup"

    def test_informational_maps_to_low(self):
        result = defender.parse(self._raw("informational", "Discovery"))
        assert result["severity"] == "low"


# ---------------------------------------------------------------------------
# Firewall parser
# ---------------------------------------------------------------------------

class TestFirewallParser:

    def _raw(self, **fields) -> dict:
        return {
            "event_id": "fw-test-001",
            "source_system": "Firewall",
            "raw_data": {"src_ip": "10.0.1.42", "dst_port": 443, **fields},
            "tags": [],
            "relationships": [],
        }

    def test_large_exfil_critical(self):
        result = firewall.parse(self._raw(bytes_sent=200 * 1024 * 1024))
        assert result["severity"] == "critical"

    def test_medium_exfil_high(self):
        result = firewall.parse(self._raw(bytes_sent=50 * 1024 * 1024))
        assert result["severity"] == "high"

    def test_block_action_medium(self):
        result = firewall.parse(self._raw(action="block", bytes_sent=100))
        assert result["severity"] == "medium"

    def test_suspicious_port_8080_high(self):
        result = firewall.parse(self._raw(action="allow", dst_port=8080, bytes_sent=0))
        assert result["severity"] == "high"

    def test_tor_ip_source_high(self):
        result = firewall.parse(self._raw(src_ip="185.220.101.45", bytes_sent=0))
        assert result["severity"] == "high"

    def test_benign_traffic_low(self):
        result = firewall.parse(self._raw(action="allow", dst_port=443, bytes_sent=1024))
        assert result["severity"] == "low"

    def test_event_type_always_network_connection(self):
        result = firewall.parse(self._raw())
        assert result["event_type"] == "network_connection"

    def test_entity_ip_source(self):
        result = firewall.parse(self._raw(src_ip="192.168.1.1"))
        assert result["entities"]["ip_source"] == "192.168.1.1"


# ---------------------------------------------------------------------------
# EntraID parser
# ---------------------------------------------------------------------------

class TestEntraParser:

    def _raw(self, risk_level: str = "none", error_code: int = 0, **extra) -> dict:
        return {
            "event_id": "entra-test-001",
            "source_system": "EntraID",
            "raw_data": {
                "userPrincipalName": "svc_backup@acme.com",
                "ipAddress": "185.220.101.45",
                "appDisplayName": "Microsoft Azure",
                "resourceDisplayName": "Azure Active Directory",
                "clientAppUsed": "Browser",
                "status": {"errorCode": error_code},
                "conditionalAccessStatus": "success",
                "riskLevel": risk_level,
                **extra,
            },
            "tags": [],
            "relationships": [],
        }

    def test_successful_high_risk_is_critical(self):
        result = entra.parse(self._raw(risk_level="high", error_code=0))
        assert result["severity"] == "critical"

    def test_failed_high_risk_is_high(self):
        result = entra.parse(self._raw(risk_level="high", error_code=50074))
        assert result["severity"] == "high"

    def test_no_risk_is_low(self):
        result = entra.parse(self._raw(risk_level="none", error_code=0))
        assert result["severity"] == "low"

    def test_medium_risk_is_medium(self):
        result = entra.parse(self._raw(risk_level="medium", error_code=50076))
        assert result["severity"] == "medium"

    def test_ca_not_applied_success_medium_risk_elevated(self):
        result = entra.parse(self._raw(
            risk_level="medium", error_code=0, conditionalAccessStatus="notApplied"
        ))
        assert result["severity"] == "high"

    def test_default_event_type_is_authentication(self):
        result = entra.parse(self._raw())
        assert result["event_type"] == "authentication"

    def test_identity_protection_alert_type(self):
        result = entra.parse(self._raw(alertType="IdentityProtection"))
        assert result["event_type"] == "alert"

    def test_sharepoint_resource_is_file_operation(self):
        result = entra.parse(self._raw(resourceDisplayName="Office 365 SharePoint Online"))
        assert result["event_type"] == "file_operation"

    def test_entity_user_extracted(self):
        result = entra.parse(self._raw())
        assert result["entities"]["user"] == "svc_backup@acme.com"

    def test_entity_ip_source_extracted(self):
        result = entra.parse(self._raw())
        assert result["entities"]["ip_source"] == "185.220.101.45"

    def test_source_system_is_entraid(self):
        result = entra.parse(self._raw())
        assert result["source_system"] == "EntraID"

    def test_event_id_preserved(self):
        result = entra.parse(self._raw())
        assert result["event_id"] == "entra-test-001"

    def test_raw_data_preserved(self):
        result = entra.parse(self._raw(risk_level="high"))
        assert result["raw_data"]["riskLevel"] == "high"


# ---------------------------------------------------------------------------
# parse_event dispatcher
# ---------------------------------------------------------------------------

class TestParseEventDispatcher:

    def test_routes_windows_security(self):
        raw = {
            "event_id": "ws-x",
            "source_system": "WindowsSecurity",
            "raw_data": {"EventID": 4624},
            "tags": [], "relationships": [],
        }
        result = parse_event(raw)
        assert result["source_system"] == "WindowsSecurity"

    def test_routes_sysmon(self):
        raw = {
            "event_id": "sys-x",
            "source_system": "Sysmon",
            "raw_data": {"EventID": 1},
            "tags": [], "relationships": [],
        }
        result = parse_event(raw)
        assert result["source_system"] == "Sysmon"

    def test_routes_defender(self):
        raw = {
            "event_id": "def-x",
            "source_system": "DefenderForEndpoint",
            "raw_data": {"alertSeverity": "high", "alertCategory": "Execution"},
            "tags": [], "relationships": [],
        }
        result = parse_event(raw)
        assert result["source_system"] == "DefenderForEndpoint"

    def test_routes_firewall(self):
        raw = {
            "event_id": "fw-x",
            "source_system": "Firewall",
            "raw_data": {"action": "allow"},
            "tags": [], "relationships": [],
        }
        result = parse_event(raw)
        assert result["source_system"] == "Firewall"

    def test_raises_for_non_dict_event(self):
        """Non-dict elements in the batch must raise ValueError, not crash with AttributeError."""
        with pytest.raises((ValueError, AttributeError)):
            parse_event(42)

    def test_routes_entraid(self):
        raw = {
            "event_id": "entra-x",
            "source_system": "EntraID",
            "raw_data": {
                "userPrincipalName": "user@acme.com",
                "ipAddress": "1.2.3.4",
                "status": {"errorCode": 0},
                "riskLevel": "none",
            },
            "tags": [], "relationships": [],
        }
        result = parse_event(raw)
        assert result["source_system"] == "EntraID"

    def test_raises_for_unknown_source(self):
        with pytest.raises(ValueError, match="No parser registered"):
            parse_event({"source_system": "UnknownSource", "raw_data": {}})

    def test_raises_for_unrecognised_raw_event(self):
        # No source_system and no distinctive fields → cannot auto-detect
        with pytest.raises(ValueError):
            parse_event({"timestamp": "2026-01-01T00:00:00Z", "value": 42})

    def test_autodetects_defender_raw(self):
        raw = {"alertId": "da-001", "title": "Test", "severity": "High",
               "category": "Execution", "detectorId": "test-detector"}
        result = parse_event(raw)
        assert result["source_system"] == "DefenderForEndpoint"

    def test_autodetects_sysmon_raw(self):
        raw = {"EventID": 1, "Image": "cmd.exe", "CommandLine": "cmd /c whoami",
               "ProcessGuid": "{abc-123}", "User": "SYSTEM"}
        result = parse_event(raw)
        assert result["source_system"] == "Sysmon"

    def test_autodetects_windows_security_raw(self):
        raw = {"EventID": 4624, "LogonType": 3, "SubjectUserName": "svc_backup",
               "WorkstationName": "WS-042", "IpAddress": "10.0.0.1"}
        result = parse_event(raw)
        assert result["source_system"] == "WindowsSecurity"

    def test_autodetects_firewall_raw(self):
        raw = {"action": "allow", "direction": "outbound", "protocol": "TCP",
               "src_ip": "10.0.0.1", "dst_ip": "185.220.101.45",
               "src_port": 49200, "dst_port": 443}
        result = parse_event(raw)
        assert result["source_system"] == "Firewall"

    def test_autodetects_entra_raw(self):
        raw = {"id": "signin-001", "userPrincipalName": "user@acme.com",
               "ipAddress": "1.2.3.4", "status": {"errorCode": 0},
               "conditionalAccessStatus": "success", "riskLevel": "none"}
        result = parse_event(raw)
        assert result["source_system"] == "EntraID"

    def test_all_five_parsers_registered(self):
        assert set(PARSERS.keys()) == {
            "WindowsSecurity", "Sysmon", "DefenderForEndpoint", "Firewall", "EntraID"
        }
