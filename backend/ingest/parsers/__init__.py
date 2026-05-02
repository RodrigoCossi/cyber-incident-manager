"""
Parser dispatcher for the Ingestion Agent.
Routes raw log events to the correct source-specific parser based on source_system.
"""
from __future__ import annotations
from typing import Any, Callable

from . import windows_security, sysmon, defender, firewall, entra

# Maps source_system value → parser module's parse() function
PARSERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "WindowsSecurity":      windows_security.parse,
    "Sysmon":               sysmon.parse,
    "DefenderForEndpoint":  defender.parse,
    "Firewall":             firewall.parse,
    "EntraID":              entra.parse,
}


def _detect_source_system(raw: dict[str, Any]) -> str | None:
    """Infer source_system from distinctive fields in a raw log event."""
    # Defender for Endpoint: alertId + detectorId are unique to MDE alerts
    if "alertId" in raw or "detectorId" in raw or "mitreTechniques" in raw:
        return "DefenderForEndpoint"
    # Sysmon: has ProcessGuid or ParentProcessGuid (Sysmon-specific GUIDs)
    if "ProcessGuid" in raw or "ParentProcessGuid" in raw:
        return "Sysmon"
    # Windows Security: EventID + LogonType/SubjectUserName/FailureReason
    if "EventID" in raw and (
        "LogonType" in raw or "SubjectUserName" in raw or "FailureReason" in raw
    ):
        return "WindowsSecurity"
    # Firewall: src_ip/dst_ip + action + direction
    if "src_ip" in raw and "dst_ip" in raw and "action" in raw:
        return "Firewall"
    # Entra ID: userPrincipalName + conditionalAccessStatus are unique to Entra sign-in logs
    if "userPrincipalName" in raw or "conditionalAccessStatus" in raw:
        return "EntraID"
    return None


def parse_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a raw log dict to the correct parser.

    Resolves source_system from (in priority order):
      1. raw["source_system"] — explicit field on the event
      2. raw["raw_data"]["source_system"] — partially-normalised envelope
      3. Auto-detection from distinctive raw fields

    Returns a UEM-compliant event dict.

    Raises:
        ValueError: if source_system cannot be determined or has no registered parser.
    """
    source = (
        raw.get("source_system")
        or (raw.get("raw_data") or {}).get("source_system")
        or (raw.get("raw_data") or {}).get("SourceSystem")
        or _detect_source_system(raw)
    )

    if not source:
        raise ValueError(
            "Cannot determine source_system from raw event: no 'source_system' field "
            "and no recognised field pattern for auto-detection."
        )

    parser = PARSERS.get(source)
    if parser is None:
        raise ValueError(
            f"No parser registered for source_system={source!r}. "
            f"Supported sources: {list(PARSERS)}"
        )

    return parser(raw)


__all__ = ["parse_event", "PARSERS"]
