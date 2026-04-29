"""
Windows Security Event Log parser.
Maps raw Windows Security events (EventID-based) to UEM format.
"""
from __future__ import annotations
import uuid
from typing import Any

from shared.uem import make_event

# EventID → (event_type, base_severity)
_EVENT_MAP: dict[int, tuple[str, str]] = {
    4624: ("authentication", "low"),       # Successful logon
    4625: ("authentication", "medium"),    # Failed logon
    4648: ("authentication", "high"),      # Logon with explicit credentials
    4672: ("authentication", "high"),      # Special privileges assigned
    4688: ("process_creation", "medium"),  # New process created
    4689: ("process_creation", "low"),     # Process exited
    4698: ("process_creation", "medium"),  # Scheduled task created
    4720: ("authentication", "medium"),    # User account created
    4726: ("authentication", "medium"),    # User account deleted
    4732: ("authentication", "medium"),    # Member added to security-enabled local group
    4768: ("authentication", "low"),       # Kerberos TGT requested
    4769: ("authentication", "low"),       # Kerberos service ticket requested
    4776: ("authentication", "medium"),    # NTLM authentication attempted
}

# LogonTypes that elevate severity
_HIGH_LOGON_TYPES = {3, 9, 10}   # Network, NewCredentials, RemoteInteractive (RDP)
_CRITICAL_LOGON_TYPES = set()


def _severity_for_logon(base: str, raw: dict[str, Any]) -> str:
    logon_type = raw.get("LogonType") or raw.get("logon_type")
    try:
        logon_type = int(logon_type) if logon_type is not None else None
    except (ValueError, TypeError):
        logon_type = None
    if logon_type in _HIGH_LOGON_TYPES and base == "low":
        return "medium"
    return base


def parse(raw: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw Windows Security event dict into a UEM event dict."""
    raw_data = raw.get("raw_data", raw)  # accept both wrapped and flat
    event_id_val = raw_data.get("EventID") or raw_data.get("event_id_win")

    try:
        event_id_int = int(event_id_val) if event_id_val is not None else 0
    except (ValueError, TypeError):
        event_id_int = 0

    event_type, base_severity = _EVENT_MAP.get(event_id_int, ("authentication", "low"))

    # Refine severity based on LogonType for auth events
    if event_type == "authentication":
        base_severity = _severity_for_logon(base_severity, raw_data)

    # Extract entities — check raw_data first, then fall back to a pre-supplied entities dict.
    pre_entities: dict = raw.get("entities") or {}
    entities: dict[str, str] = {}
    for uem_field, raw_fields in [
        ("user",           ["SubjectUserName", "TargetUserName", "user"]),
        ("host",           ["WorkstationName", "ComputerName", "host"]),
        ("ip_source",      ["IpAddress", "ip_source"]),
        ("ip_destination", ["ip_destination"]),
        ("process",        ["NewProcessName", "ProcessName", "process"]),
        ("domain",         ["SubjectDomainName", "TargetDomainName", "domain"]),
    ]:
        for field in raw_fields:
            val = raw_data.get(field)
            if val and val not in ("-", "–", ""):
                entities[uem_field] = str(val)
                break
        else:
            fallback = pre_entities.get(uem_field)
            if fallback and str(fallback) not in ("-", "–", ""):
                entities[uem_field] = str(fallback)

    return make_event(
        source_system="WindowsSecurity",
        event_type=event_type,
        severity=base_severity,
        entities=entities or None,
        raw_data=raw_data,
        tags=raw.get("tags", []),
        relationships=raw.get("relationships", []),
        event_id=raw.get("event_id") or str(uuid.uuid4()),
    )
