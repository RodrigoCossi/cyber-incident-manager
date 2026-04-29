"""
Sysmon (System Monitor) event parser.
Maps raw Sysmon events to UEM format based on EventID.
"""
from __future__ import annotations
import uuid
from typing import Any

from shared.uem import make_event

# EventID → event_type
_EVENT_TYPE_MAP: dict[int, str] = {
    1:  "process_creation",    # Process Create
    2:  "file_operation",      # File creation time changed
    3:  "network_connection",  # Network connection
    5:  "process_creation",    # Process terminated
    7:  "file_operation",      # Image loaded
    8:  "credential_access",   # CreateRemoteThread
    10: "credential_access",   # ProcessAccess (LSASS dump)
    11: "file_operation",      # FileCreate
    12: "file_operation",      # RegistryEvent (object create/delete)
    13: "file_operation",      # RegistryEvent (value set)
    15: "file_operation",      # FileCreateStreamHash
    22: "network_connection",  # DNSEvent
    23: "file_operation",      # FileDelete
}

# Suspicious command-line substrings that raise severity
_SUSPICIOUS_CMDLINE = [
    "mimikatz", "procdump", "lsass", "sekurlsa",
    "invoke-expression", "iex ", "encodedcommand",
    "-enc ", "downloadstring", "bypass", "rundll32",
    "regsvr32", "certutil", "bitsadmin",
]

# LSASS access rights that indicate credential dumping
_LSASS_DUMP_ACCESS = {0x1fffff, 0x1010, 0x1038, 0x143a}


def _severity_for_process(raw: dict[str, Any]) -> str:
    cmdline = (raw.get("CommandLine") or raw.get("command_line") or "").lower()
    image = (raw.get("Image") or raw.get("image") or "").lower()
    if any(kw in cmdline for kw in _SUSPICIOUS_CMDLINE):
        return "high"
    if any(kw in image for kw in ["mimikatz", "procdump"]):
        return "critical"
    return "low"


def _severity_for_process_access(raw: dict[str, Any]) -> str:
    target = (raw.get("TargetImage") or raw.get("target_image") or "").lower()
    granted = raw.get("GrantedAccess") or raw.get("granted_access") or ""
    if "lsass" in target:
        try:
            access_int = int(str(granted), 16) if isinstance(granted, str) else int(granted)
            if access_int in _LSASS_DUMP_ACCESS or access_int >= 0x1fffff:
                return "critical"
        except (ValueError, TypeError):
            pass
        return "high"
    return "medium"


def _severity_for_network(raw: dict[str, Any]) -> str:
    dst_port = raw.get("DestinationPort") or raw.get("dst_port") or 0
    try:
        dst_port = int(dst_port)
    except (ValueError, TypeError):
        dst_port = 0
    # Common C2/exfil ports
    if dst_port in {4444, 8080, 8443, 1080, 9001}:
        return "high"
    return "low"


def parse(raw: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw Sysmon event dict into a UEM event dict."""
    raw_data = raw.get("raw_data", raw)
    event_id_val = raw_data.get("EventID") or raw_data.get("SysmonEventID")

    try:
        event_id_int = int(event_id_val) if event_id_val is not None else 1
    except (ValueError, TypeError):
        event_id_int = 1

    event_type = _EVENT_TYPE_MAP.get(event_id_int, "process_creation")

    # Determine severity
    if event_id_int in (1, 5):
        severity = _severity_for_process(raw_data)
    elif event_id_int == 10:
        severity = _severity_for_process_access(raw_data)
    elif event_id_int in (3, 22):
        severity = _severity_for_network(raw_data)
    else:
        severity = "low"

    # Extract entities — check raw_data first, then fall back to a pre-supplied entities dict.
    pre_entities: dict = raw.get("entities") or {}
    entities: dict[str, str] = {}
    for uem_field, raw_fields in [
        ("process",        ["Image", "SourceImage", "ParentImage"]),
        ("user",           ["User", "SubjectUserName"]),
        ("host",           ["Computer", "Hostname", "host"]),
        ("ip_source",      ["SourceIp", "SourceAddress", "ip_source"]),
        ("ip_destination", ["DestinationIp", "DestinationAddress", "ip_destination"]),
        ("file",           ["TargetFilename", "ImageLoaded", "file"]),
    ]:
        for field in raw_fields:
            val = raw_data.get(field)
            if val and val not in ("-", ""):
                entities[uem_field] = str(val)
                break
        else:
            fallback = pre_entities.get(uem_field)
            if fallback and str(fallback) not in ("-", ""):
                entities[uem_field] = str(fallback)

    return make_event(
        source_system="Sysmon",
        event_type=event_type,
        severity=severity,
        entities=entities or None,
        raw_data=raw_data,
        tags=raw.get("tags", []),
        relationships=raw.get("relationships", []),
        event_id=raw.get("event_id") or str(uuid.uuid4()),
    )
