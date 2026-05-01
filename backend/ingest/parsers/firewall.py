"""
Firewall event parser.
Maps raw firewall log entries to UEM format.
Severity is derived from action, destination port, and bytes_sent (exfil detection).
"""
from __future__ import annotations
import uuid
from typing import Any

from shared.uem import make_event

# Bytes thresholds for exfiltration detection
_EXFIL_CRITICAL_BYTES = 100 * 1024 * 1024   # 100 MB
_EXFIL_HIGH_BYTES = 10 * 1024 * 1024        # 10 MB

# Ports commonly associated with C2 / tunnelling
_SUSPICIOUS_DST_PORTS = {4444, 8080, 8443, 1080, 9001, 1337}

# Known Tor exit node prefixes (simple heuristic)
_TOR_PREFIXES = {"185.220.", "185.100.", "51.158.", "199.249."}


def _is_tor_ip(ip: str) -> bool:
    return any(ip.startswith(prefix) for prefix in _TOR_PREFIXES)


def _severity(raw: dict[str, Any]) -> str:
    action = (raw.get("action") or "").lower()
    bytes_sent = raw.get("bytes_sent") or 0
    dst_port = raw.get("dst_port") or raw.get("destination_port") or 0
    src_ip = raw.get("src_ip") or raw.get("source_ip") or ""
    dst_ip = raw.get("dst_ip") or raw.get("destination_ip") or ""

    try:
        bytes_sent = int(bytes_sent)
        dst_port = int(dst_port)
    except (ValueError, TypeError):
        bytes_sent = 0
        dst_port = 0

    if bytes_sent >= _EXFIL_CRITICAL_BYTES:
        return "critical"
    if bytes_sent >= _EXFIL_HIGH_BYTES:
        return "high"
    if action == "block":
        return "medium"
    if dst_port in _SUSPICIOUS_DST_PORTS:
        return "high"
    if _is_tor_ip(src_ip) or _is_tor_ip(dst_ip):
        return "high"
    return "low"


def parse(raw: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw firewall log dict into a UEM event dict."""
    raw_data = raw.get("raw_data", raw)

    severity = _severity(raw_data)

    # Extract entities — check raw_data first, then fall back to a pre-supplied entities dict.
    pre_entities: dict = raw.get("entities") or {}
    entities: dict[str, str] = {}
    for uem_field, raw_fields in [
        ("ip_source",      ["src_ip", "source_ip", "SourceIP"]),
        ("ip_destination", ["dst_ip", "destination_ip", "DestinationIP"]),
        ("host",           ["hostname", "host", "DeviceName"]),
        ("user",           ["user", "UserName"]),
        ("domain",         ["dst_domain", "domain", "DestinationFQDN"]),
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
        source_system="Firewall",
        event_type="network_connection",
        severity=severity,
        entities=entities or None,
        raw_data=raw_data,
        tags=raw.get("tags", []),
        relationships=raw.get("relationships", []),
        event_id=raw.get("event_id") or str(uuid.uuid4()),
    )
