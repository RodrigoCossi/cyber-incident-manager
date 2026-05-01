"""
Microsoft Entra ID (Azure AD) sign-in log parser.
Maps Entra sign-in and Identity Protection alert fields to UEM format.
"""
from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import Any

from shared.uem import make_event

# Entra riskLevel → UEM base severity
_RISK_SEVERITY: dict[str, str] = {
    "none":   "low",
    "low":    "low",
    "medium": "medium",
    "high":   "high",
}

# resourceDisplayName keywords that indicate file/data access rather than plain auth
_FILE_ACCESS_KEYWORDS = ("sharepoint", "onedrive", "blob", "storage")


def _derive_severity(raw_data: dict[str, Any]) -> str:
    risk = (raw_data.get("riskLevel") or "none").lower()
    severity = _RISK_SEVERITY.get(risk, "low")

    status = raw_data.get("status") or {}
    error_code = status.get("errorCode", -1)
    success = (error_code == 0)

    # Successful sign-in with high risk = most dangerous signal → critical
    if success and severity == "high":
        return "critical"

    # Successful sign-in where Conditional Access was bypassed/not applied → elevate
    if success and raw_data.get("conditionalAccessStatus") == "notApplied" and severity in ("medium", "high"):
        return "high"

    return severity


def _derive_event_type(raw_data: dict[str, Any]) -> str:
    # Identity Protection risk alert
    if raw_data.get("alertType") == "IdentityProtection":
        return "alert"

    # SharePoint / OneDrive / Blob data access
    resource = (raw_data.get("resourceDisplayName") or "").lower()
    if any(kw in resource for kw in _FILE_ACCESS_KEYWORDS):
        return "file_operation"

    return "authentication"


def parse(raw: dict[str, Any]) -> dict[str, Any]:
    """Parse a raw Entra ID sign-in or Identity Protection event into a UEM event dict."""
    raw_data = raw.get("raw_data", raw)

    severity = _derive_severity(raw_data)
    event_type = _derive_event_type(raw_data)

    # Extract entities
    entities: dict[str, str] = {}
    for uem_field, raw_fields in [
        ("user",      ["userPrincipalName", "userDisplayName", "user"]),
        ("ip_source", ["ipAddress", "ip_source"]),
        ("domain",    ["domain"]),
    ]:
        for field in raw_fields:
            val = raw_data.get(field)
            if val and val not in ("-", ""):
                entities[uem_field] = str(val)
                break

    # Prefer timestamp embedded in the raw event over the outer wrapper
    ts_str = (
        raw_data.get("createdDateTime")
        or raw_data.get("detectedDateTime")
        or raw.get("timestamp")
    )
    timestamp: datetime | None = None
    if ts_str:
        try:
            timestamp = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            timestamp = None

    return make_event(
        source_system="EntraID",
        event_type=event_type,
        severity=severity,
        entities=entities or None,
        raw_data=raw_data,
        tags=raw.get("tags", []),
        relationships=raw.get("relationships", []),
        event_id=raw.get("event_id") or str(uuid.uuid4()),
        timestamp=timestamp,
    )
