"""
Parser dispatcher for the Ingestion Agent.
Routes raw log events to the correct source-specific parser based on source_system.
"""
from __future__ import annotations
from typing import Any, Callable

from . import windows_security, sysmon, defender, firewall

# Maps source_system value → parser module's parse() function
PARSERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "WindowsSecurity":      windows_security.parse,
    "Sysmon":               sysmon.parse,
    "DefenderForEndpoint":  defender.parse,
    "Firewall":             firewall.parse,
}


def parse_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a raw log dict to the correct parser.

    Looks up source_system in the raw dict (or inside raw_data if the event
    is already partially normalized). Returns a UEM-compliant event dict.

    Raises:
        ValueError: if source_system is missing or no parser is registered for it.
    """
    source = (
        raw.get("source_system")
        or (raw.get("raw_data") or {}).get("source_system")
        or (raw.get("raw_data") or {}).get("SourceSystem")
    )

    if not source:
        raise ValueError("Cannot determine source_system from raw event: missing 'source_system' field")

    parser = PARSERS.get(source)
    if parser is None:
        raise ValueError(
            f"No parser registered for source_system={source!r}. "
            f"Supported sources: {list(PARSERS)}"
        )

    return parser(raw)


__all__ = ["parse_event", "PARSERS"]
