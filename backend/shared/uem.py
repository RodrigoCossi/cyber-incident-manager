"""
Unified Event Model (UEM) validation and parsing helpers.
Defined in Sprint 1 task S1-A2.
"""
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema

# contracts/ is copied into backend/ for deployment; go up 1 level (shared → backend → contracts)
_SCHEMA_PATH = Path(__file__).parent.parent / "contracts" / "unified-event-model.schema.json"
_schema: dict | None = None


def _get_schema() -> dict:
    global _schema
    if _schema is None:
        _schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    return _schema


def validate_event(event: dict[str, Any]) -> None:
    """Validate a single event dict against the UEM schema.

    Raises jsonschema.ValidationError if the event is invalid.
    """
    jsonschema.validate(instance=event, schema=_get_schema())


def validate_batch(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate a list of events. Returns a list of dicts with keys
    'index', 'event_id', and 'error' for every event that fails validation.
    """
    errors = []
    for i, event in enumerate(events):
        try:
            validate_event(event)
        except jsonschema.ValidationError as exc:
            errors.append({
                "index": i,
                "event_id": event.get("event_id", "<unknown>"),
                "error": exc.message,
            })
    return errors


def is_valid_event(event: dict[str, Any]) -> bool:
    """Return True if the event conforms to the UEM schema, False otherwise."""
    try:
        validate_event(event)
        return True
    except jsonschema.ValidationError:
        return False


def assign_correlation_id(events: list[dict[str, Any]], correlation_id: str | None = None) -> str:
    """Stamp every event in the list with a shared correlation_id.

    Generates a new UUID v4 if none is provided. Returns the correlation_id used.
    """
    cid = correlation_id or str(uuid.uuid4())
    for event in events:
        event["correlation_id"] = cid
    return cid


def make_event(
    source_system: str,
    event_type: str,
    severity: str,
    entities: dict[str, str] | None = None,
    raw_data: dict[str, Any] | None = None,
    tags: list[str] | None = None,
    relationships: list[dict[str, str]] | None = None,
    timestamp: datetime | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    """Build a minimal valid UEM event dict.

    All required fields are populated automatically when not supplied.
    The caller is responsible for setting source-specific fields in raw_data.
    """
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": (timestamp or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_system": source_system,
        "event_type": event_type,
        "severity": severity,
        **({"entities": entities} if entities else {}),
        **({"raw_data": raw_data} if raw_data is not None else {}),
        **({"tags": tags} if tags is not None else {}),
        **({"relationships": relationships} if relationships is not None else {}),
    }
