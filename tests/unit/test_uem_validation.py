import pytest
import jsonschema

from backend.shared.uem import (
    validate_event,
    validate_batch,
    is_valid_event,
    assign_correlation_id,
    make_event,
)

VALID_EVENT = {
    "event_id": "550e8400-e29b-41d4-a716-446655440000",
    "timestamp": "2026-04-16T09:00:00Z",
    "source_system": "Sysmon",
    "event_type": "process_creation",
    "severity": "high",
}


def test_validate_event_passes_for_valid():
    validate_event(VALID_EVENT)


def test_validate_event_raises_for_missing_required_field():
    bad = {k: v for k, v in VALID_EVENT.items() if k != "severity"}
    with pytest.raises(jsonschema.ValidationError):
        validate_event(bad)


def test_validate_event_raises_for_invalid_enum():
    bad = {**VALID_EVENT, "source_system": "UnknownSource"}
    with pytest.raises(jsonschema.ValidationError):
        validate_event(bad)


def test_is_valid_event_true():
    assert is_valid_event(VALID_EVENT) is True


def test_is_valid_event_false():
    assert is_valid_event({"event_id": "x"}) is False


def test_validate_batch_returns_errors_only_for_invalid():
    events = [
        VALID_EVENT,
        {"event_id": "bad", "timestamp": "2026-04-16T09:00:00Z"},  # missing required fields
    ]
    errors = validate_batch(events)
    assert len(errors) == 1
    assert errors[0]["index"] == 1


def test_validate_batch_empty_list():
    assert validate_batch([]) == []


def test_assign_correlation_id_stamps_all_events():
    events = [dict(VALID_EVENT), dict(VALID_EVENT)]
    cid = assign_correlation_id(events, "test-cid")
    assert all(e["correlation_id"] == "test-cid" for e in events)
    assert cid == "test-cid"


def test_assign_correlation_id_generates_uuid_when_none():
    events = [dict(VALID_EVENT)]
    cid = assign_correlation_id(events)
    assert len(cid) == 36  # UUID v4 format
    assert events[0]["correlation_id"] == cid


def test_make_event_produces_valid_uem():
    event = make_event(
        source_system="WindowsSecurity",
        event_type="authentication",
        severity="medium",
        entities={"user": "jdoe", "host": "WS-042"},
        raw_data={"EventID": 4624},
    )
    validate_event(event)
    assert event["source_system"] == "WindowsSecurity"
    assert event["entities"]["user"] == "jdoe"


def test_make_event_optional_fields_absent_when_not_provided():
    event = make_event("Sysmon", "process_creation", "low")
    assert "tags" not in event
    assert "relationships" not in event
    assert "entities" not in event
