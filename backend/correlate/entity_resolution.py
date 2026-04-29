"""Entity resolution for the Correlation Agent (S2-A1).

Extracts unique entities from UEM events, normalises identifiers across
log sources, and assigns stable deterministic vertex IDs for Cosmos DB Gremlin.

Normalisation rules
-------------------
* Hostnames: strip FQDN suffix and lowercase  → 'WS-042.acme.local' → 'ws-042'
* Usernames: strip domain prefix/suffix        → 'DOMAIN\\user', 'user@domain.com' → 'user'
* IP addresses: strip whitespace               → exact string match after strip
* Processes: keyed by (host, name, event_id)  → short SHA-1 hash
* Files: keyed by normalised lowercase path    → short SHA-1 hash
* Alerts: one vertex per UEM event_id
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from typing import Any

logger = logging.getLogger(__name__)

# Type alias: maps vertex_id → property dict
EntityMap = dict[str, dict[str, Any]]


# ------------------------------------------------------------------
# Normalisation helpers
# ------------------------------------------------------------------

def _norm_hostname(raw: str) -> str:
    """Lowercase and strip FQDN suffix: 'WS-042.acme.local' → 'ws-042'."""
    return raw.strip().lower().split(".")[0]


def _norm_username(raw: str) -> str:
    """Strip domain decoration from usernames.

    'DOMAIN\\\\user' → 'user'
    'user@domain.com' → 'user'
    """
    raw = raw.strip().lower()
    if "\\" in raw:
        return raw.split("\\")[-1]
    if "@" in raw:
        return raw.split("@")[0]
    return raw


def _norm_ip(raw: str) -> str:
    return (raw or "").strip()


def _is_private_ip(ip: str) -> bool:
    """Return True for RFC-1918 / loopback / link-local addresses."""
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) >= 2:
            try:
                return 16 <= int(parts[1]) <= 31
            except ValueError:
                pass
    private = ("10.", "192.168.", "127.", "169.254.", "::1", "fc", "fd")
    return any(ip.startswith(p) for p in private)


def _sha1_short(text: str, length: int = 12) -> str:
    return hashlib.sha1(text.encode()).hexdigest()[:length]


def _vertex_id(entity_type: str, canonical_key: str) -> str:
    """Build a deterministic vertex ID from entity type and canonical key."""
    return f"{entity_type.lower()}-{canonical_key}"


# ------------------------------------------------------------------
# Per-entity extractors
# ------------------------------------------------------------------

def _extract_users(events: list[dict]) -> EntityMap:
    users: EntityMap = {}
    for evt in events:
        entities = evt.get("entities")
        if not isinstance(entities, dict):
            if entities is not None:
                logger.warning("Skipping event %s: 'entities' is not a dict (%s)", evt.get("event_id"), type(entities).__name__)
            continue
        raw_user = entities.get("user")
        if not raw_user:
            continue
        norm = _norm_username(raw_user)
        vid = _vertex_id("user", norm)
        if vid not in users:
            users[vid] = {"id": vid, "username": norm, "raw_username": raw_user}
    return users


def _extract_hosts(events: list[dict]) -> EntityMap:
    hosts: EntityMap = {}
    for evt in events:
        ents = evt.get("entities")
        if not isinstance(ents, dict):
            continue
        raw_host = ents.get("host")
        if not raw_host:
            continue
        norm = _norm_hostname(raw_host)
        vid = _vertex_id("host", norm)
        if vid not in hosts:
            hosts[vid] = {"id": vid, "hostname": norm, "raw_hostname": raw_host}
        # Capture a representative IP for the host when available
        for ip_field in ("ip_source", "ip_destination"):
            ip = ents.get(ip_field)
            if ip and "ip_address" not in hosts[vid] and not _is_private_ip(_norm_ip(ip)):
                hosts[vid]["ip_address"] = _norm_ip(ip)
    return hosts


def _extract_ips(events: list[dict]) -> EntityMap:
    ips: EntityMap = {}
    for evt in events:
        ents = evt.get("entities") or {}
        for field in ("ip_source", "ip_destination"):
            raw_ip = ents.get(field)
            if not raw_ip:
                continue
            norm = _norm_ip(raw_ip)
            vid = _vertex_id("ip", norm)
            if vid not in ips:
                ips[vid] = {
                    "id": vid,
                    "address": norm,
                    "is_external": str(not _is_private_ip(norm)),
                }
    return ips


def _extract_processes(events: list[dict]) -> EntityMap:
    processes: EntityMap = {}
    for evt in events:
        if evt.get("event_type") != "process_creation":
            continue
        ents = evt.get("entities") or {}
        raw_process = ents.get("process")
        if not raw_process:
            continue
        raw_host = ents.get("host") or "unknown"
        norm_host = _norm_hostname(raw_host)
        # Each process_creation event → distinct process vertex
        event_id = evt.get("event_id") or str(uuid.uuid4())
        proc_key = f"{norm_host}:{raw_process}:{event_id}"
        vid = _vertex_id("process", _sha1_short(proc_key))

        props: dict[str, Any] = {
            "id": vid,
            "name": raw_process,
            "host": norm_host,
            "event_id": event_id,
            "timestamp": evt.get("timestamp", ""),
        }
        raw = evt.get("raw_data") or {}
        if raw.get("ProcessId"):
            props["pid"] = str(raw["ProcessId"])
        if raw.get("CommandLine"):
            props["command_line"] = str(raw["CommandLine"])[:500]
        if raw.get("ParentProcessName"):
            props["parent_process"] = str(raw["ParentProcessName"])

        processes[vid] = props
    return processes


def _extract_files(events: list[dict]) -> EntityMap:
    files: EntityMap = {}
    for evt in events:
        if evt.get("event_type") != "file_operation":
            continue
        raw_file = (evt.get("entities") or {}).get("file")
        if not raw_file:
            continue
        norm = raw_file.strip().lower()
        vid = _vertex_id("file", _sha1_short(norm))
        if vid not in files:
            name = norm.replace("\\", "/").split("/")[-1]
            files[vid] = {"id": vid, "path": raw_file, "name": name}
    return files


def _extract_alerts(events: list[dict]) -> EntityMap:
    alerts: EntityMap = {}
    for evt in events:
        if evt.get("event_type") != "alert":
            continue
        event_id = evt.get("event_id") or str(uuid.uuid4())
        vid = _vertex_id("alert", event_id)
        raw = evt.get("raw_data") or {}
        alerts[vid] = {
            "id": vid,
            "alert_id": event_id,
            "title": str(raw.get("AlertTitle") or raw.get("title") or "Unknown Alert")[:300],
            "severity": evt.get("severity", "medium"),
            "source_system": evt.get("source_system", ""),
        }
    return alerts


# ------------------------------------------------------------------
# Public API
# ------------------------------------------------------------------

def resolve_entities(events: list[dict[str, Any]]) -> dict[str, EntityMap]:
    """Extract and resolve all unique entities from a UEM event batch.

    Single-pass implementation: iterates the events list once and populates all
    six entity maps simultaneously, avoiding the previous 6-scan overhead.

    Returns a dict keyed by vertex label:
    {
        "User":    {vertex_id: properties, ...},
        "Host":    {...},
        "IP":      {...},
        "Process": {...},
        "File":    {...},
        "Alert":   {...},
    }
    """
    users: EntityMap = {}
    hosts: EntityMap = {}
    ips: EntityMap = {}
    processes: EntityMap = {}
    files: EntityMap = {}
    alerts: EntityMap = {}

    for evt in events:
        event_type = evt.get("event_type", "")
        ents = evt.get("entities")
        if not isinstance(ents, dict):
            if ents is not None:
                logger.warning(
                    "Skipping event %s: 'entities' is not a dict (%s)",
                    evt.get("event_id"), type(ents).__name__,
                )
            ents = {}

        # --- User ---
        raw_user = ents.get("user")
        if raw_user:
            norm = _norm_username(raw_user)
            vid = _vertex_id("user", norm)
            if vid not in users:
                users[vid] = {"id": vid, "username": norm, "raw_username": raw_user}

        # --- Host ---
        raw_host = ents.get("host")
        if raw_host:
            norm_host = _norm_hostname(raw_host)
            vid = _vertex_id("host", norm_host)
            if vid not in hosts:
                hosts[vid] = {"id": vid, "hostname": norm_host, "raw_hostname": raw_host}
            # Capture a representative external IP for the host
            for ip_field in ("ip_source", "ip_destination"):
                ip = ents.get(ip_field)
                if ip and "ip_address" not in hosts[vid] and not _is_private_ip(_norm_ip(ip)):
                    hosts[vid]["ip_address"] = _norm_ip(ip)

        # --- IP ---
        for ip_field in ("ip_source", "ip_destination"):
            raw_ip = ents.get(ip_field)
            if raw_ip:
                norm_ip = _norm_ip(raw_ip)
                vid = _vertex_id("ip", norm_ip)
                if vid not in ips:
                    ips[vid] = {
                        "id": vid,
                        "address": norm_ip,
                        "is_external": str(not _is_private_ip(norm_ip)),
                    }

        # --- Process (process_creation events only) ---
        if event_type == "process_creation":
            raw_process = ents.get("process")
            if raw_process:
                norm_ph = _norm_hostname(ents.get("host") or "unknown")
                event_id = evt.get("event_id") or str(uuid.uuid4())
                proc_key = f"{norm_ph}:{raw_process}:{event_id}"
                vid = _vertex_id("process", _sha1_short(proc_key))
                raw = evt.get("raw_data") or {}
                props: dict[str, Any] = {
                    "id": vid,
                    "name": raw_process,
                    "host": norm_ph,
                    "event_id": event_id,
                    "timestamp": evt.get("timestamp", ""),
                }
                if raw.get("ProcessId"):
                    props["pid"] = str(raw["ProcessId"])
                if raw.get("CommandLine"):
                    props["command_line"] = str(raw["CommandLine"])[:500]
                if raw.get("ParentProcessName"):
                    props["parent_process"] = str(raw["ParentProcessName"])
                processes[vid] = props

        # --- File (file_operation events only) ---
        elif event_type == "file_operation":
            raw_file = ents.get("file")
            if raw_file:
                norm_f = raw_file.strip().lower()
                vid = _vertex_id("file", _sha1_short(norm_f))
                if vid not in files:
                    name = norm_f.replace("\\", "/").split("/")[-1]
                    files[vid] = {"id": vid, "path": raw_file, "name": name}

        # --- Alert (alert events only) ---
        elif event_type == "alert":
            event_id = evt.get("event_id") or str(uuid.uuid4())
            vid = _vertex_id("alert", event_id)
            raw = evt.get("raw_data") or {}
            alerts[vid] = {
                "id": vid,
                "alert_id": event_id,
                "title": str(raw.get("AlertTitle") or raw.get("title") or "Unknown Alert")[:300],
                "severity": evt.get("severity", "medium"),
                "source_system": evt.get("source_system", ""),
            }

    return {
        "User":    users,
        "Host":    hosts,
        "IP":      ips,
        "Process": processes,
        "File":    files,
        "Alert":   alerts,
    }


def vertex_id_for(entity_field: str, raw_value: str) -> str | None:
    """Return the deterministic vertex ID for a UEM entity field value.

    entity_field must be one of: 'user', 'host', 'ip_source', 'ip_destination', 'file'.
    Returns None for unknown fields or empty values.
    """
    if not raw_value:
        return None
    if entity_field == "user":
        return _vertex_id("user", _norm_username(raw_value))
    if entity_field == "host":
        return _vertex_id("host", _norm_hostname(raw_value))
    if entity_field in ("ip_source", "ip_destination"):
        return _vertex_id("ip", _norm_ip(raw_value))
    if entity_field == "file":
        return _vertex_id("file", _sha1_short(raw_value.strip().lower()))
    return None
