"""LLM chain-reasoning for ambiguous event clusters (S2-A3).

This module is the second layer of the hybrid correlation strategy:

  Layer 1 (S2-A2): Deterministic rules catch well-known attack patterns
                   with confidence=1.0 (lateral movement, credential dump, etc.)

  Layer 2 (this):  For clusters of ≥2 events that matched NO rule, ask GPT-4o
                   whether the events form a coordinated attack chain. GPT-4o can
                   reason about novel TTPs and unusual event combinations that
                   static rules cannot express.

Public API
----------
find_ambiguous_clusters(clusters, rule_chains) → list[EventCluster]
    Identify clusters whose events were not covered by any rule-based chain.

reason_ambiguous_clusters(clusters, client=None) → list[Chain]
    Call GPT-4o for each ambiguous cluster and return detected Chain objects.
    Errors per cluster are caught and logged — the function is non-fatal.
"""
from __future__ import annotations

import json
import logging
import uuid
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from shared.openai_client import OpenAIClient

from .time_window import Chain, EventCluster

logger = logging.getLogger(__name__)

_MIN_CONFIDENCE: float = 0.4
_MAX_EVENTS_IN_PROMPT: int = 20  # avoid prompt overflows for large clusters

_SYSTEM_PROMPT = """You are a senior cybersecurity incident analyst specialising in threat hunting
and attack-chain reconstruction. You will receive a cluster of security events that a
rule-based detection engine could not classify.

Your task: determine whether the events form a coordinated attack chain (multi-step intrusion).

Respond with a single JSON object — no prose outside the JSON — with exactly these fields:
  is_attack_chain  boolean   true if the events form a coordinated attack chain
  confidence       float     0.0–1.0 (how certain you are; ≥0.4 required to raise an alert)
  chain_type       string    short snake_case label (e.g. "initial_access_then_execution")
  rationale        string    ≤500 chars: why you believe this is (or is not) an attack chain
  mitre_tags       array     MITRE ATT&CK technique IDs (e.g. ["T1078", "T1059"])
  event_ids        array     IDs of the events that are part of the chain (subset or all)

Set is_attack_chain to false and confidence < 0.4 for benign or inconclusive activity.
Only include event_ids that actually contribute to the chain."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _summarise_event(evt: dict[str, Any]) -> dict[str, Any]:
    """Return a compact, prompt-friendly summary of a UEM event."""
    ents = evt.get("entities") or {}
    raw = evt.get("raw_data") or {}
    summary: dict[str, Any] = {
        "event_id": evt.get("event_id", ""),
        "timestamp": evt.get("timestamp", ""),
        "source_system": evt.get("source_system", ""),
        "event_type": evt.get("event_type", ""),
        "severity": evt.get("severity", ""),
    }
    # Include non-empty entity fields only
    entity_fields = {k: v for k, v in ents.items() if v}
    if entity_fields:
        summary["entities"] = entity_fields
    # Include a handful of informative raw fields
    for field in ("EventID", "CommandLine", "Image", "TargetFilename",
                  "DestinationIp", "DestinationPort", "AlertTitle", "AlertSeverity",
                  "action", "bytes_sent", "LogonType"):
        if raw.get(field) is not None:
            summary.setdefault("raw", {})[field] = raw[field]
    return summary


def _build_user_message(cluster: EventCluster) -> str:
    """Serialize the cluster events into a compact JSON message for GPT-4o."""
    events = cluster.events[:_MAX_EVENTS_IN_PROMPT]
    summaries = [_summarise_event(e) for e in events]
    skipped = len(cluster.events) - len(events)
    payload: dict[str, Any] = {
        "cluster_id": cluster.cluster_id,
        "event_count": len(cluster.events),
        "events": summaries,
    }
    if skipped:
        payload["note"] = f"{skipped} additional events omitted for brevity."
    return json.dumps(payload, indent=2, default=str)


def _extract_anchor_vids(cluster: EventCluster) -> tuple[str, str]:
    """Return (anchor_from_vid, anchor_to_vid) from the first/last events."""
    def _primary_vid(evt: dict[str, Any]) -> str:
        ents = evt.get("entities") or {}
        host = ents.get("host")
        user = ents.get("user")
        ip = ents.get("ip_source") or ents.get("ip_destination")
        if host:
            return f"host-{host.strip().lower().split('.')[0]}"
        if user:
            local_part = user.strip().lower().split('@')[0].split('\\')[-1]
            return f"user-{local_part}"
        if ip:
            return f"ip-{ip.strip()}"
        return f"event-{evt.get('event_id', str(uuid.uuid4()))}"

    first_vid = _primary_vid(cluster.events[0])
    last_vid = _primary_vid(cluster.events[-1])
    # Ensure anchors are distinct for the graph edge
    if first_vid == last_vid and len(cluster.events) > 1:
        last_vid = _primary_vid(cluster.events[-1]) + "-target"
    return first_vid, last_vid


# ---------------------------------------------------------------------------
# Core reasoning logic
# ---------------------------------------------------------------------------

def _reason_cluster(cluster: EventCluster, client: Any) -> Chain | None:
    """Ask GPT-4o to analyse one ambiguous cluster.

    Returns a Chain if an attack chain is detected with confidence ≥ 0.4,
    or None if the cluster is benign / inconclusive.
    """
    user_message = _build_user_message(cluster)
    raw_response = client.chat(
        system_prompt=_SYSTEM_PROMPT,
        user_message=user_message,
        temperature=0.2,
        response_format={"type": "json_object"},
    )

    try:
        result = json.loads(raw_response)
    except json.JSONDecodeError as exc:
        logger.warning(
            "GPT-4o returned non-JSON for cluster %s: %s — raw: %.200r",
            cluster.cluster_id, exc, raw_response,
        )
        return None

    is_chain: bool = bool(result.get("is_attack_chain", False))
    confidence: float = float(result.get("confidence", 0.0))

    if not is_chain or confidence < _MIN_CONFIDENCE:
        logger.debug(
            "Cluster %s: LLM did not flag as attack chain (is_chain=%s, confidence=%.2f)",
            cluster.cluster_id, is_chain, confidence,
        )
        return None

    chain_type: str = str(result.get("chain_type") or "llm_detected_chain")
    rationale: str = str(result.get("rationale") or "")[:500]
    mitre_tags: list[str] = [str(t) for t in (result.get("mitre_tags") or [])]
    event_ids: list[str] = [str(e) for e in (result.get("event_ids") or [])]

    # Fall back to all cluster event IDs if LLM didn't specify
    if not event_ids:
        event_ids = [e["event_id"] for e in cluster.events if e.get("event_id")]

    anchor_from, anchor_to = _extract_anchor_vids(cluster)

    chain = Chain(
        chain_id=str(uuid.uuid4()),
        chain_type=chain_type,
        event_ids=event_ids,
        confidence=confidence,
        rationale=rationale,
        mitre_tags=mitre_tags,
        anchor_from=anchor_from,
        anchor_to=anchor_to,
    )

    logger.info(
        "LLM chain detected: %s (cluster=%s, confidence=%.2f, mitre=%s)",
        chain_type, cluster.cluster_id, confidence, mitre_tags,
    )
    return chain


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def find_ambiguous_clusters(
    clusters: list[EventCluster],
    rule_chains: list[Chain],
) -> list[EventCluster]:
    """Return clusters with ≥2 events not covered by any rule-based chain.

    A cluster is "covered" if at least one of its event IDs appears in any
    rule-based Chain. Clusters where no event participated in a rule chain
    are considered ambiguous and passed to the LLM layer.
    """
    covered_event_ids: set[str] = {eid for c in rule_chains for eid in c.event_ids}

    ambiguous: list[EventCluster] = []
    for cluster in clusters:
        if len(cluster.events) < 2:
            continue
        cluster_event_ids = {e.get("event_id") for e in cluster.events if e.get("event_id")}
        if not cluster_event_ids & covered_event_ids:
            ambiguous.append(cluster)

    logger.info(
        "find_ambiguous_clusters: %d/%d clusters are ambiguous (uncovered by rules)",
        len(ambiguous), len(clusters),
    )
    return ambiguous


def reason_ambiguous_clusters(
    clusters: list[EventCluster],
    client: Any = None,
) -> list[Chain]:
    """Call GPT-4o to reason about each ambiguous cluster.

    For each cluster, calls _reason_cluster(). Exceptions are caught per
    cluster and logged — a failure on one cluster does not abort the others.

    Args:
        clusters: Output of find_ambiguous_clusters().
        client:   Optional pre-built OpenAIClient (injected in tests / reuse).
                  If None, a new client is constructed from environment settings.

    Returns:
        List of Chain objects where GPT-4o detected an attack chain
        with confidence ≥ 0.4.
    """
    if not clusters:
        return []

    if client is None:
        from shared.openai_client import OpenAIClient  # lazy import — avoids azure SDK at load time
        client = OpenAIClient()

    results: list[Chain] = []
    for cluster in clusters:
        try:
            chain = _reason_cluster(cluster, client)
            if chain is not None:
                results.append(chain)
        except Exception as exc:
            logger.warning(
                "LLM reasoning failed for cluster %s: %s",
                cluster.cluster_id, exc,
            )

    logger.info(
        "reason_ambiguous_clusters: %d/%d clusters produced LLM chains",
        len(results), len(clusters),
    )
    return results
