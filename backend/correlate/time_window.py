"""Time-window clustering and rule-based chain detection (S2-A2).

Two-stage pipeline:
  1. cluster_events()  — groups events into time-windowed, entity-linked buckets
  2. detect_chains()   — applies known event-pair rules to flag causal attack chains
  3. apply_chain_edges() — writes Chain vertices + PART_OF_CHAIN edges to Cosmos DB

Rule coverage (deterministic 70% layer, per the hybrid correlation design):
  - login_then_process        T1078 + T1059  auth → process on same host within 30 s
  - rdp_lateral_movement      T1021.001      same user auths to ≥2 hosts in window
  - powershell_encoded_cmd    T1059.001      PowerShell launched with -Enc flag
  - lsass_credential_dump     T1003.001      procdump/mimikatz process or lsass target
  - data_exfiltration         T1041          large outbound transfer to external IP (>1 MB)

Ambiguous clusters that don't match any rule are passed to S2-A3 for LLM reasoning.
"""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from .entity_resolution import _norm_hostname, _norm_username, _is_private_ip

if TYPE_CHECKING:
    from shared.graph_client import GraphClient

logger = logging.getLogger(__name__)

DEFAULT_WINDOW_SECONDS: float = 300.0    # 5-minute default (configurable)
_LOGIN_PROCESS_GAP_SECONDS: float = 30.0

# Tuning constants (S3-A2)
EXFIL_BYTES_THRESHOLD: int = 1_000_000   # 1 MB — large outbound transfer heuristic
GRAPH_CHAIN_THRESHOLD: float = 0.6       # min confidence to write PART_OF_CHAIN edge


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class EventCluster:
    """A group of temporally and entity-linked events."""

    cluster_id: str
    events: list[dict[str, Any]] = field(default_factory=list)

    def add(self, event: dict[str, Any]) -> None:
        self.events.append(event)

    @property
    def entity_keys(self) -> set[str]:
        keys: set[str] = set()
        for evt in self.events:
            keys.update(_entity_keys(evt))
        return keys

    def shares_entity(self, event: dict[str, Any]) -> bool:
        return bool(self.entity_keys & _entity_keys(event))

    def seconds_since_last(self, event: dict[str, Any]) -> float:
        if not self.events:
            return 0.0
        last_ts = _parse_ts(self.events[-1].get("timestamp", ""))
        this_ts = _parse_ts(event.get("timestamp", ""))
        if last_ts is None or this_ts is None:
            return float("inf")
        delta = (this_ts - last_ts).total_seconds()
        return abs(delta)


@dataclass
class Chain:
    """A detected causal attack chain."""

    chain_id: str
    chain_type: str
    event_ids: list[str]
    confidence: float  # 1.0 for rule-based; LLM-assigned for S2-A3
    rationale: str
    mitre_tags: list[str]
    anchor_from: str  # vertex ID — PART_OF_CHAIN edge source
    anchor_to: str    # vertex ID — PART_OF_CHAIN edge target


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _parse_ts(ts_str: str | None) -> datetime | None:
    if not ts_str:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _entity_keys(event: dict[str, Any]) -> set[str]:
    """Return normalized entity key strings for cross-event linkage detection."""
    ents = event.get("entities") or {}
    keys: set[str] = set()
    if host := ents.get("host"):
        keys.add(f"host:{_norm_hostname(host)}")
    if user := ents.get("user"):
        keys.add(f"user:{_norm_username(user)}")
    if ip := ents.get("ip_source"):
        keys.add(f"ip:{ip.strip()}")
    if ip := ents.get("ip_destination"):
        keys.add(f"ip:{ip.strip()}")
    return keys


def _event_ids(events: list[dict[str, Any]]) -> list[str]:
    return [e["event_id"] for e in events if e.get("event_id")]


def _host_vid(raw_host: str) -> str:
    return f"host-{_norm_hostname(raw_host)}"


def _user_vid(raw_user: str) -> str:
    return f"user-{_norm_username(raw_user)}"


def _ip_vid(raw_ip: str) -> str:
    return f"ip-{raw_ip.strip()}"


# ---------------------------------------------------------------------------
# Stage 1 — Clustering
# ---------------------------------------------------------------------------

def cluster_events(
    events: list[dict[str, Any]],
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> list[EventCluster]:
    """Group events into temporally and entity-linked clusters.

    Two events join the same cluster when:
    - The time gap from the cluster's last event is ≤ window_seconds, AND
    - They share at least one normalized entity (user, host, or IP).

    Events without a parseable timestamp are treated as occurring at epoch
    and sorted to the front. Events with no entity fields start their own cluster.
    """
    _epoch = datetime.min.replace(tzinfo=timezone.utc)
    sorted_events = sorted(
        events,
        key=lambda e: _parse_ts(e.get("timestamp")) or _epoch,
    )

    clusters: list[EventCluster] = []

    for event in sorted_events:
        matched: EventCluster | None = None
        # Scan clusters newest-first so we attach to the most recent match
        for cluster in reversed(clusters):
            if (
                cluster.seconds_since_last(event) <= window_seconds
                and cluster.shares_entity(event)
            ):
                matched = cluster
                break

        if matched is None:
            matched = EventCluster(cluster_id=str(uuid.uuid4()))
            clusters.append(matched)

        matched.add(event)

    logger.info(
        "cluster_events: %d events → %d clusters (window=%ds)",
        len(events), len(clusters), int(window_seconds),
    )
    return clusters


# ---------------------------------------------------------------------------
# Stage 2 — Rule-based chain detection
# ---------------------------------------------------------------------------

def _rule_login_then_process(cluster: EventCluster) -> Chain | None:
    """authentication → process_creation on the same host within 30 s.

    Matches the kill chain pattern: attacker logs in via RDP, then a process
    is immediately launched under that session.
    """
    auth_events = [e for e in cluster.events if e.get("event_type") == "authentication"]
    proc_events = [e for e in cluster.events if e.get("event_type") == "process_creation"]
    if not auth_events or not proc_events:
        return None

    for auth in auth_events:
        auth_ents = auth.get("entities") or {}
        auth_host = auth_ents.get("host", "")
        auth_user = auth_ents.get("user", "")
        auth_ts = _parse_ts(auth.get("timestamp"))
        if not auth_host or not auth_ts:
            continue

        for proc in proc_events:
            proc_host = (proc.get("entities") or {}).get("host", "")
            proc_ts = _parse_ts(proc.get("timestamp"))
            if not proc_host or not proc_ts:
                continue

            same_host = _norm_hostname(auth_host) == _norm_hostname(proc_host)
            gap = (proc_ts - auth_ts).total_seconds()
            if same_host and 0 <= gap <= _LOGIN_PROCESS_GAP_SECONDS:
                return Chain(
                    chain_id=str(uuid.uuid4()),
                    chain_type="login_then_process",
                    event_ids=_event_ids([auth, proc]),
                    confidence=1.0,
                    rationale=(
                        f"Authentication by {auth_user!r} on {auth_host!r} was followed by "
                        f"a process creation on the same host within "
                        f"{gap:.0f} s, indicating user-initiated execution after login."
                    ),
                    mitre_tags=["T1078", "T1059"],
                    anchor_from=_user_vid(auth_user) if auth_user else _host_vid(auth_host),
                    anchor_to=_host_vid(proc_host),
                )
    return None


def _rule_rdp_lateral_movement(cluster: EventCluster) -> Chain | None:
    """Same user authenticates to two or more distinct hosts within the cluster.

    Indicates lateral movement via RDP (or other remote login protocols).
    """
    auth_events = [e for e in cluster.events if e.get("event_type") == "authentication"]
    if len(auth_events) < 2:
        return None

    user_hosts: dict[str, set[str]] = {}
    user_events: dict[str, list[dict]] = {}
    for evt in auth_events:
        ents = evt.get("entities") or {}
        user = _norm_username(ents.get("user") or "")
        host = _norm_hostname(ents.get("host") or "")
        if user and host:
            user_hosts.setdefault(user, set()).add(host)
            user_events.setdefault(user, []).append(evt)

    for user, hosts in user_hosts.items():
        if len(hosts) >= 2:
            host_list = sorted(hosts)
            return Chain(
                chain_id=str(uuid.uuid4()),
                chain_type="rdp_lateral_movement",
                event_ids=_event_ids(user_events[user]),
                confidence=1.0,
                rationale=(
                    f"User {user!r} authenticated to {len(hosts)} different hosts "
                    f"({', '.join(host_list)}) within the correlation window, "
                    f"indicating lateral movement via remote login."
                ),
                mitre_tags=["T1021.001"],
                anchor_from=_host_vid(host_list[0]),
                anchor_to=_host_vid(host_list[1]),
            )
    return None


def _rule_powershell_encoded(cluster: EventCluster) -> Chain | None:
    """process_creation with an encoded PowerShell command argument.

    Flags obfuscated script execution: powershell.exe -Enc <base64> or variants.
    """
    _ENC_FLAGS = ("-enc", "-encodedcommand", " -e ", " -ec ")

    for evt in cluster.events:
        if evt.get("event_type") != "process_creation":
            continue
        raw = evt.get("raw_data") or {}
        cmd = str(raw.get("CommandLine") or "").lower()
        proc_name = str((evt.get("entities") or {}).get("process") or "").lower()

        is_powershell = "powershell" in proc_name or "powershell" in cmd
        has_enc_flag = any(flag in cmd for flag in _ENC_FLAGS)

        if is_powershell and has_enc_flag:
            ents = evt.get("entities") or {}
            host = ents.get("host") or "unknown"
            user = ents.get("user") or ""
            return Chain(
                chain_id=str(uuid.uuid4()),
                chain_type="powershell_encoded_command",
                event_ids=_event_ids([evt]),
                confidence=1.0,
                rationale=(
                    f"PowerShell launched with an encoded command argument on host {host!r}"
                    + (f" by user {user!r}" if user else "")
                    + ", indicating obfuscated script execution to evade detection."
                ),
                mitre_tags=["T1059.001"],
                anchor_from=_user_vid(user) if user else _host_vid(host),
                anchor_to=_host_vid(host),
            )
    return None


def _rule_lsass_credential_dump(cluster: EventCluster) -> Chain | None:
    """Process creation matching known credential-dumping tool patterns.

    Detects: procdump, mimikatz, sekurlsa, or lsassdump targeting lsass.exe.
    """
    _DUMP_TOOLS = ("procdump", "mimikatz", "lsassdump", "sekurlsa", "lsass")
    _LSASS_TARGETS = ("lsass",)

    for evt in cluster.events:
        if evt.get("event_type") != "process_creation":
            continue
        raw = evt.get("raw_data") or {}
        cmd = str(raw.get("CommandLine") or "").lower()
        proc_name = str((evt.get("entities") or {}).get("process") or "").lower()

        is_dump_tool = any(t in proc_name for t in _DUMP_TOOLS)
        targets_lsass = any(t in cmd for t in _LSASS_TARGETS)

        if is_dump_tool or targets_lsass:
            ents = evt.get("entities") or {}
            host = ents.get("host") or "unknown"
            user = ents.get("user") or ""
            return Chain(
                chain_id=str(uuid.uuid4()),
                chain_type="lsass_credential_dump",
                event_ids=_event_ids([evt]),
                confidence=1.0,
                rationale=(
                    f"Process {proc_name!r} on host {host!r} matches credential-dumping "
                    f"indicators (procdump/mimikatz/lsass pattern), indicating "
                    f"T1003.001 OS Credential Dumping."
                ),
                mitre_tags=["T1003.001"],
                anchor_from=_host_vid(host),
                anchor_to=_user_vid(user) if user else _host_vid(host),
            )
    return None


def _rule_exfiltration(cluster: EventCluster) -> Chain | None:
    """Large outbound network connection (>1 MB) to an external IP.

    Heuristic: any network_connection with bytes_sent > 1 000 000 to a
    non-RFC-1918 destination is flagged as potential data exfiltration.
    """
    for evt in cluster.events:
        if evt.get("event_type") != "network_connection":
            continue
        ents = evt.get("entities") or {}
        raw = evt.get("raw_data") or {}
        ip_dst = (ents.get("ip_destination") or "").strip()
        bytes_sent = int(raw.get("bytes_sent") or raw.get("BytesSent") or 0)

        if ip_dst and not _is_private_ip(ip_dst) and bytes_sent > EXFIL_BYTES_THRESHOLD:
            host = ents.get("host") or "unknown"
            mb = bytes_sent / 1_048_576
            return Chain(
                chain_id=str(uuid.uuid4()),
                chain_type="data_exfiltration",
                event_ids=_event_ids([evt]),
                confidence=0.9,
                rationale=(
                    f"Outbound transfer of {mb:.1f} MB from host {host!r} "
                    f"to external IP {ip_dst!r} exceeds the 1 MB threshold, "
                    f"indicating potential data exfiltration (T1041)."
                ),
                mitre_tags=["T1041"],
                anchor_from=_host_vid(host),
                anchor_to=_ip_vid(ip_dst),
            )
    return None


# Rules ordered: most specific first so the most informative chain wins per cluster
_CHAIN_RULES = [
    _rule_lsass_credential_dump,
    _rule_powershell_encoded,
    _rule_exfiltration,
    _rule_rdp_lateral_movement,
    _rule_login_then_process,
]


def detect_chains(clusters: list[EventCluster]) -> list[Chain]:
    """Apply all rule-based chain detection rules to each cluster.

    Each rule is tried independently per cluster. A cluster can produce
    multiple chains (e.g., both a PowerShell execution chain and a lateral
    movement chain from the same event set).

    Single-event clusters are skipped — they cannot form a causal chain.
    Ambiguous multi-event clusters that match no rule are passed to the
    LLM reasoning layer in S2-A3.
    """
    chains: list[Chain] = []
    for cluster in clusters:
        if len(cluster.events) < 2:
            continue
        for rule_fn in _CHAIN_RULES:
            result = rule_fn(cluster)
            if result is not None:
                chains.append(result)
                logger.debug(
                    "Chain detected: %s (cluster %s, %d events)",
                    result.chain_type, cluster.cluster_id, len(result.event_ids),
                )

    logger.info(
        "detect_chains: %d chains detected from %d clusters",
        len(chains), len(clusters),
    )
    return chains


# ---------------------------------------------------------------------------
# Stage 3 — Write chains to the graph
# ---------------------------------------------------------------------------

def apply_chain_edges(
    chains: list[Chain],
    graph: "GraphClient",
    incident_id: str,
    correlation_id: str,
) -> int:
    """Write a Chain vertex and PART_OF_CHAIN edge to Cosmos DB for each chain.

    The Chain vertex makes it retrievable by the Threat Analysis Agent via
    get_incident_chain(). The PART_OF_CHAIN edge links the two anchor entity
    vertices so graph traversal can follow the attack path.

    Returns the number of PART_OF_CHAIN edges successfully written.
    """
    count = 0
    for chain in chains:
        chain_vid = f"chain-{chain.chain_id}"

        try:
            graph.upsert_vertex("Chain", {
                "id": chain_vid,
                "chain_type": chain.chain_type,
                "confidence": str(chain.confidence),
                "rationale": chain.rationale[:500],
                "mitre_tags": ",".join(chain.mitre_tags),
                "event_ids": ",".join(chain.event_ids),
                "incident_id": incident_id,
                "correlation_id": correlation_id,
            })
        except Exception as exc:
            logger.warning("Chain vertex upsert failed %s: %s", chain_vid, exc)

        if chain.confidence < GRAPH_CHAIN_THRESHOLD:
            logger.debug(
                "Chain %s skipped for PART_OF_CHAIN (confidence=%.2f < %.2f threshold)",
                chain.chain_id, chain.confidence, GRAPH_CHAIN_THRESHOLD,
            )
            continue

        try:
            graph.upsert_edge(
                "PART_OF_CHAIN",
                chain.anchor_from,
                chain.anchor_to,
                {
                    "chain_id": chain.chain_id,
                    "chain_type": chain.chain_type,
                    "confidence": str(chain.confidence),
                    "mitre_tags": ",".join(chain.mitre_tags),
                    "incident_id": incident_id,
                },
            )
            count += 1
        except Exception as exc:
            logger.warning(
                "PART_OF_CHAIN edge failed %s→%s: %s",
                chain.anchor_from, chain.anchor_to, exc,
            )

    logger.info("apply_chain_edges: %d PART_OF_CHAIN edges written for incident %s", count, incident_id)
    return count
