#!/usr/bin/env python3
"""S3-A2: Correlation parameter tuning evaluation.

Loads the demo scenario dataset (attack events + noise events) and runs
cluster_events() + detect_chains() at a range of window sizes. Reports:
  - Which chain types are detected at each window setting
  - False-positive rate: noise-only clusters that produce chains
  - Coverage of the five expected MITRE techniques

This script is read-only (no Azure calls, no side effects) and is safe to run
from the repo root at any time.

Usage
-----
    python tests/eval/tune_correlation.py

Prerequisites
-------------
    pip install -r backend/requirements.txt
    (no Azure credentials required)
"""
from __future__ import annotations

import json
import pathlib
import sys

# ---------------------------------------------------------------------------
# Path setup: add backend/ to sys.path so correlate package is importable
# ---------------------------------------------------------------------------
_REPO_ROOT = pathlib.Path(__file__).parent.parent.parent
sys.path.insert(0, str(_REPO_ROOT / "backend"))

from correlate.time_window import (
    EXFIL_BYTES_THRESHOLD,
    GRAPH_CHAIN_THRESHOLD,
    cluster_events,
    detect_chains,
)

# ---------------------------------------------------------------------------
# Data paths
# ---------------------------------------------------------------------------
_DEMO_DIR   = _REPO_ROOT / "data" / "demo-scenario"
_NOISE_PATH = _REPO_ROOT / "data" / "noise-events.json"

# The five technique IDs the demo scenario must cover
_EXPECTED_TECHNIQUES = {
    "T1078",     # Valid Accounts
    "T1059.001", # PowerShell
    "T1003.001", # LSASS Memory
    "T1021.001", # Remote Desktop Protocol
    "T1041",     # Exfiltration Over C2 Channel
}

# Window sizes (seconds) to evaluate
_WINDOWS = [60, 120, 300, 600]


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------

def _load_events() -> tuple[list[dict], list[dict]]:
    attack: list[dict] = []
    for src in sorted(_DEMO_DIR.glob("*.json")):
        attack.extend(json.loads(src.read_text(encoding="utf-8")))
    noise: list[dict] = json.loads(_NOISE_PATH.read_text(encoding="utf-8"))
    return attack, noise


# ---------------------------------------------------------------------------
# Evaluation helpers
# ---------------------------------------------------------------------------

def _noise_only_ids(noise_events: list[dict]) -> set[str]:
    return {e["event_id"] for e in noise_events}


def _false_positive_count(
    clusters: list,
    noise_ids: set[str],
) -> int:
    """Clusters where EVERY event is a noise event and at least one chain fires."""
    count = 0
    for cluster in clusters:
        if not cluster.events:
            continue
        if all(e.get("event_id") in noise_ids for e in cluster.events):
            fp_chains = detect_chains([cluster])
            if fp_chains:
                count += 1
    return count


def _covered_techniques(chains: list) -> set[str]:
    covered: set[str] = set()
    for chain in chains:
        for tag in chain.mitre_tags:
            covered.add(tag)
    return covered


def _technique_coverage(chains: list) -> set[str]:
    return _covered_techniques(chains) & _EXPECTED_TECHNIQUES


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _header(text: str) -> None:
    print(f"\n{'='*60}")
    print(f"  {text}")
    print(f"{'='*60}")


def _row(label: str, value: str) -> None:
    print(f"  {label:<38} {value}")


def run() -> None:
    print("\nS3-A2 Correlation Tuning Evaluation")
    print("Loading demo dataset…", end=" ", flush=True)

    try:
        attack_events, noise_events = _load_events()
    except FileNotFoundError as exc:
        print(f"\n[ERROR] {exc}")
        print("Run from the repo root: python tests/eval/tune_correlation.py")
        sys.exit(1)

    all_events = attack_events + noise_events
    noise_ids  = _noise_only_ids(noise_events)

    print(f"done ({len(attack_events)} attack + {len(noise_events)} noise events)")

    _header("Active Tuning Parameters")
    _row("EXFIL_BYTES_THRESHOLD", f"{EXFIL_BYTES_THRESHOLD:,} bytes ({EXFIL_BYTES_THRESHOLD // 1024} KB)")
    _row("GRAPH_CHAIN_THRESHOLD", f"{GRAPH_CHAIN_THRESHOLD:.1f}  (confidence gate for PART_OF_CHAIN)")
    _row("Default window", "300 s  (see DEFAULT_WINDOW_SECONDS)")

    _header("Detection Coverage by Window Size")
    print(f"  {'Window':>6}  {'Clusters':>8}  {'Chains':>6}  {'FP clusters':>11}  {'Techniques covered'}")
    print(f"  {'-'*6}  {'-'*8}  {'-'*6}  {'-'*11}  {'-'*30}")

    best_window = 300
    for window in _WINDOWS:
        clusters = cluster_events(all_events, window_seconds=float(window))
        chains   = detect_chains(clusters)
        fp       = _false_positive_count(clusters, noise_ids)
        covered  = _technique_coverage(chains)
        missing  = _EXPECTED_TECHNIQUES - covered

        technique_str = ", ".join(sorted(covered)) if covered else "(none)"
        miss_str  = "  [missing: " + ", ".join(sorted(missing)) + "]" if missing else ""
        fp_marker = " (!)" if fp > 0 else ""

        print(f"  {window:>6}s  {len(clusters):>8}  {len(chains):>6}  {fp:>9}{fp_marker}  {technique_str}{miss_str}")

        if covered >= _EXPECTED_TECHNIQUES and fp == 0:
            best_window = window

    _header("Chain Types Detected at Default Window (300 s)")
    default_clusters = cluster_events(all_events, window_seconds=300.0)
    default_chains   = detect_chains(default_clusters)

    if default_chains:
        for chain in default_chains:
            tags = ", ".join(chain.mitre_tags)
            print(f"  [{chain.confidence:.2f}] {chain.chain_type:<32} {tags}")
    else:
        print("  (no chains detected)")

    _header("PART_OF_CHAIN Edge Eligibility (threshold >= 0.6)")
    eligible   = [c for c in default_chains if c.confidence >= GRAPH_CHAIN_THRESHOLD]
    ineligible = [c for c in default_chains if c.confidence < GRAPH_CHAIN_THRESHOLD]
    print(f"  Chains that get PART_OF_CHAIN edges : {len(eligible)}")
    print(f"  Chains that only get Chain vertex   : {len(ineligible)}")
    if ineligible:
        for chain in ineligible:
            print(f"    - {chain.chain_type} (confidence={chain.confidence:.2f})")

    _header("Coverage vs Ground Truth")
    found   = _technique_coverage(default_chains)
    missing = _EXPECTED_TECHNIQUES - found
    extra   = _covered_techniques(default_chains) - _EXPECTED_TECHNIQUES
    print(f"  Expected techniques : {len(_EXPECTED_TECHNIQUES)}")
    print(f"  Covered by rules    : {len(found)}")
    if missing:
        print(f"  Missing (LLM layer) : {', '.join(sorted(missing))}")
    if extra:
        print(f"  Extra detections    : {', '.join(sorted(extra))}")

    _header("Recommendation")
    fp_at_300 = _false_positive_count(
        cluster_events(all_events, window_seconds=300.0), noise_ids
    )
    if found >= _EXPECTED_TECHNIQUES and fp_at_300 == 0:
        print(f"  [OK] Default window (300 s) covers all expected techniques with 0 false positives.")
    else:
        print(f"  [!]  Default window (300 s) misses {len(missing)} technique(s) and has {fp_at_300} FP cluster(s).")
        print(f"    Consider window={best_window}s or adding LLM chain reasoning for missing techniques.")
    print()


if __name__ == "__main__":
    run()
