"""Narrative Builder prompt quality evaluation — S3-B2.

Loads the hand-curated reference classification from data/eval-fixtures/,
calls generate_narrative() directly (no HTTP), and scores the output against
5 quality criteria with pass/fail gates.

Usage (from repo root):
    python tests/eval/narrative_quality.py

Requirements: backend/local.settings.json with valid Azure credentials.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import sys

# ── Credential bootstrap ───────────────────────────────────────────────────────
_REPO_ROOT = pathlib.Path(__file__).parent.parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
_LOCAL_SETTINGS = _BACKEND_DIR / "local.settings.json"

if _LOCAL_SETTINGS.exists():
    _cfg = json.loads(_LOCAL_SETTINGS.read_text(encoding="utf-8"))
    for k, v in _cfg.get("Values", {}).items():
        if k not in os.environ:
            os.environ[k] = v

sys.path.insert(0, str(_BACKEND_DIR))

from narrative.handler import generate_narrative  # noqa: E402

# ── Paths ──────────────────────────────────────────────────────────────────────
_FIXTURE_PATH = _REPO_ROOT / "data" / "eval-fixtures" / "reference-classification.json"

# Techniques expected to appear in the narrative timeline (from the 9-step reference classification).
# A technique passes if its ID appears in at least one mitre_timeline entry.
_EXPECTED_TECHNIQUES = {
    "T1078",
    "T1059.001",
    "T1071.001",
    "T1003.001",
    "T1218.003",
    "T1105",
    "T1021.001",
    "T1550",
    "T1041",
}

# ── Quality checks ─────────────────────────────────────────────────────────────

def _check_timeline_completeness(narrative: dict) -> tuple[float, str]:
    """Fraction of expected technique IDs present in mitre_timeline."""
    timeline = narrative.get("mitre_timeline", [])
    found = {entry.get("technique_id", "") for entry in timeline}
    matched = _EXPECTED_TECHNIQUES & found
    missing = _EXPECTED_TECHNIQUES - found
    score = len(matched) / len(_EXPECTED_TECHNIQUES)
    detail = (
        f"{len(matched)}/{len(_EXPECTED_TECHNIQUES)} techniques found"
        + (f" — missing: {sorted(missing)}" if missing else "")
    )
    return score, detail


def _check_timeline_ordering(narrative: dict) -> tuple[bool, str]:
    """True if mitre_timeline entries are in non-decreasing timestamp order."""
    timeline = narrative.get("mitre_timeline", [])
    if len(timeline) < 2:
        return True, "only 0–1 entries — ordering trivially satisfied"
    timestamps = [entry.get("timestamp", "") for entry in timeline]
    ordered = all(timestamps[i] <= timestamps[i + 1] for i in range(len(timestamps) - 1))
    if ordered:
        return True, f"{len(timeline)} entries in chronological order"
    violations = [
        f"{timestamps[i]} > {timestamps[i+1]}"
        for i in range(len(timestamps) - 1)
        if timestamps[i] > timestamps[i + 1]
    ]
    return False, f"out-of-order pairs: {violations}"


def _check_storyline_citations(narrative: dict) -> tuple[int, str]:
    """Count of [EVT-xxx] citation patterns in the storyline (case-insensitive)."""
    storyline = narrative.get("storyline", "")
    citations = re.findall(r"\[[A-Za-z0-9\-]+\]", storyline)
    count = len(citations)
    unique = len(set(c.upper() for c in citations))
    return count, f"{count} citations ({unique} unique)"


def _check_recommendations(narrative: dict) -> tuple[int, str]:
    """Count of recommendations; each should start with a priority label."""
    recs = narrative.get("recommendations", [])
    count = len(recs)
    priority_labels = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    labelled = sum(
        1 for r in recs
        if isinstance(r, str) and any(r.upper().startswith(p) for p in priority_labels)
    )
    return count, f"{count} recommendations, {labelled} with priority label"


def _check_executive_summary(narrative: dict) -> tuple[int, str]:
    """Word count of executive_summary."""
    summary = narrative.get("executive_summary", "")
    words = len(summary.split())
    return words, f"{words} words"


# ── Report printer ─────────────────────────────────────────────────────────────

def _print_report(narrative: dict, checks: dict) -> None:
    print("\n" + "=" * 70)
    print("NARRATIVE QUALITY REPORT -- S3-B2")
    print("=" * 70)
    print(f"incident_id    : {narrative.get('incident_id', 'N/A')}")
    print(f"generated_at   : {narrative.get('generated_at', 'N/A')}")
    print(f"timeline steps : {len(narrative.get('mitre_timeline', []))}")
    print(f"recommendations: {len(narrative.get('recommendations', []))}")
    print()

    rows = [
        ("Timeline completeness", f"{checks['completeness_score']:.0%}", checks['completeness_detail'],
         "PASS" if checks['completeness_score'] >= 0.80 else "FAIL"),
        ("Timeline ordering", str(checks['ordering_ok']), checks['ordering_detail'],
         "PASS" if checks['ordering_ok'] else "FAIL"),
        ("Storyline citations", str(checks['citation_count']), checks['citation_detail'],
         "PASS" if checks['citation_count'] >= 5 else ("WARN" if checks['citation_count'] >= 1 else "FAIL")),
        ("Recommendations count", str(checks['rec_count']), checks['rec_detail'],
         "PASS" if checks['rec_count'] >= 3 else "FAIL"),
        ("Executive summary length", str(checks['summary_words']), checks['summary_detail'],
         "PASS" if checks['summary_words'] >= 80 else "FAIL"),
    ]

    print(f"  {'Check':<28} {'Value':<8} {'Status':<6}  Detail")
    print("  " + "-" * 68)
    for name, value, detail, status in rows:
        print(f"  {name:<28} {value:<8} [{status}]   {detail}")

    print("=" * 70 + "\n")


# ── Entry point ────────────────────────────────────────────────────────────────

def main() -> None:
    print("[eval] Loading reference classification fixture...")
    classification = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    incident_id = classification["incident_id"]
    steps = len(classification.get("steps", []))
    print(f"[eval] Loaded {steps}-step classification for {incident_id}")

    print("[eval] Calling generate_narrative (this calls Azure OpenAI)...")
    narrative = generate_narrative(incident_id, classification)

    print("[eval] Scoring quality criteria...")
    completeness_score, completeness_detail = _check_timeline_completeness(narrative)
    ordering_ok, ordering_detail = _check_timeline_ordering(narrative)
    citation_count, citation_detail = _check_storyline_citations(narrative)
    rec_count, rec_detail = _check_recommendations(narrative)
    summary_words, summary_detail = _check_executive_summary(narrative)

    checks = {
        "completeness_score": completeness_score,
        "completeness_detail": completeness_detail,
        "ordering_ok": ordering_ok,
        "ordering_detail": ordering_detail,
        "citation_count": citation_count,
        "citation_detail": citation_detail,
        "rec_count": rec_count,
        "rec_detail": rec_detail,
        "summary_words": summary_words,
        "summary_detail": summary_detail,
    }

    _print_report(narrative, checks)

    # Pass/fail gates
    failures: list[str] = []
    if completeness_score < 0.80:
        failures.append(
            f"Timeline completeness {completeness_score:.0%} below 80% — "
            f"narrative missed techniques: {completeness_detail}"
        )
    if citation_count == 0:
        failures.append("Storyline has zero event citations — prompt must require [EVT-xxx] references")
    if rec_count == 0:
        failures.append("No recommendations generated — prompt output is incomplete")

    if failures:
        for msg in failures:
            print(f"[FAIL] {msg}")
        sys.exit(1)
    else:
        print(
            f"[PASS] Timeline {completeness_score:.0%}, "
            f"citations {citation_count}, "
            f"recommendations {rec_count}"
        )


if __name__ == "__main__":
    main()
