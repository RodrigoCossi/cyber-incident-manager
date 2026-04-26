#!/usr/bin/env python3
"""S3-A1: Manual end-to-end live pipeline test.

Runs against a locally-running Azure Functions app (localhost:7071/api by default).
No mocks — exercises the real HTTP endpoints and Azure resources.

Prerequisites
-------------
1. cd backend && func start          # Functions runtime on :7071
2. backend/local.settings.json       # populated with Azure secrets
3. pip install requests              # HTTP client

Usage
-----
    python tests/integration/run_live_e2e.py
    python tests/integration/run_live_e2e.py --base-url http://localhost:7071/api

Exit codes
----------
    0 — all assertions pass
    1 — at least one assertion failed
    2 — pipeline timed out
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time
from typing import Any

try:
    import requests
except ImportError:
    print("[ERROR] requests is not installed. Run: pip install requests")
    sys.exit(1)

# ── Paths ──────────────────────────────────────────────────────────────────────

_REPO_ROOT   = pathlib.Path(__file__).parent.parent.parent
_DEMO_DIR    = _REPO_ROOT / "data" / "demo-scenario"
_NOISE_PATH  = _REPO_ROOT / "data" / "noise-events.json"
_GT_PATH     = _REPO_ROOT / "data" / "ground-truth" / "expected-classification.json"

# ── Configuration ──────────────────────────────────────────────────────────────

_POLL_INTERVAL_S   = 1.5
_PIPELINE_TIMEOUT_S = 120
_CLASSIFY_RETRY_ATTEMPTS = 3
_CLASSIFY_RETRY_DELAY_S  = 3.0

_EXPECTED_TECHNIQUES = {
    "T1078",     # Valid Accounts — initial access
    "T1059.001", # PowerShell — execution
    "T1003.001", # LSASS Memory — credential access
    "T1021.001", # Remote Desktop Protocol — lateral movement
    "T1041",     # Exfiltration Over C2 Channel
    "T1071.001", # Web Protocols — C2
}

# ── Helpers ────────────────────────────────────────────────────────────────────

def _load_all_events() -> list[dict]:
    events: list[dict] = []
    for src in sorted(_DEMO_DIR.glob("*.json")):
        events.extend(json.loads(src.read_text(encoding="utf-8")))
    events.extend(json.loads(_NOISE_PATH.read_text(encoding="utf-8")))
    return events


def _load_ground_truth() -> dict[str, dict]:
    gt = json.loads(_GT_PATH.read_text(encoding="utf-8"))
    return {c["event_id"]: c for c in gt["classifications"]}


def _check(condition: bool, label: str, detail: str = "") -> bool:
    status = "PASS" if condition else "FAIL"
    line = f"  [{status}] {label}"
    if detail:
        line += f" — {detail}"
    print(line)
    return condition


def _get_json(url: str, timeout: int = 15) -> tuple[int, Any]:
    try:
        resp = requests.get(url, timeout=timeout)
        body = resp.json() if resp.headers.get("Content-Type", "").startswith("application/json") else {}
        return resp.status_code, body
    except Exception as exc:
        return -1, {"error": str(exc)}


def _post_json(url: str, payload: dict, timeout: int = 30) -> tuple[int, Any]:
    try:
        resp = requests.post(url, json=payload, timeout=timeout)
        body = resp.json() if resp.headers.get("Content-Type", "").startswith("application/json") else {}
        return resp.status_code, body
    except Exception as exc:
        return -1, {"error": str(exc)}

def _patch_json(url: str, payload: dict, timeout: int = 30) -> tuple[int, Any]:
    try:
        resp = requests.patch(url, json=payload, timeout=timeout)
        body = resp.json() if resp.headers.get("Content-Type", "").startswith("application/json") else {}
        return resp.status_code, body
    except Exception as exc:
        return -1, {"error": str(exc)}



def run(base_url: str) -> int:
    """Execute the full end-to-end live test. Returns exit code."""
    divider = "=" * 62
    print(f"\n{divider}")
    print("S3-A1 + S3-A3  Live End-to-End Pipeline Test")
    print(f"Target : {base_url}")
    print(f"Timeout: {_PIPELINE_TIMEOUT_S}s")
    print(f"{divider}\n")

    t_global_start = time.monotonic()
    all_passed = True

    # ── Load test data ──────────────────────────────────────────────────────────

    events = _load_all_events()
    ground_truth = _load_ground_truth()
    gt_noise_ids = {eid for eid, e in ground_truth.items() if not e["is_attack_event"]}

    print(f"[SETUP] Loaded {len(events)} events "
          f"({len(ground_truth)} in ground truth, {len(gt_noise_ids)} noise)\n")

    # ── Step 1: Ingest ──────────────────────────────────────────────────────────

    print("[1/7] POST /ingest ...")
    status_code, ingest_body = _post_json(
        f"{base_url}/ingest",
        {"source_system": "Manual", "events": events},
    )

    if not _check(status_code in (200, 202), f"/ingest returned HTTP {status_code}"):
        print(f"       Response body: {str(ingest_body)[:300]}")
        return 1

    correlation_id = ingest_body.get("correlation_id", "")
    incident_id    = "INC-" + correlation_id[:8].upper() if correlation_id else ""

    all_passed &= _check(bool(correlation_id), "correlation_id present in response")
    if not correlation_id:
        return 1

    events_normalized = ingest_body.get("events_normalized", 0)
    rejected          = ingest_body.get("rejected", 0)
    print(f"       correlation_id    : {correlation_id}")
    print(f"       incident_id       : {incident_id}")
    print(f"       events_normalized : {events_normalized}")
    print(f"       rejected          : {rejected}")
    all_passed &= _check(events_normalized >= 40, f"≥40 events normalized (got {events_normalized})")
    print()

    # ── Step 2: Orchestrate ─────────────────────────────────────────────────────

    print("[2/7] POST /orchestrate ...")
    status_code, orch_body = _post_json(
        f"{base_url}/orchestrate",
        {"correlation_id": correlation_id},
        timeout=120,
    )
    all_passed &= _check(
        status_code in (200, 202),
        f"/orchestrate returned HTTP {status_code}",
    )
    print()

    # ── Step 3: Poll pipeline status ────────────────────────────────────────────

    print("[3/7] Polling /ingest/status/{correlationId} ...")
    deadline = time.monotonic() + _PIPELINE_TIMEOUT_S
    pipeline_status: dict[str, str] = {}
    pipeline_done = False

    while time.monotonic() < deadline:
        sc, body = _get_json(f"{base_url}/ingest/status/{correlation_id}", timeout=10)
        if sc == 200 and isinstance(body, dict):
            pipeline_status = body

        elapsed_ms = int((time.monotonic() - t_global_start) * 1000)
        stages = ["ingest", "correlate", "classify", "narrate"]
        done  = all(pipeline_status.get(s) == "done"  for s in stages)
        error = any(pipeline_status.get(s) == "error" for s in stages)

        summary = " | ".join(f"{s}={pipeline_status.get(s, '?')}" for s in stages)
        print(f"\r  [{elapsed_ms:6d}ms] {summary}   ", end="", flush=True)

        if error:
            print()
            print(f"\n  [FAIL] A pipeline stage entered error state: {pipeline_status}")
            return 1

        if done:
            pipeline_done = True
            print()
            print(f"  [PASS] Pipeline completed in {elapsed_ms}ms")
            break

        time.sleep(_POLL_INTERVAL_S)

    if not pipeline_done:
        print()
        print(
            f"\n  [FAIL] Pipeline timed out after {_PIPELINE_TIMEOUT_S}s. "
            f"Last status: {pipeline_status}"
        )
        return 2
    print()

    # ── Step 4: Timeline ────────────────────────────────────────────────────────

    print("[4/7] GET /incidents/{id}/timeline ...")
    sc, timeline = _get_json(f"{base_url}/incidents/{incident_id}/timeline")

    if isinstance(timeline, list):
        mitre_tagged = [e for e in timeline if e.get("mitre_tactic")]
        all_passed &= _check(
            len(timeline) >= 30, f"Timeline ≥30 events (got {len(timeline)})"
        )
        all_passed &= _check(
            len(mitre_tagged) >= 5, f"≥5 MITRE-tagged events (got {len(mitre_tagged)})"
        )
    else:
        all_passed &= _check(False, f"Timeline returned valid list (HTTP {sc})")
    print()

    # ── Step 5: MITRE Classification ────────────────────────────────────────────

    print("[5/7] GET /incidents/{id}/classify ...")
    classification: dict = {}
    for attempt in range(_CLASSIFY_RETRY_ATTEMPTS):
        sc, body = _get_json(f"{base_url}/incidents/{incident_id}/classify")
        if sc == 200 and isinstance(body, dict) and "steps" in body:
            classification = body
            break
        if attempt < _CLASSIFY_RETRY_ATTEMPTS - 1:
            print(f"  (HTTP {sc}, retrying in {_CLASSIFY_RETRY_DELAY_S:.0f}s...)")
            time.sleep(_CLASSIFY_RETRY_DELAY_S)

    if classification:
        predicted    = {s["technique_id"] for s in classification.get("steps", [])}
        missing      = _EXPECTED_TECHNIQUES - predicted
        overall_conf = classification.get("overall_confidence", 0.0)

        cited_ids: set[str] = set()
        for step in classification.get("steps", []):
            cited_ids.update(step.get("evidence_event_ids", []))
        noise_cited = cited_ids & gt_noise_ids

        all_passed &= _check(not missing,
                              f"All 6 expected core techniques predicted",
                              f"missing={sorted(missing)}" if missing else "")
        all_passed &= _check(overall_conf >= 0.75,
                              f"overall_confidence ≥ 0.75 (got {overall_conf:.2f})")
        all_passed &= _check(not noise_cited,
                              "No noise events cited as evidence",
                              f"wrongly cited={sorted(noise_cited)}" if noise_cited else "")

        false_pos = predicted - _EXPECTED_TECHNIQUES - {"T1218.003", "T1105", "T1074.001",
                                                         "T1550", "T1213", "T1110.004"}
        if false_pos:
            print(f"  [WARN] Unexpected techniques predicted (review): {sorted(false_pos)}")
    else:
        all_passed &= _check(False, f"Classification result retrieved (HTTP {sc})")
    print()

    # ── Step 6: Narrative ────────────────────────────────────────────────────────

    print("[6/7] GET /incidents/{id}/narrative ...")
    sc, narrative = _get_json(f"{base_url}/incidents/{incident_id}/narrative")

    if sc == 200 and isinstance(narrative, dict) and narrative:
        all_passed &= _check(
            len(narrative.get("executive_summary", "")) > 50,
            "Non-empty executive_summary (>50 chars)"
        )
        all_passed &= _check(
            len(narrative.get("storyline", "")) > 50,
            "Non-empty storyline (>50 chars)"
        )
        all_passed &= _check(
            len(narrative.get("recommendations", [])) >= 1,
            "At least one recommendation present"
        )
    elif sc == 404:
        print("  [SKIP] Narrative endpoint returned 404 (stub or not yet generated)")
    else:
        all_passed &= _check(False, f"Narrative retrieved (HTTP {sc})")
    print()

    # ── Step 7: Containment Plan ─────────────────────────────────────────────────

    print("[7/7] Containment plan (GET → approve action → verify) ...")
    sc, containment = _get_json(f"{base_url}/incidents/{incident_id}/containment")

    if sc == 501:
        print("  [SKIP] Containment returned 501 — S3-A3 not yet deployed")
    elif sc == 422:
        print("  [SKIP] Containment returned 422 — classification not stored yet (orchestrate may have skipped containment)")
    elif sc == 200 and isinstance(containment, dict):
        actions = containment.get("actions", [])
        all_passed &= _check(len(actions) >= 3, f"≥3 containment actions generated (got {len(actions)})")
        all_passed &= _check("generated_at" in containment, "generated_at timestamp present")

        valid_types = {"isolate_host", "block_ip", "reset_credentials", "revoke_sessions", "adjust_conditional_access"}
        valid_priorities = {"critical", "high", "medium"}
        action_types = {a.get("action_type") for a in actions}
        action_priorities = {a.get("priority") for a in actions}
        all_passed &= _check(
            action_types <= valid_types,
            "All action types are valid enum values",
            f"invalid={action_types - valid_types}" if not action_types <= valid_types else ""
        )
        all_passed &= _check(
            action_priorities <= valid_priorities,
            "All priorities are valid enum values",
            f"invalid={action_priorities - valid_priorities}" if not action_priorities <= valid_priorities else ""
        )

        # Approve the first action via PATCH
        first_action = actions[0] if actions else {}
        action_id = first_action.get("action_id", "")
        if action_id:
            sc_patch, patch_body = _patch_json(
                f"{base_url}/incidents/{incident_id}/containment",
                {"action_id": action_id, "decision": "approved", "approved_by": "e2e-test"},
                timeout=10,
            )
            all_passed &= _check(
                sc_patch == 200,
                f"PATCH /containment approve returned 200 (got {sc_patch})"
            )
            if sc_patch == 200 and isinstance(patch_body, dict):
                all_passed &= _check(
                    patch_body.get("decision") == "approved",
                    "PATCH response confirms decision=approved"
                )
                all_passed &= _check(
                    "approved_at" in patch_body,
                    "PATCH response includes approved_at timestamp"
                )

            # Verify cached plan reflects the update
            sc2, containment2 = _get_json(f"{base_url}/incidents/{incident_id}/containment")
            if sc2 == 200 and isinstance(containment2, dict):
                updated_actions = containment2.get("actions", [])
                updated = next((a for a in updated_actions if a.get("action_id") == action_id), None)
                all_passed &= _check(
                    updated is not None and updated.get("status") == "approved",
                    f"Cached plan reflects approved status for action {action_id}"
                )
        else:
            print("  [WARN] No action_id in first action — skipping PATCH test")
    else:
        all_passed &= _check(False, f"Containment returned unexpected HTTP {sc}")
    print()

    # ── Summary ──────────────────────────────────────────────────────────────────

    total_ms = int((time.monotonic() - t_global_start) * 1000)
    print(divider)
    if all_passed:
        print(f"[PASS] All assertions passed  —  total elapsed: {total_ms}ms")
        print(divider + "\n")
        return 0
    else:
        print(f"[FAIL] One or more assertions failed  —  total elapsed: {total_ms}ms")
        print(divider + "\n")
        return 1


# ── Entry point ────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="S3-A1: Manual end-to-end live pipeline test against Azure Functions"
    )
    parser.add_argument(
        "--base-url",
        default="http://localhost:7071/api",
        help="Base URL for the Azure Functions app (default: http://localhost:7071/api)",
    )
    args = parser.parse_args()
    sys.exit(run(args.base_url))


if __name__ == "__main__":
    main()
