"""MITRE classification accuracy evaluation — S1-B4 manual validation.

Loads all demo scenario events, calls classify_events() directly (no HTTP),
compares output against data/ground-truth/expected-classification.json, and
prints per-technique precision/recall and average confidence delta.

Usage (from repo root):
    python tests/eval/mitre_accuracy.py

Requirements: backend/local.settings.json with valid Azure credentials.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
from collections import defaultdict

# ── Credential bootstrap (must precede backend.shared imports) ─────────────────
_REPO_ROOT = pathlib.Path(__file__).parent.parent.parent
_BACKEND_DIR = _REPO_ROOT / "backend"
_LOCAL_SETTINGS = _BACKEND_DIR / "local.settings.json"

if _LOCAL_SETTINGS.exists():
    _cfg = json.loads(_LOCAL_SETTINGS.read_text(encoding="utf-8"))
    for k, v in _cfg.get("Values", {}).items():
        if k not in os.environ:
            os.environ[k] = v

sys.path.insert(0, str(_BACKEND_DIR))

from threat_analysis.handler import classify_events  # noqa: E402

# ── Paths ──────────────────────────────────────────────────────────────────────
_DATA_DIR = _REPO_ROOT / "data"
_DEMO_DIR = _DATA_DIR / "demo-scenario"
_GROUND_TRUTH_PATH = _DATA_DIR / "ground-truth" / "expected-classification.json"

# ── Load data ──────────────────────────────────────────────────────────────────

def _load_demo_events() -> list[dict]:
    events: list[dict] = []
    for src_file in sorted(_DEMO_DIR.glob("*.json")):
        batch = json.loads(src_file.read_text(encoding="utf-8"))
        events.extend(batch)
    return events


def _load_ground_truth() -> dict[str, dict]:
    """Returns {event_id: classification_entry}."""
    gt = json.loads(_GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    return {c["event_id"]: c for c in gt["classifications"]}

# ── Evaluation logic ───────────────────────────────────────────────────────────

def _techniques_from_result(result: dict) -> dict[str, list[dict]]:
    """Map technique_id -> list of steps that predict it."""
    mapping: dict[str, list[dict]] = defaultdict(list)
    for step in result.get("steps", []):
        tid = step.get("technique_id", "")
        if tid:
            mapping[tid].append(step)
    return mapping


def _evaluate(result: dict, ground_truth: dict[str, dict]) -> dict:
    predicted_techniques = _techniques_from_result(result)

    # Ground-truth: attack events only, grouped by expected technique
    gt_attack = {eid: entry for eid, entry in ground_truth.items() if entry["is_attack_event"]}
    gt_techniques: dict[str, set[str]] = defaultdict(set)
    for eid, entry in gt_attack.items():
        for tid in entry["expected_techniques"]:
            gt_techniques[tid].add(eid)

    # Per-technique scores
    all_techniques = set(gt_techniques) | set(predicted_techniques)
    per_technique: list[dict] = []
    confidence_deltas: list[float] = []

    for tid in sorted(all_techniques):
        gt_events = gt_techniques.get(tid, set())
        predicted_steps = predicted_techniques.get(tid, [])
        predicted_events: set[str] = set()
        avg_confidence = 0.0

        if predicted_steps:
            for step in predicted_steps:
                predicted_events.update(step.get("evidence_event_ids", []))
            avg_confidence = sum(s["confidence"] for s in predicted_steps) / len(predicted_steps)

        tp = len(gt_events & predicted_events)
        fp = len(predicted_events - gt_events)
        fn = len(gt_events - predicted_events)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

        # Compare confidence against ground-truth confidence_floor
        gt_floor = max(
            (gt_attack[eid]["confidence_floor"] for eid in gt_events if gt_attack[eid]["confidence_floor"]),
            default=None,
        )
        delta = (avg_confidence - gt_floor) if gt_floor is not None and predicted_steps else None
        if delta is not None:
            confidence_deltas.append(delta)

        predicted = bool(predicted_steps)
        expected = bool(gt_events)
        status = "TP" if predicted and expected else ("FP" if predicted and not expected else ("FN" if not predicted and expected else "TN"))

        per_technique.append({
            "technique_id": tid,
            "status": status,
            "precision": round(precision, 3),
            "recall": round(recall, 3),
            "f1": round(f1, 3),
            "predicted_confidence": round(avg_confidence, 3) if predicted_steps else None,
            "gt_confidence_floor": gt_floor,
            "confidence_delta": round(delta, 3) if delta is not None else None,
        })

    # False positives from noise events
    noise_event_ids = {eid for eid, entry in ground_truth.items() if not entry["is_attack_event"]}
    noise_predicted: list[str] = []
    for step in result.get("steps", []):
        for eid in step.get("evidence_event_ids", []):
            if eid in noise_event_ids:
                noise_predicted.append(eid)

    tp_techniques = sum(1 for t in per_technique if t["status"] == "TP")
    fn_techniques = sum(1 for t in per_technique if t["status"] == "FN")
    fp_techniques = sum(1 for t in per_technique if t["status"] == "FP")
    avg_delta = sum(confidence_deltas) / len(confidence_deltas) if confidence_deltas else 0.0

    return {
        "per_technique": per_technique,
        "summary": {
            "techniques_in_ground_truth": len(gt_techniques),
            "techniques_predicted": len(predicted_techniques),
            "TP": tp_techniques,
            "FN": fn_techniques,
            "FP": fp_techniques,
            "technique_recall": round(tp_techniques / len(gt_techniques), 3) if gt_techniques else 0.0,
            "technique_precision": round(tp_techniques / len(predicted_techniques), 3) if predicted_techniques else 0.0,
            "avg_confidence_delta_vs_floor": round(avg_delta, 3),
            "noise_events_wrongly_cited": noise_predicted,
        },
    }


def _print_report(result: dict, metrics: dict) -> None:
    print("\n" + "=" * 70)
    print("MITRE CLASSIFICATION ACCURACY REPORT -- S1-B4")
    print("=" * 70)
    print(f"overall_confidence : {result.get('overall_confidence', 0):.2f}")
    print(f"steps classified   : {len(result.get('steps', []))}")
    print(f"sigma_rule_matches : {len(result.get('sigma_rule_matches', []))}")

    s = metrics["summary"]
    print(f"\nTechnique-level — GT: {s['techniques_in_ground_truth']}  "
          f"Predicted: {s['techniques_predicted']}  "
          f"TP: {s['TP']}  FN: {s['FN']}  FP: {s['FP']}")
    print(f"Recall   : {s['technique_recall']:.1%}")
    print(f"Precision: {s['technique_precision']:.1%}")
    print(f"Avg confidence delta vs GT floor: {s['avg_confidence_delta_vs_floor']:+.3f}")

    noise_wrong = s["noise_events_wrongly_cited"]
    if noise_wrong:
        print(f"[WARN] Noise events cited in steps (false positives): {noise_wrong}")
    else:
        print("[OK]   No noise events incorrectly cited in steps")

    print("\nPer-technique breakdown:")
    print(f"  {'Technique':<15} {'Status':<4} {'Prec':>6} {'Rec':>6} {'F1':>6} {'Conf':>6} {'Floor':>6} {'Delta':>7}")
    print("  " + "-" * 65)
    for t in metrics["per_technique"]:
        conf = f"{t['predicted_confidence']:.3f}" if t["predicted_confidence"] is not None else "  -- "
        floor = f"{t['gt_confidence_floor']:.3f}" if t["gt_confidence_floor"] is not None else "  -- "
        delta = f"{t['confidence_delta']:+.3f}" if t["confidence_delta"] is not None else "  -- "
        print(f"  {t['technique_id']:<15} {t['status']:<4} {t['precision']:>6.3f} {t['recall']:>6.3f} "
              f"{t['f1']:>6.3f} {conf:>6} {floor:>6} {delta:>7}")

    fn_list = [t["technique_id"] for t in metrics["per_technique"] if t["status"] == "FN"]
    if fn_list:
        print(f"\n[FN] Missed techniques: {fn_list}")
    else:
        print("\n[OK]   All expected techniques detected")

    print("=" * 70 + "\n")


# ── Entry point ────────────────────────────────────────────────────────────────

def main() -> None:
    print("[eval] Loading demo scenario events...")
    events = _load_demo_events()
    print(f"[eval] Loaded {len(events)} events from {_DEMO_DIR}")

    print("[eval] Loading ground truth...")
    ground_truth = _load_ground_truth()
    attack_count = sum(1 for e in ground_truth.values() if e["is_attack_event"])
    print(f"[eval] Ground truth: {len(ground_truth)} events ({attack_count} attack, "
          f"{len(ground_truth) - attack_count} noise)")

    print("[eval] Calling classify_events (this calls Azure OpenAI)...")
    result = classify_events(incident_id="EVAL-DEMO001", events=events)

    print("[eval] Computing accuracy metrics...")
    metrics = _evaluate(result, ground_truth)

    _print_report(result, metrics)

    # Pass/fail gates:
    #   FAIL if precision < 0.8 (significant false positives — wrong classifications)
    #   FAIL if any noise events are cited (noise filtering broken)
    # Recall is informational only — secondary techniques are expected to improve in S2-B1
    # when Cosmos DB provides fuller correlation context.
    precision = metrics["summary"]["technique_precision"]
    noise_wrong = metrics["summary"]["noise_events_wrongly_cited"]

    if precision < 0.8:
        print(f"[FAIL] Precision {precision:.1%} below 80% threshold -- too many false positives")
        sys.exit(1)
    elif noise_wrong:
        print(f"[FAIL] {len(noise_wrong)} noise event(s) incorrectly cited -- noise filter broken")
        sys.exit(1)
    else:
        recall = metrics["summary"]["technique_recall"]
        print(f"[PASS] Precision {precision:.1%}, Recall {recall:.1%} (recall improves in S2-B1)")


if __name__ == "__main__":
    main()
