"""IR Assistant prompt relevance evaluation — S3-B2.

Tests the IR Assistant against 8 standard analyst questions using the reference
classification fixture and attack-event chain derived from demo-scenario data.
Bypasses graph/search by building context from fixtures — only the LLM call is live.

Usage (from repo root):
    python tests/eval/assistant_relevance.py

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

import pathlib as _pl  # noqa: E402

from ir_assistant.handler import _build_user_message, _extract_citations  # noqa: E402
from shared.openai_client import OpenAIClient  # noqa: E402

# ── Paths ──────────────────────────────────────────────────────────────────────
_FIXTURE_PATH = _REPO_ROOT / "data" / "eval-fixtures" / "reference-classification.json"
_DEMO_DIR = _REPO_ROOT / "data" / "demo-scenario"
_SYSTEM_PROMPT_PATH = _BACKEND_DIR / "ir_assistant" / "prompts" / "assistant_system.txt"

_SYSTEM_PROMPT: str = _SYSTEM_PROMPT_PATH.read_text(encoding="utf-8")

# Matches any square-bracket reference: [EVT-001], [ws-0001-4625-fail1], etc.
_ANY_BRACKET_RE = re.compile(r"\[[^\[\]]{2,60}\]")

# ── Build incident chain from demo events ─────────────────────────────────────

def _load_attack_chain() -> list[dict]:
    """Load attack events from demo-scenario and format as graph-vertex-like dicts.

    Only attack events (non-noise) are included so the chain is representative
    of what the live graph would contain after correlation.
    """
    noise_prefixes = ("noise", "logoff", "session-closed")
    vertices: list[dict] = []
    for src_file in sorted(_DEMO_DIR.glob("*.json")):
        events = json.loads(src_file.read_text(encoding="utf-8"))
        for ev in events:
            eid = ev.get("event_id", "")
            if any(n in eid for n in noise_prefixes):
                continue
            raw = ev.get("raw_data", {})
            entities = ev.get("entities", {})
            desc_parts = [ev.get("event_type", "")]
            if entities.get("user"):
                desc_parts.append(f"user={entities['user']}")
            if entities.get("host"):
                desc_parts.append(f"host={entities['host']}")
            if entities.get("process"):
                desc_parts.append(f"process={entities['process']}")
            if raw.get("CommandLine") or raw.get("NewProcessName"):
                cmd = raw.get("CommandLine") or raw.get("NewProcessName") or ""
                desc_parts.append(f"cmd={cmd[:80]}")
            vertices.append({
                "id": eid,
                "label": ev.get("event_type", "event"),
                "incident_id": "EVAL-DEMO001",
                "timestamp": ev.get("timestamp", ""),
                "source_system": ev.get("source_system", ""),
                "severity": ev.get("severity", ""),
                "description": " | ".join(desc_parts),
                "entities": entities,
                "raw_data": raw,
            })
    return vertices


# ── Test questions ─────────────────────────────────────────────────────────────

# Each entry: (question, [expected_keywords_any_of], require_citations)
# PASS if ANY expected keyword is found (case-insensitive) OR citation present (when require_citations=False).
# For questions flagged require_citations=True the answer MUST have at least one bracketed reference.
_TEST_QUESTIONS: list[tuple[str, list[str], bool]] = [
    (
        "What accounts were compromised during this incident?",
        ["svc_backup", "svc-backup"],
        False,
    ),
    (
        "Show the attack path from initial access to data exfiltration.",
        ["T1078", "T1059", "T1003", "T1021", "T1041",
         "initial access", "execution", "credential", "lateral", "exfiltration"],
        False,
    ),
    (
        "Which host was the initial point of compromise?",
        ["WS-042", "ws-042"],
        False,
    ),
    (
        "Why was the PowerShell activity classified as T1059.001?",
        ["T1059.001", "encoded", "-Enc", "EncodedCommand", "obfuscat"],
        True,
    ),
    (
        "What credential dumping tools were used by the attacker?",
        ["procdump", "lsass", "T1003"],
        True,
    ),
    (
        "What external IP address was used for the initial access?",
        ["185.220", "tor", "Tor"],
        False,
    ),
    (
        "What evidence is missing or uncertain for the exfiltration step?",
        ["missing", "evidence", "DLP", "unknown", "confirm", "uncertain"],
        False,
    ),
    (
        "What containment actions should the SOC take immediately?",
        ["isolate", "block", "reset", "revoke", "contain", "credential"],
        False,
    ),
]


# ── Evaluation ─────────────────────────────────────────────────────────────────

def _score_question(
    question: str,
    expected_keywords: list[str],
    require_citations: bool,
    answer: str,
    chain: list[dict],
) -> dict:
    """Evaluate a single question/answer pair. Returns scoring metadata."""
    answer_lower = answer.lower()

    keyword_hit = any(kw.lower() in answer_lower for kw in expected_keywords)

    # Citation check: EVT-NNN regex (handler standard) + any-bracket fallback
    evts = _extract_citations(answer, chain)
    any_bracket = _ANY_BRACKET_RE.findall(answer)
    has_citation = bool(evts) or bool(any_bracket)

    if require_citations:
        passed = has_citation and (keyword_hit or not expected_keywords)
    else:
        passed = keyword_hit or has_citation

    return {
        "question": question,
        "keyword_hit": keyword_hit,
        "matched_keywords": [kw for kw in expected_keywords if kw.lower() in answer_lower],
        "citation_count": len(evts) + len(any_bracket),
        "require_citations": require_citations,
        "passed": passed,
        "answer_snippet": answer[:200].replace("\n", " "),
    }


# ── Report ─────────────────────────────────────────────────────────────────────

def _print_report(results: list[dict], confidence: float) -> None:
    print("\n" + "=" * 70)
    print("IR ASSISTANT RELEVANCE REPORT -- S3-B2")
    print("=" * 70)
    print(f"derived confidence : {confidence:.2f}")
    print(f"questions tested   : {len(results)}")
    passed = sum(1 for r in results if r["passed"])
    print(f"questions passed   : {passed}/{len(results)}")
    print()

    for i, r in enumerate(results, 1):
        status = "PASS" if r["passed"] else "FAIL"
        kw_flag = "✓ keyword" if r["keyword_hit"] else "✗ keyword"
        cit_flag = f"✓ {r['citation_count']} citations" if r["citation_count"] > 0 else "✗ no citations"
        print(f"  Q{i:02d} [{status}]  {kw_flag}  {cit_flag}")
        print(f"       Q: {r['question']}")
        if r["matched_keywords"]:
            print(f"       Matched: {r['matched_keywords']}")
        print(f"       A: {r['answer_snippet']}...")
        print()

    print("=" * 70 + "\n")


# ── Entry point ────────────────────────────────────────────────────────────────

def main() -> None:
    print("[eval] Loading reference classification fixture...")
    classification = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    incident_id = classification["incident_id"]
    confidence = float(classification.get("overall_confidence", 0.5))
    print(f"[eval] Loaded classification for {incident_id} (confidence={confidence:.2f})")

    print("[eval] Building incident chain from demo-scenario events...")
    chain = _load_attack_chain()
    print(f"[eval] Chain: {len(chain)} attack vertices")

    oai = OpenAIClient()
    results: list[dict] = []

    for i, (question, expected_keywords, require_citations) in enumerate(_TEST_QUESTIONS, 1):
        print(f"[eval] Q{i:02d}/{len(_TEST_QUESTIONS)}: {question[:60]}...")
        user_message = _build_user_message(
            incident_id=incident_id,
            question=question,
            chain=chain,
            classification=classification,
            rag_context=[],  # no live search — fixture-only context
        )
        answer = oai.chat(
            system_prompt=_SYSTEM_PROMPT,
            user_message=user_message,
            temperature=0.3,
        )
        result = _score_question(question, expected_keywords, require_citations, answer, chain)
        results.append(result)

    _print_report(results, confidence)

    # Pass/fail gate: allow at most 2 failing questions
    failed = [r for r in results if not r["passed"]]
    if len(failed) >= 3:
        for r in failed:
            print(f"[FAIL] Q: {r['question']}")
            print(f"       keywords={r['matched_keywords']}, citations={r['citation_count']}")
        print(
            f"\n[FAIL] {len(failed)}/8 questions failed both keyword and citation checks "
            f"(threshold: ≥3 failures)"
        )
        sys.exit(1)
    else:
        passed_count = len(results) - len(failed)
        print(f"[PASS] {passed_count}/8 questions passed (keyword-matched or cited)")


if __name__ == "__main__":
    main()
