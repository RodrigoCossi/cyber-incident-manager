"""Extract MITRE ATT&CK techniques from the downloaded STIX JSON bundle.

Reads: enterprise-attack.json (produced by download_stix.py)
Writes: techniques.json — list of technique documents ready for S1-B3 indexing

Each document:
{
    "technique_id": "T1021.001",
    "name": "Remote Desktop Protocol",
    "tactic": ["lateral-movement"],
    "description": "...",
    "detection": "...",
    "data_sources": ["Network Traffic: Network Traffic Flow", ...]
}

Usage:
    python extract_techniques.py
"""
import json
import sys
from pathlib import Path

STIX_FILE = Path(__file__).parent / "enterprise-attack.json"
OUT_FILE = Path(__file__).parent / "techniques.json"

# Techniques directly relevant to the demo scenario — and their parents
PRIORITY_IDS = {
    "T1021", "T1021.001",   # Remote Services / RDP
    "T1059", "T1059.001",   # Command & Scripting / PowerShell
    "T1003", "T1003.001",   # OS Credential Dumping / LSASS
    "T1041",                 # Exfiltration Over C2 Channel
    "T1078",                 # Valid Accounts
}


def _technique_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def extract(stix_path: Path = STIX_FILE, out_path: Path = OUT_FILE) -> list[dict]:
    if not stix_path.exists():
        print(
            f"[error] {stix_path} not found — run download_stix.py first",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[load] {stix_path}")
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    objects = bundle.get("objects", [])

    techniques = []
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("x_mitre_deprecated") or obj.get("revoked"):
            continue

        tid = _technique_id(obj)
        if not tid:
            continue

        tactics = [
            phase["phase_name"]
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        ]

        techniques.append(
            {
                "technique_id": tid,
                "name": obj.get("name", ""),
                "tactic": tactics,
                "description": obj.get("description", ""),
                "detection": obj.get("x_mitre_detection", ""),
                "data_sources": obj.get("x_mitre_data_sources", []),
            }
        )

    # Sort: priority techniques first, then alphabetically
    def sort_key(t: dict) -> tuple:
        tid = t["technique_id"]
        return (0 if tid in PRIORITY_IDS else 1, tid)

    techniques.sort(key=sort_key)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(techniques, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[ok] extracted {len(techniques)} techniques -> {out_path}")
    priority_found = {t["technique_id"] for t in techniques if t["technique_id"] in PRIORITY_IDS}
    print(f"[info] priority techniques present: {sorted(priority_found)}")
    missing = PRIORITY_IDS - priority_found
    if missing:
        print(f"[error] missing priority techniques: {sorted(missing)}", file=sys.stderr)
        sys.exit(1)
    return techniques


if __name__ == "__main__":
    extract()
