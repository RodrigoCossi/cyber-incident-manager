"""Convert Sigma YAML rules to indexable JSON documents.

Reads:  knowledge-base/sigma/rules/*.yml
Writes: knowledge-base/sigma/sigma_rules.json

Each output document:
{
    "rule_id": "<uuid>",
    "title": "...",
    "description": "...",
    "detection_logic": "<detection block serialised as YAML string>",
    "log_sources": {"category": "...", "product": "...", "service": "..."},
    "mitre_techniques": ["T1021.001", ...],
    "level": "high",
    "status": "stable"
}

Usage:
    python convert_rules.py
"""
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("[error] pyyaml not installed — run: pip install pyyaml", file=sys.stderr)
    sys.exit(1)

RULES_DIR = Path(__file__).parent / "rules"
OUT_FILE = Path(__file__).parent / "sigma_rules.json"

_TECHNIQUE_RE = re.compile(r"attack\.t(\d+(?:\.\d+)?)", re.IGNORECASE)


def _extract_techniques(tags: list[str]) -> list[str]:
    results = []
    for tag in tags:
        m = _TECHNIQUE_RE.search(tag)
        if m:
            results.append(f"T{m.group(1)}")
    return sorted(set(results))


def _logsource(rule: dict) -> dict:
    ls = rule.get("logsource", {})
    return {
        "category": ls.get("category", ""),
        "product": ls.get("product", ""),
        "service": ls.get("service", ""),
    }


def convert(rules_dir: Path = RULES_DIR, out_path: Path = OUT_FILE) -> list[dict]:
    yml_files = sorted(rules_dir.glob("*.yml"))
    if not yml_files:
        print(f"[warn] no .yml files found in {rules_dir}", file=sys.stderr)

    documents = []
    errors = []

    for yml_path in yml_files:
        try:
            rule = yaml.safe_load(yml_path.read_text(encoding="utf-8"))
            if not isinstance(rule, dict):
                raise ValueError("not a YAML mapping")

            detection_block = rule.get("detection", {})
            detection_logic = yaml.dump(detection_block, default_flow_style=False).strip()

            doc = {
                "rule_id": str(rule.get("id", yml_path.stem)),
                "title": rule.get("title", ""),
                "description": rule.get("description", ""),
                "detection_logic": detection_logic,
                "log_sources": _logsource(rule),
                "mitre_techniques": _extract_techniques(rule.get("tags", [])),
                "level": rule.get("level", ""),
                "status": rule.get("status", ""),
            }
            documents.append(doc)
        except Exception as exc:
            errors.append((yml_path.name, str(exc)))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(documents, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[ok] converted {len(documents)} rules -> {out_path}")

    if errors:
        for name, msg in errors:
            print(f"[warn] {name}: {msg}", file=sys.stderr)
        sys.exit(1)

    return documents


if __name__ == "__main__":
    convert()
