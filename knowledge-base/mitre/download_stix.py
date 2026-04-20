"""Download the MITRE ATT&CK Enterprise STIX JSON from GitHub.

Usage:
    python download_stix.py           # skip if already downloaded
    python download_stix.py --force   # re-download unconditionally
"""
import argparse
import sys
import urllib.request
from pathlib import Path

STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
OUT_FILE = Path(__file__).parent / "enterprise-attack.json"


def download(force: bool = False) -> None:
    if OUT_FILE.exists() and not force:
        print(f"[skip] {OUT_FILE} already exists (use --force to re-download)")
        return

    print(f"[download] {STIX_URL}")
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    tmp = OUT_FILE.with_suffix(".tmp")
    try:
        urllib.request.urlretrieve(STIX_URL, tmp)
        tmp.replace(OUT_FILE)
        size_mb = OUT_FILE.stat().st_size / 1_048_576
        print(f"[ok] saved {OUT_FILE}  ({size_mb:.1f} MB)")
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Download MITRE ATT&CK STIX JSON")
    parser.add_argument("--force", action="store_true", help="Re-download even if file exists")
    args = parser.parse_args()
    try:
        download(force=args.force)
    except Exception as exc:
        print(f"[error] {exc}", file=sys.stderr)
        sys.exit(1)
