"""Pytest configuration — adds backend/ to sys.path so shared.* imports resolve."""
import sys
from pathlib import Path

# Allow "from shared.X import Y" inside backend modules when collected by pytest.
backend_dir = str(Path(__file__).parent.parent / "backend")
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)
