"""pytest configuration — add backend/ to sys.path.

Tests are run from the repo root (python -m pytest tests/unit), but all
backend modules (shared/, correlate/, ingest/, …) are designed to be imported
as top-level packages when running from inside backend/.

Inserting backend/ at the front of sys.path lets pipeline.py's lazy imports
  (e.g.  from shared.blob_client import read_batch)
resolve correctly, and keeps unittest.mock.patch() target strings like
  "shared.blob_client.read_batch"
pointing at the same module objects that the production code uses.
"""
import sys
import pathlib

# Ensure backend/ is first so bare imports like `shared.*` / `correlate.*`
# are found before any root-level package with the same name.
_BACKEND_DIR = str(pathlib.Path(__file__).parent.parent / "backend")
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)
