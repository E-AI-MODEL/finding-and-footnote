"""SIL Explorer: a bounded, question-driven research service on the NGBSE kernel.

The research engine is the unchanged NGBSE repository at a pinned commit. This
package adds only: question interpretation, a question-driven subclass of the
native SIL pipeline, extra validators, a strict public result and a small
hosted API. See backend/README.md.
"""
import os
import sys
from pathlib import Path

PINNED_COMMIT = "ffd67e1260a62d64e3945123979da1fd83015d93"
API_VERSION = "v1"


def ngbse_root():
    root = Path(os.environ.get("NGBSE_ROOT") or (Path.home() / ".sil-explorer" / "NGBSE20.3")).resolve()
    if not (root / "ngbse" / "ledger.py").is_file():
        raise RuntimeError("NGBSE repository not found. Run backend/scripts/fetch_ngbse.sh or set NGBSE_ROOT.")
    return root


def use_ngbse():
    """Put the pinned NGBSE checkout and its SIL experiment on sys.path (upstream stays unmodified)."""
    root = ngbse_root()
    sil = root / "experiments" / "sil-reproduction"
    for p in (str(root), str(sil)):
        if p not in sys.path:
            sys.path.insert(0, p)
    return root, sil
