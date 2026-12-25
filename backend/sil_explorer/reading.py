"""One captured file is read for unusual text once, however many records or publications were taken from it.

nuggets.py reads a file again for every record that an observation names. That is right for a list such as the KEV catalog, where
the record decides which entry counts. An answer that holds many publications, or one commit that names hundreds of records, is one
text: reading it again finds the same words, and in a browser it took the whole time of a run.
"""
from __future__ import annotations

import re
from types import SimpleNamespace

ONE_TEXT = ("publication:", "commit_mention:")


def once_per_file(state):
    """The same journal state, with one observation for each file that is a single text. The journal itself stays whole."""
    kept, seen = {}, set()
    for oid, o in sorted(state["observations"].items()):
        if o["field"].startswith(ONE_TEXT) and (m := re.search(r"#sha256=([0-9a-f]{64})", o["locator"])):
            if m[1] in seen:
                continue
            seen.add(m[1])
        kept[oid] = o
    return {**state, "observations": kept}


class Reader:
    """The pipeline as the search for unusual text sees it: everything the same, except that each file is read once."""

    def __init__(self, pipeline):
        self._pipeline = pipeline
        self.ledger = SimpleNamespace(read=self._read)

    def _read(self):
        snapshot = self._pipeline.ledger.read()
        return {**snapshot, "state": once_per_file(snapshot["state"])}

    def __getattr__(self, name):
        return getattr(self._pipeline, name)
