"""One captured file is read for unusual text once, however many records or publications were taken from it.

nuggets.py reads a file again for every record that an observation names. That is right for a list such as the KEV catalog, where
the record decides which entry counts. An answer that holds many publications, or one commit that names hundreds of records, is one
text: reading it again finds the same words, and in a browser it took the whole time of a run.
"""
from __future__ import annotations

import re
import time
from collections import deque
from contextlib import closing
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


def read_once_per_head(ledger):
    """Let a running check rebuild its journal only when an event was added. A run asks for the state hundreds of times, and in a browser
    replaying every event each time took longer than the sources. Appending still verifies the whole chain, and the final check
    opens the file again with a reader of its own."""
    fresh, kept = ledger.read, {}

    def read(anchor=None):
        if anchor is not None:
            return fresh(anchor)
        with closing(ledger._connect()) as conn:
            head = conn.execute("SELECT seq, digest FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        if head is None or kept.get("head") != head:
            kept.update(snapshot=fresh(), head=head)
        return kept["snapshot"]

    ledger.read = read


NVD, BURST, PERIOD = "services.nvd.nist.gov", 5, 31.0      # NVD allows five requests in thirty seconds without a key
_ASKED = deque(maxlen=BURST)                                    # over every run in this browser tab, because NVD counts them together


def in_bursts(fetcher, clock=time.monotonic):
    """Ask NVD as fast as it allows. The engine spreads its requests evenly, which is right for a long run and slow for five questions."""
    pace = fetcher.pace

    def quick(bucket):
        if bucket != NVD:
            return pace(bucket)
        if len(_ASKED) == BURST and clock() - _ASKED[0] < PERIOD:
            fetcher.sleep(PERIOD - (clock() - _ASKED[0]))
        _ASKED.append(clock())
        fetcher.last_request[bucket] = clock()

    fetcher.pace = quick


def note_nvd(fetcher, clock=time.monotonic):
    """A long run tells the count too, so that a quick check right after it does not ask too much."""
    pace = fetcher.pace

    def noted(bucket):
        pace(bucket)
        if bucket == NVD:
            _ASKED.append(clock())

    fetcher.pace = noted
