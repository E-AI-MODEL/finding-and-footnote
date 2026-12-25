"""One captured file is read for unusual text once, however many records or publications were taken from it.

nuggets.py reads a file again for every record that an observation names. That is right for a list such as the KEV catalog, where
the record decides which entry counts. An answer that holds many publications, or one commit that names hundreds of records, is one
text: reading it again finds the same words, and in a browser it took the whole time of a run.
"""
from __future__ import annotations

import pickle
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
    """Let a running check go on from the events that it has verified, instead of from the first event at every step. A run adds an event
    some two hundred times, and replaying the whole journal each time took longer than the sources.

    Every event is still verified by the engine's own rules when it is added, and before each step the file must end at the event
    that was verified last. When it does not, everything is read again from the start. The final check does not use this: it opens the
    file with a reader of its own and replays the whole chain. What `read` gives is a copy, so a caller never sees it change."""
    whole, add, kept = ledger._load, ledger.append_many, {}

    def head_of(conn):
        return conn.execute("SELECT seq, digest FROM events ORDER BY seq DESC LIMIT 1").fetchone()

    def load(conn):
        head = head_of(conn)
        if head is None or kept.get("head") != head:
            snapshot = whole(conn)
            kept.clear()
            kept.update(snapshot=snapshot, head=head)
        return kept["snapshot"]

    def append_many(entries, expected_head=None):
        try:
            results = add(entries, expected_head)         # applies the new events to the kept state, by the engine's own rules
        except BaseException:
            kept.clear()          # a refused event may have left half a change behind
            raise
        snapshot = kept["snapshot"]
        snapshot["events"].extend(sorted((e for e in {e["seq"]: e for e in results}.values() if e["seq"] > snapshot["head"]["count"]), key=lambda e: e["seq"]))
        last = snapshot["events"][-1]
        snapshot["head"] = {"count": last["seq"], "digest": last["digest"]}
        kept.update(head=(last["seq"], last["digest"]), copy=None)
        return results

    def read(anchor=None):
        with closing(ledger._connect()) as conn:
            conn.execute("BEGIN")
            snapshot = load(conn)
            if kept.get("copy") is None:
                kept["copy"] = pickle.loads(pickle.dumps(snapshot, pickle.HIGHEST_PROTOCOL))
            ledger._check_anchor(kept["copy"], anchor)
            return kept["copy"]

    ledger._load, ledger.append_many, ledger.read = load, append_many, read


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
