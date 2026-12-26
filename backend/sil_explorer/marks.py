"""The mark "known exploited" that a publisher can set on its own CVE record (`containers.cna.tags`).

It is the word of that publisher and nothing more: the record does not say how it knows, or when the attacks took place. Two things
follow. A mark is news only when it is new, because one that has stood there for months tells nobody anything. And a list that takes the mark over
is no second witness: from 8 to 24 December 2026 Previdian listed 37 of 38 newly marked records, 6 to 25 minutes after the mark (`docs/early-protocol.md`).

Marks that were set together are one item, by the rule that Discovery has for changes in bulk (`CLUSTER_MIN`, `CLUSTER_SPAN` in `inquiry.py`).
"""
from __future__ import annotations

from datetime import datetime, timedelta

TAG = "x_known-exploited-vulnerability"
FOLLOWS = "previdian"           # the list that was seen to follow the mark
RECENT = 14                     # days: a record that was published with the mark is news for so long


def _cna(doc):
    return (doc.get("containers") or {}).get("cna") or {}


def marked(doc):
    return TAG in (_cna(doc).get("tags") or [])


def shown_in(body):
    """Whether a copy of the record says anything about the mark. NVD's copy leaves it out: its list of tags stayed empty in every record that was looked at."""
    return TAG.removeprefix("x_") in (body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body))


def changed(doc):
    """When the publisher last changed its record. The mark was there by then; it can be older."""
    return str((_cna(doc).get("providerMetadata") or {}).get("dateUpdated") or (doc.get("cveMetadata") or {}).get("dateUpdated") or "")


def since(versions):
    """When the mark was set, or None when no version without it was read. `versions` are (date, document, ...), oldest first."""
    for old, new in zip(reversed(versions[:-1]), reversed(versions)):
        if marked(new[1]) and not marked(old[1]):
            return changed(new[1]) or new[0]
    return None


def is_new(versions, held, today):
    """Whether the mark itself is news: it was set within what was read, the record is fresh, or the list that follows such marks has just added it."""
    published = str((versions[-1][1].get("cveMetadata") or {}).get("datePublished") or "")[:10]
    return bool(since(versions)) or FOLLOWS in held or bool(published and today and _day(today) - _day(published) <= timedelta(days=RECENT))


def _day(value):
    return datetime.fromisoformat(value[:10])


def together(rows):
    """{record: key} for the marks that one publisher set at nearly the same time. rows: (record, publisher, moment)."""
    from .inquiry import CLUSTER_MIN, CLUSTER_SPAN
    out, by = {}, {}
    for record, publisher, at in rows:
        try:
            by.setdefault(publisher, []).append((datetime.fromisoformat(at.replace("Z", "+00:00")), record))
        except ValueError:
            continue
    for publisher, found in by.items():
        found.sort()
        while found:
            group = [r for r in found if r[0] - found[0][0] <= CLUSTER_SPAN]
            if len(group) >= CLUSTER_MIN:
                out.update({record: f"together {group[0][0].isoformat()}" for _, record in group})
            found = found[len(group):]
    return out


def minutes(docs):
    """How many minutes lie between the first and the last of these changes."""
    at = sorted(datetime.fromisoformat(changed(d).replace("Z", "+00:00")) for d in docs)
    return max(1, round((at[-1] - at[0]).total_seconds() / 60))
