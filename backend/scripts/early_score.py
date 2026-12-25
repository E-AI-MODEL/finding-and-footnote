"""Was this app early? Compares saved Discovery results with a list of vulnerabilities used in attacks. Offline, and only afterwards.

    python backend/scripts/early_score.py LIST.json RESULT.json [RESULT.json ...]

LIST is CISA's JSON file (`cveID`, `dateAdded`), or another list in the same form. RESULT is a file from "Keep the evidence".
It counts what was missed as well as what was seen, over the period that the results cover. The list gives a day and no time, so
the same day is a draw. See docs/early-protocol.md, which was written before the first live measurement.
"""
import json
import sys
from datetime import date


def seen(results):
    """{record: first day on which a result said that it is used in attacks while the list did not have it, or did}"""
    out = {}
    for r in results:
        day = str(r["observed_at"])[:10]
        for n in r.get("fixes") or []:
            if n["kind"] == "attacked":
                for record in n.get("records") or [n["record"]]:
                    out[record] = min(out.get(record, day), day)
    return out


def score(listed, results):
    days = sorted(str(r["observed_at"])[:10] for r in results)
    first, last, ours = days[0], days[-1], seen(results)
    entries = {v["cveID"]: v["dateAdded"] for v in listed["vulnerabilities"]}
    period = {k: d for k, d in entries.items() if first <= d <= last}
    ahead = {k: (date.fromisoformat(entries[k]) - date.fromisoformat(d)).days for k, d in ours.items() if k in entries}
    return {"period": [first, last], "results": len(results), "added_to_the_list": len(period),
            "earlier_than_the_list": sorted(k for k, n in ahead.items() if n > 0), "days_ahead": sorted(n for n in ahead.values() if n > 0),
            "same_day": sorted(k for k, n in ahead.items() if n == 0), "later_than_the_list": sorted(k for k, n in ahead.items() if n < 0),
            "not_on_the_list": sorted(k for k in ours if k not in entries), "missed": sorted(k for k in period if k not in ours)}


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        listing = json.load(f)
    files = []
    for name in sys.argv[2:]:
        with open(name) as f:
            files.append(json.load(f))
    print(json.dumps(score(listing, files), indent=1))
