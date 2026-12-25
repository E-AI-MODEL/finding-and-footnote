"""How often does the rule for "attacked before, critical again" point at something that CISA lists later? Offline, over the past.

    NGBSE_ROOT=... PYTHONPATH=backend python backend/scripts/early_look_back.py CVELISTV5 KEV.json FROM TO

For every day from FROM up to TO it takes the critical records of the last three days that CISA's list did not hold yet, applies the
same code as the app, and shows at most as many makers. A hit is a shown record that CISA added at least a day and at most 60 days
later. The records are read as they stand now, and the makers as the list held them on FROM, so nothing of the period helps itself.
"""
import json
import statistics
import sys
from datetime import date, timedelta
from pathlib import Path

from sil_explorer import early, fixes


def main(cves, listing, start, end):
    start, end = date.fromisoformat(start), date.fromisoformat(end)
    feed = json.loads(Path(listing).read_text())
    added = {v["cveID"]: date.fromisoformat(v["dateAdded"]) for v in feed["vulnerabilities"]}
    makers = early.makers_on({"vulnerabilities": [v for v in feed["vulnerabilities"] if v["dateAdded"] < start.isoformat()]})
    days, late = {}, 0
    for f in (Path(cves) / "cves").glob("202[5-9]/*/CVE-*.json"):
        raw = f.read_bytes()
        doc = json.loads(raw)
        meta = doc["cveMetadata"]
        if meta["state"] != "PUBLISHED" or not start <= (day := date.fromisoformat(meta["datePublished"][:10])) <= end:
            continue
        late += 1 <= (added.get(meta["cveId"], day) - day).days <= 60
        if b"/PR:N" in raw:
            for row in early.fresh([(meta["cveId"], (day.isoformat(), doc))], makers):
                days.setdefault(day, []).append(row)
    seen, cards, count = {}, 0, (end - start).days + 1
    for n in range(count):
        today = start + timedelta(n)
        shown = early.choose([r for back in range(3) for r in days.get(today - timedelta(back), []) if added.get(r[0], date.max) > today])
        cards += len(shown)
        for r in (r for g in shown for r in g):
            seen.setdefault(r[0], today)
    ahead = sorted(d for i, day in seen.items() if i in added and 1 <= (d := (added[i] - day).days) <= 60)
    print(json.dumps({"period": [start.isoformat(), end.isoformat()], "cards_a_day": round(cards / count, 1), "records_shown": len(seen), "on_the_list_later": len(ahead), "one_in": round(len(seen) / max(1, len(ahead))),
                      "days_ahead_median": statistics.median(ahead) if ahead else None, "listed_after_publication_in_this_period": late}))


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])
