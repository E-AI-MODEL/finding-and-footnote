"""How many CVE records carry the publisher's mark "known exploited", and how many give a version range that holds no version.

    NGBSE_ROOT=... python backend/scripts/measure_marks.py /path/to/cvelistV5/cves/2026
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sil_explorer import early, fixes, marks  # noqa: E402

if __name__ == "__main__":
    total, marked, unseen, hollow = Counter(), Counter(), 0, Counter()
    for path in Path(sys.argv[1]).glob("*/*.json"):
        doc = json.loads(path.read_text())
        by = str(doc["cveMetadata"].get("assignerShortName"))
        total[by] += 1
        if marks.marked(doc):
            marked[by] += 1
            unseen += early.sign(doc["cveMetadata"]["cveId"], doc)[1] == "mark"          # nothing else in the record says it
        lines = ((doc.get("containers") or {}).get("cna") or {}).get("affected") or []
        if any(fixes.hollow(v) for a in lines if isinstance(a, dict) for v in a.get("versions") or []):
            left = any(fixes.hollow(v) for a in fixes.affected(doc) for v in a.get("versions") or [])
            hollow[by, "the text does not say it" if left else "the text says it"] += 1
    print(f"{sum(total.values())} records")
    print(f"mark: {sum(marked.values())}, of which {unseen} say it nowhere else; {marked.most_common()}")
    print("range without a version:", [(by, said, n, f"of {total[by]}") for (by, said), n in hollow.most_common()])
