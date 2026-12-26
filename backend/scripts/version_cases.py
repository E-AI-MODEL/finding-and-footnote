"""Real records with the answer of `fixes.status`, so that the browser's own reading of a version can be held against it.

    NGBSE_ROOT=... python backend/scripts/version_cases.py /path/to/cvelistV5/cves/2026 > src/test/fixtures/versions.json
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sil_explorer import fixes, versions  # noqa: E402

RECORDS, ENTRIES, TRIED = 120, 3, 9


def around(entry):
    """The ends of the ranges themselves, and versions just before and after them."""
    out = ["1.0", "v2.3.4", "99.0", "3.0-rc1", "2024.1", "7.4.2-h3", "latest"]
    for row in entry["rows"][:4]:
        for end in (row["from"], row["before"], row["last"]):
            if end and end != "*":
                last = re.search(r"\d+$", end)
                out = [end, *([end[:last.start()] + str(int(last[0]) + d) for d in (-1, 1) if int(last[0]) + d >= 0] if last else []), end + "-beta1", *out]
    return list(dict.fromkeys(out))[:TRIED + 4]


def case(doc, limit=ENTRIES):
    out = []
    for raw in fixes.affected(doc):          # with a range that holds no version read by the text of the record
        entry = next(iter(versions.listed([{"cveMetadata": doc["cveMetadata"], "containers": {"cna": {"affected": [raw]}}}])), None)
        if entry and len(out) < limit:
            out.append({"entry": entry, "raw": {k: raw[k] for k in ("defaultStatus", "versions") if k in raw}, "said": [[v, *fixes.status(raw, v)] for v in around(entry)]})
    return out


if __name__ == "__main__":
    found, shapes = [], {}
    for path in sorted(Path(sys.argv[1]).glob("*/*.json"))[::7]:
        doc = json.loads(path.read_text())
        if doc["cveMetadata"]["state"] != "PUBLISHED" or path.stat().st_size > 12_000:
            continue
        for c in case(doc):
            rows = c["entry"]["rows"]
            shape = (c["entry"]["clear"], c["entry"]["default"], len(rows) > 1, *sorted({(r["before"] is None, r["last"] == "*", r["last"] is None, r["status"]) for r in rows}))
            if shapes.get(shape, 0) < 6 and len(c["raw"].get("versions") or []) < 12:      # the same kind of record a few times is enough
                shapes[shape] = shapes.get(shape, 0) + 1
                found.append(c)
        if len(found) >= RECORDS:
            break
    print(json.dumps(found, ensure_ascii=False, separators=(",", ":")).replace('{"entry"', '\n{"entry"'))
