"""How often does the rule for silent gaps speak up on real records? Usage: measure_silence.py <folder>

The folder holds two files per CVE: <id>.cve (CVEProject/cvelistV5) and <id>.nvd (one record in the form of the NVD API).
Prints every hit, so a person can judge it. Nothing is fetched and nothing is written.
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sil_explorer import use_ngbse  # noqa: E402

use_ngbse()
import sil_sources as S  # noqa: E402
from sil_explorer import silence  # noqa: E402

counts, makers = Counter(), Counter()
for file in sorted(Path(sys.argv[1]).glob("*.cve")):
    record, nvd = json.loads(file.read_bytes()), json.loads(file.with_suffix(".nvd").read_bytes())
    names = silence._affected_names(S.canonical(S.cve5_fields(record)["cna_affected"]))
    ranges = silence._vulnerable(S.canonical(S.nvd_fields(nvd)["cpe_ranges"] or []))
    text = " ".join(str(r.get("value") or "") for r in record["containers"]["cna"].get("descriptions") or [] if str(r.get("lang", "")).lower().startswith("en"))
    counts["records"] += 1
    counts["comparable"] += any(silence.lists(names, product, vendor) for _, vendor, product in ranges)
    if gone := silence.missing(names, ranges, text):
        counts["hits"] += 1
        makers[record["cveMetadata"].get("assignerShortName")] += 1
        print(file.stem, "| missing:", ", ".join(sorted({t for _, t in gone})), "| listed:", ", ".join(sorted(set(names))[:8]))
print(dict(counts), dict(makers))
