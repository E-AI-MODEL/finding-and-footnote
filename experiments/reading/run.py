"""Live, read-only runs of the unchanged engine, to read what the summary says beside what the data holds. Prints the findings as base64."""
import base64, gzip, json, sys, tempfile, time, traceback
from pathlib import Path

from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate

# The first two of each group of both rounds in experiments/which-projects; not chosen for what they show.
CVES = ["CVE-2026-115775", "CVE-2026-119179", "CVE-2026-83559", "CVE-2026-77366", "CVE-2026-135390", "CVE-2026-114607", "CVE-2026-62331", "CVE-2026-88968"]
INQUIRY = {"mode": "inquiry", "identifiers": [], "focus": [], "focus_labels": [], "keywords": [], "package": None, "publishers": [], "publisher_labels": [], "directed": False, "fields": [], "window_days": 7, "ignored": []}
out = {}
for name, scope in [("discovery-7", INQUIRY), *((c, interpret(c)) for c in CVES)]:
    began = time.monotonic()
    try:
        if name == "discovery-7":
            scope = {**interpret(CVES[0]), **INQUIRY}
        with tempfile.TemporaryDirectory() as tmp:
            p = QuestionPipeline(scope, Path(tmp) / "run")
            p.run()
            rid = name.lower().replace("-", "").ljust(32, "0")[:32]
            finding, report = validate(p.dir, build(p, final=True, run_id=rid), p.cfg["lineage_edges"], final=True)
        out[name] = finding or {"failed": "validation", "report": str(report)[:2000]}
    except Exception:  # reported, never filled in
        out[name] = {"failed": traceback.format_exc()[-2000:]}
    print(name, round(time.monotonic() - began), "s", out[name].get("failed", "ok"), flush=True)
data = base64.b64encode(gzip.compress(json.dumps(out, ensure_ascii=False).encode(), 9)).decode()
print("READING-BEGIN")
for i in range(0, len(data), 4000):
    print(data[i:i + 4000])
print("READING-END")
