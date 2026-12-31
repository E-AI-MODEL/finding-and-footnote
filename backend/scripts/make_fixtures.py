"""Rebuilds the invented findings the app's tests read (src/test/fixtures). No network: backend/tests/world.py only.

Run from the repository root after the public finding or its texts change:
    python backend/scripts/make_fixtures.py
"""
import copy
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "backend" / "tests"))

from sil_explorer.interpret import interpret  # noqa: E402
from sil_explorer.pipeline import QuestionPipeline  # noqa: E402
from sil_explorer.public import build  # noqa: E402
from sil_explorer.validate import validate  # noqa: E402
from world import CVE, World  # noqa: E402

REF = datetime(2030, 1, 26, 12, 0, tzinfo=timezone.utc)
OUT = ROOT / "src" / "test" / "fixtures"


def run(tmp, name, world, question, mutate=None):
    p = QuestionPipeline(interpret(question), Path(tmp) / name, transport=world, reference=REF, sleep=lambda s: None)
    p.run()
    raw = build(p, final=True, run_id=name.ljust(32, "0")[:32])
    if mutate:
        mutate(raw)
    finding, _ = validate(p.dir, copy.deepcopy(raw), p.cfg["lineage_edges"], final=True)
    assert finding is not None, name
    (OUT / f"{name}.json").write_text(json.dumps(finding, indent=1, ensure_ascii=False) + "\n")
    return finding


def reject_hand_over(raw):
    c = next(c for c in raw["comparisons"] if c["kind"] == "lineage" and c["field"] == "due_date" and c["panels"][1]["publisher"] == "NVD")
    c["relation"]["documentation"] = "https://example.com/x"


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        run(tmp, "source-limit", World(kev_old="2030-02-01", fail_paths={"/search/issues": "rate_limited"}), f"{CVE} due date")
        run(tmp, "handover-valid", World(nvd_due="2030-01-22"), f"{CVE} due date cisa nvd")
        run(tmp, "handover-rejected", World(nvd_due="2030-01-22"), f"{CVE} due date cisa nvd", reject_hand_over)
        run(tmp, "full-check", World(), CVE)
        from test_inquiry import inquiry_run
        _, _, inquiry, report = inquiry_run(tmp)
        assert inquiry is not None, report
        (OUT / "inquiry.json").write_text(json.dumps(inquiry, indent=1, ensure_ascii=False) + "\n")
    from test_nuggets import KEY, nuggets
    (OUT / "nugget.json").write_text(json.dumps(nuggets(KEY)[1], indent=1, ensure_ascii=False) + "\n")
    from test_gold import GoldWorld, checked
    (OUT / "gold.json").write_text(json.dumps(checked(GoldWorld(nvd_due="2030-01-22"))[0], indent=1, ensure_ascii=False) + "\n")
    from test_chain_review import timeline
    (OUT / "timeline.json").write_text(json.dumps(timeline(), indent=1, ensure_ascii=False) + "\n")
    from test_carried import travelled
    (OUT / "carried.json").write_text(json.dumps(travelled(), indent=1, ensure_ascii=False) + "\n")
    from test_origin import OriginWorld, run as origin_run
    (OUT / "origin.json").write_text(json.dumps(origin_run(OriginWorld(by="Third-Party-ADP"))[1], indent=1, ensure_ascii=False) + "\n")
    from test_silence import SilentWorld, run as silent_run
    (OUT / "silent.json").write_text(json.dumps(silent_run(SilentWorld())[0], indent=1, ensure_ascii=False) + "\n")
    from test_receivers import BEFORE, ReceiverWorld, proposal, run as receiver_run, scanner_file
    (OUT / "receivers.json").write_text(json.dumps(receiver_run(ReceiverWorld(scanner_file("3.0.24", BEFORE), rules=[proposal()], checks=["2030-01-04T09:00:00Z"]))[1], indent=1, ensure_ascii=False) + "\n")
    from sil_explorer.agent_trace import trace
    example = (ROOT / "src/data/agent-trace-example.json").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        for name, log, text in (("agent-trace", "connector", example), ("agent-trace-eaiwork", "eaiwork", (ROOT / "src/data/agent-trace-eaiwork.jsonl").read_text())):
            made = trace({"example": log, "log": {"name": "example log", "text": text}}, None, Path(tmp) / "trace", now="2030-03-05T08:00:00+00:00")
            (OUT / f"{name}.json").write_text(json.dumps(made, indent=1, ensure_ascii=False) + "\n")
    from test_agent_repo import World as Repository
    (OUT / "agent-trace-repo.json").write_text(json.dumps(Repository().trace(), indent=1, ensure_ascii=False) + "\n")
    from test_agent_repo import linked
    (OUT / "agent-trace-linked.json").write_text(json.dumps(linked().trace("linked"), indent=1, ensure_ascii=False) + "\n")
    from test_agent_record import World as Vulnerability
    (OUT / "agent-trace-record.json").write_text(json.dumps(Vulnerability().trace(), indent=1, ensure_ascii=False) + "\n")
    from test_agent_downstream import Projects
    (OUT / "agent-trace-projects.json").write_text(json.dumps(Projects().trace(), indent=1, ensure_ascii=False) + "\n")
    from test_agent_tasks import Inside
    (OUT / "agent-trace-inside.json").write_text(json.dumps(Inside().trace(), indent=1, ensure_ascii=False) + "\n")
    print("fixtures written to", OUT)
