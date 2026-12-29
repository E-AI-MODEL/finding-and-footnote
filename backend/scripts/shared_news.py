"""One check of Nuggets for the home page, the same as a visitor's, written as one small file.

    python backend/scripts/shared_news.py OUT.json [--before PREVIOUS.json]

Nothing is chosen by taste. The order is that of the pipeline; the card is the first item that did not stand on the home page yet, and when all
did, the one that stood there longest ago. Without news no file is written: an old one is never given a new time.
"""
import argparse
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
SCHEMA = "sil-explorer/shared-news/v1"
KEPT = 100


def turn(ids, shown):
    """The item for the home page. `shown` holds {"id", "at"} of the items that stood there."""
    last = {s["id"]: s["at"] for s in shown}
    return min(ids, key=lambda i: (last.get(i, ""), ids.index(i)))


def shared(finding, shown):
    ids = [n["id"] for n in finding["fixes"]]
    card, at = turn(ids, shown), finding["observed_at"]
    return {"schema": SCHEMA, "observed_at": at, "engine_commit": finding["integrity"].get("engine_commit") or "", "run": run_url(), "card": card,
            "shown": [{"id": card, "at": at}, *(s for s in shown if s["id"] != card)][:KEPT], "fixes": finding["fixes"]}


def run_url():
    e = os.environ
    return f"https://github.com/{e['GITHUB_REPOSITORY']}/actions/runs/{e['GITHUB_RUN_ID']}" if "GITHUB_RUN_ID" in e else ""


def before(path):
    try:
        rows = json.loads(Path(path).read_text())["shown"]
        return [{"id": str(s["id"]), "at": str(s["at"])} for s in rows]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def check(transport=None, reference=None, sleep=None):
    """A finished finding, or None. The scope is the one that the page Nuggets sends."""
    from sil_explorer.interpret import interpret
    from sil_explorer.pipeline import QuestionPipeline
    from sil_explorer.public import build
    from sil_explorer.validate import validate
    scope = {**interpret("last 3 days"), "identifiers": [], "focus": [], "keywords": [], "publishers": [], "mode": "nuggets", "window_days": 3}
    extra = {k: v for k, v in (("transport", transport), ("reference", reference), ("sleep", sleep)) if v is not None}
    with tempfile.TemporaryDirectory() as tmp:
        p = QuestionPipeline(scope, Path(tmp) / "run", **extra)
        p.run()
        finding, _ = validate(p.dir, build(p, final=True, run_id=uuid.uuid4().hex), p.cfg["lineage_edges"], final=True)
        return finding


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("out")
    args.add_argument("--before", default="")
    a = args.parse_args()
    found = check()
    if not found or not found.get("fixes"):
        sys.exit("No news that stands on a record. The earlier file stays as it is.")
    news = shared(found, before(a.before))
    Path(a.out).write_text(json.dumps(news, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(f"{len(news['fixes'])} items read at {news['observed_at']}; on the home page: {next(n['title'] for n in news['fixes'] if n['id'] == news['card'])}")
