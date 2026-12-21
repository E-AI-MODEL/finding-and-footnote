"""One research run in its own process: python -m sil_explorer.worker <data-root> <run-id> (scope on stdin)."""
from __future__ import annotations

import json
import resource
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import store
from .pipeline import Hooks, QuestionPipeline
from .public import build
from .validate import validate

MAX_FILE = 48 * 1024 * 1024
PHASES = ("preparing", "searching", "fetching", "comparing", "checking")
PARTIAL_INTERVAL = 8.0


def now():
    return datetime.now(timezone.utc).isoformat()


class RunHooks(Hooks):
    def __init__(self, base, rid):
        self.base, self.rid = Path(base), rid
        self.current = "preparing"
        self.pipeline = None
        self.last_partial = 0.0
        self.last_obs = -1
        self.partial = False
        self.started = now()
        self.write()

    def cancelled(self):
        return (self.base / "cancel").exists()

    def phase(self, name, detail=None):
        if name != self.current:
            self.current = name
            self.write()

    def progress(self, pipeline):
        self.pipeline = pipeline
        self.write()
        obs = sum(len(v) for v in pipeline.obs.values())
        if obs == self.last_obs or time.monotonic() - self.last_partial < PARTIAL_INTERVAL or pipeline.round < 1:
            return
        self.last_obs, self.last_partial = obs, time.monotonic()
        # Partial results go through the same builder and validator as the final one.
        pipeline.hooks = Hooks()
        try:
            pipeline.detect_revisions()
            pipeline.compare()
            finding, _ = validate(pipeline.dir, build(pipeline, final=False, run_id=self.rid), pipeline.cfg["lineage_edges"], final=False)
        finally:
            pipeline.hooks = self
        if finding and finding["comparisons"]:
            store.write_json(self.base / "public.json", finding)
            self.partial = True
            self.write()

    def write(self, **extra):
        p = self.pipeline
        status = {"id": self.rid, "phase": self.current, "started_at": self.started, "updated_at": now(),
                  "progress": {"requests": p.fetcher.requests if p else 0, "round": p.round if p else 0,
                               "records": len(p.obs) if p else 0,
                               "comparisons": (len(p.revisions) + len(p.differences) + len(p.controls)) if p else 0},
                  "partial_available": self.partial, "final_available": False, "outcome": None, **extra}
        store.write_json(self.base / "status.json", status)


def main(argv=None):
    argv = argv or sys.argv[1:]
    root, rid = Path(argv[0]), argv[1]
    scope = json.loads(sys.stdin.read())
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
    base = store.run_dir(root, rid)
    base.mkdir(mode=0o700)
    hooks = RunHooks(base, rid)
    try:
        pipeline = QuestionPipeline(scope, base / "data", hooks=hooks)
        pipeline.run()
        hooks.pipeline = pipeline
        hooks.phase("checking")
        finding, report = validate(pipeline.dir, build(pipeline, final=True, run_id=rid), pipeline.cfg["lineage_edges"], final=True)
        store.write_json(base / "validation.json", report)   # internal; never served
        if finding is None:
            hooks.write(outcome="validation_failed")
            return 3
        store.write_json(base / "public.json", finding)
        hooks.partial = True
        hooks.write(final_available=True, outcome=finding["outcome"])
        return 0
    except Exception as exc:  # noqa: BLE001  reported as a failed run, never as a finding
        store.write_json(base / "error.json", {"type": type(exc).__name__, "at": now()})
        hooks.write(outcome="backend_error")
        return 2


if __name__ == "__main__":
    sys.exit(main())
