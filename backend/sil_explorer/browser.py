"""Runs research inside the visitor's browser (CPython compiled to WebAssembly, Pyodide).

Same engine, same pipeline, same builder and validators as the hosted worker. Only two things differ:
requests go through the browser's own network stack (handed in as `fetch`), and status and findings
are handed back through `emit` instead of being written for an HTTP service. Nothing here imports
the queue, the WSGI service or the upstream hosting layer.
"""
from __future__ import annotations

import json
import logging
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from . import API_VERSION, PINNED_COMMIT, use_ngbse

use_ngbse()
from ngbse.public_transport import API_HEADERS, API_TYPES, MAX_BYTES, ApiReply, _api_spec_ok  # noqa: E402

from . import carried
from . import external_sources as X
from . import live
from .interpret import interpret  # noqa: E402
from .pipeline import ALLOWED_HOSTS, Hooks, QuestionPipeline  # noqa: E402
from .public import build  # noqa: E402
from .validate import validate  # noqa: E402

PHASE_LABEL = {"queued": "Queued", "preparing": "Preparing", "searching": "Searching sources",
               "fetching": "Fetching records", "comparing": "Comparing", "checking": "Verifying"}
OUTCOMES = {"completed", "partial", "no_sources", "no_difference", "insufficient_evidence", "source_unavailable",
            "rate_limited", "timeout", "cancelled", "backend_error"}
PARTIAL_INTERVAL = 8.0
LOGGER = logging.getLogger(__name__)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def scope_of(question):
    """The interpreted scope as JSON. Raises ValueError for an unusable question. The wording is not kept."""
    return json.dumps(interpret(question))


def health():
    return json.dumps({"ok": True, "api": API_VERSION, "engine": "NGBSE20.3", "pinned_commit": PINNED_COMMIT,
                       "live_research": True, "active_limit": 1})


def history_json():
    from . import history
    return json.dumps(history.load())


def trace_of(request, root, fetch, note=lambda text: None):
    """One Agent Trace as JSON. The supplied log stays in this browser; only a chosen public page is requested."""
    from . import agent_trace
    return agent_trace.trace_json(request, browser_transport(fetch), Path(root) / "agent-trace", note)


def browser_transport(fetch):
    """GET only, reviewed hosts only, no credentials. Classifies replies exactly like the upstream transport."""
    def call(method, host, path, *, params=(), accept=None, auth=None, body=None, extra_headers=()):
        if method != "GET" or host not in ALLOWED_HOSTS or body is not None or ((host in X.HOSTS or (host == "raw.githubusercontent.com" and path.startswith("/canonical/ubuntu-security-notices/"))) and not X.allowed(host, path, params)):
            return ApiReply("blocked", detail="destination not on the SIL Explorer allowlist")
        pairs = [[str(k), v if isinstance(v, int) else str(v)] for k, v in params]
        spec = {"method": method, "host": host, "path": path, "params": pairs, "accept": sorted(accept) if accept else None,
                "auth": None, "body": None, "extra_headers": [list(h) for h in extra_headers]}
        if not _api_spec_ok(spec):
            return ApiReply("blocked", detail="request_spec_rejected")
        accepted = set(accept or API_TYPES) & (API_TYPES | {"application/json"})
        target = "https://" + host + path + ("?" + urlencode([tuple(p) for p in pairs]) if pairs else "")
        headers = {"Accept": ", ".join(sorted(accepted))}
        headers.update({str(k): str(v) for k, v in extra_headers})
        try:
            reply = fetch(target, json.dumps(headers))
            status = int(reply.status)
            got = json.loads(str(reply.headers))
            final_url = str(reply.url)
        except Exception:  # noqa: BLE001  any failure of the browser call is a network failure
            return ApiReply("unreachable", detail="network_error")
        if status == 0:
            return ApiReply("unreachable", detail="network_error")
        kept = tuple((h, str(got[h])) for h in API_HEADERS if got.get(h) is not None)
        if final_url and final_url != target:      # a redirect was followed: upstream refuses those
            return ApiReply("blocked", headers=kept, http_status=status, detail="redirected")
        if status == 429 or (status == 403 and got.get("x-ratelimit-remaining") == "0"):
            return ApiReply("rate_limited", headers=kept, http_status=status)
        if status in {401, 403} or 300 <= status < 400:
            return ApiReply("blocked", headers=kept, http_status=status)
        if status in {404, 410}:
            return ApiReply("no_result", headers=kept, http_status=status)
        if status == 408 or 500 <= status < 600:
            return ApiReply("unreachable", headers=kept, http_status=status)
        if status != 200:
            return ApiReply("error", headers=kept, http_status=status)
        mime = (got.get("content-type") or "").split(";", 1)[0].strip().lower()
        if mime not in accepted:
            return ApiReply("error", headers=kept, http_status=status)
        try:
            data = reply.body.to_bytes()
        except Exception:  # noqa: BLE001
            return ApiReply("error", headers=kept, http_status=status)
        if not data or len(data) > (X.INDEX_LIMIT if (host, path) in X.INDEX_PATHS else MAX_BYTES):
            return ApiReply("error", headers=kept, http_status=status, detail="capture_size_limit")
        return ApiReply("observed", data, mime, kept, status)
    return call


class BrowserHooks(Hooks):
    """Reports real progress and validated partial findings, like the hosted worker's hooks."""

    def __init__(self, rid, scope, created, emit, cancelled=None):
        self.rid, self.scope, self.created, self.emit = rid, scope, created, emit
        self.is_cancelled = cancelled
        self.current = "preparing"
        self.pipeline = None
        self.last_partial = 0.0
        self.last_obs = -1
        self.partial = False
        self.reading = "Loading the research engine"
        self.started = now()
        self.send("running")

    def cancelled(self):
        try:
            return bool(self.is_cancelled()) if self.is_cancelled else False
        except Exception:  # noqa: BLE001
            return False

    def phase(self, name, detail=None):
        if name != self.current:
            self.current = name
            self.send("running")

    def step(self, pipeline, host, path, params):
        self.pipeline = pipeline
        self.reading = live.reading(host, path, params)
        self.send("running")

    def news(self, pipeline):
        """Shows the news that is ready. It went through the same validation as the end result."""
        self.pipeline = pipeline
        try:
            finding, _ = validate(pipeline.dir, build(pipeline, final=False, run_id=self.rid), pipeline.cfg["lineage_edges"], final=False)
        except Exception as exc:  # noqa: BLE001  a preview failure must not end the live run
            LOGGER.warning("Interim news unavailable (%s)", type(exc).__name__)
            return
        if finding and finding.get("fixes"):
            self.partial = True
            self.send("running", finding=finding)

    def progress(self, pipeline):
        self.pipeline = pipeline
        self.send("running")
        if self.scope.get("mode") == "nuggets":
            return
        obs = sum(len(v) for v in pipeline.obs.values())
        if obs == self.last_obs or time.monotonic() - self.last_partial < PARTIAL_INTERVAL or pipeline.round < 1:
            return
        self.last_obs, self.last_partial = obs, time.monotonic()
        # A preview projects work the engine already completed; it must not
        # recompute comparisons or add observations to the active journal.
        if not (pipeline.revisions or pipeline.differences or pipeline.controls):
            return
        try:
            finding, _ = validate(pipeline.dir, build(pipeline, final=False, run_id=self.rid), pipeline.cfg["lineage_edges"], final=False)
        except Exception as exc:  # noqa: BLE001  a preview failure must not end the live run
            LOGGER.warning("Interim report unavailable (%s)", type(exc).__name__)
            return
        if finding and finding["comparisons"]:
            self.partial = True
            self.send("running", finding=finding)

    def status(self, state, outcome=None, final=False):
        p, sc = self.pipeline, self.scope
        if state == "failed":
            outcome = "backend_error"
        return {"id": self.rid, "state": state, "created_at": self.created,
                "scope": {"mode": str(sc.get("mode", ""))[:12],
                          "identifiers": [str(v)[:40] for v in sc.get("identifiers", [])][:3],
                          "focus": [str(v)[:40] for v in sc.get("focus_labels", [])][:5],
                          "keywords": [str(v)[:40] for v in sc.get("keywords", [])][:3],
                          "fields": [str(v)[:20] for v in sc.get("focus", [])][:5],
                          "publishers": [str(v)[:40] for v in sc.get("publisher_labels", [])][:15],
                          "directed": bool(sc.get("directed")),
                          "window_days": sc.get("window_days") if isinstance(sc.get("window_days"), int) else None,
                          **({"window_hours": sc["window_hours"]} if isinstance(sc.get("window_hours"), int) else {})},
                "phase": self.current, "phase_label": PHASE_LABEL.get(self.current, self.current), "cancel_requested": False,
                "started_at": self.started, "updated_at": now(),
                "progress": {"requests": p.fetcher.requests if p else 0, "round": p.round if p else 0,
                             "records": len(p.obs) if p else 0,
                             "comparisons": (len(p.revisions) + len(p.differences) + len(p.controls)) if p else 0},
                **({"live": self.live()} if state == "running" else {}),
                "partial_available": self.partial, "final_available": final,
                "outcome": (outcome if outcome in OUTCOMES else "backend_error") if outcome else None}

    def live(self):
        """What the visitor sees while waiting. A failure here must never end the run."""
        p = self.pipeline
        found, total, limit = [], 0, 0
        try:
            if p:
                limit = int(p.cfg["budgets"]["max_runtime_seconds"] + p.awake.slept)
                found, total = live.highlights(p)
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("Live view unavailable (%s)", type(exc).__name__)
        return {"now": "Checking every value against its source" if self.current == "checking" else self.reading, "found": found, "found_total": total,
                "seconds_limit": limit}

    def send(self, state, *, outcome=None, final=False, finding=None):
        self.emit(json.dumps(self.status(state, outcome, final)), json.dumps(finding) if finding is not None else None)


def earlier_from(host):
    """The files of an earlier Discovery as the page handed them over, in Python values, and the way back."""
    from pyodide.ffi import to_js
    state = str(host.carryState)
    return {"earlier": (state, host.carryJournal.to_bytes()) if state else None, "only": str(host.carryOnly) or None,
            "keep": lambda text, data: host.keep(text, to_js(data))}


def run(rid, scope_json, created, root, fetch, emit, cancelled=None, budgets_json=None, earlier=None, only=None, keep=None, **pipeline_options):
    """One research run. Emits status and validated findings; returns the final state.

    `earlier` is (state, journal) as an earlier Discovery handed it to `keep`; `only` limits it to the question of one gap.
    """
    scope = json.loads(scope_json)
    base = Path(root) / rid
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True)
    hooks = BrowserHooks(rid, scope, created, emit, cancelled)
    try:
        previous = None
        if earlier:
            previous = base / "earlier"
            try:
                previous = carried.unpack(*earlier, previous, only, scope)
            except Exception as exc:  # noqa: BLE001  damage costs the earlier questions, not the run: the pipeline records it
                LOGGER.warning("Earlier questions not read (%s)", type(exc).__name__)
        pipeline = QuestionPipeline(scope, base / rid, previous=previous, hooks=hooks, transport=browser_transport(fetch),
                                    budgets=json.loads(budgets_json) if budgets_json else None, **pipeline_options)
        pipeline.run()
        hooks.pipeline = pipeline
        hooks.phase("checking")
        finding, _report = validate(pipeline.dir, build(pipeline, final=True, run_id=rid), pipeline.cfg["lineage_edges"], final=True)
        if finding is None:
            hooks.send("failed")
            return "failed"
        hooks.partial = True
        if keep and scope["mode"] == "inquiry" and not pipeline.was_cancelled and (kept := carried.pack(pipeline.dir)):
            keep(*kept)
        hooks.send("finished", outcome=finding["outcome"], final=True, finding=finding)
        return "finished"
    except Exception:  # noqa: BLE001  reported as a failed run, never as a finding
        hooks.send("failed")
        return "failed"
    finally:
        shutil.rmtree(base, ignore_errors=True)   # captured bytes are needed only until validation is done
