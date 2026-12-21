"""Public API v1 of SIL Explorer (WSGI, standard library only).

The request handler only validates, queues and reads validated files. Research
runs in separate, time-limited worker processes started by the supervisor.
Reuses the upstream hosting helpers for private storage, the owner token,
request-body limits and response headers.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server
from socketserver import ThreadingMixIn

from . import API_VERSION, PINNED_COMMIT, history, ngbse_root, store, use_ngbse
from .interpret import interpret

use_ngbse()
from ngbse.hosted import body_at, response, token_at  # noqa: E402
from ngbse.studio import Rejected  # noqa: E402

WORKER_SECONDS = 330
RUN = re.compile(r"/v1/runs/([0-9a-f]{32})(/result|/evidence|/cancel)?")
TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")
PHASE_LABEL = {"queued": "In de wachtrij", "preparing": "Voorbereiden", "searching": "Bronnen zoeken",
               "fetching": "Meldingen ophalen", "comparing": "Vergelijken", "checking": "Nakijken"}
STATES = {"queued", "running", "finished", "failed", "cancelled", "interrupted"}


def expected_token(root):
    env = os.environ.get("SIL_EXPLORER_TOKEN", "").strip()
    if TOKEN.fullmatch(env):
        return env
    return token_at(root)


def public_status(root, rid):
    job = store.job(root, rid)
    if not job:
        raise Rejected("Onderzoek niet gevonden.", 404)
    base = store.run_dir(root, rid)
    st = store.read_json(base / "status.json") or {}
    state = job["state"]
    phase = "queued" if state == "queued" else st.get("phase", "preparing")
    outcome = st.get("outcome") if state != "running" else None
    if state in {"failed", "interrupted"}:
        outcome = "backend_error"
    if state == "cancelled" and outcome is None:
        outcome = "cancelled"
    prog = st.get("progress") or {}
    try:
        scope = json.loads(job["scope"])
    except ValueError:
        scope = {}
    return {"id": rid, "state": state,
            "created_at": datetime.fromtimestamp(job["created"], timezone.utc).isoformat(timespec="seconds"),
            # The interpreted scope only: the question text itself is never stored.
            "scope": {"mode": str(scope.get("mode", ""))[:12],
                      "identifiers": [str(v)[:40] for v in scope.get("identifiers", [])][:3],
                      "focus": [str(v)[:40] for v in scope.get("focus_labels", [])][:5],
                      "keywords": [str(v)[:40] for v in scope.get("keywords", [])][:3]}, "phase": phase, "phase_label": PHASE_LABEL.get(phase, phase),
            "cancel_requested": (base / "cancel").exists() and state in store.ACTIVE,
            "started_at": st.get("started_at"), "updated_at": st.get("updated_at"),
            "progress": {k: int(prog.get(k, 0)) for k in ("requests", "round", "records", "comparisons")},
            "partial_available": bool(st.get("partial_available")) and (base / "public.json").is_file(),
            "final_available": state == "finished" and bool(st.get("final_available")),
            "outcome": outcome if outcome in {"completed", "partial", "no_sources", "no_difference", "insufficient_evidence",
                                             "source_unavailable", "rate_limited", "timeout", "cancelled", "backend_error"} else
            ("backend_error" if outcome else None)}


def public_result(root, rid):
    status = public_status(root, rid)
    finding = store.read_json(store.run_dir(root, rid) / "public.json") if status["partial_available"] or status["final_available"] else None
    if finding is not None and finding.get("final") and not status["final_available"]:
        finding = None
    return {"id": rid, "available": finding is not None, "final": bool(finding and finding.get("final")), "finding": finding}


def make_application(root=None):
    root = Path(root) if root else store.default_root()
    cache = {}

    def app(env, start):
        try:
            path, method = env.get("PATH_INFO", ""), env.get("REQUEST_METHOD")
            if env.get("QUERY_STRING"):
                raise Rejected("Geen queryparameters toegestaan.")
            if method not in ("GET", "POST"):
                raise Rejected("Methode niet toegestaan.", 405)
            if method == "GET" and path == "/healthz":
                # The only route without an access key: a host's liveness probe. It reveals nothing.
                return response(start, 200, {"ok": True})
            try:
                expected = expected_token(root)
            except (OSError, ValueError):
                raise Rejected("Dienst nog niet geconfigureerd.", 503) from None
            supplied = env.get("HTTP_AUTHORIZATION", "")
            supplied = supplied[7:] if supplied.startswith("Bearer ") else ""
            if not TOKEN.fullmatch(supplied) or not hmac.compare_digest(supplied, expected):
                raise Rejected("Ongeldige toegangssleutel.", 403)
            if method == "GET" and path == "/v1/health":
                return response(start, 200, {"ok": True, "api": API_VERSION, "engine": "NGBSE20.3", "pinned_commit": PINNED_COMMIT,
                                             "live_research": True, "active_limit": store.MAX_ACTIVE})
            if method == "GET" and path == "/v1/history":
                if "history" not in cache:
                    cache["history"] = history.load()
                return response(start, 200, cache["history"])
            if method == "POST" and path == "/v1/runs":
                body = body_at(env)
                if not isinstance(body, dict) or set(body) != {"question"}:
                    raise Rejected("Ongeldige aanvraag.")
                try:
                    scope = interpret(body["question"])
                except ValueError:
                    raise Rejected("Stel een vraag van 3 tot 600 tekens.", 400) from None
                rid = uuid.uuid4().hex
                try:
                    store.enqueue(root, rid, scope)   # only the interpreted scope is stored, never the question text
                except store.Busy:
                    raise Rejected("Er lopen al te veel onderzoeken. Probeer het later opnieuw.", 429) from None
                return response(start, 202, {"id": rid, "state": "queued"})
            if method == "GET" and path == "/v1/runs":
                runs = []
                for rid in store.recent_ids(root):
                    try:
                        runs.append(public_status(root, rid))
                    except Rejected:      # purged between the listing and the read
                        pass
                return response(start, 200, {"runs": runs})
            match = RUN.fullmatch(path)
            if not match:
                raise Rejected("Niet gevonden.", 404)
            rid, tail = match[1], match[2]
            if method == "GET" and tail is None:
                return response(start, 200, public_status(root, rid))
            if method == "GET" and tail == "/result":
                return response(start, 200, public_result(root, rid))
            if method == "GET" and tail == "/evidence":
                res = public_result(root, rid)
                return response(start, 200, {"id": rid, "final": res["final"],
                                             "evidence": res["finding"]["evidence"] if res["finding"] else []})
            if method == "POST" and tail == "/cancel":
                if not store.job(root, rid):
                    raise Rejected("Onderzoek niet gevonden.", 404)
                if not store.set_state(root, rid, "cancelled", only_from=("queued",)):
                    base = store.run_dir(root, rid)
                    if base.is_dir() and store.job(root, rid)["state"] == "running":
                        (base / "cancel").touch(mode=0o600)
                return response(start, 200, public_status(root, rid))
            raise Rejected("Niet gevonden.", 404)
        except Rejected as exc:
            status = exc.status if exc.status in (400, 403, 404, 405, 409, 413, 503) else 503 if exc.status == 429 else 400
            return response(start, status, {"error": str(exc), "code": "busy" if exc.status == 429 else "rejected"})
        except Exception:  # noqa: BLE001
            return response(start, 500, {"error": "Serverfout.", "code": "server_error"})
    return app


class Supervisor(threading.Thread):
    """Starts at most MAX_ACTIVE worker processes, enforces the wall-clock limit and records how each ended."""

    def __init__(self, root):
        super().__init__(daemon=True)
        self.root = Path(root)
        self.children = {}
        self.stop = threading.Event()

    def spawn(self, rid, scope):
        env = {"HOME": os.environ.get("HOME", "/"), "PATH": os.defpath, "NGBSE_ROOT": str(ngbse_root()),
               "PYTHONPATH": str(Path(__file__).resolve().parents[1]), "PYTHONDONTWRITEBYTECODE": "1"}
        for key in ("GITHUB_TOKEN", "NGBSE_GITHUB_TOKEN"):
            if os.environ.get(key):
                env[key] = os.environ[key]
        proc = subprocess.Popen([sys.executable, "-m", "sil_explorer.worker", str(self.root), rid], env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True, cwd=str(self.root))
        proc.stdin.write(json.dumps(scope).encode("utf-8"))
        proc.stdin.close()
        self.children[rid] = (proc, time.monotonic())

    def tick(self):
        for rid, (proc, started) in list(self.children.items()):
            code = proc.poll()
            if code is None and time.monotonic() - started > WORKER_SECONDS:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                code = -9
            if code is None:
                continue
            del self.children[rid]
            st = store.read_json(store.run_dir(self.root, rid) / "status.json") or {}
            if code == 0 and st.get("final_available"):
                state = "cancelled" if st.get("outcome") == "cancelled" else "finished"
                if state == "cancelled":
                    store.set_state(self.root, rid, "finished", only_from=("running",))  # partial findings stay readable
                    continue
            else:
                state = "interrupted" if code == -9 else "failed"
            store.set_state(self.root, rid, state, only_from=("running",))
        while len(self.children) < store.MAX_ACTIVE:
            claimed = store.claim(self.root)
            if not claimed:
                break
            try:
                self.spawn(*claimed)
            except OSError:
                store.set_state(self.root, claimed[0], "failed", only_from=("running",))

    def run(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001  the supervisor must survive a bad tick
                pass
            self.stop.wait(0.5)


class _Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class _Quiet(WSGIRequestHandler):
    def log_message(self, *args):  # no request logging: paths carry run ids, bodies carry questions
        pass


def serve(host="127.0.0.1", port=8787, root=None):
    root = store.init(root or store.default_root())
    expected_token(root)
    store.interrupt_stale(root)
    supervisor = Supervisor(root)
    supervisor.start()
    with make_server(host, port, make_application(root), server_class=_Server, handler_class=_Quiet) as httpd:
        try:
            httpd.serve_forever()
        finally:
            supervisor.stop.set()
