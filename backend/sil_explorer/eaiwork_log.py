"""The operations log of EAIwork, read as an Agent Trace.

EAIwork writes one line per event and ties each line to the one before it with a hash. That chain is checked here
first. The log records a stop, starts, results and approvals. It does not record a start that was refused: EAIwork
refuses it before it writes. So a refusal cannot be observed in this log, and that is said.
"""
from __future__ import annotations

import json

from .conclude import sha256

ZERO = "0" * 64
PLACED = "Placed by the type of the EAIwork event."
UNPLACED = "This EAIwork event is administration, not one of the four steps."
REFUSAL = ("Was new work refused after “{action}”?",
           "EAIwork refuses a start before it writes to this log, so a refusal cannot be seen here. That is a limit of the log, not a sign that nothing was refused.",
           "Read refused-starts.jsonl from the same folder. Older versions of EAIwork do not make that file.")


def read(text):
    """(entries, chain) for an EAIwork operations log, or None for any other file."""
    lines = [(n, line) for n, line in enumerate(text.lstrip("\ufeff").splitlines(), 1) if line.strip()]
    docs = []
    for n, line in lines:
        try:
            doc = json.loads(line)
        except ValueError:
            doc = None
        docs.append((n, line, doc if isinstance(doc, dict) and set(doc) == {"seq", "prev", "hash", "payload"} and isinstance(doc["payload"], dict)
                     and isinstance(doc["payload"].get("event"), dict) else None))
    if not docs or docs[0][2] is None:
        return None
    runs, out = {}, []
    for n, line, doc in docs:
        out.append((n, line, _entry(doc["payload"], runs) if doc else None))
    return out, _chain(docs)


def _chain(docs):
    """Whether every line still fits the hash of the line before it. The bytes are hashed as they stand in the file."""
    previous, seq = None, None
    for n, line, doc in docs:
        body = line.strip()
        at = body.find(',"payload":')
        if (doc is None or at < 0 or (previous is not None and (doc["prev"] != previous or doc["seq"] != seq + 1))
                or doc["hash"] != sha256((str(doc["prev"]) + body[at + 11:-1]).encode())):
            return {"state": "broken", "line": n, "from_start": docs[0][2]["prev"] == ZERO}
        previous, seq = doc["hash"], doc["seq"]
    return {"state": "intact", "line": None, "from_start": docs[0][2]["prev"] == ZERO}


def told(chain):
    if chain["state"] == "broken":
        return f"The chain of this EAIwork log breaks at line {chain['line']}. From there it is not shown that the log is unchanged."
    start = "" if chain["from_start"] else " It does not start at the first event."
    return f"The chain of this EAIwork log is intact.{start} It cannot show whether later lines were cut off."


def _entry(payload, runs):
    """One event in the words of the trace. Nothing is added that the event does not hold."""
    event, actor = payload["event"], payload.get("actor") or {}
    kind, base = str(event.get("type") or ""), {"time": payload.get("at"), "actor": actor.get("id"), "mission": event.get("missionId"), "task": event.get("taskId")}
    if kind in {"mission.pause", "mission.automation.stop", "mission.resume"}:
        action = {"mission.pause": "Mission paused", "mission.resume": "Mission resumed"}.get(kind, f"Automatic execution stopped ({event.get('reason')})")
        return {**base, "step": "policy", "action": action, "target": event.get("missionId")}
    if kind == "worker.quarantine":
        return {**base, "step": "policy", "action": "Worker suspended", "target": event.get("id")}
    if kind in {"task.started", "task.lease.claim"}:
        run = event.get("run") or {}
        runs[run.get("runId")] = run
        return {**base, "step": "start", "agent": run.get("workerId"), "action": "Task started", "source": run.get("adapterId")}
    if kind in {"task.completed", "task.failed"}:
        run = runs.get(event.get("runId")) or {}
        done = kind == "task.completed"
        return {**base, "step": "action", "agent": run.get("workerId"), "action": "Task completed" if done else "Task failed", "source": run.get("adapterId"),
                "result": "Completed" if done else f"Failed ({event.get('errorCode')})"}
    if kind == "mission.gate.resolve":
        return {**base, "step": "check", "action": "Condition approved", "target": event.get("constraintId"), "result": "Approved"}
    if kind == "mission.automation.start":
        return {**base, "step": "check", "action": "Automatic execution approved", "target": event.get("missionId"), "result": f"Approved for {event.get('maxStarts')} starts"}
    if kind == "start.refused":
        return {**base, "step": "check", "action": "Start refused", "target": event.get("taskId") or event.get("missionId"), "result": f"Refused ({event.get('reason')})"}
    if kind == "quality.record":
        m = event.get("measurement") or {}
        return {**base, "step": "check", "action": "Worker tested", "target": m.get("workerId"), "result": f"{m.get('numerator')} of {m.get('denominator')}"}
    return {**base, "action": kind}
