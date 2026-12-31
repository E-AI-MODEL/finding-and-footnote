"""Questions that travel from one Discovery to the next.

The rule is the engine's own (`_carry_in`, `carry_reassess` and `carry_out` in sil_pipeline.py, `docs/WEIGHTLESS.md` in
NGBSE20.3): an open question is remembered without weight, asks its own next step once, and expires when it earns nothing.
This module adds no rule. It hands the two files the engine needs from one run to the next, and tells a reader what became
of the questions. Nothing here is evidence, and a source that was read is not an answer.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .conclude import clean

STATE, JOURNAL = "carry.json", "journal.sqlite"
MAX_BYTES = 24 * 1024 * 1024        # a longer journal is not kept; the next run then starts without earlier questions
MAX_ROWS = 64                       # the engine itself takes 19 steps per run at most
OUTCOME = {"observed": "read", "partial": "read", "no_result": "nothing"}


def _steps(entry):
    from .pipeline import P
    return P.follow_up_steps(entry.get("inquiry"))


def _open(state):
    """Entries that can still ask something: not expired, and with a step nobody took."""
    asked = {a["step"] for e in state["entries"] for a in e.get("asked", [])}
    return [e for e in state["entries"] if not e.get("expired") and any(s["step"] not in asked for s in _steps(e))]


def _wording(entry):
    """The question as Discovery shows it: the statement itself instead of the engine's claim ID."""
    claim = (entry.get("inquiry") or {}).get("claim")
    if claim and (match := re.match(r"\[silence\] The CVE record of (CVE-\d{4}-\d{4,}) names (.+?) in its text and leaves ", claim)):
        from .silence import QUESTION
        return clean(QUESTION.format(match[2], match[1]), 300)
    return clean(f"Is there evidence for or against this recorded statement: “{clean(claim, 380)}”?" if claim else entry["question"], 600)


def _shown(entry):
    """The question as Discovery shows it. The engine also asks about the number of references; that only repeats the change
    of the list itself, so both are one question."""
    return _wording(entry).replace(" / references_count between ", " / references between ")


def _waiting(state):
    """The open questions as Discovery shows them. `also` holds the gaps that ask the same: they stop together."""
    rows = {}
    for e in _open(state):
        rows.setdefault(_shown(e), []).append(e["origin_gap"])
    return [{"gap": gaps[0], "question": question, "also": gaps[1:]} for question, gaps in rows.items()]


def pack(run_dir):
    """(state, journal) of a finished run for the next one, or None. The state also names the questions that can still ask.

    They go with their wording: a gap gets a new ID in every run, the wording of its question stays the same."""
    state, journal = Path(run_dir) / STATE, Path(run_dir) / JOURNAL
    if not state.is_file() or not journal.is_file():
        return None
    text, data = state.read_text(), journal.read_bytes()
    if len(text.encode()) + len(data) > MAX_BYTES:
        return None
    return json.dumps({"carry": text, "open": _waiting(json.loads(text))}), data


def unpack(state, journal, where, only=None, scope=None):
    """Writes what pack() gave as a previous run directory. `only` keeps the one question that belongs to a gap."""
    where = Path(where)
    where.mkdir(parents=True)
    carry = json.loads(json.loads(state)["carry"])
    if only is not None:
        carry["entries"] = [e for e in carry["entries"] if e.get("origin_gap") == only and not e.get("expired")]
    elif scope and scope["mode"] != "inquiry":
        # A plain CVE lookup can revisit only that CVE. Do not run searches or follow other targets.
        ids = scope["identifiers"]
        if len(ids) != 1 or scope.get("publishers") or scope.get("focus") or scope.get("keywords") or not re.fullmatch(r"CVE-\d{4}-\d{4,}", ids[0]):
            return None
        def matches(e):
            q = e.get("inquiry") or {}
            return (q.get("records") == ids and q.get("cve") == ids[0]
                    and all(s["task"].get("target", "").split("@")[0] == ids[0] for s in _steps(e)))
        carry["entries"] = [e for e in _open(carry) if matches(e)]
        if not carry["entries"]:
            return None
        carry["reported"] = {}
    (where / STATE).write_text(json.dumps(carry, ensure_ascii=False))
    (where / JOURNAL).write_bytes(journal)          # as it was: the engine replays it and checks the recorded head
    return where


def report(run_dir, result):
    """What became of the questions of earlier runs. Read from the files of the engine, never from the builder."""
    unreadable = any(n.get("kind") == "carry_unavailable" for n in result["categories"]["negative_results"])
    states = result["carry"]["reassessed"]
    before = (result["carry"].get("previous") or {}).get("previous_run")
    if not before and not unreadable:
        return None
    run_dir, rows = Path(run_dir), []
    carry = json.loads((run_dir / STATE).read_text()) if states else {"entries": []}
    entries = {e["key"]: e for e in carry["entries"]}
    can_ask = {e["key"] for e in _open(carry)}
    # The engine keeps an answer apart when this run did not see the change again, and with the finding when it did.
    found = {f"{x['identifier']}@{x['version_at']}": x["explanations"] for x in result.get("carried_explanations") or []}
    found.update({f"{f['identifier']}@{f['source_versions']['current']}": f["explanations"] for rows_ in result["categories"].values() for f in rows_
                  if isinstance(f, dict) and f.get("explanations") and isinstance(f.get("source_versions"), dict)})
    # One question once: asked wins over waiting, and waiting over the rest.
    rank = {"reactivated": 0, "first_asked": 0, "expired": 3}
    once = {}
    for key, state in states.items():
        name = _shown(entries[key]) if key in entries else key
        if name not in once or rank.get(state, 1 if key in can_ask else 2) < once[name][0]:
            once[name] = (rank.get(state, 1 if key in can_ask else 2), key, state)
    states = {key: state for _, key, state in once.values()}
    for key, state in states.items():
        entry = entries.get(key)
        if state not in {"reactivated", "first_asked"} or entry is None:
            continue
        q = entry.get("inquiry") or {}
        here = {a["step"]: a["status"] for a in entry.get("asked", []) if a["run"] == run_dir.name}
        steps = _steps(entry)
        step = next((s for s in steps if s["step"] in here), None)
        # The same reference, earlier in the CVE record. The engine keeps this as a hypothesis.
        same = [x for r in q.get("records") or [] if q.get("versions") for x in found.get(f"{r}@{q['versions'][-1]}", [])][:1]
        rows.append({"question": _shown(entry),
                     "record": clean(next(iter(q.get("records") or []), None) or "", 40),
                     "step": clean(step["reason"] if step else "", 300),
                     "outcome": OUTCOME[here[step["step"]]] if step else "not_reached",
                     "found": clean(f"{same[0]['record']} gained the same reference on {same[0]['version_at'][:10]}, before the advisory did. "
                                    "That the advisory took it from there is not established.", 400) if same else None,
                     "url": same[0]["url"] if same else None})
    order = ["read", "nothing", "not_reached"]
    rows.sort(key=lambda r: (r["found"] is None, order.index(r["outcome"]), r["record"], r["question"]))
    return {"from_run": clean(before or "", 40), "readable": not unreadable, "total": len(states), "asked": rows[:MAX_ROWS],
            "waiting": sum(s in {"dormant", "carried"} and k in can_ask for k, s in states.items()),
            "no_step": sum(s in {"dormant", "carried"} and k not in can_ask for k, s in states.items()), "expired": sum(s == "expired" for s in states.values())}


def schema(text, arr, opt, number, boolean):
    """The strict shape, mirrored in src/lib/sil.schema.ts."""
    return {"from_run": text(40), "readable": boolean, "total": number, "waiting": number, "no_step": number, "expired": number,
            "asked": arr({"question": text(600), "record": text(40), "step": text(300), "outcome": text(20), "found": opt(text(400)), "url": opt(text(600))}, MAX_ROWS)}
