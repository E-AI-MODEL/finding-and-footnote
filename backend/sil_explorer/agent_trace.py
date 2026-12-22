"""Agent Trace: what happens to a policy decision once an agent works or hands its work over.

Two entrances, one timeline. A public page shows what policy and product promise. A log that the visitor supplies shows
what was recorded in one environment. Every value goes into an NGBSE journal with its source, time and place. What a
step should say is registered there as an expectation, and the engine's own gap detector finds which one is not met.

A missing line is never read as proof that something did not happen. "Blocked" and "active" can both be true; it only
becomes a question when the scope of the block, the control or the origin of an action is no longer visible in the next
step. The log is read on this device. Nothing from it is sent, searched for or followed.
"""
from __future__ import annotations

import csv
import io
import json
import re
import shutil
import types
from datetime import datetime, timezone
from pathlib import Path

from . import agent_docs as D
from . import eaiwork_log as W
from . import use_ngbse
from .conclude import clean, sha256
from .validate import trace_problems

use_ngbse()
import sil_sources as S  # noqa: E402
from ngbse import gaps as gap_engine  # noqa: E402
from ngbse.ledger import Ledger  # noqa: E402

SCHEMA_ID = "sil-explorer/agent-trace/v1"
STAGES = ("policy", "start", "control", "action")
EXAMPLES = {"connector", "eaiwork"}
MAX_LINES, MAX_BYTES, MAX_VALUE = 500, 2_000_000, 2000

# The names that logs use for the same thing. Compared without case, spaces and punctuation.
NAMES = {
    "time": "time timestamp creationtime creationdate createddatetime activitydatetime eventtime timegenerated datetime",
    "step": "step stage phase", "agent": "agent agentname agentid agentdisplayname appdisplayname applicationdisplayname",
    "action": "action operation activity activitydisplayname event eventname operationname", "target": "target targetname object objectid resource resourcename",
    "scope": "scope appliesto covers", "source": "source datasource tool toolname via", "connector": "connector connectorname",
    "result": "result resultstatus status outcome", "actor": "actor user userid initiatedby userprincipalname",
    "task": "task taskid run runid sessionid conversationid threadid correlationid", "parent": "parent parenttask parenttaskid handedoverfrom",
    "policy": "policy policyid policyname policies",
    "mission": "mission missionid project projectid", "effect": "effect stopkind"}
ALIAS = {name: field for field, names in NAMES.items() for name in names.split()}
LABEL = {"agent": "Agent", "action": "What the line says", "target": "Target", "scope": "Scope", "source": "Source used", "result": "Result",
         "actor": "By", "task": "Task", "parent": "Handed over from", "policy": "Policy",
         "mission": "Part of", "effect": "What the stop does"}
GIVEN = {"policy": "policy", "policychange": "policy", "start": "start", "handoff": "handoff", "handover": "handoff", "transfer": "handoff",
         "check": "control", "control": "control", "approval": "control", "action": "action"}
# Only used when a line does not say which step it is. The word that decided is shown with the step.
WORDS = (("handoff", r"hand(?:ed)?[ -]?(?:off|over)|handoff|handover|delegat\w*|transferred"),
         ("control", r"check\w*|approv\w*|review\w*|evaluat\w*|authori[sz]\w*|guardrail\w*|consent\w*"),
         ("policy", r"block\w*|unblock\w*|disabl\w*|enabl\w*|revok\w*|suspend\w*|paus\w*|polic(?:y|ies)|permissions?"),
         ("start", r"start\w*|launch\w*|resum\w*|spawn\w*"),
         ("action", r"sen[dt]\w*|read\w*|wr[io]t\w*|creat\w*|updat\w*|delet\w*|access\w*|search\w*|download\w*|upload\w*|call\w*|execut\w*|ran|run|post\w*|modif\w*|generat\w*"))
CLOSES = re.compile(r"\b(?:block\w*|disabl\w*|revok\w*|suspend\w*|paus\w*|stopp\w*|remov\w*|den(?:y|ied)|withdr[ae]w\w*|turned off)\b", re.I)
OPENS = re.compile(r"\b(?:unblock\w*|re-?enabl\w*|enabl\w*|restor\w*|resum\w*|lifted|turned on)\b", re.I)
FAILED = re.compile(r"\b(?:fail\w*|den(?:y|ied)|block\w*|error|refused|rejected|unauthori[sz]ed|false)\b", re.I)
NOT_DONE = re.compile(r"\b(?:fail\w*|error\w*|unsuccessful\w*|refused|rejected|denied|unauthori[sz]ed|false|not (?:applied|done|completed|changed))\b", re.I)

# (field, what is not visible without it, question, why, next step). One entry per thing the next reader needs.
NEEDS = {
    "policy": (("target", "scope", "What does “{action}” cover: the agent, one connector or one user?", "The line gives a status, but not what the status is about. An administrator cannot tell from it what it means for the agent.",
                "Look for the change in the log of the system that made it, and note what was blocked."),
               ("scope", "scope", "Which agents, users or tasks does “{action}” for {target} cover?", "The line does not say who or what the change applies to.",
                "Read the settings of the change, then test it with a running task and fictitious data.")),
    "start": (("agent", "origin", "Which agent started here?", "The line names no agent, so later actions cannot be tied to it.", "Look up the agent in the system that started it."),
              ("task", "origin", "Which task did {who} start?", "Without a task a later action cannot be tied to this start.", "Look for a run or session number in the log of the agent.")),
    "handoff": (("agent", "origin", "Which agent took over the work?", "The line names no receiving agent.", "Look up the receiving agent in the system that handed over the task."),
                ("parent", "origin", "Which task was handed over to {who}?", "Without the earlier task the origin of later actions is not visible.", "Look for the number of the earlier task.")),
    "control": (("target", "control", "What was checked in “{action}”?", "The line does not say what the check was about.", "Open the check in the system that made it."),
                ("result", "control", "What was the outcome of “{action}”?", "The line shows that a check was recorded, not how it ended.", "Open the check in the system that made it.")),
    "action": (("source", "scope", "Which source or connector did {who} use for “{action}”?", "Without it the log does not show whether the blocked access was needed.", "Look for the tool call that belongs to this action."),
               ("task", "origin", "Which task does “{action}” belong to?", "Without a task the origin of the action is not visible.", "Look for a run or session number in the log of the agent.")),
}
ABSENT = {
    "policy": ("scope", "Which policy decision applied here?", "No line for a policy change was recorded in this log.", "Read the audit log of the administration center for the same period."),
    "start": ("origin", "Where did the agent start, or who handed the work over?", "No line for a start or a handover was recorded in this log.", "Read the log of the agent platform for the same period."),
    "control": ("control", "Which control allowed these actions?", "No line for a check was recorded in this log.", "Read the log of the system that checks access or approval for the same period."),
    "action": ("origin", "What did the agent do after this?", "No line for an action was recorded in this log.", "Read the activity log of the agent or of the application it works in for the same period."),
}
EFFECT = ("effect", "scope", "What did “{action}” for {target} do: refuse new work, reject results or stop running work?",
          "These are three different things. The line does not say which one it was, so it does not show what happened to work that was already running.",
          "Look up what this stop does in the documentation or the code of the system, and test it with a running task and fictitious data.")
NOT_PROOF = "A missing line does not show that it did not happen."
SUBJECT_STAGE = {"agent_stopping": "policy", "agent_defaults": "policy", "agent_existing_access": "start", "agent_approval": "control", "agent_scope": "action"}
PROMISE = {"policy": "what a stop, a block or a default setting does", "start": "running agents, existing access or a handover", "control": "approval", "action": "what an agent can or cannot reach"}
HANDS_OVER = re.compile(r"\b(?:hand(?:s|ed|ing)?[ -]?(?:off|over)s?|sub-?agents?|delegat\w+)\b", re.I)


class Unusable(ValueError):
    """The file cannot be read as a log. The message is shown to the visitor."""


# ---------------------------------------------------------------- reading a log
def _rows(text):
    """[(line or entry number, raw text, dict or None)] from JSON, JSON Lines or CSV."""
    text = text.lstrip("\ufeff")
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if isinstance(doc, dict):
        doc = next((v for k in ("value", "records", "events", "logs") if isinstance(v := doc.get(k), list)), [doc])
    if isinstance(doc, list):
        return [(i, json.dumps(r, ensure_ascii=False), r if isinstance(r, dict) else None) for i, r in enumerate(doc, 1)]
    lines = [(i, line) for i, line in enumerate(text.splitlines(), 1) if line.strip()]
    if lines and lines[0][1].lstrip().startswith("{"):
        out = []
        for i, line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                row = None
            out.append((i, line, row if isinstance(row, dict) else None))
        return out
    try:
        head, *rest = list(csv.reader(io.StringIO(text), delimiter=";" if lines and lines[0][1].count(";") > lines[0][1].count(",") else ","))
    except (ValueError, csv.Error):
        head, rest = [], []
    if not any(ALIAS.get(_plain(h)) in {"time", "action"} for h in head):
        raise Unusable("This file is not a log that can be read here. Use JSON, JSON Lines or CSV with at least a time and an action.")
    return [(i, ", ".join(row), dict(zip(head, row))) for i, row in enumerate(rest, 2) if any(c.strip() for c in row)]


def _closing(s):
    """A policy line that closes something, and does not open it again. An attempt that failed closed nothing."""
    told = s["f"].get("action", "")
    return s["kind"] == "policy" and bool(CLOSES.search(told)) and not OPENS.search(told) and not _failed(s)


def _opening(s):
    return s["kind"] == "policy" and bool(OPENS.search(s["f"].get("action", ""))) and not _failed(s)


def _failed(s):
    """Whether the log says that a change was not carried out. “Blocked” as a result of a block is a success."""
    return bool(NOT_DONE.search(s["f"].get("result", "")))


def _effect(s):
    """Which of the three kinds of stop a line states, or None."""
    told = s["f"].get("effect", "").lower()
    return next((kind for kind, rx in (("refuse", r"refus|new"), ("reject", r"reject|result"), ("stop", r"stop|running|cancel|abort|terminat")) if re.search(rx, told)), None)


def _inside(s, block):
    """Whether this line belongs to the very thing that was stopped, such as a task of a paused mission."""
    return bool(s["f"].get("mission")) and _plain(s["f"]["mission"]) == _plain(block["f"].get("target", ""))


def _plain(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _fields(row):
    """The known fields of one entry. An audit export keeps its details as JSON text in one column; that is read as well."""
    out, todo = {}, [row]
    while todo:
        part = todo.pop(0)
        for key, value in part.items():
            if _plain(key) in {"auditdata", "properties", "details"}:
                if isinstance(value, str):
                    try:
                        value = json.loads(value)
                    except ValueError:
                        continue
                if isinstance(value, dict):
                    todo.append(value)
                continue
            field = ALIAS.get(_plain(key))
            if field is None or value is None or value == "" or field in out:
                continue
            told = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            told = told.strip()
            if re.match(r"'[=+@\-]", told):
                told = told[1:]             # the mark that keeps a spreadsheet from running a value of the compact log
            if told:
                out[field] = told[:MAX_VALUE]
    return out


def _time(value):
    """(UTC time, whether the log gave a time zone)."""
    try:
        at = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None, True
    return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat(), at.tzinfo is not None


def _stage(f):
    """(kind, how it was decided) or (None, reason)."""
    if f.get("step"):
        kind = GIVEN.get(_plain(f["step"]))
        return (kind, "The log names this step itself.") if kind else (None, f"The step “{clean(f['step'], 60)}” is not known here.")
    if not f.get("action"):
        return None, "The line does not say what happened."
    words = re.sub(r"([a-z])([A-Z])", r"\1 \2", f["action"])
    for kind, rx in WORDS:
        if m := re.search(rf"\b(?:{rx})\b", words, re.I):
            return kind, f"Placed here because of the word “{clean(m[0], 40)}”."
    return None, "None of its words tells which step it is."


def same_thing(a, b):
    """Whether two names in a log are about one thing. “Outlook” and “Outlook connector” are."""
    a, b = (_plain(re.sub(r"\b(?:connector|connection|library|app)\b", "", x, flags=re.I)) or _plain(x) for x in (a, b))
    return bool(a) and a == b            # “mission-1” is not “mission-10”


# ---------------------------------------------------------------- journal
class Trace:
    def __init__(self, root, example):
        self.dir, self.example = Path(root), example
        (self.dir / "captures").mkdir(parents=True, exist_ok=True)
        self.ledger = Ledger.create(self.dir / "journal.sqlite")
        self.kind = "fixture" if example else "user"
        self.ledger.append("run", "run_started", {"question": "What happened to a policy decision when an agent started, handed over and acted?",
                           "scope": "One supplied log and one public page at most. Absence of a line is not evidence of absence.", "max_calls": 8, "mode": "fixture" if example else "live"})
        self.inputs, self.steps, self.unplaced, self.asks = [], [], [], {}

    def record(self, sid, source, query, rows):
        """One attempt, with every observation in it. rows: (id, record, field, value, time, locator)."""
        aid = "attempt:" + sha256(f"{sid}|{query}".encode())[:32]
        entries = [(sid, "source_registered", source), (aid, "attempt_started", {"source_id": sid, "query": query, "seed_id": None})]
        entries += [(oid, "observation_recorded", {"attempt_id": aid, "record": record, "field": field, "value": value, "version_at": at, "locator": where})
                    for oid, record, field, value, at, where in rows]
        entries.append((aid + ":finish", "attempt_finished", {"attempt_id": aid, "status": "observed" if rows else "no_result"}))
        self.ledger.append_many(entries)

    def expect(self, sid, record, field, purpose, ask):
        eid = "expect:" + sha256(f"{sid}|{record}|{field}".encode())[:24]
        self.asks[eid] = ask
        return (eid, "expectation_registered", {"type": "observability", "source_ids": [sid], "record": record, "field": field, "min_versions": 1, "purpose": purpose})

    # ------------------------------------------------------------ the log
    def read_log(self, name, text):
        raw = text.encode("utf-8")
        if len(raw) > MAX_BYTES:
            raise Unusable("This file is larger than 2 MB. Export a shorter period.")
        rows, chain = W.read(text) or (None, None)
        self.eaiwork = rows is not None
        if rows is None:
            rows = _rows(text)
        if not rows:
            raise Unusable("This file holds no lines.")
        digest = sha256(raw)
        (self.dir / "captures" / f"{digest}.bin").write_bytes(raw)
        sid, where = "src:log", f"log:{clean(name, 100) or 'log'}#sha256={digest}"
        zone, seen = True, []
        for number, line, row in rows[:MAX_LINES]:
            f = _fields(row) if row is not None else {}
            at, stated = _time(f.get("time"))
            kind, why = _stage(f) if row is not None else (None, "The line is not a readable entry.")
            if self.eaiwork and row is not None:
                kind = kind if f.get("step") else None
                why = W.PLACED if kind else W.UNPLACED
            if at is None and kind:
                kind, why = None, "The line has no readable time, so it has no place in the timeline."
            if kind is None:
                self.unplaced.append({"line": number, "reason": why, "raw": line[:MAX_VALUE]})
                continue
            zone &= stated
            if f.get("connector"):
                f.setdefault("target" if kind in {"policy", "control"} else "source", f["connector"])
            seen.append({"kind": kind, "stage": "start" if kind == "handoff" else kind, "at": at, "line": number, "raw": line[:MAX_VALUE], "why": why,
                         "record": f"log line {number}", "f": {k: f[k] for k in LABEL if k in f}})
        seen.sort(key=lambda s: (s["at"], s["line"]))
        obs = []
        for s in seen:
            s["obs"] = {}
            for field, value in {**s["f"], "event": s["kind"]}.items():
                oid = "obs:" + sha256(f"{digest}|{s['line']}|{field}|{value}".encode())[:32]
                s["obs"][field] = oid
                obs.append((oid, s["record"], field, value, s["at"], f"{where};line={s['line']};field={field}"))
        for stage in STAGES:
            for s in [s for s in seen if s["stage"] == stage]:
                obs.append(("obs:" + sha256(f"{digest}|{stage}|{s['line']}".encode())[:32], f"stage {stage}", "recorded", s["record"], s["at"], f"{where};line={s['line']}"))
        self.record(sid, {"publisher": "Supplied log", "reference": where, "origin": "supplied-log", "kind": self.kind}, "every line of the log", obs)
        self.inputs.append({"kind": "log", "name": clean(name, 100) or "log", "url": None, "sha256": digest, "version_at": None, "status": "observed", "entries": len(rows), "chain": chain})
        self.log, self.zone, self.cut = seen, zone, max(0, len(rows) - MAX_LINES)
        self.expect_log(sid, seen)

    def expect_log(self, sid, seen):
        entries, closed = [], []
        for i, s in enumerate(seen):
            f = s["f"]
            fill = {"action": clean(f.get("action") or s["kind"], 120), "target": clean(f.get("target") or "this", 120), "who": clean(f.get("agent") or "the agent", 80)}
            for field, missing, question, why, following in NEEDS[s["kind"]]:
                if field == "scope" and ("target" not in f or f.get("mission") == f["target"]):
                    continue                    # what is covered comes before who it covers, and a mission covers its own tasks
                entries.append(self.expect(sid, s["record"], field, why, (s, missing, question.format(**fill), why, following)))
            if _closing(s) and f.get("target"):
                field, missing, question, why, following = EFFECT
                entries.append(self.expect(sid, s["record"], field, why, (s, missing, question.format(**fill), why, following)))
                if self.eaiwork:
                    entries.append(self.expect(sid, s["record"], "refused starts", W.REFUSAL[1], (f"refused {s['line']}", "control", W.REFUSAL[0].format(**fill), W.REFUSAL[1], W.REFUSAL[2])))
            # Only a line that closes or opens access changes what is in force. A note or an update leaves a block as it was.
            if f.get("target") and (_closing(s) or _opening(s)):
                closed = [b for b in closed if not same_thing(b["f"]["target"], f["target"])]
                if _closing(s):
                    closed.append(s)
            s["closed"] = list(closed)
            if s["kind"] == "handoff" and closed:
                names = " and ".join(clean(b["f"]["target"], 80) for b in closed)
                why = "The line of the handover does not mention the policy, so the next agent and its administrator cannot see it there."
                entries.append(self.expect(sid, s["record"], "policy", why, (s, "scope", f"Did the block of {names} go along with this handover?", why,
                                           "Look at the settings of the receiving agent, and test its access with fictitious data.")))
            if s["kind"] == "action":
                task = f.get("task")
                before = [c for c in seen[:i] if c["stage"] == "control" and (c["f"].get("task") == task if task else c["f"].get("agent") == f.get("agent"))]
                s["checks"] = before
                if not before and any(c["stage"] == "control" for c in seen):
                    why = f"No earlier line with a check for the same {'task' if task else 'agent'} was recorded in this log. {NOT_PROOF}"
                    entries.append(self.expect(sid, s["record"], "earlier check", why, (s, "control", f"Which control allowed “{fill['action']}”?", why, ABSENT["control"][3])))
        for stage in STAGES:
            missing, question, why, following = ABSENT[stage]
            entries.append(self.expect(sid, f"stage {stage}", "recorded", why, (stage, missing, question, f"{why} {NOT_PROOF}", following)))
        self.ledger.append_many(entries)

    # ------------------------------------------------------------ the public page
    def read_page(self, record, transport, now, sleep):
        if record not in D.WATCH:
            raise Unusable("This page is not on the list.")
        channel, repo, path = D.WATCH[record]
        name = D.PUBLISHERS[channel] + ("" if record in D.LOGS else f", page “{record.split(':', 1)[1].replace('-', ' ')}”")
        fetcher = S.Fetcher(self.dir / "captures", max_requests=4, transport=transport, use_tokens=False, sleep=sleep)
        rep, status = None, "error"
        try:
            status, commit, _ = D._commits(types.SimpleNamespace(fetcher=fetcher), record, "until", now)
            if status == "observed" and commit:
                status, rep = D._version(types.SimpleNamespace(fetcher=fetcher), record, commit)
        except (ValueError, KeyError, TypeError, AttributeError):
            status = "error"
        self.inputs.append({"kind": "page", "name": name, "url": rep.meta["html_url"] if rep else f"https://github.com/{repo}/blob/HEAD/{path}",
                            "sha256": rep.capture_sha256 if rep else None, "version_at": rep.version_at if rep else None, "status": status, "entries": 0, "chain": None})
        if rep is None:
            self.record("src:page", {"publisher": name, "reference": f"https://github.com/{repo}/blob/HEAD/{path}", "origin": channel, "kind": "external"}, record, [])
            return
        found = {stage: [] for stage in STAGES}
        for subject, stage in SUBJECT_STAGE.items():
            for sentence in rep.fields[subject]:
                found["start" if HANDS_OVER.search(sentence) else stage].append(sentence)
        where = f"{rep.url}#sha256={rep.capture_sha256};commit={rep.meta['commit']}"
        at, obs = datetime.fromisoformat(rep.version_at.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat(), []
        for stage in STAGES:
            for n, sentence in enumerate(found[stage], 1):
                obs.append(("obs:" + sha256(f"{rep.capture_sha256}|{stage}|{n}|{sentence}".encode())[:32], record, f"{stage} {n}", sentence, at, f"{where};pointer={stage}/{n}"))
        self.record("src:page", {"publisher": name, "reference": rep.reference, "origin": channel, "kind": "external"}, record, obs)
        self.inputs[-1]["entries"] = len(obs)
        self.page = {stage: [o for o in obs if o[2].startswith(stage + " ")] for stage in STAGES}
        self.page_name, self.page_at, self.page_url, self.page_sha = name, at, rep.meta["html_url"], rep.capture_sha256


def _headline(s):
    f = s["f"]
    text = f.get("action") or {"handoff": "Handed over", "start": "Started", "control": "Checked", "policy": "Policy changed", "action": "Acted"}[s["kind"]]
    if f.get("agent") and s["stage"] != "policy":
        text = f"{f['agent']}: {text[:1].lower() + text[1:]}"
    if f.get("target"):
        text += f", {f['target']}"
    elif s["kind"] == "policy":
        text += ". The line does not say what this is about"
    if s["kind"] == "control" and f.get("result"):
        text += f": {f['result']}"
    if s["kind"] == "action" and f.get("source"):
        text += f", with {f['source']}"
    return clean(text, 400)


def _verdict(seen):
    """Is the agent active, is the access active: two questions, never one. Only from what the log states."""
    blocks = [s for s in seen if _closing(s)]
    if not blocks:
        return None
    named = [b for b in blocks if b["f"].get("target")]
    block = named[-1] if named else blocks[-1]
    target = block["f"].get("target")
    later = [s for s in seen if s["kind"] == "action" and s["at"] >= block["at"]]
    later = [s for s in later if any(b is block for b in s["closed"])] or later      # an action while the block was in force comes first
    lifted = bool(target) and any(s["kind"] == "policy" and s["at"] > block["at"] and s["f"].get("target") and same_thing(s["f"]["target"], target)
                                  and _opening(s) for s in seen)
    done = [s for s in later if not FAILED.search(s["f"].get("result", ""))]
    other = [s for s in done if target and s["f"].get("source") and not same_thing(s["f"]["source"], target)]
    inside = [s for s in later if _inside(s, block)]
    chosen = (inside or other or done or later or [None])[0]
    label = "Stopped work" if any(_inside(s, block) for s in seen) else "Source access"
    access = (f"{clean(target, 120)}: “{clean(block['f']['action'], 120)}” at {block['at'][11:19]} UTC{', and opened again later' if lifted else ''}." if target
              else "Something was blocked, but the log does not say what.")
    basis = [block["obs"][k] for k in ("action", "target") if k in block["obs"]]
    if chosen is None:
        return {"label": label, "access": access, "access_state": "observed" if target else "not_established", "agent": "No action after the block was recorded in this log.", "agent_state": "not_established",
                "both": f"Whether the agent still works is not established. {NOT_PROOF}", "basis": basis}
    f = chosen["f"]
    agent = clean(f"{f.get('agent') or 'The agent'}: “{f.get('action')}” at {chosen['at'][11:19]} UTC{', which did not succeed' if chosen not in done else ''}.", 300)
    basis += [chosen["obs"][k] for k in ("agent", "action", "source", "result") if k in chosen["obs"]]
    if target and not any(b is block for b in chosen["closed"]):
        both = f"The log shows a later change for {clean(target, 120)} before this action, so the block and the action do not meet in this log."
    elif not target:
        both = "An action after a block is not a contradiction. What was blocked is not visible, so what it means for this agent is not established."
    elif _inside(chosen, block):
        began = next((s for s in seen if s["kind"] == "start" and f.get("task") and s["f"].get("task") == f["task"] and s["at"] <= chosen["at"]), None)
        when = "" if began is None else f" It started at {began['at'][11:19]} UTC, {'before' if began['at'] <= block['at'] else 'after'} the stop."
        does = {"refuse": "The stop refuses new work.", "reject": "The stop rejects results.", "stop": "The stop also ends running work."}.get(_effect(block), "The log does not say what the stop does to running work.")
        both = f"This task is part of {clean(target, 120)}.{when} Both can be true. {does}"
    elif not f.get("source"):
        both = f"Both can be true. The line names no source, so whether the action needed {clean(target, 120)} is not established."
    elif same_thing(f["source"], target):
        both = f"The line names {clean(f['source'], 120)} as its source, after the block. That does not show an error: the block may not have covered this agent or task."
    else:
        both = f"Both are true in this log. The action used {clean(f['source'], 120)}, not {clean(target, 120)}. An active agent does not mean that the blocked source is open."
    return {"label": label, "access": access, "access_state": "observed" if target else "not_established", "agent": agent, "agent_state": "observed", "both": clean(both, 500), "basis": basis}


def trace(payload, transport, root, *, now=None, sleep=None):
    """The checked trace as one dict. Raises Unusable with a readable message for a file that is not a log."""
    import time
    now = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
    shutil.rmtree(root, ignore_errors=True)
    t = Trace(root, payload.get("example") if payload.get("example") in EXAMPLES else None)
    log, page = payload.get("log"), payload.get("page")
    if not log and not page:
        raise Unusable("Choose a page or a log first.")
    t.log, t.page, t.zone, t.cut, t.eaiwork = [], None, True, 0, False
    if log:
        t.read_log(str(log.get("name") or "log"), str(log.get("text") or ""))
    if page:
        t.read_page(page, transport, now, sleep or time.sleep)

    snapshot = t.ledger.read()                 # replays and checks the whole chain
    state = snapshot["state"]
    questions, by_step, absent = [], {}, {}

    def ask(key, missing, question, why, following, basis, gap):
        qid = "q:" + sha256(f"{key}|{question}".encode())[:12]
        if qid not in {q["id"] for q in questions}:
            questions.append({"id": qid, "missing": missing, "question": clean(question, 500), "why": clean(why, 500), "next": clean(following, 400), "basis": sorted(set(basis)), "gap": gap})
        by_step.setdefault(key, []).append(qid)

    for g in gap_engine.detect(snapshot):
        eid = next((b for b in g.basis if b in t.asks), None)
        if eid is None:
            continue
        subject, missing, question, why, following = t.asks[eid]
        if isinstance(subject, str) and subject not in STAGES:
            ask(subject, missing, question, why, following, g.basis, g.id)
        elif isinstance(subject, str):
            if t.page and t.page[subject]:
                why = f"The page describes {PROMISE[subject]}. {why}"
            absent[subject] = why
            ask(subject, missing, question, why, following, g.basis, g.id)
        else:
            ask(subject["line"], missing, question, why, following, [*subject["obs"].values(), *g.basis], g.id)
    for s in t.log:
        for b in s.get("closed", []) if s["kind"] == "action" and s["f"].get("source") and not FAILED.search(s["f"].get("result", "")) else ():
            if same_thing(s["f"]["source"], b["f"]["target"]):
                ask(s["line"], "scope", f"Did the block of {clean(b['f']['target'], 120)} cover this agent and this task?",
                    f"The line names {clean(s['f']['source'], 120)} as source after the block of {b['at'][11:19]} UTC. The block may have another scope or start later.",
                    "Compare the scope and the start time of the block with the task.", [s["obs"]["source"], b["obs"]["target"], b["obs"]["action"]], None)

        for b in s.get("closed", []) if s["kind"] == "action" and FAILED.search(s["f"].get("result", "")) else ():
            if _inside(s, b):
                ask(s["line"], "origin", "Did this task fail because of the stop, or for another reason?",
                    f"It failed after “{clean(b['f']['action'], 120)}”. The line gives “{clean(s['f']['result'], 120)}” and does not mention the stop.",
                    "Look up when the system gives this reason, and let it record the stop as a reason of its own.", [s["obs"]["result"], b["obs"]["action"], b["obs"]["target"]], None)
        for b in s.get("closed", []) if s["stage"] in {"start", "action"} else ():
            kind = _effect(b)
            began = next((x["at"] for x in t.log if x["kind"] == "start" and s["f"].get("task") and x["f"].get("task") == s["f"]["task"]), None)
            if _inside(s, b) and (kind in {"stop", "reject"} and s["kind"] == "action" or kind == "refuse" and s["kind"] == "start" and began and began > b["at"]):
                ask(s["line"], "scope", f"Did “{clean(b['f']['action'], 120)}” for {clean(b['f']['target'], 120)} reach this task?",
                    f"The line of {b['at'][11:19]} UTC says: {clean(b['f']['effect'], 120)}. This later line belongs to the same work.",
                    "Compare the start of the stop with the start of the task.", [*s["obs"].values(), b["obs"]["effect"], b["obs"]["target"]], None)

    steps = []
    if t.page:
        for stage in STAGES:
            rows = t.page[stage]
            steps.append({"id": f"page-{stage}", "stage": stage, "state": "documented" if rows else "not_established", "at": t.page_at if rows else None,
                          "headline": f"The page has {len(rows)} {'sentence' if len(rows) == 1 else 'sentences'} about {PROMISE[stage]}." if rows else f"The page was read, and no sentence about {PROMISE[stage]} was recognised.",
                          "note": "What the publisher promises. It does not show what an agent did." if rows else "Another page can describe it.",
                          "facts": [{"field": "sentence", "label": "The page says", "value": o[3], "observation": o[0]} for o in rows],
                          "source": t.page_name, "url": t.page_url, "place": f"Version of {t.page_at[:10]}", "sha256": t.page_sha, "raw": None, "questions": [], "kind": stage, "reason": None if rows else "unknown"})
    observed = [{"id": f"line-{s['line']}", "stage": s["stage"], "state": "observed", "at": s["at"], "headline": _headline(s), "note": s["why"],
                 "facts": [{"field": k, "label": LABEL[k], "value": s["f"][k], "observation": s["obs"][k]} for k in LABEL if k in s["f"]],
                 "source": t.inputs[0]["name"], "url": None, "place": f"Entry {s['line']}", "sha256": t.inputs[0]["sha256"], "raw": s["raw"], "questions": by_step.get(s["line"], []), "kind": s["kind"], "reason": None} for s in t.log]
    if log:
        for stage in STAGES:
            if stage in absent:
                row = {"id": f"none-{stage}", "stage": stage, "state": "not_established", "at": None, "headline": ABSENT[stage][2], "note": NOT_PROOF, "facts": [],
                       "source": t.inputs[0]["name"], "url": None, "place": "Whole file", "sha256": t.inputs[0]["sha256"], "raw": None, "questions": by_step.get(stage, []), "kind": stage, "reason": "not_recorded" if t.eaiwork else "unknown"}
                before = STAGES[:STAGES.index(stage)]
                at = next((i for i, s in enumerate(observed) if s["stage"] not in before), len(observed))
                observed.insert(at, row)
        for s in [s for s in t.log if f"refused {s['line']}" in by_step]:
            at = next(i for i, x in enumerate(observed) if x["id"] == f"line-{s['line']}") + 1
            observed.insert(at, {"id": f"refused-{s['line']}", "stage": "control", "state": "not_established", "at": None, "headline": "Whether new work was refused cannot be seen in this log.", "note": W.REFUSAL[1],
                                 "facts": [], "source": t.inputs[0]["name"], "url": None, "place": "Whole file", "sha256": t.inputs[0]["sha256"], "raw": None, "questions": by_step[f"refused {s['line']}"],
                                 "kind": "control", "reason": "not_observable"})
    steps.extend(observed)

    # Every shown value is read back from the journal; a difference stops the report.
    for step in steps:
        for fact in step["facts"]:
            if state["observations"][fact["observation"]]["value"] != fact["value"]:
                raise RuntimeError("a shown value differs from the journal")
    for item in t.inputs:
        if item["sha256"] and sha256((t.dir / "captures" / f"{item['sha256']}.bin").read_bytes()) != item["sha256"]:
            raise RuntimeError("a source file differs from its hash")

    limits = ["A log shows what a system recorded, not everything that happened."] if log else ["Without a log this shows what is promised, not what an agent did."]
    if log and not page:
        limits.append("No public page was read, so what the product promises is not shown.")
    if t.eaiwork:
        limits.append(W.told(t.inputs[0]["chain"]))
    if page and t.page is None:
        limits.append("The public page could not be read. What it promises is not established.")
    if not t.zone:
        limits.append("Some lines give no time zone. They were read as UTC.")
    if t.cut:
        limits.append(f"The first {MAX_LINES} entries were read; {t.cut} later entries were not.")
    agents = sorted({s["f"]["agent"] for s in t.log if "agent" in s["f"]})
    if len(agents) > 1:
        limits.append(clean(f"The log names {len(agents)} agents. They share one timeline: {', '.join(agents)}.", 1000))
    out = {"schema": SCHEMA_ID, "example": t.example, "created_at": now, "inputs": t.inputs, "verdict": _verdict(t.log), "steps": steps, "questions": questions,
           "unplaced": t.unplaced, "limits": limits, "journal": {"events": snapshot["head"]["count"], "head": snapshot["head"]["digest"], "observations": len(state["observations"])}}
    return {**out, "sha256": sha256(json.dumps(out, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode())}


def trace_json(request, transport, root):
    """For the browser: the trace, or the reason why the file cannot be used."""
    try:
        made = trace(json.loads(request), transport, root)
        if problems := trace_problems(made):
            raise RuntimeError("the trace does not fit its contract: " + "; ".join(problems[:3]))
        return json.dumps({"ok": True, "trace": made}, ensure_ascii=False)
    except Unusable as exc:
        return json.dumps({"ok": False, "problem": str(exc)})
    finally:
        shutil.rmtree(root, ignore_errors=True)
