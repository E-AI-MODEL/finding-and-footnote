"""Agent Trace: what a log and a page show, what they do not, and which question follows. No network."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sil_explorer import agent_docs as D
from sil_explorer import agent_trace as T
from sil_explorer.agent_trace import Unusable, trace, trace_json
from sil_explorer.validate import trace_problems
from ngbse.public_transport import ApiReply

EXAMPLE = (Path(__file__).resolve().parents[2] / "src/data/agent-trace-example.json").read_text()
BLOCK = {"time": "2030-03-04T09:10:00Z", "step": "policy", "action": "Connector blocked", "target": "Outlook connector", "scope": "All agents", "effect": "Refuses new sign-ins"}
ACT = {"time": "2030-03-04T09:20:00Z", "step": "action", "agent": "A", "action": "File created", "target": "x.docx", "source": "SharePoint", "task": "1"}
PAGE = "copilot:agent-settings"


def pages(method, host, path, *, params=(), **kw):
    if host == "api.github.com":
        doc = [{"sha": "a" * 40, "commit": {"committer": {"date": "2030-03-01T08:00:00Z"}, "message": "docs"}}]
        return ApiReply("observed", json.dumps(doc).encode(), "application/json", (), 200)
    text = "# Settings\n\nBlocking the connector stops new sign-ins for every agent.\n\nAn administrator must approve each new connection.\n\nA block also reaches every handoff to a sub-agent.\n"
    return ApiReply("observed", text.encode(), "text/plain", (), 200)


def made(*rows, text=None, **kw):
    with tempfile.TemporaryDirectory() as tmp:
        return trace({"log": {"name": "log.json", "text": text if text is not None else json.dumps(rows)}, **kw}, pages, Path(tmp) / "t", sleep=lambda s: None)


def questions(t, missing=None):
    return [q["question"] for q in t["questions"] if missing in (None, q["missing"])]


class ExampleTests(unittest.TestCase):
    def test_a_program_behind_an_account_is_asked_for(self):
        rows = [{"time": f"2030-03-04T09:20:{n * 5:02d}Z", "step": "check" if n % 2 else "action", "action": "Check" if n % 2 else "Update", "user": "kim"} for n in range(8)]
        ask = lambda rows: [q for q in made(*rows)["questions"] if q["question"].startswith("Did a program or an agent")]  # noqa: E731
        self.assertIn("A plain script leaves the same traces", ask(rows)[0]["why"])
        self.assertEqual(ask([{**r, "agent": "Helper"} for r in rows]), [])
        self.assertEqual(ask([{**r, "time": f"2030-03-04T{9 + n:02d}:20:00Z"} for n, r in enumerate(rows)]), [])

    def test_a_blocked_connector_and_an_active_agent_are_both_true(self):
        t = made(text=EXAMPLE, example="connector")
        v = t["verdict"]
        self.assertEqual((v["access_state"], v["agent_state"]), ("observed", "observed"))
        self.assertIn("SharePoint library, not Outlook connector", v["both"])
        self.assertEqual([s["stage"] for s in t["steps"]], ["start", "policy", "policy", "start", "control", "action"])
        self.assertEqual({s["state"] for s in t["steps"]}, {"observed"})

    def test_only_what_the_next_step_cannot_see_becomes_a_question(self):
        t = made(text=EXAMPLE, example="connector")
        self.assertCountEqual(questions(t), ["What does “Blocked” cover: the agent, one connector or one user?", "Did the block of Outlook connector go along with this handover?"])
        self.assertTrue(all(q["gap"].startswith("gap:") for q in t["questions"]))      # found by the engine's own detector
        self.assertFalse([s for s in t["steps"] if s["stage"] == "action" and s["questions"]])


class LogTests(unittest.TestCase):
    def test_a_missing_line_is_not_read_as_a_missing_event(self):
        t = made(BLOCK, ACT)
        absent = {s["stage"]: s for s in t["steps"] if s["state"] == "not_established"}
        self.assertEqual(set(absent), {"start", "control"})
        self.assertTrue(all(s["note"] == T.NOT_PROOF for s in absent.values()))
        asked = next(q for q in t["questions"] if q["question"] == "Which control allowed these actions?")
        self.assertIn(T.NOT_PROOF, asked["why"])
        self.assertNotRegex(json.dumps(t).lower(), r"no check took place|was not checked|without approval")

    def test_an_action_through_the_blocked_source_is_a_question_about_scope(self):
        t = made(BLOCK, {**ACT, "source": "Outlook"})
        self.assertIn("Did the block of Outlook connector cover this agent and this task?", questions(t, "scope"))
        self.assertIn("does not show an error", t["verdict"]["both"])

    def test_without_a_source_nothing_is_said_about_the_blocked_access(self):
        t = made(BLOCK, {k: v for k, v in ACT.items() if k != "source"})
        self.assertIn("is not established", t["verdict"]["both"])
        self.assertIn("Which source or connector did A use for “File created”?", questions(t))

    def test_a_lifted_block_is_not_held_against_a_later_action(self):
        t = made(BLOCK, {**BLOCK, "time": "2030-03-04T09:15:00Z", "action": "Connector enabled"}, {**ACT, "source": "Outlook"})
        self.assertIn("do not meet", t["verdict"]["both"])
        self.assertFalse([q for q in questions(t) if q.startswith("Did the block")])

    def test_no_action_after_the_block_says_nothing_about_the_agent(self):
        v = made(BLOCK, {**ACT, "time": "2030-03-04T09:00:00Z"})["verdict"]
        self.assertEqual(v["agent_state"], "not_established")
        self.assertIn(T.NOT_PROOF, v["both"])

    def test_audit_export_as_csv_with_nested_details(self):
        text = 'CreationTime,Operation,UserId,AuditData\n2030-03-04T09:20:00,FileModified,pat,"{""ObjectId"":""x.docx"",""AgentName"":""A""}"\n'
        t = made(text=text)
        step = next(s for s in t["steps"] if s["state"] == "observed")
        self.assertEqual((step["stage"], {f["label"]: f["value"] for f in step["facts"]}["Target"]), ("action", "x.docx"))
        self.assertIn("“Modified”", step["note"])
        self.assertIn("Some lines give no time zone. They were read as UTC.", t["limits"])

    def test_lines_that_cannot_be_placed_are_listed(self):
        t = made(BLOCK, {"time": "2030-03-04T09:11:00Z", "action": "Heartbeat"}, {"action": "File created"}, "text")
        self.assertEqual([u["line"] for u in t["unplaced"]], [2, 3, 4])
        lines = made(text=json.dumps(BLOCK) + "\nbroken {\n" + json.dumps(ACT))
        self.assertEqual([u["line"] for u in lines["unplaced"]], [2])

    def test_times_as_a_number_or_a_written_day_are_read(self):
        want = "2026-12-31T10:00:00+00:00"
        for told in (1798711200, "1798711200", 1798711200000, "31/12/2026 10:00", "12/31/2026 10:00:00 AM", "31.12.2026 10:00", "2026-12-31 10:00:00 UTC"):
            self.assertEqual(T._time(told)[0], want, told)

    def test_a_day_that_can_be_two_days_is_not_guessed(self):
        t = made(BLOCK, {**ACT, "time": "03/04/2026 10:00"})
        self.assertEqual([u["line"] for u in t["unplaced"]], [2])
        self.assertIn("two different days", t["unplaced"][0]["reason"])

    def test_a_log_without_one_readable_time_says_that_and_nothing_else(self):
        for told in ("03/04/2026 10:00", "yesterday"):
            with self.assertRaisesRegex(Unusable, "No line of this log has a time that can be read.*2026-12-31T10:00:00Z"):
                made({**BLOCK, "time": told})
        with self.assertRaises(Unusable):
            made(text="[[1]]")

    def test_a_file_that_is_no_log_is_refused_with_a_reason(self):
        for text in ("just a letter", "", "[]"):
            with self.assertRaises(Unusable):
                made(text=text)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(json.loads(trace_json(json.dumps({"log": {"name": "x", "text": "a letter"}}), pages, Path(tmp) / "t"))["ok"])

    def test_a_long_log_says_how_much_was_not_read(self):
        t = made(*[{**ACT, "time": f"2030-03-04T09:{i // 60 % 60:02d}:{i % 60:02d}Z"} for i in range(503)])
        self.assertIn("The first 500 entries were read; 3 later entries were not.", t["limits"])


class StopTests(unittest.TestCase):
    ASK = "What did “Connector blocked” for Outlook connector do: refuse new work, reject results or stop running work?"

    def test_the_three_kinds_of_stop_are_asked_for_when_the_line_is_silent(self):
        silent = {k: v for k, v in BLOCK.items() if k != "effect"}
        self.assertIn(self.ASK, questions(made(silent, ACT), "scope"))
        self.assertNotIn(self.ASK, questions(made(BLOCK, ACT)))

    def test_a_task_of_stopped_work_is_measured_against_what_the_stop_does(self):
        stop = {"time": "2030-03-04T09:10:00Z", "step": "policy", "action": "Mission paused", "target": "m", "mission": "m"}
        start = {"time": "2030-03-04T09:05:00Z", "step": "start", "agent": "A", "action": "Task started", "task": "1", "mission": "m"}
        act = {**ACT, "mission": "m"}
        reach = "Did “Mission paused” for m reach this task?"
        self.assertNotIn(reach, questions(made(start, {**stop, "effect": "Refuses new work"}, act)))
        self.assertIn(reach, questions(made(start, {**stop, "effect": "Stops running work"}, act)))
        self.assertIn(reach, questions(made({**start, "time": "2030-03-04T09:12:00Z"}, {**stop, "effect": "Refuses new work"}, act)))
        self.assertIn("started at 09:05:00 UTC, before the stop. Both can be true.", made(start, stop, act)["verdict"]["both"])


class PolicyStateTests(unittest.TestCase):
    ASK = "Did the block of Outlook connector cover this agent and this task?"

    def later(self, **kw):
        return {**BLOCK, "time": "2030-03-04T09:15:00Z", **kw}

    def test_a_block_that_failed_blocked_nothing(self):
        self.assertIsNone(made({**BLOCK, "result": "Failure"}, {**ACT, "source": "Outlook"})["verdict"])
        self.assertIsNotNone(made({**BLOCK, "result": "Blocked"}, ACT)["verdict"])

    def test_a_reopening_that_failed_leaves_the_block(self):
        t = made(BLOCK, self.later(action="Connector enabled", result="Failed"), {**ACT, "source": "Outlook"})
        self.assertIn(self.ASK, questions(t))
        self.assertNotIn("opened again", t["verdict"]["access"])

    def test_an_update_that_says_nothing_about_access_leaves_the_block(self):
        self.assertIn(self.ASK, questions(made(BLOCK, self.later(action="Policy updated"), {**ACT, "source": "Outlook"})))

    def test_names_that_look_alike_are_not_the_same(self):
        self.assertFalse(T.same_thing("mission-1", "mission-10"))
        self.assertTrue(T.same_thing("Outlook", "Outlook connector"))
        stop = {"time": "2030-03-04T09:10:00Z", "step": "policy", "action": "Mission paused", "target": "mission-1", "mission": "mission-1"}
        resume = {**stop, "time": "2030-03-04T09:12:00Z", "action": "Mission resumed", "target": "mission-10", "mission": "mission-10"}
        t = made(stop, resume, {**ACT, "mission": "mission-1"})
        self.assertNotIn("opened again", t["verdict"]["access"])
        self.assertIn("part of mission-1.", t["verdict"]["both"])


class ContractTests(unittest.TestCase):
    def test_every_kind_of_trace_fits_the_contract(self):
        for t in (made(text=EXAMPLE, example="connector"), made(text=EaiworkTests.LOG, example="eaiwork"), made(BLOCK, ACT, page=PAGE), made({"time": "x"}, BLOCK),
                  made({**ACT, "target": "two\nlines\tand a tab"})):
            self.assertEqual(trace_problems(t), [])

    def test_a_trace_that_contradicts_itself_is_not_returned(self):
        def spoil(change):
            t = made(BLOCK, ACT)
            change(t)
            return trace_problems(t)
        self.assertIn("steps and questions do not match", spoil(lambda t: t["questions"].pop()))
        self.assertIn("the digest does not match", spoil(lambda t: t["limits"].append("x")))
        self.assertIn("the verdict does not rest on shown values", spoil(lambda t: t["verdict"]["basis"].append("obs:none")))
        self.assertTrue(any("not established has a reason" in p for p in spoil(lambda t: next(s for s in t["steps"] if s["reason"]).update(state="observed"))))
        self.assertTrue(spoil(lambda t: t.update(extra=1)))
        with tempfile.TemporaryDirectory() as tmp, patch.object(T, "trace_problems", return_value=["x"]), self.assertRaises(RuntimeError):
            trace_json(json.dumps({"log": {"name": "l", "text": json.dumps([BLOCK])}}), pages, Path(tmp) / "t")


class EaiworkTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[2]
    LOG = (ROOT / "src/data/agent-trace-eaiwork.jsonl").read_text()

    def test_a_paused_mission_and_a_task_that_fails_after_it(self):
        t = made(text=self.LOG, example="eaiwork")
        self.assertEqual((t["verdict"]["label"], t["verdict"]["access_state"], t["verdict"]["agent_state"]), ("Stopped work", "observed", "observed"))
        self.assertIn("before the stop. Both can be true. The log does not say what the stop does to running work.", t["verdict"]["both"])
        self.assertIn("Did this task fail because of the stop, or for another reason?", questions(t, "origin"))
        self.assertEqual(t["inputs"][0]["chain"], {"state": "intact", "line": None, "from_start": True})
        self.assertEqual({u["reason"] for u in t["unplaced"]}, {"This EAIwork event is administration, not one of the four steps."})

    def test_the_file_with_refused_starts_is_read_too(self):
        t = made(text=(self.ROOT / "backend/tests/eaiwork-refused-starts.jsonl").read_text())
        step = next(s for s in t["steps"] if s["state"] == "observed")
        self.assertEqual((step["stage"], step["headline"]), ("control", "Start refused, mission-demo: Refused (mission paused)"))
        self.assertEqual(t["inputs"][0]["chain"]["state"], "intact")

    def test_a_refusal_is_not_observable_here(self):
        t = made(text=self.LOG)
        row = next(s for s in t["steps"] if s["reason"] == "not_observable")
        self.assertIn("not a sign that nothing was refused", row["note"])
        self.assertIn("Was new work refused after “Mission paused”?", questions(t, "control"))
        self.assertFalse([s for s in made(BLOCK, ACT)["steps"] if s["reason"] == "not_observable"])

    def test_a_changed_or_missing_line_breaks_the_chain(self):
        lines = self.LOG.splitlines()
        for text, at in ((self.LOG.replace('"task-a"', '"task-x"', 1), 4), ("\n".join(lines[:3] + lines[4:]), 4)):
            t = made(text=text)
            self.assertEqual((t["inputs"][0]["chain"]["state"], t["inputs"][0]["chain"]["line"]), ("broken", at))
            self.assertTrue(any(f"breaks at line {at}" in x for x in t["limits"]))
        self.assertFalse(made(text="\n".join(lines[2:]))["inputs"][0]["chain"]["from_start"])

    def test_the_compact_log_tells_the_same_story(self):
        facts = lambda t: [(s["stage"], s["at"], s["headline"], [(f["field"], f["value"]) for f in s["facts"]]) for s in t["steps"] if s["state"] == "observed"]  # noqa: E731
        short = made(text=(self.ROOT / "src/test/fixtures/agent-trace-compact.csv").read_text())
        self.assertEqual(facts(short), facts(made(text=self.LOG)))
        self.assertEqual(short["verdict"]["both"], made(text=self.LOG)["verdict"]["both"])


class Library:
    """Every page on the list, in two versions. One publisher says nothing about running agents."""

    def __init__(self, broken=()):
        self.broken, self.asked = broken, []

    def __call__(self, method, host, path, *, params=(), **kw):
        self.asked.append((host, path, dict(params)))
        if any(b in path for b in self.broken):
            return ApiReply("unreachable")
        if host == "api.github.com":
            doc = [{"sha": c * 40, "commit": {"committer": {"date": f"2030-03-0{d}T08:00:00Z"}, "message": "docs"}} for c, d in (("b", 2), ("a", 1))]
            return ApiReply("observed", json.dumps(doc).encode(), "application/json", (), 200)
        now = "/" + "b" * 40 + "/" in path
        text = ("# Rules\n\nBlocking the connector stops new sign-ins for every agent.\n\n"
                + ("An administrator must approve each new connection.\n\n" if now else "An administrator can approve each new connection.\n\nPreview tools are enabled by default for all agents.\n\n")
                + ("" if "mistral" in path else "A block also reaches every handoff to a sub-agent.\n\n") + ("Only available for managed tenants, except in preview.\n" if now else ""))
        return ApiReply("observed", text.encode(), "text/plain", (), 200)


class PageTests(unittest.TestCase):
    def read(self, page, library=None, note=lambda text: None, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            return trace({"page": page, **kw}, library or Library(), Path(tmp) / "t", now="2030-03-05T00:00:00+00:00", sleep=lambda s: None, note=note)

    def test_a_page_alone_only_shows_promises_and_its_last_change(self):
        t = self.read(PAGE)
        self.assertEqual({(s["stage"], s["state"]) for s in t["steps"]}, {(x, "documented") for x in T.STAGES})
        self.assertIsNone(t["verdict"])
        change = t["steps"][0]
        self.assertIn("last change touched 3 rules: 1 changed, 1 gone, 1 new", change["headline"])
        self.assertEqual([(f["label"], f["value"].split()[2]) for f in change["facts"][:2]], [("Before", "can"), ("Now", "must")])
        self.assertIn("does not show that the product changed", change["note"])
        self.assertIn("Without a log this shows what is promised, not what an agent did.", t["limits"])

    def test_all_sources_give_one_overview_and_one_step_per_page(self):
        library, notes = Library(), []
        t = self.read("all", library, notes.append)
        self.assertEqual(len(t["steps"]), len(D.WATCH))
        self.assertEqual({c["id"] for c in t["coverage"]}, {f"publisher:{c}" for c in D.PUBLISHERS})
        self.assertEqual(sum(c["pages"] for c in t["coverage"]), len(D.WATCH))
        self.assertEqual(len(library.asked), 3 * len(D.WATCH))
        self.assertIn(f"Page {len(D.WATCH)} of {len(D.WATCH)}", " ".join(notes))
        self.assertEqual(trace_problems(t), [])
        self.assertTrue({host for host, _, _ in library.asked} <= {"api.github.com", "raw.githubusercontent.com"})

    def test_what_a_publisher_leaves_open_becomes_a_question_not_a_finding(self):
        t = self.read("all")
        asked = [q for q in t["questions"] if "already running" in q["question"]]
        self.assertEqual([q["question"] for q in asked], ["What does the documentation of Mistral Vibe say about agents that are already running when a rule changes?"])
        self.assertTrue(asked[0]["gap"].startswith("gap:"))
        self.assertIn("Another page can describe it.", asked[0]["why"])
        self.assertEqual(next(c for c in t["coverage"] if c["name"] == "Mistral Vibe docs")["start"], 0)

    def test_one_publisher(self):
        t = self.read("publisher:docs-copilot")
        self.assertEqual([c["name"] for c in t["coverage"]], ["GitHub Copilot docs"])
        self.assertEqual(len([s for s in t["steps"] if s["id"].startswith("page-")]), 8)

    def test_log_and_pages_share_one_timeline(self):
        t = self.read(PAGE, log={"name": "log.json", "text": json.dumps([BLOCK, ACT])})
        self.assertEqual({s["state"] for s in t["steps"]}, {"documented", "observed", "not_established"})
        why = next(q for q in t["questions"] if q["question"] == "Which control allowed these actions?")["why"]
        self.assertTrue(why.startswith("The page describes approval."))

    def test_a_page_that_cannot_be_read_is_named_and_the_rest_goes_on(self):
        t = self.read("all", Library(broken=("claude-code",)))
        self.assertEqual(len(t["steps"]), len(D.WATCH) - 1)
        self.assertIn("Not read: Claude Code changelog. What it promises is not established.", t["limits"])
        self.assertEqual(trace_problems(t), [])

    def test_only_listed_pages_are_read(self):
        for page in ("https://example.com/", "publisher:other", "copilot:none"):
            with self.assertRaises(Unusable):
                self.read(page)
        self.assertEqual(set(T.SUBJECT_STAGE), {*D.SUBJECTS, "agent_instruction"})


if __name__ == "__main__":
    unittest.main()
