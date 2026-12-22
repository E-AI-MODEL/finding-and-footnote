"""Agent Trace: what a log and a page show, what they do not, and which question follows. No network."""
import json
import tempfile
import unittest
from pathlib import Path

from sil_explorer import agent_docs as D
from sil_explorer import agent_trace as T
from sil_explorer.agent_trace import Unusable, trace, trace_json
from ngbse.public_transport import ApiReply

EXAMPLE = (Path(__file__).resolve().parents[2] / "src/data/agent-trace-example.json").read_text()
BLOCK = {"time": "2030-03-04T09:10:00Z", "step": "policy", "action": "Connector blocked", "target": "Outlook connector", "scope": "All agents"}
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
    def test_a_blocked_connector_and_an_active_agent_are_both_true(self):
        t = made(text=EXAMPLE, example=True)
        v = t["verdict"]
        self.assertEqual((v["access_state"], v["agent_state"]), ("observed", "observed"))
        self.assertIn("SharePoint library, not Outlook connector", v["both"])
        self.assertEqual([s["stage"] for s in t["steps"]], ["start", "policy", "policy", "start", "control", "action"])
        self.assertEqual({s["state"] for s in t["steps"]}, {"observed"})

    def test_only_what_the_next_step_cannot_see_becomes_a_question(self):
        t = made(text=EXAMPLE, example=True)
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

    def test_a_file_that_is_no_log_is_refused_with_a_reason(self):
        for text in ("just a letter", "", "[]"):
            with self.assertRaises(Unusable):
                made(text=text)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(json.loads(trace_json(json.dumps({"log": {"name": "x", "text": "a letter"}}), pages, Path(tmp) / "t"))["ok"])

    def test_a_long_log_says_how_much_was_not_read(self):
        t = made(*[{**ACT, "time": f"2030-03-04T09:{i // 60 % 60:02d}:{i % 60:02d}Z"} for i in range(503)])
        self.assertIn("The first 500 entries were read; 3 later entries were not.", t["limits"])


class PageTests(unittest.TestCase):
    def test_a_page_alone_only_shows_promises(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = trace({"page": PAGE}, pages, Path(tmp) / "t", sleep=lambda s: None)
        states = {s["stage"]: s["state"] for s in t["steps"]}
        self.assertEqual(states, {"policy": "documented", "start": "documented", "control": "documented", "action": "not_established"})
        self.assertIsNone(t["verdict"])
        self.assertIn("Without a log this shows what is promised, not what an agent did.", t["limits"])

    def test_both_entrances_share_one_timeline(self):
        t = made(BLOCK, ACT, page=PAGE)
        self.assertEqual({s["state"] for s in t["steps"]}, {"documented", "observed", "not_established"})
        why = next(q for q in t["questions"] if q["question"] == "Which control allowed these actions?")["why"]
        self.assertTrue(why.startswith("The page describes approval."))

    def test_an_unreachable_page_is_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = trace({"page": PAGE, "log": {"name": "l", "text": json.dumps([BLOCK])}}, lambda *a, **k: ApiReply("unreachable"), Path(tmp) / "t", sleep=lambda s: None)
        self.assertIn("The public page could not be read. What it promises is not established.", t["limits"])

    def test_only_listed_pages_are_read(self):
        with self.assertRaises(Unusable):
            made(BLOCK, page="https://example.com/")
        self.assertEqual(set(T.SUBJECT_STAGE), set(D.SUBJECTS))


if __name__ == "__main__":
    unittest.main()
