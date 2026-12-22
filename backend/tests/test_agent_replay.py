"""Replayed agent documentation and decision controls. No network."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sil_explorer.agent_replay import render_markdown, run_replay  # noqa: E402

EARLIER = "Agent planning and research. Jira and Linear only support creating a pull request directly.\n"
SUCCESSOR = """---
title: Agent Card
redirect_from:
  - /copilot/responsible-use/copilot-cloud-agent
---
Jira and Linear are supported integrations for assigning tasks to the agent.
"""


class AgentReplayTests(unittest.TestCase):
    def replay(self, before, after, *, migration=True, fixture=True):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "old.md").write_text(before, encoding="utf-8")
            (root / "new.md").write_text(after, encoding="utf-8")
            return run_replay(root / "old.md", root / "new.md", root / "journal.sqlite",
                              fixture=fixture, documented_migration=migration)

    def test_native_search_and_matching_exports(self):
        report = self.replay(EARLIER, SUCCESSOR)
        self.assertEqual(report["mode"], "test_fixture")
        self.assertEqual(report["outcome"], "documented_condition_omission")
        self.assertTrue(all(report["discovery"]["broad_hits"].values()))
        self.assertTrue(all(report["discovery"]["focused_hits"].values()))
        self.assertIsNone(report["handoff"]["url"])
        self.assertGreater(report["journal_head"]["count"], 10)
        md = render_markdown(report)
        for key in ("agent", "condition", "outcome", "engine_commit", "limit"):
            self.assertIn(report[key], md)
        for source in report["evidence"]:
            self.assertTrue(source["passage_id"].startswith("passage:"))
            self.assertIn(source["passage_id"], md)
            self.assertIn(source["url"], md)

    def test_retained_condition(self):
        report = self.replay(EARLIER, SUCCESSOR + EARLIER)
        self.assertEqual(report["outcome"], "condition_retained")

    def test_same_subject_without_documented_transfer(self):
        report = self.replay(EARLIER, SUCCESSOR, migration=False)
        self.assertEqual(report["outcome"], "difference_without_documented_transfer")
        self.assertFalse(report["handoff"]["documented"])

    def test_redirect_in_body_does_not_establish_transfer(self):
        report = self.replay(EARLIER, SUCCESSOR.split("---")[2] +
                             "\n  - /copilot/responsible-use/copilot-cloud-agent\n")
        self.assertEqual(report["outcome"], "difference_without_documented_transfer")

    def test_missing_earlier_condition_is_insufficient(self):
        report = self.replay("Jira and Linear support the agent.", SUCCESSOR)
        self.assertEqual(report["outcome"], "insufficient_evidence")

    def test_changed_bytes_fail_pinned_replay(self):
        with self.assertRaisesRegex(ValueError, "reviewed Git blob"):
            self.replay(EARLIER, SUCCESSOR, fixture=False)
