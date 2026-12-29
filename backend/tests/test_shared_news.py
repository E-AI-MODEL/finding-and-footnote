"""The news on the home page: another item every time, in the order of the pipeline, and never an old file with a new time."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend" / "scripts"))
import shared_news as S  # noqa: E402


def finding(*ids, at="2026-12-29T18:00:00+00:00"):
    return {"observed_at": at, "integrity": {"engine_commit": "a" * 40}, "fixes": [{"id": i, "title": i} for i in ids]}


class Turn(unittest.TestCase):
    def test_every_item_has_its_turn_and_then_the_one_of_longest_ago(self):
        shown, cards = [], []
        for hour in range(5):
            news = S.shared(finding("a", "b", "c", at=f"2026-12-29T{hour:02}:00:00+00:00"), shown)
            shown = news["shown"]
            cards.append(news["card"])
        self.assertEqual(cards, ["a", "b", "c", "a", "b"])

    def test_a_new_item_goes_first(self):
        self.assertEqual(S.shared(finding("a", "new"), [{"id": "a", "at": "2026-12-29"}])["card"], "new")

    def test_a_file_that_cannot_be_read_only_costs_the_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "b.json"
            for text in ("", "[]", '{"shown": 1}', '{"shown": [{"id": 1}]}'):
                f.write_text(text)
                self.assertEqual(S.before(f), [])
            f.write_text(json.dumps(S.shared(finding("a"), [])))
            self.assertEqual(S.before(f), [{"id": "a", "at": "2026-12-29T18:00:00+00:00"}])

    def test_the_part_that_reads_the_sources_cannot_write(self):
        text = (ROOT / ".github/workflows/news.yml").read_text()
        check, publish = text.split("\n  publish:\n")
        self.assertIn("permissions: {}", check)
        self.assertNotIn("contents: write", check)
        self.assertNotIn("shared_news.py", publish)
        self.assertNotIn("--force", text)
        self.assertNotIn("pull_request", text)

    def test_the_script_starts_without_the_engine(self):
        self.assertEqual(subprocess.run([sys.executable, str(ROOT / "backend/scripts/shared_news.py"), "--help"], capture_output=True, check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
