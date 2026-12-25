"""One text is read once for unusual text, however many records were taken from it. In a browser the repeated reading took a whole run."""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from sil_explorer import reading, use_ngbse
from sil_explorer.reading import once_per_file

use_ngbse()
from ngbse.ledger import IntegrityError, Ledger  # noqa: E402


class OnceTests(unittest.TestCase):
    def test_one_file_that_is_one_text_is_read_once_and_the_journal_stays_whole(self):
        a, b = "a" * 64, "b" * 64
        obs = {f"o{i}": {"field": f, "record": f"r{i}", "locator": f"https://x/#sha256={d}"} for i, (f, d) in enumerate(
            [("publication:1", a), ("publication:1", a), ("commit_mention:x/y#1", b), ("commit_mention:x/y#1", b), ("due_date", a), ("due_date", a)])}
        state = {"observations": obs, "attempts": {}}
        self.assertEqual(sorted(once_per_file(state)["observations"]), ["o0", "o2", "o4", "o5"])      # a list with entries per record is still read per record
        self.assertEqual(len(state["observations"]), 6)


class Journal(unittest.TestCase):
    """The run goes on from verified events. The file must hold exactly what the engine itself would have written and read."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "journal.sqlite"
        self.ledger = Ledger.create(self.path)
        reading.read_once_per_head(self.ledger)
        self.ledger.append("run", "run_started", {"question": "q", "scope": "s", "max_calls": 9, "mode": "fixture"})
        self.source("a")

    def source(self, name, ledger=None):
        return (ledger or self.ledger).append(f"src:{name}", "source_registered", {"publisher": "P", "reference": f"https://example.org/{name}", "origin": "o", "kind": "external"})

    def test_the_same_as_a_full_replay(self):
        for name in "bcd":
            self.source(name)
            self.assertEqual(self.ledger.read(), Ledger(self.path).read())
        self.source("b")          # the same request again adds nothing
        self.assertEqual(self.ledger.read(), Ledger(self.path).read())
        self.assertEqual(self.ledger.read()["head"]["count"], 5)

    def test_a_refused_event_leaves_nothing_behind(self):
        with self.assertRaises(ValueError):
            self.ledger.append_many([("src:x", "source_registered", {"publisher": "P", "reference": "https://example.org/x", "origin": "o", "kind": "external"}), ("bad", "source_registered", {"nonsense": 1})])
        self.assertNotIn("src:x", self.ledger.read()["state"]["sources"])
        self.source("e")
        self.assertEqual(self.ledger.read(), Ledger(self.path).read())

    def test_what_a_caller_holds_does_not_change(self):
        before = self.ledger.read()
        self.source("f")
        self.assertNotIn("src:f", before["state"]["sources"])
        self.assertIn("src:f", self.ledger.read()["state"]["sources"])

    def test_another_writer_is_noticed(self):
        self.source("g", Ledger(self.path))
        self.source("h")
        self.assertEqual(self.ledger.read(), Ledger(self.path).read())
        self.assertEqual(self.ledger.read()["head"]["count"], 4)

    def test_a_changed_journal_does_not_pass_the_final_check(self):
        with closing(sqlite3.connect(self.path)) as conn:
            conn.execute("DROP TRIGGER no_event_update")
            conn.execute("UPDATE events SET payload = replace(payload, 'example.org/a', 'example.org/z') WHERE event_id = 'src:a'")
            conn.commit()
        with self.assertRaises(IntegrityError):
            Ledger(self.path).read()


if __name__ == "__main__":
    unittest.main()
