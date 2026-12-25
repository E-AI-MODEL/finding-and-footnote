"""One text is read once for unusual text, however many records were taken from it. In a browser the repeated reading took a whole run."""
import unittest

from sil_explorer.reading import once_per_file


class OnceTests(unittest.TestCase):
    def test_one_file_that_is_one_text_is_read_once_and_the_journal_stays_whole(self):
        a, b = "a" * 64, "b" * 64
        obs = {f"o{i}": {"field": f, "record": f"r{i}", "locator": f"https://x/#sha256={d}"} for i, (f, d) in enumerate(
            [("publication:1", a), ("publication:1", a), ("commit_mention:x/y#1", b), ("commit_mention:x/y#1", b), ("due_date", a), ("due_date", a)])}
        state = {"observations": obs, "attempts": {}}
        self.assertEqual(sorted(once_per_file(state)["observations"]), ["o0", "o2", "o4", "o5"])      # a list with entries per record is still read per record
        self.assertEqual(len(state["observations"]), 6)


if __name__ == "__main__":
    unittest.main()
