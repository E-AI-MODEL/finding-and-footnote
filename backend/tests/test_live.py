"""What a visitor sees while a run is going, and why a run stopped. No network."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from test_inquiry import DiscoveryWorld
from test_nuggets import REF, nuggets
from sil_explorer import browser, live
from sil_explorer import nuggets as N
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline


class LiveTests(unittest.TestCase):
    def test_every_request_gets_a_readable_line(self):
        for host, path, params, expected in (
                ("services.nvd.nist.gov", "/rest/json/cves/2.0", (("cveId", "CVE-2030-12345"),), "Reading NVD for CVE-2030-12345."),
                ("api.osv.dev", "/v1/vulns/CVE-2030-12345", (), "Reading OSV.dev for CVE-2030-12345"),
                ("raw.githubusercontent.com", "/rapid7/metasploit-framework/master/db/modules_metadata_base.json", (), "Reading the Metasploit list"),
                ("api.github.com", "/search/issues", (("q", "some words"),), "Searching public GitHub issues"),
                ("api.github.com", "/repos/a/b/contents/c", (), "Reading a public page on GitHub")):
            self.assertTrue(live.reading(host, path, params).startswith(expected), live.reading(host, path, params))
        self.assertNotIn("some words", live.reading("api.github.com", "/search/issues", (("q", "some words"),)))

    def test_a_run_reports_what_it_reads_and_what_it_found(self):
        sent = []
        hooks = browser.BrowserHooks("c" * 32, {}, REF.isoformat(), lambda status, _: sent.append(json.loads(status)))
        with tempfile.TemporaryDirectory() as tmp:
            p = QuestionPipeline(dict(interpret("recent changes"), mode="inquiry", keywords=[], window_days=3), Path(tmp) / "run", transport=DiscoveryWorld(), reference=REF, sleep=lambda s: None, hooks=hooks)
            p.run()
        lines = [s["live"] for s in sent if "live" in s]
        self.assertGreater(len({x["now"] for x in lines}), 5)
        self.assertEqual(lines[-1]["seconds_limit"], 360)
        self.assertTrue(any(f.startswith("CVE-2030-12345 is on the CISA list of exploited") for f in lines[-1]["found"]), lines[-1])
        self.assertEqual(len(lines[-1]["found"]), min(live.MAX_FOUND, lines[-1]["found_total"]))

    def test_the_limit_that_was_reached_is_named(self):
        stopped = lambda used, left: QuestionPipeline.stopped_by(SimpleNamespace(fetcher=SimpleNamespace(requests=used, max_requests=180), runtime_left=lambda: left, kept=lambda what: 0))  # noqa: E731
        self.assertEqual((stopped(180, 50), stopped(115, 0), stopped(115, 50)), ("request", "time", "action"))


class PassageTests(unittest.TestCase):
    def test_a_find_spread_over_a_long_text_shows_its_places(self):
        text = "Hello " + "\n".join(f"line {i} " + "x" * 300 + " https://github.com\u200b/a/b" for i in range(40))
        _, finding, _ = nuggets(text)
        row = next(r for r in finding["nuggets"] if r["kind"] == "nugget_hidden")
        self.assertLess(len(row["passage"]), 2000)
        self.assertEqual(row["passage"].count("[…]"), N.SPOTS - 1)
        self.assertIn("It stands at 40 places in this text; the first 10 parts are shown.", row["status_reason"])

    def test_a_short_find_keeps_its_whole_surroundings(self):
        whole = "a" * 300 + "x\u200by\u2060z" + "b" * 300
        self.assertEqual(N.passage_of("nugget_hidden", whole, 300, 305), ("a" * 200 + "x\u200by\u2060z" + "b" * 200, ""))


if __name__ == "__main__":
    unittest.main()
