"""Nuggets on its own: only the questions that can hold news, the first news early, and NVD never asked faster than it allows. No network."""
import tempfile
import unittest
from pathlib import Path

import test_early as E
import test_fixes as F
import test_receivers as V
from sil_explorer import reading
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import Hooks, QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate
from test_inquiry import REF


def scope(*ids, days=3):
    return dict(interpret("recent changes"), mode="nuggets", keywords=[], window_days=days, identifiers=list(ids))


def go(world, *ids, ref=REF):
    shown = []

    class Watch(Hooks):
        def news(self, p):
            f, report = validate(p.dir, build(p, final=False, run_id="i" * 32), p.cfg["lineage_edges"], final=False)
            assert f is not None, report
            shown.append((p.fetcher.requests, [n["title"] for n in f.get("fixes", [])], len(world.calls)))
    with tempfile.TemporaryDirectory() as tmp:
        p = QuestionPipeline(scope(*ids), Path(tmp) / "run", transport=world, reference=ref, sleep=lambda _: None, hooks=Watch())
        p.run()
        f, report = validate(p.dir, build(p, final=True, run_id="i" * 32), p.cfg["lineage_edges"], final=True)
        assert f is not None, report
        assert report["run_checks"]["ok"], report
        return f, shown, p


class Alone(unittest.TestCase):
    def setUp(self):
        reading._ASKED.clear()

    def test_the_first_news_is_there_long_before_the_end(self):
        world = E.World()
        f, shown, p = go(world)
        self.assertEqual(f["fixes"][0]["kind"], "attacked")
        self.assertEqual(shown[0][1][0], f["fixes"][0]["title"])
        self.assertLess(shown[0][0], 10)
        self.assertLess(shown[0][0], shown[-1][0])
        # Nothing about the chain is asked before the news stands on the page.
        before = world.calls[:shown[-1][2]]
        self.assertLessEqual(sum(host == "services.nvd.nist.gov" for _, host, _ in before), 6)
        self.assertFalse(any("/search/" in path or "agent" in path for _, _, path in before))
        self.assertLess(len(before), len(world.calls))

    def test_how_often_it_was_named_is_a_number_without_posts(self):
        world = E.World()
        f, shown, _ = go(world)
        self.assertIn("Named 17 times in public posts and pages", f["fixes"][0]["heard"])
        asked = [dict(q) for q in world.asked]
        self.assertTrue(asked and all((q["per_page"], q["page"]) == (1, 100000) for q in asked))
        self.assertLessEqual(len(asked), 4)

    def test_the_answer_names_the_first_news(self):
        f = go(E.World())[0]
        self.assertTrue(f["answer"].startswith(f["fixes"][0]["title"]))
        self.assertIn(f["fixes"][0]["said"][:40], f["answer"])

    def test_one_cve_costs_a_handful_of_questions(self):
        f, _, p = go(F.ActiveMQ(), "CVE-2026-34197", ref=F.T.REF)
        self.assertEqual([(n["level"], n["record"]) for n in f["fixes"]], [("alert", "CVE-2026-45505")])
        self.assertLess(p.fetcher.requests, 16)

    def test_the_same_news_as_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            long = E.Q.inquiry_run(tmp, E.World())[2]
        self.assertEqual([n["title"] for n in go(E.World())[0]["fixes"]], [n["title"] for n in long["fixes"]])

    def test_many_entries_on_other_lists_push_nothing_out(self):
        """In Discovery the lookups for other lists once filled the round, and the strongest news fell out."""
        lists = [(f"CVE-2030-{n}", "previdian", "2030-01-24T00:40:31Z") for n in range(1000, 1040)]
        with tempfile.TemporaryDirectory() as tmp:
            long = E.Q.inquiry_run(tmp, E.World(lists=lists))[2]
        alone = go(E.World(lists=lists))[0]
        self.assertEqual([n["title"] for n in alone["fixes"]], [n["title"] for n in long["fixes"]])
        self.assertEqual(long["fixes"][0]["record"], "CVE-2026-159194")

    def test_only_three_days_or_one_cve(self):
        for bad in (scope(days=30), scope("CVE-2026-1111", "CVE-2026-2222"), scope("GHSA-x")):
            with self.assertRaises(ValueError), tempfile.TemporaryDirectory() as tmp:
                QuestionPipeline(bad, Path(tmp) / "run", transport=E.World(), reference=REF)


class Chain(unittest.TestCase):
    """After the news: who took a correction over, and who did not."""

    def setUp(self):
        reading._ASKED.clear()

    def test_one_cve_finds_what_signal_trace_finds(self):
        f, _, p = go(V.ReceiverWorld(V.scanner_file("3.0.24", V.BEFORE)), V.CVE, ref=V.REF)
        c = V.chain(f, "versions")
        self.assertEqual({s["publisher"]: s["state"] for s in c["stations"]}[V.R.SCANNER_NAME], "stopped")
        self.assertIn("still takes 3.0.24 for repaired", c["title"])
        self.assertTrue(any(t["task"] == "detections" for t in p.trace))
        # What a Signal Trace would ask on top is named and never counted as answered.
        self.assertTrue(all(d["status"] in {"kept_for_trace", "budget_deferred"} for a in p.agenda for d in a.get("deferred", [])))

    def test_the_planned_checks_are_really_asked(self):
        world = F.ActiveMQ()
        _, _, p = go(world, "CVE-2026-34197", ref=F.T.REF)
        self.assertIn("nvd", {t.get("route") for a in p.agenda for t in a.get("executed", [])})

    def test_a_correction_from_before_the_news_is_followed(self):
        class Older(V.ReceiverWorld):
            """Corrected on 20 January; the news of 26 January begins on the 23rd."""
            def __call__(self, method, host, path, *, params=(), **kw):
                q = dict(params)
                if path == "/repos/CVEProject/cvelistV5/commits" and not q.get("path"):
                    self.calls.append((method, host, path))
                    inside = q.get("since", "") <= V.AFTER <= q.get("until", "9")
                    return self.ok([{"sha": V.C2, "commit": {"committer": {"date": V.AFTER}, "message": f"1 changes\n - 0 new CVEs:\n - 1 updated CVEs: {V.CVE}\n"}}] if inside else [])
                if path == "/rest/json/cvehistory/2.0" and q.get("changeStartDate"):
                    self.calls.append((method, host, path))
                    row = {"change": {"cveId": V.CVE, "sourceIdentifier": "ex", "details": [{"type": "Affected", "newValue": "Record modified"}]}}
                    return self.ok({"totalResults": 1, "cveChanges": [row] if q["changeStartDate"] <= V.AFTER <= q["changeEndDate"] else []})
                if path == f"/repos/CVEProject/cvelistV5/commits/{V.C2}":
                    self.calls.append((method, host, path))
                    n = V.CVE.split("-")
                    return self.ok({"sha": V.C2, "files": [{"filename": f"cves/{n[1]}/{n[2][:-3]}xxx/{V.CVE}.json", "status": "modified", "patch": '@@\n-                "lessThan": "3.0.24",\n+                "lessThan": "3.0.25",\n '}]})
                return super().__call__(method, host, path, params=params, **kw)
        f, shown, p = go(Older(V.scanner_file("3.0.24", V.BEFORE)), ref=V.REF)
        self.assertEqual([n["kind"] for n in f.get("fixes", [])], ["withdrawn"])
        self.assertFalse(any(titles for _, titles, _ in shown))
        self.assertIn("still takes 3.0.24 for repaired", V.chain(f, "versions")["title"])


class Pace(unittest.TestCase):
    def test_five_at_once_and_then_wait(self):
        reading._ASKED.clear()
        now, slept = [0.0], []

        class Fetcher:
            last_request = {}

            def pace(self, bucket):
                slept.append("engine")

            def sleep(self, seconds):
                slept.append(round(seconds))
                now[0] += seconds
        f = Fetcher()
        reading.in_bursts(f, clock=lambda: now[0])
        for _ in range(5):
            f.pace(reading.NVD)
        self.assertEqual(slept, [])
        f.pace(reading.NVD)
        self.assertEqual(slept, [31])
        f.pace("api.github.com/search")
        self.assertEqual(slept, [31, "engine"])
        reading._ASKED.clear()


if __name__ == "__main__":
    unittest.main()
