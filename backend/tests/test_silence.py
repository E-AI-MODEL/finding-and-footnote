"""Something that is missing without any change that points at it, and what its seed asks next. No network."""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from world import World
from ngbse.public_transport import ApiReply
from sil_explorer import gold, silence
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate

REF = datetime(2026, 12, 22, 1, 30, tzinfo=timezone.utc)
# The published values of 22 December 2026, from the export of run 8f8054b8 (E15, E25, E42, E177). The public issues are invented.
APPLE = "CVE-2022-26771"
TEXT = ("A memory corruption issue was addressed with improved state management. This issue is fixed in watchOS 8.6, tvOS 15.5, iOS 15.5 and iPadOS 15.5. "
        "A malicious application may be able to execute arbitrary code with kernel privileges.")
SHORT = [("watchOS", "15.5"), ("watchOS", "15.5"), ("watchOS", "8.6")]
FULL = [("ipados", "15.5"), ("iphone_os", "15.5"), ("tvos", "15.5"), ("watchos", "8.6")]


class SilentWorld(World):
    def __init__(self, *, record=APPLE, text=TEXT, listed=SHORT, ranges=FULL, euvd=("watchOS", "watchOS"), issue=None, reported=0, known=0, changed="2022-05-26T19:26:34Z", vendor="apple", fail=None):
        super().__init__(issue_text="", fail=fail)
        self.name, self.text, self.listed, self.ranges, self.euvd, self.issue, self.reported, self.vendor = record, text, listed, ranges, euvd, issue, reported, vendor
        self.known, self.changed, self.queries = known, changed, []

    def rows(self, repo, number, body):
        return {"html_url": f"https://github.com/{repo}/issues/{number}", "title": f"Alert {self.name}", "body": body, "repository_url": f"https://api.github.com/repos/{repo}",
                "created_at": "2026-12-17T00:00:00Z", "updated_at": "2026-12-17T00:00:00Z", "state": "open", "closed_at": None, "labels": [], "comments": 0}

    def __call__(self, method, host, path, *, params=(), **kw):
        self.calls.append((method, host, path))
        q = dict(params)
        if host in self.fail:
            return ApiReply(self.fail[host])
        if host == "cveawg.mitre.org" or ("/CVEProject/cvelistV5/" in path and path.endswith(".json")):
            return self.ok({"cveMetadata": {"cveId": self.name, "state": "PUBLISHED", "assignerShortName": "apple", "datePublished": "2022-05-26T19:26:34Z", "dateUpdated": "2026-12-21T16:54:28Z"},
                            "containers": {"cna": {"providerMetadata": {"shortName": "apple", "dateUpdated": self.changed}, "descriptions": [{"lang": "en", "value": self.text}],
                                                   "affected": [{"vendor": self.vendor, "product": p, "versions": [{"version": "unspecified", "lessThan": v, "status": "affected"}]} for p, v in self.listed]}}})
        if host == "services.nvd.nist.gov" and path.endswith("/cves/2.0"):
            return self.ok({"vulnerabilities": [{"cve": {"id": self.name, "published": "2022-05-26T20:15:00.000", "lastModified": "2026-12-21T17:18:02.820", "vulnStatus": "Analyzed", "configurations": [
                {"nodes": [{"cpeMatch": [{"criteria": f"cpe:2.3:o:{r[2] if len(r) > 2 else self.vendor}:{r[0]}:*:*:*:*:*:*:*:*", "vulnerable": True, "versionEndExcluding": r[1]} for r in self.ranges]}]}]}}]})
        if host == "euvdservices.enisa.europa.eu":
            return self.ok({"items": [{"aliases": self.name, "description": self.text, "datePublished": "May 26, 2022, 7:26:34 PM", "dateUpdated": "Dec 21, 2026, 4:54:28 PM",
                                       "enisaIdProduct": [{"id": str(i), "product": {"name": n}, "product_version": "x"} for i, n in enumerate(self.euvd)]}]})
        if path == "/search/issues":
            self.queries.append(q["q"])
            if q.get("per_page") in (1, "1"):
                return self.ok({"total_count": self.known, "incomplete_results": False, "items": []})
            if self.reported and q["q"].startswith("repo:CVEProject/cvelistV5"):
                return self.ok({"total_count": 1, "items": [self.rows("CVEProject/cvelistV5", 9, f"{self.name}: products are missing.")]})
            hit = self.issue if q["q"].startswith('"') else None
            return self.ok({"total_count": int(bool(hit)), "items": [self.rows("example/alerts", 7, hit)] if hit else []})
        if path == "/repos/CVEProject/cvelistV5/issues/9":
            return self.ok(self.rows("CVEProject/cvelistV5", 9, f"{self.name}: products are missing."))
        if path == "/repos/example/alerts/issues/7":
            return self.ok(self.rows("example/alerts", 7, self.issue))
        if host == "www.cisa.gov" or "kev-data" in path:
            return self.ok({"catalogVersion": "x", "dateReleased": "2026-12-18T19:46:51Z", "vulnerabilities": []}, "text/plain" if "raw" in host else "application/json") if path.endswith(".json") else self.ok([])
        if host in {"api.github.com"}:
            return self.ok([] if not path.startswith("/search/") else {"items": []})
        return ApiReply("no_result", http_status=404)


def run(world, question=None, spoil=None):
    with tempfile.TemporaryDirectory() as tmp:
        p = QuestionPipeline(question if isinstance(question, dict) else interpret(question or world.name), Path(tmp) / "run", transport=world, reference=REF, sleep=lambda s: None)
        p.run()
        raw = build(p, final=True, run_id="a" * 32)
        if spoil:
            spoil(raw)
        f, report = validate(p.dir, raw, p.cfg["lineage_edges"], final=True)
        assert f is not None, report
        return f, p.ledger.read()["state"]


def silent(f):
    return [c for c in f["chains"] if c["subject"] == "products"]


def states(c):
    return {s["publisher"]: s["state"] for s in c["stations"]}


class MissedCaseTests(unittest.TestCase):
    """The result of 22 December said "same value" and held this gap in its own evidence."""

    def test_the_products_that_the_record_lost_without_any_change(self):
        f, state = run(SilentWorld())
        [c] = silent(f)
        self.assertEqual(c["title"], f"The CVE record of {APPLE} names iPadOS, iOS and tvOS in its text and leaves them out of its product list. The same gap stands in EUVD.")
        self.assertEqual(states(c), {"CVE record, its text": "names", "CVE record, its product list": "leaves_out", "NVD, its own product list (CPE)": "names", "EUVD, its product list": "leaves_out"})
        self.assertIn("Lists only watchOS. The maker last changed its part on 26 May 2022", [s["value"] for s in c["stations"]])
        self.assertTrue(all(s["observation"] in state["observations"] for s in c["stations"]))
        self.assertNotIn("loss", c["title"])

    def test_the_seed_is_weightless_and_asks_its_own_questions(self):
        world = SilentWorld()
        f, state = run(world)
        [c] = silent(f)
        self.assertIn(f'"{APPLE}" "watchOS" is:issue -org:E-AI-MODEL', world.queries)
        self.assertIn(f'repo:CVEProject/cvelistV5 "{APPLE}" is:issue -org:E-AI-MODEL', world.queries)
        trail = c["follow_up"]["trail"]
        self.assertEqual([t["step"] for t in trail[:2]], ["gap", "seed"])
        self.assertEqual(trail[1]["status"], "weightless")
        told = " | ".join(t["text"] for t in trail if t["step"] == "question")
        self.assertIn("Does the product list of EUVD leave out the same products", told)
        self.assertEqual(told.count("Search github issues"), 2)
        gap = trail[0]["id"]
        self.assertEqual(state["gaps"][gap]["type"], "claim_evidence")
        claim = next(b for b in state["gaps"][gap]["basis"] if b in state["claims"])
        self.assertEqual(state["claims"][claim]["type"], "hypothesis")
        self.assertNotIn("supports", json.dumps(state["claims"][claim]))
        # The same question once per run, however many rounds there are.
        self.assertEqual(len(world.queries), len(set(world.queries)))

    def test_a_public_alert_that_took_the_short_list_over_and_one_that_did_not(self):
        f, _ = run(SilentWorld(issue=f"{APPLE}: update watchOS before 19 December."))
        [c] = silent(f)
        self.assertEqual(states(c)["example/alerts (GitHub issue #7)"], "leaves_out")
        self.assertIn("The same gap stands in EUVD and 1 public issue.", c["title"])
        f, _ = run(SilentWorld(issue=f"{APPLE}: update iOS and watchOS."))
        self.assertEqual(states(silent(f)[0])["example/alerts (GitHub issue #7)"], "names")

    def test_it_is_an_open_question_of_the_result(self):
        f, _ = run(SilentWorld())
        self.assertTrue(any("leave out products that its own text names" in q["text"] for q in f["open_questions"]))

    def test_an_open_search_that_names_nothing_finds_it_too(self):
        """The export of 22 December came from such a search."""
        f, _ = run(SilentWorld(), dict(interpret("recent changes"), mode="inquiry", keywords=[], window_days=3))
        self.assertEqual(f["scope"]["mode"], "inquiry")
        self.assertEqual(len(silent(f)), 1)
        [q] = [i for i in f["inquiry"]["inquiries"] if i["origin"] == "silent_gap"]
        self.assertEqual((q["subject"], q["loss_claimed"]), (APPLE, False))
        self.assertTrue(q["seed_ids"])

    def test_the_follow_up_that_the_app_offers_asks_on(self):
        """Deeper search starts "<CVE> affected versions" from the open question; that run used to find the gap and ask nothing."""
        world = SilentWorld(issue=f"{APPLE}: update watchOS.")
        f, _ = run(world, f"{APPLE} affected versions")
        [c] = silent(f)
        self.assertEqual(f["scope"]["focus"], ["affected versions"])
        self.assertEqual((states(c)["EUVD, its product list"], states(c)["example/alerts (GitHub issue #7)"]), ("leaves_out", "leaves_out"))
        self.assertEqual(sum(t["step"] == "question" for t in c["follow_up"]["trail"]), 3)
        self.assertEqual([s for s in f["external_sources"] if s["channel"] != "euvd"], [])

    def test_a_question_about_named_publications_stays_with_those(self):
        world = SilentWorld()
        run(world, f"{APPLE} affected versions cve nvd")
        # Only the counter-check of every chain is left: does anyone name both sides already?
        self.assertEqual(world.queries, [f'"{APPLE}" "iPadOS" "watchOS" -org:E-AI-MODEL'])

    def test_the_builder_cannot_plant_or_hide_one(self):
        def spoil(raw):
            raw["chains"] = []
        self.assertEqual(len(silent(run(SilentWorld(), spoil=spoil)[0])), 1)


class NuggetTests(unittest.TestCase):
    """A silent gap is judged by the same conditions as every other row of the chain."""
    REVIEW = {"id": "review:1", "counter_checks": ["The publisher's own record was read."]}

    def judged(self, review=True, **kw):
        with patch.object(gold, "_review", return_value=self.REVIEW if review else None):
            f, _ = run(SilentWorld(**kw))
        return silent(f)[0], f.get("gold", [])

    def test_it_can_be_one_when_every_condition_holds(self):
        c, [n] = self.judged()
        self.assertIsNone(c["missing"])
        self.assertEqual((n["kind"], n["chain"], n["stopped"]), ("omission", c["id"], 2))
        self.assertEqual([t["step"] for t in n["trail"]], ["gap", "seed", "question", "question", "question", "blindspot", "counter_check"])
        self.assertIn("not established", n["why"])
        self.assertIn("on purpose", n["otherwise"])

    def test_the_condition_that_it_misses_stands_with_it(self):
        for kw, told in (({"review": False}, "Blindspot review"), ({"known": 2}, "GitHub returned 2 matches for the missing and the listed product"),
                         ({"changed": "2026-12-21T16:54:28Z"}, "less than 72 hours ago"), ({"reported": 1}, "names this record already")):
            c, rows = self.judged(**kw)
            self.assertIn(told, c["missing"])
            self.assertEqual(rows, [])


class NoFalseAlarmTests(unittest.TestCase):
    def none(self, **kw):
        f, state = run(SilentWorld(**kw))
        self.assertEqual(silent(f), [])
        self.assertFalse([c for c in state["claims"].values() if c["statement"].startswith(silence.PREFIX)])

    def test_a_complete_list(self):
        self.none(listed=[("iOS and iPadOS", "15.5"), ("tvOS", "15.5"), ("watchOS", "8.6")])

    def test_a_list_that_says_nothing_or_uses_other_names(self):
        self.none(listed=[("n/a", "15.5")])
        self.none(listed=[("Multiple Products", "15.5")])
        self.none(listed=[])

    def test_a_product_that_the_text_does_not_name(self):
        self.none(text="This issue is fixed in watchOS 8.6.")

    def test_a_product_that_nvd_does_not_list(self):
        self.none(ranges=[("watchos", "8.6")])

    def test_a_system_under_a_program_and_a_part_of_a_product(self):
        """Seen on the real CISA list: Windows under an application, V8 inside Chrome, and two products written as one."""
        self.assertEqual(silence.missing(["XML Core Services"], [("a", "microsoft", "xml_core_services"), ("o", "microsoft", "windows_7")], "XML Core Services in Windows 7 SP1"), [])
        self.assertEqual(silence.missing(["Chrome"], [("a", "google", "chrome"), ("a", "google", "v8")], "Type confusion in V8 in Google Chrome prior to 152"), [])
        self.assertEqual(silence.missing(["PaperCut MF/NG"], [("a", "papercut", "papercut_mf"), ("a", "papercut", "papercut_ng")], "PaperCut MF and PaperCut NG"), [])

    def test_a_product_of_someone_else(self):
        """Distributions repackage a product; the maker of the record need not list them."""
        self.none(text="Fixed in watchOS 8.6. Also packaged in Fedora.", ranges=[("watchos", "8.6"), ("fedora", "35", "fedoraproject")])

    def test_without_nvd_there_is_no_second_witness(self):
        self.none(fail={"services.nvd.nist.gov": "unreachable"})

    def test_a_copy_that_does_name_them(self):
        [c] = silent(run(SilentWorld(euvd=("watchOS", "iOS", "iPadOS", "tvOS")))[0])
        self.assertEqual((states(c)["EUVD, its product list"], c["phenomena"]), ("names", ["omission"]))

    def test_a_copy_that_was_not_read_is_a_gap_and_not_a_sign(self):
        [c] = silent(run(SilentWorld(fail={"euvdservices.enisa.europa.eu": "unreachable"}))[0])
        self.assertEqual(states(c)["EUVD, its product list"], "not_seen")


class NameTests(unittest.TestCase):
    def test_names_inside_other_names_are_not_read_as_a_product(self):
        self.assertIsNone(silence.said("iphone_os", "fixed in iPadOS 15.5"))
        self.assertEqual(silence.said("iphone_os", "fixed in iOS 15.5"), "iOS")
        self.assertEqual(silence.said("visual_studio", "Visual Studio 2022"), "Visual Studio")
        self.assertTrue(silence.lists(["macOS Ventura"], "macos"))
        self.assertFalse(silence.lists(["watchOS"], "tvos"))


if __name__ == "__main__":
    unittest.main()
