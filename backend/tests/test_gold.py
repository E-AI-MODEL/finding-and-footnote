"""One fact over the whole chain, and what stands out there: golden nuggets. No network."""
import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from test_agent_docs import AFTER, BEFORE, AgentWorld, discover
from world import CVE, NEW, OLD, World
from ngbse.public_transport import ApiReply
from sil_explorer import gold as G
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate

LATER = datetime(2030, 1, 30, 12, 0, tzinfo=timezone.utc)      # five days after the catalogue changed
SOON = datetime(2030, 1, 26, 12, 0, tzinfo=timezone.utc)
PRODUCT = {"vendor": "example", "product": "widget"}


class GoldWorld(World):
    """Counts the public issues that name both sides, and can change the affected versions of the CVE record."""

    def __init__(self, known=0, affected=None, ranges=None, nvd_events=(), removed=False, **kw):
        super().__init__(**kw)
        self.known, self.affected, self.ranges, self.nvd_events, self.removed, self.asked = known, affected, ranges, nvd_events, removed, []

    def record(self, i):
        return {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED", "assignerShortName": "ex", "datePublished": "2030-01-01T00:00:00Z",
                                "dateUpdated": ("2030-01-02T00:00:00Z", "2030-01-20T00:00:00Z")[i]},
                "containers": {"cna": {"affected": [{**PRODUCT, "versions": [{"version": a, "lessThan": b, "status": "affected"} for a, b in self.affected[i]]}]}}}

    def __call__(self, method, host, path, *, params=(), **kw):
        q = dict(params)
        if path == "/search/issues" and q.get("per_page") == 1:
            self.asked.append(q["q"])
            return self.ok({"total_count": self.known, "incomplete_results": False, "items": []}) if self.known is not None else ApiReply("rate_limited", http_status=429)
        if self.affected and path == "/repos/CVEProject/cvelistV5/commits":
            return self.ok([{"sha": sha, "commit": {"committer": {"date": at}, "message": "update"}} for sha, at in ((NEW, "2030-01-20T00:00:00Z"), (OLD, "2030-01-02T00:00:00Z"))])
        if self.affected and "/CVEProject/cvelistV5/" in path:
            return self.ok(self.record(int(NEW in path)), "text/plain")
        if self.affected and host == "cveawg.mitre.org":
            return self.ok(self.record(1))
        if path.endswith("/cvehistory/2.0"):
            return self.ok({"cveChanges": [{"change": {"eventName": "Initial Analysis", "created": at, "sourceIdentifier": "nvd@nist.gov",
                                                       "details": [{"type": kind}]}} for at, kind in self.nvd_events]})
        if self.ranges and path.endswith("/cves/2.0"):
            doc = json.loads(super().__call__(method, host, path, params=params, **kw).body)
            doc["vulnerabilities"][0]["cve"]["configurations"] = [{"nodes": [{"cpeMatch": [
                {"criteria": "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*", "vulnerable": True, "versionEndExcluding": end, **({"versionStartIncluding": start} if start else {})} for start, end in self.ranges]}]}]
            return self.ok(doc)
        if self.removed and "kev-data" in path and NEW in path and path.endswith(".json"):
            return self.ok({"catalogVersion": "x", "dateReleased": "2030-01-25T08:00:00Z", "vulnerabilities": []}, "text/plain")
        if self.removed and path == "/repos/cisagov/kev-data/commits":
            return self.ok([{"sha": sha, "commit": {"committer": {"date": at}, "message": "Update"}} for sha, at in ((NEW, "2030-01-25T08:00:00Z"), (OLD, "2030-01-03T08:00:00Z"))
                            if at <= q.get("until", "9")])
        return super().__call__(method, host, path, params=params, **kw)


def checked(world, reference=LATER, spoil=None, final=True, pipeline=QuestionPipeline):
    with tempfile.TemporaryDirectory() as tmp:
        p = pipeline(interpret(CVE), Path(tmp) / "run", transport=world, reference=reference, sleep=lambda s: None)
        p.run()
        raw = build(p, final=final, run_id="a" * 32)
        if spoil:
            spoil(raw)
        f, report = validate(p.dir, copy.deepcopy(raw), p.cfg["lineage_edges"], final=final)
        assert f is not None, report
        return f, p.ledger.read()["state"]


def chain_of(f, subject):
    return next(c for c in f["chains"] if c["subject"] == subject)


def states(c):
    return {s["publisher"]: s["state"] for s in c["stations"]}


class ChainTests(unittest.TestCase):
    """One fact over all stations the run saw: changed, followed, stopped, waiting or not seen."""

    def test_the_reference_case_over_the_whole_chain(self):
        f, state = checked(GoldWorld())
        c = chain_of(f, "deadline")
        self.assertEqual(states(c), {"CISA KEV (GitHub mirror)": "changed", "CISA KEV feed (cisa.gov)": "followed", "CISA KEV as CSV": "followed", "NVD": "followed",
                                     "example/alerts (GitHub issue #7)": "stopped"})
        self.assertEqual([s["function"] for s in c["stations"]], ["N08", "N08", "N08", "N07", "N09"])
        self.assertEqual(c["phenomena"], ["propagation", "persistence"])
        self.assertTrue(c["title"].endswith("and NVD. It did not reach 1 public issue."), c["title"])
        self.assertTrue(all(s["observation"] in state["observations"] for s in c["stations"]))
        self.assertEqual([(n["kind"], n["chain"]) for n in f["gold"]], [("break", c["id"])])

    def test_two_places_where_one_change_stopped(self):
        c = chain_of(checked(GoldWorld(nvd_due="2030-01-22"))[0], "deadline")
        self.assertEqual(c["phenomena"], ["propagation", "persistence", "amplification"])
        self.assertIn("It did not reach NVD and 1 public issue", c["title"])

    def test_a_third_value_is_not_the_former_one(self):
        c = chain_of(checked(GoldWorld(nvd_due="2030-01-19"))[0], "deadline")
        self.assertEqual(states(c)["NVD"], "third_value")
        self.assertIn("accumulation", c["phenomena"])

    def test_a_station_that_was_not_read_stays_visible_as_a_gap(self):
        c = chain_of(checked(GoldWorld(fail={"services.nvd.nist.gov": "unreachable"}))[0], "deadline")
        self.assertEqual(states(c)["NVD"], "not_seen")

    def test_a_value_that_went_back_to_what_it_was(self):
        class Older(QuestionPipeline):
            def finalize(p):
                raw, record, _ = p._kev_at({"sha": "c" * 40}, CVE)
                rep = p._kev_rep(CVE, {"sha": "c" * 40, "date": "2030-01-02T08:00:00Z", "message": "Add"}, raw, record)
                p.finish(p.reserve(p.source(rep.reference, rep.publisher, rep.origin), "older version"), "observed", [rep])
                return super().finalize()
        world = GoldWorld(issue_text="Nothing.")
        world.kev["c" * 40] = world.kev[NEW]
        f, _ = checked(world, pipeline=Older)
        c = chain_of(f, "deadline")
        self.assertIn("return", c["phenomena"])
        self.assertIn("the value it had before an earlier change", c["title"])
        self.assertEqual([n["kind"] for n in f["gold"]], ["return"])

    def test_a_removal(self):
        c = chain_of(checked(GoldWorld(issue_text="Nothing.", removed=True))[0], "listing")
        self.assertEqual(states(c)["NVD"], "stopped")
        self.assertIn("took CVE-2030-12345 off its list", c["title"])

    def test_a_due_date_with_a_time_in_an_issue_keeps_the_run(self):
        """The engine once rejected the whole run over this form (NGBSE20.3, pull request 31)."""
        c = chain_of(checked(GoldWorld(issue_text=f"{CVE} dueDate: 2030-01-22T00:00:00Z", removed=True))[0], "listing")
        self.assertEqual(states(c)["example/alerts (GitHub issue #7)"], "stopped")

    def test_a_withdrawn_deadline_that_an_open_issue_still_gives(self):
        """As with two PingIDM records in December 2026: off the CISA list, while NVD and public alerts kept the old deadline."""
        name = "example/alerts (GitHub issue #7)"
        for text, state in ((f"{CVE} is due 2030-01-22.", "stopped"), (f"{CVE} was due 2030-01-22, but CISA removed it.", "not_comparable")):
            with self.subTest(text):
                self.assertEqual(states(chain_of(checked(GoldWorld(issue_text=text, removed=True))[0], "listing"))[name], state)
        c = chain_of(checked(GoldWorld(issue_text=f"{CVE} is due 2030-01-22.", removed=True), reference=SOON)[0], "listing")
        self.assertEqual({states(c)["NVD"], states(c)[name]}, {"waiting"})
        for text in ("Nothing.", f"{CVE} is due 2030-02-22."):
            self.assertNotIn(name, states(chain_of(checked(GoldWorld(issue_text=text, removed=True))[0], "listing")))


class VersionTests(unittest.TestCase):
    """The CVE record names a new affected branch, 2.0.1 up to 2.0.5. NVD takes the record in and keeps its own product list: two steps."""
    LOOKED, TAKEN = ("2030-01-10T00:00:00.000", "CPE Configuration"), ("2030-01-21T00:00:00.000", "Affected")
    INTAKE, OWN = "NVD, copy of the CVE record", "NVD, its own product list (CPE)"

    def versions(self, affected=([("0", "1.2.3")], [("0", "1.2.3"), ("2.0.1", "2.0.5")]), **kw):
        return checked(GoldWorld(issue_text=f"{CVE} is due 2030-02-01.", affected=affected, **kw))[0]

    def test_a_break_inside_one_publisher(self):
        f = self.versions(ranges=[(None, "1.2.3")], nvd_events=[self.LOOKED, self.TAKEN])
        c = chain_of(f, "versions")
        self.assertEqual((states(c)[self.INTAKE], states(c)[self.OWN]), ("followed", "stopped"))
        self.assertIn("It reached NVD, copy of the CVE record. It did not reach NVD, its own product list (CPE), which leaves out 2.0.1 up to 2.0.5.", c["title"])
        self.assertEqual([n["chain"] for n in f["gold"]], [c["id"]])

    def test_a_fixed_version_that_the_list_still_calls_vulnerable(self):
        c = chain_of(self.versions(ranges=[(None, "3.0")], nvd_events=[self.LOOKED, self.TAKEN]), "versions")
        self.assertIn("still counts 2.0.5 as vulnerable", c["title"])

    def test_without_a_step_that_took_it_over_the_break_has_no_place(self):
        f = self.versions(ranges=[(None, "1.2.3")], nvd_events=[self.LOOKED])
        self.assertNotIn("gold", f)
        self.assertEqual(chain_of(f, "versions")["missing"], "No step was seen that took the change over, so where it stopped cannot be told.")

    def test_a_list_that_followed_or_was_changed_afterwards(self):
        c = chain_of(self.versions(ranges=[(None, "1.2.3"), ("2.0.1", "2.0.5")], nvd_events=[self.LOOKED, self.TAKEN]), "versions")
        self.assertEqual((states(c)[self.OWN], c["missing"]), ("followed", "Every step that was seen followed."))
        c = chain_of(self.versions(ranges=[(None, "1.2.3")], nvd_events=[self.TAKEN, ("2030-01-22T00:00:00.000", "CPE Configuration")]), "versions")
        self.assertEqual(c["missing"], "The step looked at it after the change and chose another value.")

    def test_versions_that_cannot_be_compared_are_not_guessed_at(self):
        f = self.versions(affected=([("0", "1.2.3")], [("0", "1.2.3a6")]), ranges=[(None, "1.2.3")], nvd_events=[self.LOOKED])
        self.assertFalse([c for c in f["chains"] if c["subject"] == "versions"])

    def test_a_record_that_nvd_never_analysed(self):
        c = chain_of(self.versions(nvd_events=[self.TAKEN]), "versions")
        self.assertEqual(states(c)[self.OWN], "not_comparable")
        self.assertNotIn("persistence", c["phenomena"])


class ConditionTests(unittest.TestCase):
    def missing(self, f):
        self.assertNotIn("gold", f)
        return chain_of(f, "deadline")["missing"]

    def test_a_nugget_has_its_whole_trail(self):
        world = GoldWorld(nvd_due="2030-01-22")
        f, state = checked(world)
        [n] = f["gold"]
        self.assertEqual(world.asked[0], f'"{CVE}" "2030-01-22" "2030-02-01" -org:E-AI-MODEL')
        # What this project publishes about a finding never counts as someone who already knows it, nor as a source.
        self.assertTrue(world.queries)
        self.assertTrue(all(q.endswith(" -org:E-AI-MODEL") for q in world.queries + world.asked))
        # Every step is an event of the engine's own journal: gap, seed, counter-check on a seed of that same gap.
        steps = {t["step"]: t["id"] for t in n["trail"]}
        self.assertIn(steps["gap"], state["gaps"])
        self.assertEqual(state["seed_candidates"][steps["seed"]]["gap_id"], steps["gap"])
        self.assertEqual(state["seeds"][state["attempts"][steps["counter_check"]]["seed_id"]]["gap_id"], steps["gap"])
        self.assertIn("Other places were not searched", n["known"])
        self.assertTrue(n["why"].endswith("Whether anyone was misled or harmed is a separate question and is not established."))

    def test_each_condition_is_named_when_it_is_missed(self):
        self.assertEqual(self.missing(checked(GoldWorld(nvd_due="2030-01-22", known=2))[0]), "GitHub returned 2 matches for both terms. Their meaning still needs checking.")
        self.assertEqual(self.missing(checked(GoldWorld(nvd_due="2030-01-22", known=None))[0]), "Whether others know it could not be checked (rate limited).")
        self.assertEqual(self.missing(checked(GoldWorld(nvd_due="2030-01-22"), reference=SOON)[0]), "It is still within the usual refresh time.")
        self.assertEqual(self.missing(checked(GoldWorld(issue_text=f"{CVE} is due 2030-02-01."))[0]), "Every step that was seen followed.")

    def test_the_builder_cannot_plant_one(self):
        def spoil(raw):
            raw["chains"] = []
        f, _ = checked(GoldWorld(issue_text=f"{CVE} is due 2030-02-01."), spoil=spoil)
        self.assertTrue(f["chains"])

    def test_an_interim_result_names_none(self):
        self.assertNotIn("chains", checked(GoldWorld(nvd_due="2030-01-22"), final=False)[0])


class StrategyTests(unittest.TestCase):
    def test_the_research_is_the_same_whether_or_not_nuggets_are_judged(self):
        """NGBSE follows gaps; it does not hunt. Judging afterwards adds counter-checks and changes no other request."""
        def calls(judge):
            world = GoldWorld(nvd_due="2030-01-22")
            with patch.object(G, "collect", G.collect if judge else lambda p: None):
                checked(world)
            return [c for c in world.calls if c[2] != "/search/issues"], len(world.asked)
        with_it, without = calls(True), calls(False)
        self.assertEqual(with_it[0], without[0])
        self.assertGreater(with_it[1], 0)

    def test_every_finding_stays_in_the_report_next_to_a_nugget(self):
        f, _ = checked(GoldWorld(nvd_due="2030-01-22"))
        self.assertGreater(len(f["comparisons"]), len(f["gold"]))
        self.assertTrue(all(set(c["comparison_ids"]) <= {x["id"] for x in f["comparisons"]} for c in f["chains"]))

    def test_the_blindspot_review_stands_in_the_trail_and_without_one_there_is_no_nugget(self):
        f, _ = checked(GoldWorld(nvd_due="2030-01-22"))
        self.assertIn("blindspot", [t["step"] for t in f["gold"][0]["trail"]])
        with patch.object(G, "_review", return_value=None):
            f, _ = checked(GoldWorld(nvd_due="2030-01-22"))
        self.assertEqual(chain_of(f, "deadline")["missing"], "The Blindspot review ran no counter-check for it.")


class OrdinaryNewsTests(unittest.TestCase):
    PAGE = "claude-code:changelog"

    def test_a_changed_page_of_an_ai_product_is_never_a_nugget_or_an_alarm(self):
        text = "\n- Tags such as <system-reminder> are escaped.\n- Fixed `curl -fsSL https://claude.ai/install.sh | bash`.\n"
        f, _ = discover(AgentWorld({self.PAGE: (BEFORE, AFTER + text)}))
        self.assertNotIn("gold", f)
        rows = [r for r in f["nuggets"] if r["record"] == self.PAGE]
        self.assertEqual({r["kind"] for r in rows}, {"nugget_ai_instruction", "nugget_command"})
        self.assertEqual({r["status"] for r in rows}, {"likely_harmless"})
        order = [i["origin"] for i in f["inquiry"]["inquiries"]]
        about = [i for i, origin in enumerate(order) if origin.startswith("agent_")]
        self.assertTrue(about and min(about) > order.index("temporal_change"))

    def test_a_key_on_such_a_page_still_raises_the_alarm(self):
        f, _ = discover(AgentWorld({self.PAGE: (BEFORE, AFTER + "\nghp_" + "aB3dE5gH7jK9mN2pQ4rS6tU8vW1xY3zA5bC7\n")}))
        self.assertIn(("nugget_secret", "unverified"), {(r["kind"], r["status"]) for r in f["nuggets"]})


if __name__ == "__main__":
    unittest.main()
