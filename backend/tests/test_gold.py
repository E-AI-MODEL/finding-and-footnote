"""Golden nuggets: gaps between records, followed through the engine. What becomes one, what does not, and why. No network."""
import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from test_agent_docs import AFTER, BEFORE, AgentWorld, discover
from world import CVE, NEW, OLD, World
from ngbse.public_transport import ApiReply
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
            return self.ok({"total_count": self.known, "items": []}) if self.known is not None else ApiReply("rate_limited", http_status=429)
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


def checked(world, reference=LATER, spoil=None, final=True):
    with tempfile.TemporaryDirectory() as tmp:
        p = QuestionPipeline(interpret(CVE), Path(tmp) / "run", transport=world, reference=reference, sleep=lambda s: None)
        p.run()
        raw = build(p, final=final, run_id="a" * 32)
        if spoil:
            spoil(raw)
        f, report = validate(p.dir, copy.deepcopy(raw), p.cfg["lineage_edges"], final=final)
        assert f is not None, report
        return f, p.ledger.read()["state"]


class ConditionTests(unittest.TestCase):
    def missing(self, f):
        self.assertNotIn("gold", f)
        return [n["missing"] for n in f["gold_scan"]["near"]]

    def test_a_gap_that_stayed_becomes_a_nugget_with_its_whole_trail(self):
        world = GoldWorld(nvd_due="2030-01-22")
        f, state = checked(world)
        [n] = f["gold"]
        self.assertEqual((n["shape"], n["record"], n["subject"]), ("copy_left_behind", CVE, "deadline"))
        self.assertEqual([s["value"] for s in n["sides"][:2]], ["2030-02-01", "2030-01-22"])
        self.assertEqual(world.asked[0], f'"{CVE}" "2030-02-01" "2030-01-22"')
        # Every step is an event of the engine's own journal: gap, seed, counter-check on a seed of that same gap.
        steps = {t["step"]: t["id"] for t in n["trail"]}
        self.assertIn(steps["gap"], state["gaps"])
        self.assertEqual(state["seed_candidates"][steps["seed"]]["gap_id"], steps["gap"])
        self.assertEqual(state["seeds"][state["attempts"][steps["counter_check"]]["seed_id"]]["gap_id"], steps["gap"])
        self.assertTrue(all(s["observation"] in state["observations"] for s in n["sides"]))
        self.assertIn("Other places were not searched", n["known"])

    def test_what_is_already_known_is_no_nugget(self):
        f, _ = checked(GoldWorld(nvd_due="2030-01-22", known=2))
        self.assertEqual(self.missing(f), ["2 public issues or pull requests name both sides already."])

    def test_a_counter_check_that_failed_is_not_read_as_unknown_to_others(self):
        f, _ = checked(GoldWorld(nvd_due="2030-01-22", known=None))
        self.assertEqual(self.missing(f), ["Whether others know it could not be checked (rate limited)."])

    def test_a_copy_within_its_refresh_time_is_no_nugget(self):
        f, _ = checked(GoldWorld(nvd_due="2030-01-22"), reference=SOON)
        self.assertEqual(self.missing(f), ["It is still within the usual refresh time."])

    def test_an_open_issue_that_was_left_behind(self):
        f, _ = checked(GoldWorld())
        self.assertEqual([(n["shape"], n["sides"][1]["url"]) for n in f["gold"]], [("issue_left_behind", "https://github.com/example/alerts/issues/7")])

    def test_equal_records_give_nothing(self):
        f, _ = checked(GoldWorld(issue_text=f"{CVE} is due 2030-02-01."))
        self.assertEqual((f.get("gold"), f["gold_scan"]), (None, {"leads": 0, "found": 0, "near": []}))

    def test_the_builder_cannot_plant_one(self):
        def spoil(raw):
            raw["gold_scan"] = {"leads": 9, "found": 9, "near": []}
        f, _ = checked(GoldWorld(issue_text=f"{CVE} is due 2030-02-01."), spoil=spoil)
        self.assertEqual(f["gold_scan"]["leads"], 0)

    def test_an_interim_result_names_none(self):
        self.assertNotIn("gold_scan", checked(GoldWorld(nvd_due="2030-01-22"), final=False)[0])


class ShapeTests(unittest.TestCase):
    """The CVE record moves its fix from 1.2.3 to 1.2.9 and names a new affected branch, 2.0.1 up to 2.0.5."""

    def versions(self, affected=([("0", "1.2.3")], [("0", "1.2.3"), ("2.0.1", "2.0.5")]), **kw):
        return checked(GoldWorld(issue_text=f"{CVE} is due 2030-02-01.", affected=affected, **kw))[0]
    LOOKED = ("2030-01-10T00:00:00.000", "CPE Configuration")

    def test_affected_versions_that_a_tool_on_nvd_misses(self):
        [n] = self.versions(ranges=[(None, "1.2.3")], nvd_events=[self.LOOKED, ("2030-01-21T00:00:00.000", "Affected")])["gold"]
        self.assertEqual((n["shape"], n["subject"]), ("versions_left_behind", "versions"))
        self.assertIn("calls these versions affected: 2.0.1 and later, before 2.0.5. NVD does not", n["title"])
        self.assertIn("misses these versions", n["why"])
        self.assertIn("NVD took in the changed record on 21 January 2030, but left its own version data as it was", n["gap"])

    def test_a_fixed_version_that_nvd_still_calls_vulnerable(self):
        [n] = self.versions(ranges=[(None, "3.0")], nvd_events=[self.LOOKED])["gold"]
        self.assertIn("gives 2.0.5 as a version with the fix. NVD still counts it as vulnerable", n["title"])
        self.assertIn("keeps raising an alarm", n["why"])

    def test_nvd_that_followed_or_looked_at_it_is_no_gap(self):
        self.assertEqual(self.versions(ranges=[(None, "1.2.3"), ("2.0.1", "2.0.5")], nvd_events=[self.LOOKED])["gold_scan"]["leads"], 0)
        near = self.versions(ranges=[(None, "1.2.3")], nvd_events=[("2030-01-22T00:00:00.000", "CPE Configuration")])["gold_scan"]["near"]
        self.assertEqual([n["missing"] for n in near], ["NVD changed its version data after this change, so it did look at it."])

    def test_versions_that_cannot_be_compared_are_not_guessed_at(self):
        self.assertEqual(self.versions(affected=([("0", "1.2.3")], [("0", "1.2.3a6")]), ranges=[(None, "1.2.3")], nvd_events=[self.LOOKED])["gold_scan"]["leads"], 0)

    def test_a_record_that_nvd_never_analysed_is_the_known_queue_and_no_nugget(self):
        self.assertEqual(self.versions()["gold_scan"]["leads"], 0)

    def test_a_removal_that_nvd_does_not_show(self):
        f, _ = checked(GoldWorld(issue_text="Nothing.", removed=True))
        self.assertEqual([(n["shape"], n["subject"]) for n in f["gold"]], [("removal_left_behind", "listing")])
        self.assertIn("NVD still shows it as listed", f["gold"][0]["title"])


class DiscoveryTests(unittest.TestCase):
    def test_discovery_looks_for_versions_left_behind(self):
        class Listed(GoldWorld):
            def __call__(w, method, host, path, *, params=(), **kw):
                q = dict(params)
                if path.endswith("/cvehistory/2.0") and "changeStartDate" in q:
                    w.window = (q["changeStartDate"][:10], q["changeEndDate"][:10])
                    rows = [(CVE, "Affected", "cna@example.org"), ("CVE-2030-20001", "Affected", "cna@example.org"), ("CVE-2029-20002", "Reference", "x@example.org")]
                    return w.ok({"totalResults": 40, "cveChanges": [{"change": {"cveId": c, "created": "2030-01-20T01:00:00.000", "sourceIdentifier": who, "details": [{"type": kind}]}} for c, kind, who in rows]})
                return super().__call__(method, host, path, params=params, **kw)
        world = Listed(issue_text="Nothing.", affected=([("0", "1.2.3")], [("0", "1.2.3"), ("2.0.1", "2.0.5")]), ranges=[(None, "1.2.3")], nvd_events=[("2030-01-10T00:00:00.000", "CPE Configuration")])
        with tempfile.TemporaryDirectory() as tmp:
            scope = dict(interpret("recent changes"), mode="inquiry", keywords=[], window_days=7)
            p = QuestionPipeline(scope, Path(tmp) / "r", transport=world, reference=LATER, sleep=lambda _: None)
            p.run()
            f, report = validate(p.dir, build(p, final=True, run_id="a" * 32), p.cfg["lineage_edges"], final=True)
        self.assertIsNotNone(f, report)
        self.assertEqual(world.window, ("2030-01-20", "2030-01-27"))        # nothing younger than 72 hours can be called left behind
        self.assertEqual([(n["shape"], n["record"]) for n in f["gold"]], [("versions_left_behind", CVE)])
        self.assertFalse(any("20001" in path for _, _, path in world.calls))      # one record per maker
        self.assertIn("NVD lists 40 changes", json.dumps(f["inquiry"]["deferred_tasks"]))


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
