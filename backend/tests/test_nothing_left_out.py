"""What used to be left out of a report without a word: older steps, other CVSS versions, long lists, missed steps. No network."""
import tempfile
import unittest
from pathlib import Path

from test_agent_docs import AFTER, BEFORE, PAGE, AgentWorld, discover
from test_nuggets import REF, nuggets
from world import CVE, NEW, World
from sil_explorer import nuggets as N
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build, not_followed
from sil_explorer.validate import validate

V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class ThreeVersions(QuestionPipeline):
    """Reads one older catalogue version more, in which the due date was already what it is now."""

    def finalize(self):
        commit = {"sha": "c" * 40, "date": "2030-01-02T08:00:00Z", "message": "Add"}
        self.fetcher.transport.kev["c" * 40] = self.fetcher.transport.kev[NEW]
        raw, record, _ = self._kev_at(commit, CVE)
        rep = self._kev_rep(CVE, commit, raw, record)
        self.finish(self.reserve(self.source(rep.reference, rep.publisher, rep.origin), "older version"), "observed", [rep])
        return super().finalize()


def checked(world, question=CVE, pipeline=QuestionPipeline, spoil=None):
    with tempfile.TemporaryDirectory() as tmp:
        p = pipeline(interpret(question), Path(tmp) / "run", transport=world, reference=REF, sleep=lambda s: None)
        p.run()
        built = build(p, final=True, run_id="a" * 32)
        if spoil:
            spoil(built)
        return validate(p.dir, built, p.cfg["lineage_edges"], final=True)


class OlderStepTests(unittest.TestCase):
    def steps(self, f):
        return [[p["value"] for p in c["panels"]] for c in f["comparisons"] if c["kind"] == "revision" and c["field"] == "due_date"]

    def test_a_value_that_changed_and_went_back_shows_both_steps(self):
        f, report = checked(World(), pipeline=ThreeVersions)
        self.assertEqual(report["removed"], [])
        self.assertCountEqual(self.steps(f), [["2030-01-22", "2030-02-01"], ["2030-02-01", "2030-01-22"]])

    def test_a_skipped_version_is_not_accepted_as_a_step(self):
        def spoil(built):
            step = next(c for c in built["comparisons"] if c["kind"] == "revision" and c["panels"][0]["effective_at"].startswith("2030-01-02"))
            newest = next(c for c in built["comparisons"] if c["kind"] == "revision" and c["panels"][1]["effective_at"].startswith("2030-01-25"))
            newest["panels"][0], step["panels"][1] = step["panels"][0], step["panels"][0]
        f, report = checked(World(), pipeline=ThreeVersions, spoil=spoil)
        self.assertEqual(len(report["removed"]), 2)
        self.assertEqual(self.steps(f), [])


class ScoreTests(unittest.TestCase):
    def scores(self, euvd):
        class ScoreWorld(World):
            def __call__(self, method, host, path, **kw):
                if host == "euvdservices.enisa.europa.eu":
                    return self.ok({"items": [{"aliases": CVE, "datePublished": "Jan 3, 2030, 3:00:00 AM", "dateUpdated": "Jan 5, 2030, 3:00:00 AM", "baseScore": "9.8", "baseScoreVector": euvd}]})
                if host == "services.nvd.nist.gov" and path.endswith("/cves/2.0"):
                    return self.ok({"vulnerabilities": [{"cve": {"id": CVE, "published": "2030-01-01T00:00:00.000", "lastModified": "2030-01-20T00:00:00.000", "vulnStatus": "Analyzed",
                                    "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov", "cvssData": {"version": "3.1", "vectorString": V31, "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]})
                return super().__call__(method, host, path, **kw)
        f, report = checked(ScoreWorld(), CVE + " EUVD severity")
        self.assertEqual(report["removed"], [])
        return next(c for c in f["comparisons"] if c["field"] == "cvss_v3_vector"), f

    def test_different_cvss_versions_are_shown_as_not_comparable(self):
        c, f = self.scores(V31.replace("3.1", "3.0"))
        self.assertEqual((c["kind"], c["result"]), ("plain", "not_directly_comparable"))
        self.assertIn("cannot be compared", c["statement"])
        self.assertEqual(f["counts"]["different"], 0)

    def test_the_same_cvss_version_is_still_judged(self):
        self.assertEqual(self.scores(V31)[0]["result"], "equal")


class FindTests(unittest.TestCase):
    def kinds(self, text):
        return [(row[0], row[4]) for row in N.scan(text)]

    def test_new_forms(self):
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmNkZWZnIn0.c2lnbmF0dXJlLXZhbHVl"
        self.assertEqual(self.kinds("Bearer " + token), [("nugget_secret", "unverified")])
        self.assertEqual(self.kinds("password: Tr4vel-kettle9"), [("nugget_secret", "uncertain")])
        self.assertEqual(self.kinds("postgres://app:Kettle9blue@db.corp.net/x"), [("nugget_secret", "uncertain")])
        self.assertEqual(self.kinds("password: 'resetcode123'"), [("nugget_secret", "likely_harmless")])
        self.assertEqual(self.kinds("Call 06-12345678 or 06 12 34 56 78 or 0612345678"), [("nugget_personal", "unverified")])
        self.assertEqual(self.kinds("\n".join(f"Person {i}, [12.03.2030 14:0{i}]\nhello" for i in range(3))), [("nugget_personal", "unverified")])
        self.assertEqual(self.kinds("Write to jane.doe@corp.net or security@corp.net"), [("nugget_email", "uncertain"), ("nugget_email", "likely_harmless")])

    def test_an_address_in_a_data_field_or_credit_line_is_reported_too(self):
        for text in ("jane.doe@corp.net", "Fix it\n\nCo-authored-by: Jane <jane.doe@corp.net>"):
            self.assertEqual(self.kinds(text), [("nugget_email", "likely_harmless")], text)

    def test_ordinary_text_stays_quiet(self):
        for text in ("password: string", "password = os.environ['X']", "The password: must be long", "2030-06-12 10:00", "id 10612345678",
                     "pip install pkg@1.2.3", "http://127.0.0.1:8080%5C@host.invalid/", "http://INTERNAL:PORT\\\\@ALLOWED/"):
            self.assertEqual(self.kinds(text), [], text)

    def test_an_address_is_reported_but_not_looked_up(self):
        world, finding, asked = nuggets("Contact jane.doe@corp.net now.")
        row = next(r for r in finding["nuggets"] if r["kind"] == "nugget_email")
        self.assertIn("jane.doe@corp.net", row["passage"])
        self.assertEqual(row["others"].split(".")[0], "Not searched: an address is not looked up elsewhere")
        self.assertFalse([q for q in world.searched if "@" in q])


class ListTests(unittest.TestCase):
    def test_a_new_sentence_without_control_words_is_reported(self):
        line = "The clock widget stops when the window is closed."
        f, asked = discover(AgentWorld({PAGE: (BEFORE, AFTER + "\n\n" + line + "\n")}))
        self.assertIn(line, asked["agent_statement_added"]["open_question"])
        order = [i["origin"] for i in f["inquiry"]["inquiries"]]
        self.assertGreater(order.index("agent_statement_added"), order.index("agent_rule_changed"))

    def test_every_missed_step_has_a_reason(self):
        rows = not_followed([{"kind": "kev_history_not_available", "identifier": CVE}, {"kind": "skipped_rate_limited", "route": "osv", "identifier": CVE},
                             {"kind": "metadata_only_update", "identifier": CVE}], [{"deferred": [{"status": "budget_deferred", "target": "X"}]}, {}])
        self.assertEqual([r["reason"] for r in rows], ["No room left in this run", "No earlier version of the CISA KEV entry could be retrieved", "The source allowed no more requests"])


if __name__ == "__main__":
    unittest.main()
