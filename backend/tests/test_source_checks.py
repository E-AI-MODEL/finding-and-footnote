"""Catalogue removals, extra publisher checks and the order of results and questions. No network."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from test_sil_explorer import CVE, REF, World
from world import NEW, OLD
from sil_explorer import conclude, external_sources, inquiry
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate

ICS = "https://www.cisa.gov/news-events/ics-advisories/icsa-30-010-01"


class DelistedWorld(World):
    """The newest catalogue no longer holds the entry; the version before it does."""

    def __init__(self, listed_before=True, references=(), **kw):
        super().__init__(**kw)
        self.listed_before, self.references = listed_before, references

    def __call__(self, method, host, path, *, params=(), **kw):
        if host == "api.github.com" and path == "/repos/cisagov/kev-data/commits":
            newest = {"sha": NEW, "commit": {"committer": {"date": "2030-01-25T08:00:00Z"}, "message": "Updated"}}
            older = {"sha": OLD, "commit": {"committer": {"date": "2030-01-24T08:00:00Z"}, "message": "Previous"}}
            return self.ok([newest, older] if "since" in dict(params) else [newest])
        if host == "raw.githubusercontent.com" and "kev-data" in path and path.endswith(".json"):
            listed = path.split("/")[3] == OLD and self.listed_before
            return self.ok({"catalogVersion": "x", "dateReleased": "2030-01-25T08:00:00Z",
                            "vulnerabilities": [self.kev[OLD]] if listed else []}, "text/plain")
        if host == "cveawg.mitre.org" and self.references:
            return self.ok({"cveMetadata": {"state": "PUBLISHED", "assignerShortName": "ex", "dateUpdated": "2030-01-02T00:00:00Z",
                                            "datePublished": "2030-01-01T00:00:00Z"},
                            "containers": {"cna": {"affected": [], "references": [{"url": u} for u in self.references]}}})
        return super().__call__(method, host, path, params=params, **kw)


def run(tmp, world, question):
    p = QuestionPipeline(interpret(question), Path(tmp) / "r", transport=world, reference=REF, sleep=lambda _: None)
    p.run()
    finding, report = validate(p.dir, build(p, final=True), p.cfg["lineage_edges"], final=True)
    assert finding is not None, report
    return p, finding


class RemovalTests(unittest.TestCase):
    def test_removed_entry_is_found_and_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, f = run(tmp, DelistedWorld(), f"Is {CVE} still listed in CISA KEV?")
        self.assertIn("no longer listed in CISA KEV", f["answer"])
        change = next(c for c in f["comparisons"] if c["kind"] == "revision" and c["field"] == "listed")
        self.assertEqual([p["value"] for p in change["panels"]], ["true", "false"])

    def test_never_listed_stays_unestablished(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, f = run(tmp, DelistedWorld(listed_before=False), f"Is {CVE} still listed in CISA KEV?")
        self.assertFalse(any(c["field"] == "listed" and c["kind"] == "revision" for c in f["comparisons"]))
        self.assertIn("nor in the 1 earlier version that was checked", json.dumps(f["not_established"]))


class AdvisoryLinkTests(unittest.TestCase):
    def test_current_and_earlier_cisa_addresses(self):
        for url in (ICS, "https://www.cisa.gov/uscert/ics/advisories/icsa-30-010-01", "https://us-cert.cisa.gov/ics/advisories/ICSA-30-010-01",
                    "https://ics-cert.us-cert.gov/advisories/ICSA-30-010-01", ICS + "-update-b"):
            with self.subTest(url):
                self.assertEqual(external_sources.ics_advisories([url]), [("2030", "icsa-30-010-01")])
        self.assertEqual(external_sources.ics_advisories(["https://www.cisa.gov/news-events/ics-medical-advisories/icsma-30-058-01"]),
                         [("2030", "icsma-30-058-01")])

    def test_other_addresses_are_never_used(self):
        self.assertEqual(external_sources.ics_advisories(
            ["https://example.com/www.cisa.gov/icsa-30-010-01", "https://www.cisa.gov.example.com/icsa-30-010-01",
             "https://www.cisa.gov/news-events/alerts/2030"]), [])

    def test_link_in_the_cve_record_starts_the_ics_check(self):
        world = DelistedWorld(references=[ICS])
        with tempfile.TemporaryDirectory() as tmp:
            run(tmp, world, CVE)
        self.assertIn(("GET", "raw.githubusercontent.com", "/cisagov/CSAF/develop/csaf_files/OT/white/2030/icsa-30-010-01.json"), world.calls)

    def test_no_link_is_not_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, f = run(tmp, World(), CVE)
        row = next(c for c in f["coverage"] if c["publisher"] == "CISA ICS")
        self.assertEqual(row["state"], "not_found")
        self.assertNotIn("error", row["detail"].lower())

    def test_open_search_checks_recent_records_before_low_numbers(self):
        rows = {("CVE-2021-0001", "nvd-api"): [{"version_at": "2030-01-01"}], ("CVE-2030-0002", "nvd-api"): [{"version_at": "2030-01-20"}],
                ("CVE-2029-0003", "kev-git"): [{"version_at": "2030-01-10"}]}
        p = SimpleNamespace(obs=rows, ids={k[0] for k in rows})
        self.assertEqual(external_sources.choose_records(p, 2), ["CVE-2029-0003", "CVE-2030-0002"])


def revision(record, field, old, new, n=0):
    return {"id": f"c:{record}:{field}:{n}", "kind": "revision", "result": "different", "field": field, "field_label": field, "record": record,
            "panels": [{"publisher": "X", "channel": "advisory-db-git", "value": v, "value_present": True, "record": record} for v in (old, new)]}


class OrderTests(unittest.TestCase):
    def test_removal_first_and_spacing_last(self):
        gone = revision("CVE-2030-0001", "listed", "true", "false")
        text = revision("CVE-2030-0002", "description", "a b", "a c")
        space = revision("CVE-2030-0003", "description", "a b", "a  b")
        self.assertTrue(conclude.whitespace_only(space))
        self.assertFalse(conclude.whitespace_only(text))
        order = sorted((space, text, gone), key=lambda c: conclude._rank(c, True))
        self.assertEqual([c["record"][-1] for c in order], ["1", "2", "3"])

    # The two versions of the axios advisory GHSA-fvcv-3m26-pcqx, April and May 2026, in the form its text has.
    BEFORE, AFTER = "**Severity**: Critical (CVSS 9.9) **Affected**: all", "**Severity**: Moderate (CVSS 3.1 Base Score: 4.8) **Affected**: all"

    def test_a_severity_that_only_the_text_changed(self):
        c = revision("GHSA-1", "details_sha", self.BEFORE, self.AFTER)
        self.assertEqual(conclude.stated_severity(c), ("Critical (9.9)", "Moderate (4.8)", "lowered"))
        self.assertEqual(conclude.statement(c), "X lowered the severity in the description of GHSA-1 from Critical (9.9) to Moderate (4.8).")
        self.assertEqual(conclude.stated_severity(revision("GHSA-1", "details_sha", self.AFTER, self.BEFORE))[2], "raised")
        for old, new in ((self.BEFORE, self.BEFORE + " More."), ("Severity: medium", "Severity: moderate"), (self.BEFORE, "No severity here."),
                         ("A critical part of the high severity path", self.AFTER), (self.BEFORE + " Severity: low", self.AFTER)):
            with self.subTest(old=old, new=new):
                self.assertIsNone(conclude.stated_severity(revision("GHSA-1", "details_sha", old, new)))

    def order(self, *comps, compared=False, specific=False, open_search=False):
        return [c["field"] for c in sorted(comps, key=lambda c: conclude._rank(c, specific, open_search, compared))]

    def test_a_change_never_hides_behind_two_equal_copies(self):
        equal = {"id": "c:e", "kind": "lineage", "result": "equal", "field": "severity", "record": "GHSA-1",
                 "panels": [{"channel": c, "value": "moderate", "value_present": True} for c in ("advisory-db-git", "osv-api")]}
        told, plain = revision("GHSA-1", "details_sha", self.BEFORE, self.AFTER), revision("GHSA-1", "details_sha", "a", "b")
        links, cvss = revision("GHSA-1", "references", "a", "b"), revision("GHSA-1", "cvss_v3_vector", "a", "b")
        for specific in (False, True):
            self.assertEqual(self.order(equal, links, told, specific=specific), ["details_sha", "severity", "references"])
            self.assertEqual(self.order(links, equal, plain, cvss, specific=specific), ["cvss_v3_vector", "details_sha", "severity", "references"])
        self.assertEqual(self.order(equal, links, open_search=True), ["references", "severity"])
        self.assertEqual(self.order(cvss, equal, compared=True, specific=True), ["severity", "cvss_v3_vector"])      # "do A and B agree?"

    def test_a_record_that_was_taken_back_says_so(self):
        for field, value, told in (("withdrawn_at", "2030-01-24T08:00:00Z", "X withdrew GHSA-1 on 24 January 2030."), ("state", "REJECTED", "X rejected GHSA-1.")):
            c = revision("GHSA-1", field, "null", value)
            self.assertEqual((conclude.taken_back(c), conclude.statement(c), conclude._rank(c, True)[0]), (True, told, -1))
        self.assertFalse(conclude.taken_back(revision("GHSA-1", "withdrawn_at", "2030-01-24T08:00:00Z", "null")))

    def test_batch_of_reference_changes_is_one_group(self):
        start = datetime(2030, 1, 20, 12, 0, tzinfo=timezone.utc)

        def finding(gap):
            comps, evidence = [], []
            for i in range(4):
                c = revision(f"GHSA-{i}", "references", "", "", i)
                for j, refs in enumerate((["https://a.example/x"], ["https://a.example/x", f"WEB https://github.com/pypa/advisory-database/{i}"])):
                    ref = f"e{i}{j}"
                    c["panels"][j].update(evidence_ref=ref, effective_at=(start + timedelta(minutes=gap * i)).isoformat())
                    evidence.append({"ref": ref, "observation": "obs:" + ref, "value_full": json.dumps(refs)})
                comps.append(c)
            return {"comparisons": comps, "evidence": evidence}

        groups = inquiry.shared_changes(finding(1))
        self.assertEqual([(g["where"], len(g["records"])) for g in groups], [("github.com/pypa/advisory-database", 4)])
        self.assertEqual(inquiry.shared_changes(finding(60)), [])
