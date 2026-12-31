"""Publications in Discovery, questions that show their evidence, harmless differences, and what the digest covers. No network."""
import copy
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from test_inquiry import DiscoveryWorld, inquiry_run
from test_origin import GHSA, LINK, OriginWorld, run
from world import CVE
from ngbse.public_transport import ApiReply
from sil_explorer import chain, inquiry
from sil_explorer.audit import outcome_digest
from sil_explorer.public import once

BULLETIN = "https://www.maker.example/support/node/1"
AT = "2030-01-25T10:00:00Z"


def record(cve, assigner="maker", vendor="Maker", url=BULLETIN, score=9.8):
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "assignerShortName": assigner, "datePublished": AT, "dateUpdated": AT},
            "containers": {"cna": {"providerMetadata": {"shortName": assigner, "dateUpdated": AT}, "affected": [{"vendor": vendor, "product": "Gateway", "versions": [{"version": "1.0", "status": "affected"}]}],
                                   "references": [{"url": url}], "metrics": [{"cvssV3_1": {"baseScore": score, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}


def added(doc):
    text = json.dumps(doc, indent=2)
    data, rows, (_, year, number) = text.encode(), text.split("\n"), doc["cveMetadata"]["cveId"].split("-")
    return {"filename": f"cves/{year}/{number[:-3]}xxx/{doc['cveMetadata']['cveId']}.json", "status": "added", "sha": hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest(),
            "patch": f"@@ -0,0 +1,{len(rows)} @@\n" + "\n".join("+" + r for r in rows) + "\n\\ No newline at end of file"}


class Published(DiscoveryWorld):
    """One commit of the CVE list with three records of one bulletin, and one record of somebody else."""

    def __init__(self, refuse=False, issue=None):
        super().__init__(issue_text=issue or "Nothing.")
        self.refuse = refuse
        self.docs = [record(f"CVE-2030-9000{n}", score=7.0 + n) for n in range(3)] + [record("CVE-2030-90009", "someone", "Else", "https://else.example/1", 5.0)]

    def __call__(self, method, host, path, *, params=(), **kw):
        base = "/repos/CVEProject/cvelistV5/commits"
        if host == "api.github.com" and path.startswith(base) and "path" not in dict(params):
            self.calls.append((method, host, path))
            if self.refuse:
                return ApiReply("rate_limited", http_status=403)
            ids = [d["cveMetadata"]["cveId"] for d in self.docs]
            c = {"sha": f"{7:040x}", "commit": {"committer": {"date": AT}, "message": f"4 changes (4 new | 0 updated):\n      - 4 new CVEs:  {', '.join(ids)}\n"}}
            return self.ok([c] if dict(params).get("page") == 1 else []) if path == base else self.ok({**c, "files": [added(d) for d in self.docs]})
        if host == "raw.githubusercontent.com" and path.endswith("/cves/delta.json"):
            return self.ok({"new": [{"cveId": "CVE-2030-80001"}], "updated": []}, "text/plain")
        return super().__call__(method, host, path, params=params, **kw)


class PublicationTests(unittest.TestCase):
    def test_discovery_reads_publications_and_says_how_much(self):
        with tempfile.TemporaryDirectory() as tmp:
            world = Published()
            p, _, f, report = inquiry_run(tmp, world)
            self.assertIsNotNone(f, report)
            told = f["publications"]
            self.assertEqual((told["listed_records"], told["read_records"], told["publications"], told["cut_off"]), (4, 4, 2, False))
            first = told["followed"][0]
            self.assertEqual((first["author"], first["address"], first["records"], first["lead"], first["own_product"]), ("maker", BULLETIN, 3, "CVE-2030-90002", True))
            self.assertIn("CVE-2030-90002", p.ids)
            self.assertFalse(any("delta.json" in path for _, _, path in world.calls))

    def test_what_the_builder_says_about_publications_is_not_taken_over(self):
        from sil_explorer.validate import validate
        with tempfile.TemporaryDirectory() as tmp:
            p, raw, f, _ = inquiry_run(tmp, Published())
            raw["publications"]["followed"][0]["author"] = "nobody"
            again, _ = validate(p.dir, raw, p.cfg["lineage_edges"], final=True)
            self.assertEqual(again["publications"], f["publications"])

    def test_a_refused_list_falls_back_and_claims_no_absence(self):
        with tempfile.TemporaryDirectory() as tmp:
            p, _, f, report = inquiry_run(tmp, Published(refuse=True))
            self.assertIsNotNone(f, report)
            self.assertNotIn("publications", f)
            self.assertIn("CVE-2030-80001", p.ids)
            self.assertTrue(any(s["publisher"] == "GitHub" and any(x["status"] == "rate_limited" for x in s["problems"]) for s in f["sources"]))


class RefusalTests(unittest.TestCase):
    def test_refused_sources_are_no_empty_result(self):
        """One small list answered while GitHub and NVD refused: the result said that no sources were found."""
        class Refused(Published):
            def __call__(self, method, host, path, **kw):
                if host in {"api.github.com", "services.nvd.nist.gov"} or (host != "raw.githubusercontent.com" or "delta.json" not in path):
                    return ApiReply("rate_limited", http_status=429)
                return super().__call__(method, host, path, **kw)
        with tempfile.TemporaryDirectory() as tmp:
            _, _, f, report = inquiry_run(tmp, Refused())
            self.assertIsNotNone(f, report)
            self.assertEqual(f["outcome"], "rate_limited")


class QuestionTests(unittest.TestCase):
    def test_a_question_about_a_claim_shows_its_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, f, report = inquiry_run(tmp, DiscoveryWorld())
            self.assertIsNotNone(f, report)
            asked = [q for q in f["inquiry"]["inquiries"] if q["origin"] == "claim_evidence"]
            self.assertTrue(asked)
            refs = {e["ref"]: e for e in f["evidence"]}
            for q in asked:
                self.assertTrue(q["evidence_refs"], q["open_question"])
                self.assertTrue(all(refs[r]["sha256"] for r in q["evidence_refs"]))

    def row(self, n, record="CVE-2030-1", status="uncertain", publisher="NVD"):
        return {"kind": "nugget_email", "print": str(n), "record": record, "basis": [f"obs:{n}"], "status": status, "places": [{"publisher": publisher}], "question": f"one {n}", "next": "look", "rationale": "r"}

    def test_addresses_in_one_record_are_one_question_and_none_is_lost(self):
        rows = [self.row(1), self.row(2, status="likely_harmless"), self.row(3), self.row(4, record="CVE-2030-2"), {**self.row(5), "kind": "nugget_secret"}]
        out = inquiry.one_per_record(rows)
        self.assertEqual(len(out), 3)
        many = next(r for r in out if r["question"].startswith("3 e-mail"))
        self.assertEqual(many["basis"], ["obs:1", "obs:2", "obs:3"])
        self.assertIn("1 of them look like contact", many["rationale"])
        self.assertIn(rows[3], out)             # one address keeps its own words
        self.assertIn(rows[4], out)             # another kind is never put together

    def test_a_count_does_not_repeat_the_change_of_its_list(self):
        self.assertEqual(once({"references", "references_count", "severity"}), {"references", "severity"})
        self.assertEqual(once({"references_count"}), {"references_count"})


class HarmlessTests(unittest.TestCase):
    BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    def seen(self, ours, theirs):
        obs = {"a": {"record": CVE, "field": "cna_cvssv3_1_vector", "version_at": "2030-01-01", "value": ours},
               "b": {"record": CVE, "field": "nvd_cvss31_secondary_vector", "version_at": "2030-01-02", "value": theirs}}
        return inquiry.severity_context(obs)

    def test_a_lost_statement_about_the_fix_is_asked_about(self):
        [row] = self.seen(self.BASE + "/E:X/RL:O/RC:C", self.BASE)
        self.assertEqual((row["told"], row["basis"]), ("that an official fix exists and that the report is confirmed", ["a", "b"]))

    def test_harmless_forms_of_a_vector_ask_nothing(self):
        other = self.BASE.replace("AV:N", "AV:L")
        for ours, theirs in ((self.BASE + "/E:X/RL:X/RC:X", self.BASE), (self.BASE, self.BASE), (self.BASE + "/RL:O", self.BASE + "/RL:O"), (self.BASE + "/RL:O", other)):
            self.assertEqual(self.seen(ours, theirs), [], (ours, theirs))

    def limits(self, *entries, cpe):
        return chain.same_limits(json.dumps([["wolfSSL", "wolfSSL", None, [json.dumps(e) for e in entries]]]), json.dumps(cpe))

    def test_the_same_limits_in_two_notations(self):
        entry = {"version": "4.7.0", "lessThanOrEqual": "5.9.2", "status": "affected", "versionType": "semver"}
        name = "cpe:2.3:a:wolfssl:wolfssl:*:*:*:*:*:*:*:*"
        self.assertTrue(self.limits(entry, cpe=[[name, "4.7.0", None, "5.9.2", None, True]]))
        self.assertTrue(self.limits({"version": "0", "lessThan": "5.9.3", "status": "affected"}, cpe=[[name, None, None, None, "5.9.3", True]]))
        for cpe in ([[name, "4.7.0", None, None, "5.9.2", True]],                 # before, not up to and including
                    [[name, "4.8.0", None, "5.9.2", None, True]], [[name, "4.7.0", None, "5.9.2", None, False]], [],
                    [[name, "4.7.0", None, "5.9.2", None, True], [name.replace(":wolfssl:*", ":other:*"), "4.7.0", None, "5.9.2", None, True]]):
            self.assertFalse(self.limits(entry, cpe=cpe), cpe)
        self.assertFalse(self.limits({"version": "commit-a", "lessThan": "commit-b", "status": "affected"}, cpe=[[name, None, None, None, "5.9.3", True]]))
        self.assertFalse(chain.same_limits(None, "[]"))


class ThirdPlaceTests(unittest.TestCase):
    """Order in time is no cause. The ordinary route and a third place are both tested before anything stands out."""

    class Logged(OriginWorld):
        def __init__(self, logged=None, reviewed=True, **kw):
            super().__init__(by="Third-Party-ADP", **kw)
            self.logged, self.reviewed = logged, reviewed

        def advisory(self, later):
            doc = super().advisory(later)
            doc["database_specific"]["github_reviewed"] = self.reviewed
            return doc

        def __call__(self, method, host, path, *, params=(), **kw):
            if path == "/rest/json/cvehistory/2.0" and self.logged:
                return self.ok({"startIndex": 0, "totalResults": 1, "cveChanges": [{"change": {"cveId": CVE, "eventName": "CVE Modified", "created": self.logged, "sourceIdentifier": "x",
                                                           "details": [{"action": "Added", "type": "Reference", "newValue": f"x: {LINK}"}]}}]})
            return super().__call__(method, host, path, params=params, **kw)

    def origin(self, f):
        return next(c for c in f["chains"] if c["subject"] == "origin" and c["record"] == GHSA)

    def test_an_advisory_that_nobody_reviewed_takes_the_ordinary_route(self):
        f = run(self.Logged(reviewed=False))[1]
        self.assertNotIn("gold", f)
        self.assertIn("GitHub has not reviewed this advisory", self.origin(f)["missing"])

    def test_a_third_place_that_had_it_first(self):
        f = run(self.Logged(logged="2030-01-23T08:00:00.000"))[1]
        self.assertNotIn("gold", f)
        self.assertIn("A third place had it first: NVD", self.origin(f)["missing"])

    def test_a_third_place_that_followed_changes_nothing(self):
        [n] = run(self.Logged(logged="2030-01-24T09:00:00.000"))[1]["gold"]
        self.assertIn("Also listed by NVD, with no earlier date", n["known"])
        self.assertNotIn("shaped", n["why"] + n["next"])

    def test_without_a_third_source_it_says_so(self):
        [n] = run(OriginWorld(by="Third-Party-ADP"))[1]["gold"]
        self.assertIn("a common origin is not ruled out", n["known"])


class DigestTests(unittest.TestCase):
    def test_a_changed_conclusion_or_nugget_no_longer_fits_the_digest(self):
        f = run(OriginWorld(by="Third-Party-ADP"))[1]
        self.assertEqual(outcome_digest(f), f["integrity"])

        def gold(x): x["gold"][0]["title"] = "Something else"
        def answer(x): x["answer"] = "Something else"
        def station(x): x["chains"][0]["stations"][0]["value"] = "Something else"
        def review(x): x["review"]["blindspots"] = []
        for change in (gold, answer, station, review):
            with self.subTest(change.__name__):
                other = copy.deepcopy(f)
                change(other)
                self.assertNotEqual(outcome_digest(other)["sha256_outcome"], f["integrity"]["sha256_outcome"])


if __name__ == "__main__":
    unittest.main()
