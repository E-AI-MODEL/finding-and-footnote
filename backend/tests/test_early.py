"""Early news: a record that says it is used in attacks, and a large maker that has just published something critical. No network."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

import test_evidence_quality as Q
import test_story as T
from ngbse.public_transport import ApiReply
from sil_explorer import early

REAL = json.loads((Path(__file__).parent / "fixtures" / "attacked.json").read_text())


def doc(text="", exploits=""):
    return {"containers": {"cna": {"descriptions": [{"lang": "en", "value": text}], **({"exploits": [{"lang": "en", "value": exploits}]} if exploits else {})}}}


class Said(unittest.TestCase):
    """Sentences from public records of 2024 up to and including 2026."""

    def test_what_counts(self):
        for text in ("X before 2 allows y, as exploited in the wild in December 2026.", "This issue is being actively exploited.", "This vulnerability is known to be actively exploited.",
                     "In February 2026 a CVE-2024-4990 regression, as exploited in the wild in 2025.", "X, when the proxy feature is not used, allows y, as exploited in the wild in July 2025."):
            with self.subTest(text):
                self.assertEqual(early.attacked("CVE-2099-1", doc(text)), (text, True))
        self.assertTrue(early.attacked("CVE-2099-1", doc("Nothing.", "In July 2026, the Cisco PSIRT became aware of active exploitation of this vulnerability.")))

    def test_a_careful_statement_stays_careful(self):
        text = "Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.3."
        self.assertEqual(early.attacked("CVE-2099-1", doc(text)), (text, False))
        self.assertIsNone(early.attacked("CVE-2099-1", doc("We are not aware of a report that this may have been exploited.")))
        self.assertIsNone(early.attacked("CVE-2099-1", doc("This may be exploited by an attacker.")))

    def test_what_does_not(self):
        for text in ("We have not seen evidence of exploitation in the wild.", "There is currently no evidence of active exploitation.", "Netskope is not aware of any active exploitation of the security issue.",
                     "No known exploitation in the wild.", "If this vulnerability is exploited, an attacker may read files.", "This can be exploited in attacks.", "It cannot be actively exploited without access to the panel.",
                     "In March 2026 PSIRT became aware of active exploitation of the vulnerabilities that are described in CVE-2026-20128 and CVE-2026-20122 only."):
            with self.subTest(text):
                self.assertIsNone(early.attacked("CVE-2099-1", doc(text)))

    def test_who_is_large_is_a_count_of_cisa(self):
        feed = {"vulnerabilities": [{"vendorProject": "Adobe"}] * 10 + [{"vendorProject": "Small Inc."}] * 9}
        self.assertEqual(early.large(feed), {"adobe": ("Adobe", 10)})
        self.assertEqual(early._own("psirt@adobe.com", early.large(feed)), "adobe")
        self.assertIsNone(early._own("psirt@adobe.example-mail.org".replace("adobe.", "notadobe."), early.large(feed)))
        self.assertEqual(early.plain("Apache Software Foundation"), "apache")


class Score(unittest.TestCase):
    def test_what_was_missed_counts_too(self):
        import sys
        sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
        from early_score import score
        result = lambda day, *ids: {"observed_at": f"{day}T10:00:00+00:00", "fixes": [{"kind": "attacked", "record": i} for i in ids]}      # noqa: E731
        listed = {"vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2026-01-04"}, {"cveID": "CVE-2", "dateAdded": "2026-01-03"}, {"cveID": "CVE-3", "dateAdded": "2026-01-03"}, {"cveID": "CVE-9", "dateAdded": "2025-01-01"}]}
        s = score(listed, [result("2026-01-02", "CVE-1", "CVE-8"), result("2026-01-05", "CVE-1", "CVE-2")])
        self.assertEqual((s["added_to_the_list"], s["earlier_than_the_list"], s["days_ahead"], s["later_than_the_list"], s["not_on_the_list"], s["missed"]), (3, ["CVE-1"], [2], ["CVE-2"], ["CVE-8"], ["CVE-3"]))


class World(Q.Published):
    """A Discovery of three days in which the real Forgejo record and a real Adobe record were published. The dates are moved to the test's own time."""

    def __init__(self, listed=False, feed=True):
        super().__init__()
        self.listed, self.feed, self.docs2 = listed, feed, copy.deepcopy(REAL)
        for d in self.docs2.values():
            d["cveMetadata"].update(datePublished="2030-01-24T10:00:00.000Z", dateUpdated="2030-01-24T10:00:00.000Z")

    def __call__(self, method, host, path, *, params=(), **kw):
        q, ident = dict(params), path.rsplit("/", 1)[-1]
        if host == "cveawg.mitre.org" and ident in self.docs2:
            return self.ok(self.docs2[ident])
        if host == "services.nvd.nist.gov" and q.get("keywordSearch") == "exploited in the wild":
            return self.ok({"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2026-159194", "sourceIdentifier": "cve@mitre.org", "descriptions": [{"lang": "en", "value": "as exploited in the wild"}]}}]})
        if host == "services.nvd.nist.gov" and q.get("cvssV3Severity") == "CRITICAL":
            return self.ok({"totalResults": 2, "vulnerabilities": [{"cve": {"id": i, "sourceIdentifier": s}} for i, s in (("CVE-2026-121278", "psirt@adobe.com"), ("CVE-2026-1", "someone@else.example"))]})
        if host == "www.cisa.gov":
            rows = [{"cveID": f"CVE-2020-{n}", "vendorProject": "Adobe", "product": "x", "dateAdded": "2021-01-01"} for n in range(1000, 1012)] + ([{"cveID": "CVE-2026-159194", "vendorProject": "Forgejo", "product": "Forgejo", "dateAdded": "2030-01-25"}] if self.listed else [])
            return self.ok({"title": "x", "catalogVersion": "1", "dateReleased": "2030-01-25T15:00:00.000Z", "count": len(rows), "vulnerabilities": rows}) if self.feed else ApiReply("unreachable")
        return super().__call__(method, host, path, params=params, **kw)


class InDiscovery(unittest.TestCase):
    def go(self, world):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, f, report = Q.inquiry_run(tmp, world)
            self.assertIsNotNone(f, report)
            return {n["kind"]: n for n in f.get("fixes", [])}, f

    def test_what_the_record_says_and_cisa_does_not_hold_leads(self):
        news, f = self.go(World())
        n = f["fixes"][0]
        self.assertEqual((n["kind"], n["level"], n["exploited"]), ("attacked", "early", False))
        self.assertEqual(n["title"], "Already used in attacks: CVE-2026-159194 in Forgejo. CISA's list does not have it.")
        self.assertIn("as exploited in the wild in December 2026", n["happened"])
        self.assertIn("15.0.15 and 17.0.5", n["do"])
        self.assertEqual(n["behind"][0]["publisher"], "CISA's list of vulnerabilities used in attacks")
        self.assertEqual(len({s["sha256"] for s in n["steps"]}), 2)
        self.assertIn("one source", n["said"])

    def test_a_large_maker_with_something_critical(self):
        n = self.go(World())[0]["fresh"]
        self.assertEqual((n["level"], n["record"], n["rating"][:8]), ("early", "CVE-2026-121278", "Critical"))
        self.assertTrue(n["title"].startswith("Adobe has just published a critical vulnerability in "))
        self.assertIn("CISA's list holds 12 earlier vulnerabilities of Adobe", n["impact"])

    def test_cisa_makes_it_a_high_alert(self):
        n = self.go(World(listed=True))[0]["attacked"]
        self.assertEqual((n["level"], n["exploited"], n["behind"][:1]), ("alert", True, n["behind"][:1]))
        self.assertNotIn("does not have", n["title"])

    def test_without_the_list_nothing_is_said_about_the_list(self):
        news, _ = self.go(World(feed=False))
        self.assertIsNone(news["attacked"]["exploited"])
        self.assertNotIn("CISA", news["attacked"]["title"] + "".join(p["publisher"] for p in news["attacked"]["behind"]))
        self.assertNotIn("fresh", news)          # who is large is not known then


if __name__ == "__main__":
    unittest.main()
