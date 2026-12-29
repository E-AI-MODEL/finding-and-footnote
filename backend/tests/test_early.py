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
from sil_explorer import external_sources as X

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

    def test_what_makers_wrote_in_2026_counts_too(self):
        for text in ("Palo Alto Networks has become aware of exploit attempts on unpatched PAN-OS devices without mitigations applied.", "The Cisco PSIRT is aware of attempted exploitation of this vulnerability in the wild.",
                     "ServiceNow detected limited exploitation of this vulnerability prior to remediation.", "Sekoia has observed exploitation attempts against this endpoint since late November."):
            with self.subTest(text):
                self.assertTrue(early.attacked("CVE-2099-1", doc(text)))

    def test_the_severity_code_speaks_when_the_text_does_not(self):
        coded = lambda version, vector: {"containers": {"cna": {"metrics": [{version: {"vectorString": vector}}]}}}      # noqa: E731
        self.assertEqual(early.marked(coded("cvssV4_0", "CVSS:4.0/AV:N/E:A")), "attacked")
        self.assertEqual(early.marked(coded("cvssV3_1", "CVSS:3.1/AV:N/E:F/RL:O/RC:C")), "code")
        for version, vector in (("cvssV3_1", "CVSS:3.1/AV:N/E:U/RL:O"), ("cvssV3_1", "CVSS:3.1/AV:N/E:P"), ("cvssV4_0", "CVSS:4.0/AV:N/E:P"), ("cvssV4_0", "CVSS:4.0/AV:N/E:X"), ("cvssV3_1", "CVSS:3.1/AV:N")):
            self.assertIsNone(early.marked(coded(version, vector)), vector)

    def test_attacked_before(self):
        feed = {"vulnerabilities": [{"vendorProject": "Mitel", "product": "MiCollab", "cveID": "CVE-1"}, {"vendorProject": "Mitel", "product": "MiCollab", "cveID": "CVE-2"}, {"vendorProject": "Apache", "product": "Apache"}, {"vendorProject": "D-Link", "product": "Multiple Products"}]}
        makers = early.makers_on(feed)
        self.assertEqual(makers["mitel"], ("Mitel", 2, {"micollab": ("MiCollab", 2)}))
        self.assertEqual((makers["apache"][2], makers["dlink"][2]), ({}, {}))
        self.assertEqual(early.makers_on(feed, {"CVE-1"})["mitel"][1], 1)          # a record is no reason for itself
        made = lambda vendor, product: {"containers": {"cna": {"affected": [{"vendor": vendor, "product": product}]}}}      # noqa: E731
        self.assertEqual(early.before(made("Mitel", "MiCollab"), makers), ("mitel", "micollab"))
        self.assertEqual(early.before(made("Mitel", "Other"), makers), ("mitel", None))
        self.assertIsNone(early.before(made("Somebody", "MiCollab"), makers))
        self.assertEqual(early._own("psirt@apache.org", makers), "apache")
        self.assertIsNone(early._own("psirt@notapache.org", makers))

    def test_only_an_open_door_counts(self):
        rating = lambda vector, score=9.8: ("Critical", "X", vector, score)      # noqa: E731
        self.assertTrue(early.open_door(rating("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U")))
        for r in (rating("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U"), rating("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U"), rating("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U"), rating("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U", 8.8), None):
            self.assertFalse(early.open_door(r))

    def test_names_without_a_legal_form(self):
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

    def __init__(self, listed=False, feed=True, guide=(), lists=()):
        super().__init__()
        self.guide, self.lists, self.asked = list(guide), list(lists), []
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
            assert q["cvssV3Metrics"] == "AV:N/PR:N/UI:N"
            return self.ok({"totalResults": 2, "vulnerabilities": [{"cve": {"id": i, "sourceIdentifier": s, "descriptions": [{"lang": "en", "value": "A flaw in Mitel MiCollab" if i == "CVE-2026-155121" else "A flaw"}]}} for i, s in (("CVE-2026-121278", "psirt@adobe.com"), ("CVE-2026-155121", "cve@mitre.org"), ("CVE-2026-1", "someone@else.example"))]})
        if host == "api.msrc.microsoft.com" and path.endswith("/vulnerability"):
            assert X.allowed(host, path, params), params
            return self.ok({"value": self.guide})
        if host == "vulnerability.circl.lu":
            assert X.allowed(host, path, params), params
            if path == "/api/sighting/":
                self.asked.append(params)
                return self.ok({"metadata": {"count": 17, "page": 100000, "per_page": 1}, "data": []})
            entry = lambda i, s, at: {"vulnerability": {"vulnId": i}, "status": {"exploited": True}, "timestamps": {"asserted_at": at, "first_seen_at": at}, "evidence": [{"source": s}]}      # noqa: E731
            return self.ok({"metadata": {"count": len(self.lists)}, "data": [entry(*x) for x in self.lists]})
        if host == "www.cisa.gov":
            rows = [{"cveID": f"CVE-2020-{n}", "vendorProject": "Adobe", "product": "x", "dateAdded": "2021-01-01"} for n in range(1000, 1012)] + [{"cveID": f"CVE-2021-{n}", "vendorProject": "Mitel", "product": "MiCollab", "dateAdded": "2021-01-01"} for n in range(1000, 1003)] + ([{"cveID": "CVE-2026-159194", "vendorProject": "Forgejo", "product": "Forgejo", "dateAdded": "2030-01-25"}] if self.listed else [])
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
        self.assertEqual(n["title"], "Already used in attacks: a vulnerability in Forgejo. CISA's list of 25 January 2030 does not have it.")
        self.assertIn("as exploited in the wild in December 2026", n["happened"])
        self.assertIn("15.0.15 and 17.0.5", n["do"])
        self.assertEqual(n["behind"][0]["publisher"], "CISA's list of vulnerabilities used in attacks")
        self.assertEqual((len(n["steps"]), n["behind"][0]["file"]), (1, early.KEV_FILE))          # what CISA leaves out is told once, with the file that was read
        self.assertIn("one source", n["said"])

    def test_attacked_before_and_critical_again(self):
        n = self.go(World())[0]["fresh"]
        self.assertEqual((n["level"], n["record"], n["rating"][:8]), ("early", "CVE-2026-155121", "Critical"))          # the Adobe record needs an account, so it is not one
        self.assertTrue(n["title"].startswith("Critical vulnerability without login in MiCollab"))
        self.assertTrue(n["title"].endswith("Earlier ones in MiCollab were used in attacks."))
        self.assertIn("CISA's list holds 3 earlier vulnerabilities of Mitel, 3 of them in MiCollab.", n["impact"])
        self.assertIn("1 in 49", n["impact"])          # how often such a sign came true stands next to it

    def test_microsofts_own_list_is_a_source(self):
        n = self.go(World(guide=[{"cveNumber": "CVE-2026-121278", "exploited": "Yes", "releaseDate": "2030-01-24T08:00:00-08:00"}, {"cveNumber": "CVE-2026-1", "exploited": "No"}]))[1]["fixes"]
        [n] = [x for x in n if x["record"] == "CVE-2026-121278"]
        self.assertEqual((n["kind"], n["level"]), ("attacked", "early"))
        self.assertIn("Microsoft's own guide lists it as exploited.", n["happened"])

    def test_reports_that_repeat_each_other_are_one_voice(self):
        n = self.go(World(lists=[("CVE-2026-159194", "previdian", "2030-01-24T00:40:31Z")]))[0]["attacked"]
        self.assertEqual((n["level"], [p["publisher"] for p in n["confirmed"]]), ("early", ["Previdian"]))
        n = self.go(World(lists=[("CVE-2026-159194", "shadowserver", "2030-01-24T00:40:31Z")]))[0]["attacked"]
        self.assertEqual((n["level"], [p["publisher"] for p in n["confirmed"]]), ("alert", ["Shadowserver"]))          # seen on its own systems

    def test_what_only_another_list_says_is_named_as_that(self):
        world = World(lists=[("CVE-2026-121278", "previdian", "2030-01-24T00:40:31Z"), ("CVE-2026-121278", "cisa-kev", "2030-01-24T00:40:31Z"), ("GHSA-1", "previdian", "2030-01-24T00:40:31Z")])
        [n] = [x for x in self.go(world)[1]["fixes"] if x["record"] == "CVE-2026-121278"]
        self.assertTrue(n["title"].startswith("Reported as used in attacks: "))
        self.assertIn("The record itself does not mention it.", n["happened"])
        self.assertEqual(n["level"], "early")

    def test_lists_that_were_not_read_are_not_called_silent(self):
        """The first news shows before the other lists are asked, and they can refuse. "Not found" would then be a claim about something that nobody read."""
        self.assertIn("No second place was found yet", self.go(World())[0]["attacked"]["said"])

        class Refused(World):
            def __call__(self, method, host, path, **kw):
                return ApiReply("rate_limited", http_status=429) if host == "vulnerability.circl.lu" else super().__call__(method, host, path, **kw)

        said = self.go(Refused())[0]["attacked"]["said"]
        self.assertIn("Other lists have not been read", said)
        self.assertNotIn("No second place", said)

    def test_cisa_makes_it_a_high_alert(self):
        n = self.go(World(listed=True))[0]["attacked"]
        self.assertEqual((n["level"], n["exploited"], n["behind"][:1]), ("alert", True, n["behind"][:1]))
        self.assertNotIn("does not have", n["title"])

    def test_a_run_that_ends_without_time_still_says_what_cisa_has(self):
        """On 26 December 2026 the slow sources took the last minute of a Discovery on the live site, and no card named CISA's list any more."""
        from unittest.mock import patch
        from sil_explorer import pipeline

        def slow(p):
            p.runtime_left = lambda: 0
            return []
        with patch.object(pipeline.X, "collect", slow):
            news, _ = self.go(World())
        self.assertIn("CISA's list of 25 January 2030 does not have it.", news["attacked"]["title"])
        self.assertIn("fresh", news)

    def test_without_the_list_nothing_is_said_about_the_list(self):
        news, _ = self.go(World(feed=False))
        self.assertIsNone(news["attacked"]["exploited"])
        self.assertNotIn("CISA", news["attacked"]["title"] + "".join(p["publisher"] for p in news["attacked"]["behind"]))
        self.assertNotIn("fresh", news)          # who is large is not known then


if __name__ == "__main__":
    unittest.main()
