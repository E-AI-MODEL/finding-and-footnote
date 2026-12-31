"""A CVE record whose maker corrected its first version, with later additions by others on top. No network; all values are invented."""
import unittest

from world import CVE, World
from test_origin import run

SHAS = [str(n) * 40 for n in range(1, 6)]


class CorrectedWorld(World):
    def __init__(self, exploitation=("none", "none")):
        super().__init__(issue_text="Nothing.")
        self.exploitation = exploitation

    def record(self, n):
        at = f"2030-01-2{n}T08:00:00Z"
        ssvc = [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": self.exploitation[n >= 3]}]}}}]}] if n >= 2 else []
        links = [{"providerMetadata": {"shortName": "CVE"}, "references": [{"url": f"https://vendor.example.org/{k}"} for k in range(3, n + 1)]}] if n >= 3 else []
        return {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED", "assignerShortName": "ex", "datePublished": "2030-01-20T08:00:00Z", "dateUpdated": at},
                "containers": {"cna": {"providerMetadata": {"shortName": "ex"}, "references": [], "affected": [{"vendor": "ex", "product": "widget", "defaultStatus": "unaffected",
                               "versions": [{"version": "2.0.0" if n else "1.0.0", "lessThan": "3.0.0", "status": "affected"}]}]}, "adp": ssvc + links}}

    def __call__(self, method, host, path, *, params=(), **kw):
        if path == "/repos/CVEProject/cvelistV5/commits":
            return self.ok([{"sha": SHAS[n], "commit": {"committer": {"date": f"2030-01-2{n}T08:05:00Z"}, "message": "update"}} for n in range(4, -1, -1)])
        if "/CVEProject/cvelistV5/" in path and path.endswith(f"{CVE}.json"):
            return self.ok(self.record(next(n for n, s in enumerate(SHAS) if s in path)), "text/plain")
        return super().__call__(method, host, path, params=params, **kw)


class OlderVersions(unittest.TestCase):
    def changes(self, world):
        out = run(world)
        finding = next(x for x in (out if isinstance(out, tuple) else (out,)) if isinstance(x, dict) and "comparisons" in x)
        return finding, [c for c in finding["comparisons"] if c["kind"] == "revision"]

    def test_the_age_of_a_change_follows_its_own_date(self):
        """CVE-2026-42415 changed on 28 December; the check of 31 December called that more than 30 days ago."""
        from datetime import datetime
        from sil_explorer.public import age_text
        now = datetime.fromisoformat("2026-12-31T21:06:25+00:00")
        said = lambda at: age_text({"status": "historical", "basis_at": at}, now)      # noqa: E731
        self.assertEqual(said("2026-12-28T14:11:41+00:00"), "Changed in the last 7 days")
        self.assertEqual(said("2026-12-10T00:00:00+00:00"), "Changed in the last 30 days")
        self.assertEqual(said("2026-10-06T00:00:00+00:00"), "Changed more than 30 days ago")

    def test_the_correction_is_shown_once_and_nothing_is_rejected(self):
        finding, rows = self.changes(CorrectedWorld())
        ranges = [c for c in rows if c["field"] == "cna_affected"]
        self.assertEqual(len(ranges), 1)
        self.assertIn("1.0.0", ranges[0]["panels"][0]["value"])
        self.assertIn("2.0.0", ranges[0]["panels"][1]["value"])
        self.assertEqual(finding["integrity"]["rejected"], 0)
        self.assertNotIn("SSVC", finding["conclusion"]["sentence"])
        self.assertFalse([c for c in rows if c["field"] == "adp_ssvc"], "a first assessment is no change")

    def test_another_assessment_is_a_change(self):
        _, rows = self.changes(CorrectedWorld(("none", "active")))
        found = [c for c in rows if c["field"] == "adp_ssvc"]
        self.assertEqual(len(found), 1)
        self.assertIn("active", found[0]["panels"][1]["value"])


if __name__ == "__main__":
    unittest.main()
