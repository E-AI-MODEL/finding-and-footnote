"""What a record says about versions, in the form that the browser holds against the visitor's own version."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend/scripts"))
import version_cases  # noqa: E402
from sil_explorer import fixes, versions  # noqa: E402

CASES = json.loads((ROOT / "src/test/fixtures/versions.json").read_text())


def doc(*affected, adp=()):
    return {"cveMetadata": {"cveId": "CVE-2026-1", "assignerShortName": "mitre"}, "containers": {"cna": {"affected": list(affected)}, "adp": list(adp)}}


def entry(**changes):
    return {"vendor": "Apache Software Foundation", "product": "Apache ActiveMQ", "defaultStatus": "unaffected", "versions": [{"version": "6.0.0", "lessThan": "6.2.6", "status": "affected"}], **changes}


class Listed(unittest.TestCase):
    def test_the_cases_for_the_browser_are_still_what_the_rules_say(self):
        self.assertGreater(sum(len(c["said"]) for c in CASES), 1000)
        for c in CASES:
            for version, *said in c["said"]:
                self.assertEqual(list(fixes.status(c["raw"], version)), said, (c["entry"]["product"], version))

    def test_a_range_keeps_its_ends_and_its_order(self):
        got = versions.listed([doc(entry(versions=[{"version": "6.0.0", "lessThan": "6.2.6", "status": "affected"}, {"version": "5.0", "lessThanOrEqual": "*", "status": "affected"}]))])[0]
        self.assertEqual(got["rows"], [{"from": "6.0.0", "before": "6.2.6", "last": None, "fixed": None, "status": "affected"}, {"from": "5.0", "before": None, "last": "*", "fixed": None, "status": "affected"}])
        self.assertEqual((got["clear"], got["default"], got["maker"], got["record"]), (True, "unaffected", "Apache Software Foundation", "CVE-2026-1"))

    def test_what_cannot_be_compared_is_said_to_be_so(self):
        for bad in ([{"version": "7.4.2-h3", "lessThan": "7.4.2-h9", "status": "affected"}], [{"version": "1.0", "status": "affected", "changes": [{"at": "7.4.2-h3", "status": "unaffected"}]}], [{"version": "> 1.0, < 2.0", "status": "affected"}]):
            got = versions.listed([doc(entry(versions=bad))])[0]
            self.assertEqual((got["clear"], got["rows"]), (False, []))
        self.assertFalse(versions.listed([doc(entry(versions=[], defaultStatus="unknown"))])[0]["clear"])
        self.assertTrue(versions.listed([doc(entry(versions=[], defaultStatus="affected"))])[0]["clear"])

    def test_changes_inside_and_behind_a_range(self):
        inside = {"defaultStatus": "unaffected", "versions": [{"version": "1.0", "lessThan": "4.0", "status": "affected", "changes": [{"at": "3.1", "status": "affected"}, {"at": "2.5", "status": "unaffected"}]}]}
        self.assertEqual([fixes.status(inside, v) for v in ("1.0", "2.4.9", "2.5", "3.1", "4.0")],
                         [("affected", "2.5", False), ("affected", "2.5", False), ("unaffected", "3.1", False), ("affected", "4.0", False), ("unaffected", None, False)])
        # The way of Patchstack: the last affected version, and the first good one behind it. What lies between is not called affected.
        behind = {"defaultStatus": "unaffected", "versions": [{"version": "n/a", "lessThanOrEqual": "6.17.4", "status": "affected", "changes": [{"at": "6.17.9", "status": "unaffected"}]}]}
        self.assertEqual([fixes.status(behind, v) for v in ("1.0", "6.17.4", "6.17.5")], [("affected", "6.17.9", False), ("affected", "6.17.9", False), ("unaffected", None, False)])
        self.assertEqual((fixes.ends(inside), fixes.ends(behind)), (["2.5", "4.0"], ["6.17.9"]))
        self.assertEqual(fixes.status({"versions": [{"version": "n/a", "status": "affected"}]}, "1.0"), (None, None, False))

    def test_the_same_product_twice_is_kept_twice(self):
        """Makers give every branch its own line. `_entries` keeps one line per name, which would lose a branch."""
        got = versions.listed([doc(entry(), entry(versions=[{"version": "5.0.0", "lessThan": "5.19.4", "status": "affected"}]), entry())])
        self.assertEqual([r["rows"][0]["before"] for r in got], ["6.2.6", "5.19.4"])

    def test_too_many_products_give_none(self):
        self.assertEqual(versions.listed([doc(*(entry(product=f"P{k}") for k in range(41)))]), [])

    def test_the_registry_comes_from_the_record(self):
        self.assertEqual([versions.listed([doc(entry(collectionURL=u, packageName="x"))])[0]["registry"] for u in ("https://registry.npmjs.org", "https://pypi.org/project", "https://example.org")], ["npm", "pypi", None])

    def test_the_cases_can_be_made_again(self):
        self.assertEqual(version_cases.case(doc(entry()))[0]["entry"]["product"], "Apache ActiveMQ")


class Automatic(unittest.TestCase):
    """Whether an attack can be automated is only said when CISA says it."""

    def adp(self, by, value):
        return {"providerMetadata": {"shortName": by}, "metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "none"}, {"Automatable": value}, {"Technical Impact": "total"}]}}}]}

    def test_only_in_the_words_of_cisa(self):
        said = lambda *adp: fixes._impact(doc(entry(), adp=adp), None, False)      # noqa: E731
        self.assertIn("CISA notes that attackers can automate the attack.", said(self.adp("CISA-ADP", "yes")))
        self.assertIn("CISA notes that attackers cannot reliably automate the attack.", said(self.adp("CISA-ADP", "no")))
        self.assertNotIn("automate", said(self.adp("Somebody", "yes")) + said())


if __name__ == "__main__":
    unittest.main()
