"""What can happen comes from the record and from the CWE list, and nothing is added."""
import unittest

from sil_explorer import effects
from sil_explorer.weaknesses import WEAKNESSES


def doc(vector=None, cwe=(), affected=(), adp=()):
    metrics = [{"cvssV3_1": {"vectorString": vector, "baseSeverity": "HIGH", "baseScore": 8.1}}] if vector else []
    return {"cveMetadata": {"cveId": "CVE-2026-1", "assignerShortName": "acme"}, "containers": {"cna": {
        "metrics": metrics, "affected": list(affected), "problemTypes": [{"descriptions": [{"cweId": c} for c in cwe]}]}, "adp": [{"problemTypes": [{"descriptions": [{"cweId": c} for c in adp]}]}]}}


def product(name, status="affected", default=None, vendor="Red Hat"):
    return {"vendor": vendor, "product": name, "versions": [{"version": "1", "status": status}], **({"defaultStatus": default} if default else {})}


FULL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class Effects(unittest.TestCase):
    def test_the_record_and_the_kind_of_weakness_stay_apart(self):
        got = effects.of("CVE-2026-1", doc(FULL, ["CWE-829"], [product("JBoss EAP 8")]))
        self.assertEqual(got["says"], "An attacker comes in over the network without an account and can then read data that is not theirs, change data and make it stop working.")
        self.assertEqual([(k["id"], k["can"]) for k in got["kinds"]], [("CWE-829", ["run their own code or commands"])])

    def test_a_product_that_the_record_calls_unaffected_is_not_named(self):
        got = effects.of("CVE-2026-1", doc(FULL, affected=[product("Red Hat Satellite 6", "unaffected", "unaffected"), product("Red Hat Fuse 7"), product("Quarkus", "unaffected", "affected"), product("Red Hat Fuse 7")]))
        self.assertEqual(got["products"], ["Red Hat Fuse 7", "Red Hat Quarkus"])
        self.assertEqual(got["product_count"], 2)

    def test_the_kind_counts_when_somebody_else_added_it_and_an_unknown_one_says_nothing(self):
        self.assertEqual([k["id"] for k in effects.of("CVE-2026-1", doc(adp=["CWE-79", "CWE-99999", "CWE-x"]))["kinds"]], ["CWE-79"])
        self.assertIsNone(effects.of("CVE-2026-1", doc(adp=["CWE-99999"], affected=[product("X")])))

    def test_a_record_without_a_code_and_a_kind_gives_nothing(self):
        self.assertIsNone(effects.of("CVE-2026-1", doc(affected=[product("X")])))
        self.assertIsNone(effects.of("CVE-2026-1", {}))

    def test_every_impact_of_the_list_is_known_or_left_out_on_purpose(self):
        self.assertEqual({i for _, can in WEAKNESSES.values() for i in can} - set(effects.WORDS), {"Other", "Varies by Context", "Quality Degradation", "Reduce Maintainability"})
        self.assertLessEqual(max(len(can) for _, can in WEAKNESSES.values()), 20)

    def test_no_word_says_that_it_happened_or_who_uses_it(self):
        self.assertNotRegex(" ".join(effects.WORDS.values()), r"\b(?:has|was|were|did|customers?|compan)")


if __name__ == "__main__":
    unittest.main()
