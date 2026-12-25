"""Who published a record, and what the CVSS vector says, in plain words. No network."""
import unittest

from sil_explorer import who
from sil_explorer.publishers import LIST


class Who(unittest.TestCase):
    def test_a_registrar_is_not_the_maker(self):
        said = who.about("mitre", "MITRE", ["Forgejo"])
        self.assertIn("not-for-profit", said)
        self.assertIn("It is not the maker: that is Forgejo.", said)

    def test_a_maker_about_its_own_product(self):
        for short, vendor in (("adobe", "Adobe"), ("cisco", "Cisco"), ("apache", "Apache Software Foundation"), ("oracle", "Oracle Corporation"), ("redhat", "Red Hat")):
            with self.subTest(short):
                self.assertTrue(who.about(short, short, [vendor]).endswith("It makes the product itself."))

    def test_kinds_come_from_the_list(self):
        self.assertIn("Japan: a security response team.", who.about("jpcert", "JPCERT/CC", ["Six Apart"]))
        self.assertIn("a platform where others report vulnerabilities", who.about("hackerone", "HackerOne", ["Veeam"]))

    def test_what_is_not_known_is_not_filled_in(self):
        self.assertIn("not on the CVE Program's list", who.about("nobody-here", "Nobody", ["X"]))
        for vendors in ([], ["n/a"], ["Unknown"]):
            self.assertNotIn("maker: that is", who.about("VulDB", "VulDB", vendors))
        self.assertGreater(len(LIST), 500)


class Effect(unittest.TestCase):
    def test_the_vector_in_words(self):
        self.assertEqual(who.effect("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:L"), "An attacker comes in over the network with an ordinary account and can then read data that is not theirs and change data.")
        self.assertIn("without an account after somebody clicks or opens something and can then make it stop working", who.effect("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:H"))
        self.assertIn("read data that is not theirs, change data and make it stop working", who.effect("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))
        self.assertTrue(who.effect("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N").endswith(", with a limited effect."))

    def test_an_unreadable_vector_says_nothing(self):
        for bad in ("", "x", "AV:N/AC:L/Au:N/C:P/I:P/A:P"):
            self.assertEqual(who.effect(bad), "")


if __name__ == "__main__":
    unittest.main()
