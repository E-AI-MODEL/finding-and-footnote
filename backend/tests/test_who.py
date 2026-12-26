"""Who published a record, and what the CVSS vector says, in plain words. No network."""
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from sil_explorer import who
from sil_explorer.organisations import ALSO, FACTS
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

    def test_two_names_of_one_organisation(self):
        """The card once said that Chrome is not the maker of Google Chrome."""
        for short, vendor in (("Chrome", "Google"), ("AMZN", "AWS")):
            self.assertTrue(who.about(short, short, [vendor]).endswith("It makes the product itself."), short)
        self.assertFalse(who.own_product("Chrome", ["Mozilla"]))

    def test_kinds_come_from_the_list(self):
        self.assertIn("JPCERT/CC, Japan. It is a security response team.", who.about("jpcert", "JPCERT/CC", ["Six Apart"]))
        self.assertIn("a platform where others report vulnerabilities", who.about("hackerone", "HackerOne", ["Veeam"]))

    def test_kind_and_size_come_with_a_source(self):
        said = who.about("GitHub_M", "GitHub", ["Cisco"])
        for part in ("a commercial company, owned by Microsoft, with about 3,000 employees", "It is not the maker: that is Cisco, a commercial company, listed on the stock exchange, with about 90,000 employees (2024)."):
            self.assertIn(part, said)
        self.assertEqual(len(who.sources("GitHub_M", ["Cisco"])), 2)
        self.assertIn("a non-profit foundation", who.about("apache", "Apache", ["Apache Software Foundation"]))
        for name, (kind, size, (publisher, url)) in FACTS.items():
            with self.subTest(name):
                self.assertTrue(kind and publisher and url.startswith("https://"))
                self.assertEqual(name, who._plain(name))
        self.assertLessEqual(set(ALSO.values()), set(FACTS))

    def test_without_a_source_only_the_official_name_speaks(self):
        self.assertIn("a public body", who.about("NCSC-FI", "NCSC-FI", ["X"]))
        said = who.about("VulDB", "VulDB", ["X"])
        self.assertNotIn("employees", said)
        self.assertNotIn("commercial", said)
        self.assertEqual(who.sources("VulDB", ["X"]), [])

    def test_the_screen_accepts_every_source(self):
        """The links of a report file are checked again in src/lib/sil.report.ts, against a list of sites."""
        text = (Path(__file__).parents[2] / "src/lib/sil.report.ts").read_text()
        for url in [f[2][1] for f in FACTS.values()] + ["https://endoflife.date/x", "https://formulae.brew.sh/x", "https://www.cve.org/x", "https://github.com/x"]:
            self.assertIn(f'"{urlsplit(url).hostname}"', text)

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
