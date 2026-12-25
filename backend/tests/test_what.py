"""What a product is: from the record, from open lists or from the project itself, and never from a name alone. No network."""
import unittest

from sil_explorer import what
from sil_explorer.products import APPS, KNOWN, PROGRAMS


def doc(vendor, product, text="", refs=(), **more):
    return {"cveMetadata": {"cveId": "CVE-2026-1000"}, "containers": {"cna": {"affected": [{"vendor": vendor, "product": product, **more}], "descriptions": [{"lang": "en", "value": text}], "references": [{"url": u} for u in refs]}}}


def said(*args, found=None, **more):
    out = what.describe(doc(*args, **more), found or {})
    return out["text"] if out else None


def repo(name, line, stars=1234, kind="Organization"):
    return {name.lower(): {"full_name": name, "description": line, "stargazers_count": stars, "owner": {"type": kind}, "license": {"spdx_id": "MIT"}}}


class Lists(unittest.TestCase):
    def test_a_known_product(self):
        out = what.describe(doc("Forgejo", "Forgejo"), {})
        self.assertEqual(out["text"], "Forgejo is a self-hosted lightweight software forge. It runs on a server. A software forge is a site where developers keep their code and work on it together.")
        self.assertEqual(out["sources"], [{"publisher": "endoflife.date", "url": "https://endoflife.date/forgejo"}])

    def test_other_ways_to_write_the_name(self):
        for vendor, product, title in (("Microsoft", "Microsoft SQL Server 2019 (GDR)", "Microsoft SQL Server"), ("Microsoft", "Windows Server 2022", "Microsoft Windows Server"), ("Apple", "iOS and iPadOS", "Apple iOS"), ("Linux", "Linux", "Linux Kernel"),
                                       ("Red Hat", "Red Hat Enterprise Linux 9", "Red Hat Enterprise Linux"), ("Apache Software Foundation", "Apache ActiveMQ Broker", "Apache ActiveMQ Classic"), ("Python Software Foundation", "CPython", "Python")):
            with self.subTest(product):
                self.assertEqual(what.known(vendor, product), title)

    def test_a_name_that_only_starts_the_same_is_another_product(self):
        for vendor, product in (("Grafana", "Grafana Image Renderer"), ("Jenkins", "Jenkins Git Plugin"), ("symfony", "symfony/ux-toolkit"), ("Somebody Else", "Forgejo"), ("n/a", "Forgejo")):
            with self.subTest(product):
                self.assertIsNone(what.known(vendor, product))

    def test_a_program_needs_its_maker_or_home_page(self):
        self.assertIn("wormhole", APPS)
        self.assertNotIn("Browse", said("wormhole-foundation", "wormhole") or "")
        self.assertIn("lightweight connection pooler", said("PgBouncer", "PgBouncer"))
        self.assertIn("pgbouncer", PROGRAMS)

    def test_the_lists_are_clean(self):
        for title, (page, _, line, _) in KNOWN.items():
            with self.subTest(title):
                self.assertTrue(page and len(line) >= 20)
                self.assertNotRegex(line, r"\]\(|\]\[|https?://|<\w")


class Record(unittest.TestCase):
    def test_the_record_explains_its_own_product(self):
        text = "Langflow is a tool for building and deploying AI-powered agents and workflows. Prior to 1.9.0, an attacker can read files."
        out = what.describe(doc("langflow-ai", "langflow", text), {})
        self.assertEqual((out["text"], out["sources"][0]["publisher"]), ("Langflow is a tool for building and deploying AI-powered agents and workflows.", "CVE record"))

    def test_a_sentence_about_the_vulnerability_explains_nothing(self):
        for text in ("Foo is a vulnerable program that allows an attacker to read files.", "Foo is an application affected by an SQL injection in its login.", "This is a flaw in Foo that anybody can reach."):
            with self.subTest(text):
                self.assertIn("No open list", said("Bar", "Foo", text))

    def test_a_part_of_another_program(self):
        self.assertTrue(said("mailerlite", "MailerLite", "The MailerLite plugin for WordPress is open to SQL injection.").startswith("MailerLite is a plugin for WordPress. WordPress is a "))
        self.assertTrue(said("Drupal", "Visitor Parameters", collectionURL="https://www.drupal.org/project/visitor").startswith("Visitor Parameters is a module for Drupal."))
        self.assertFalse(said("WordPress", "WordPress", "A plugin for WordPress can call this.").startswith("WordPress is a plugin"))


class Mine(unittest.TestCase):
    """The names that the visitor's own list is held against."""

    def test_maker_product_and_the_program_it_is_a_part_of(self):
        self.assertEqual(what.names([doc("Microsoft", "Microsoft Exchange Server 2019 (KB5)")]), ["Microsoft Microsoft Exchange Server 2019"])
        self.assertEqual(what.names([doc("mailerlite", "MailerLite", "The MailerLite plugin for WordPress is open."), doc("n/a", "Foo 2.1")]), ["mailerlite MailerLite WordPress", "Foo"])
        self.assertEqual(what.names([{}]), [])

    def test_the_name_on_the_button_is_found_again(self):
        self.assertEqual(what.use(doc("Microsoft", "Windows 10 Version 1809")), "Microsoft Windows")
        self.assertEqual(what.use(doc("Apache Software Foundation", "Apache ActiveMQ Broker")), "Apache ActiveMQ Broker")          # the listed title holds a word that the record does not
        self.assertEqual(what.use(doc("Forgejo", "Forgejo")), "Forgejo")
        self.assertIsNone(what.use({}))


class Project(unittest.TestCase):
    REF = ("https://github.com/lxsmnsyc/seroval/security/advisories/GHSA-aaaa-bbbb-cccc",)

    def test_the_words_of_the_project_are_quoted(self):
        text = said("lxsmnsyc", "seroval", refs=self.REF, found=repo("lxsmnsyc/seroval", "Stringify JS values :rocket:", kind="User"))
        self.assertEqual(text, "The project describes itself as: “Stringify JS values”. Its code stands on GitHub in the account of one person and 1,200 people have starred it there, under the MIT licence.")

    def test_a_line_that_only_repeats_the_name_is_no_explanation(self):
        text = said("Apache Software Foundation", "Apache Roller", found=repo("apache/roller", "Mirror of Apache Roller"))
        self.assertIn("No open list that we read explains it.", text)
        self.assertNotIn("Mirror", text)

    def test_a_repository_with_a_proof_of_concept_is_not_the_project(self):
        self.assertIsNone(what.repository(doc("D-Link", "DIR-823", refs=("https://github.com/finder/bugs/blob/main/dlink.md",))))
        self.assertEqual(what.repository(doc("Oracle Corporation", "OpenGrok")), "oracle/opengrok")

    def test_nothing_known_stays_short(self):
        self.assertEqual(said("Quantum", "CatDV"), "CatDV is a product of Quantum. No open list that we read explains it.")
        self.assertEqual(said("Kong Inc.", "Kong Mesh 2.1").count(".."), 0)
        self.assertIsNone(said("n/a", "Something"))
        self.assertIsNone(what.describe({}, {}))


if __name__ == "__main__":
    unittest.main()
