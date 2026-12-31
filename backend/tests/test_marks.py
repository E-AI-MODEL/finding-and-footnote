"""The publisher's mark "known exploited", ranges that hold no version, and changes in bulk. Shapes and dates are those of real records of December 2026. No network."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_early as E
import test_inquiry as Q
from world import World
from ngbse.public_transport import ApiReply
from sil_explorer import early, external_sources as X, fixes, marks, story, versions
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate

REF = "2026-12-25"


def record(cve="CVE-2026-95606", tag=True, published="2026-10-07T17:07:23.189Z", changed="2026-12-23T21:25:46.475Z", product="The Events Calendar", by="Patchstack", versions_=None, text="A flaw.", score=9.8):
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "assignerShortName": by, "datePublished": published, "dateUpdated": changed},
            "containers": {"cna": {"providerMetadata": {"shortName": by, "dateUpdated": changed}, "descriptions": [{"lang": "en", "value": text}], **({"tags": [marks.TAG, "x_open-source"]} if tag else {}),
                                   "metrics": [{"cvssV3_1": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": score, "baseSeverity": "CRITICAL"}}],
                                   "affected": [{"vendor": f"{product} Inc", "product": product, "versions": versions_ or [{"version": "0", "lessThanOrEqual": "6.17.4", "status": "affected", "versionType": "custom", "changes": [{"at": "6.17.4.1", "status": "unaffected"}]}]}]},
                           "adp": [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": {"type": "ssvc", "content": {"timestamp": "2026-10-07T17:49:44.608617Z", "options": [{"Exploitation": "none"}, {"Automatable": "yes"}]}}}]}]}}


def news(docs, held=(), asked=(), feed=True):
    """What the news says about these records: {record: [older version, newer version]}."""
    seen = {cve: [(d["cveMetadata"]["dateUpdated"].replace("Z", "+00:00"), d, "a" * 64, "https://cveawg.mitre.org/x") for d in found] for cve, found in docs.items()}
    others = ({i: {"previdian": day} for i, day in dict(held).items()}, "b" * 64)
    kev = {"dateReleased": f"{REF}T10:00:00Z", "vulnerabilities": []} if feed else None
    state = {"attempts": {}, "observations": {}}
    with patch.object(fixes, "_versions", return_value=seen), patch.object(early, "lists", return_value=others), patch.object(early, "guide", return_value=({}, None)), patch.object(early, "heard", return_value={}), \
            patch.object(fixes, "_captured", return_value=(kev, "c" * 64 if feed else None)):
        return fixes.report(state, "", asked)


class Mark(unittest.TestCase):
    def test_a_mark_that_was_just_set_is_news_and_the_publisher_says_it(self):
        [n] = news({"CVE-2026-95606": [record(tag=False, changed="2026-10-07T17:49:58.857Z"), record()]}, {"CVE-2026-95606": "2026-12-23"})
        self.assertEqual(n["title"], "Now marked as used in attacks: a vulnerability in The Events Calendar. CISA's list of 25 December 2026 does not have it.")
        self.assertIn("On 23 December 2026 it marked the record as known to be exploited.", n["happened"])
        self.assertTrue(n["said"].startswith("Patchstack says so, with a mark in the record. It does not say how it knows"))
        self.assertIn("that is no second source", n["said"])          # Previdian follows the mark within minutes
        self.assertEqual((n["level"], n["steps"][0]["at"][:10], n["trail"][0]["name"]), ("early", "2026-12-23", "Patchstack"))
        self.assertNotIn("not the record", n["said"] + n["happened"])

    def test_a_mark_that_has_stood_there_is_no_news(self):
        old = record(changed="2026-10-09T10:00:00.000Z")
        self.assertEqual(news({"CVE-2026-95606": [old, record()]}), [])          # changed again, but the mark was there before
        self.assertEqual(news({"CVE-2026-95606": [record()]}), [])               # nothing shows when it came
        [n] = news({"CVE-2026-95606": [record()]}, asked=["CVE-2026-95606"])     # somebody who asks about this record gets the answer
        self.assertIn("It was last changed on 23 December 2026.", n["happened"])          # and no day for the mark itself
        self.assertNotIn("Now marked", n["title"])

    def test_a_new_record_with_the_mark_is_news(self):
        [n] = news({"CVE-2026-1": [record("CVE-2026-1", published="2026-12-22T09:00:00.000Z", changed="2026-12-22T09:00:00.000Z")]})
        self.assertTrue(n["title"].startswith("Marked as used in attacks: "))

    def test_marks_that_were_set_together_are_one_item(self):
        names = ["LayerSlider", "TablePress", "XStore", "CozyStay"]
        docs = {f"CVE-2026-{i}": [record(f"CVE-2026-{i}", tag=False, changed="2026-10-08T10:00:00.000Z", product=p), record(f"CVE-2026-{i}", changed=f"2026-12-21T11:{5 + 3 * i:02}:23.000Z", product=p)] for i, p in enumerate(names)}
        [n] = news(docs)
        self.assertEqual(len(n["records"]), 4)
        self.assertIn("marked 4 records as known to be exploited, within 9 minutes of each other on 21 December 2026", n["happened"])
        self.assertIn("can be a list that was brought up to date", n["happened"])
        self.assertEqual((n["do"], n["what"], n["use"], n["trail"][2]["value"]), ("Check whether you use one of these. Each record names its own fixed version.", None, None, "See each record"))
        self.assertTrue(n["impact"].startswith("About CVE-2026-0, the heaviest: "))
        two = dict(list(docs.items())[:2])
        self.assertEqual(len(news(two)), 2)          # two are not a change in bulk

    def test_the_note_of_cisa_has_its_day_and_is_not_its_list(self):
        [n] = news({"CVE-2026-95606": [record(tag=False, changed="2026-10-07T17:49:58.857Z"), record()]})
        self.assertIn("CISA noted on 7 October 2026 that attackers can automate the attack.", n["impact"])
        self.assertIn(("CISA's note in the record", "Is of 7 October 2026 and mentions no attacks."), [(p["publisher"], p["text"]) for p in n["behind"]])
        files = [p["file"] for p in n["behind"] if p["publisher"].startswith("CISA's list")]
        self.assertEqual(files, [early.KEV_FILE])
        self.assertFalse(any("does not hold" in s["text"] for s in n["steps"]))          # told once

    def test_the_words_of_the_record_go_before_its_mark(self):
        doc = record(text="This flaw is exploited in the wild.", published="2026-12-23T10:00:00.000Z")
        self.assertIs(early.sign("CVE-2026-95606", doc)[1], True)
        self.assertEqual(early.sign("CVE-2026-95606", record())[1], "mark")
        self.assertIsNone(early.sign("CVE-2026-95606", record(tag=False)))


class Copy(unittest.TestCase):
    def test_nvd_is_named_only_when_its_copy_was_read_and_is_silent(self):
        state = lambda sha: {"observations": {"o": {"record": "CVE-1", "field": "vuln_status", "value": "Deferred", "version_at": "2026-12-23", "locator": f"https://nvd.nist.gov/x#sha256={sha}"}}}      # noqa: E731
        with tempfile.TemporaryDirectory() as tmp:
            for name, body, said in (("a" * 64, b'{"cveTags": []}', 1), ("b" * 64, b'{"cveTags": ["x_known-exploited-vulnerability"]}', 0)):
                (Path(tmp) / f"{name}.bin").write_bytes(body)
                self.assertEqual(len(early._unmarked(state(name), "CVE-1", tmp)), said)
            self.assertEqual(early._unmarked(state("c" * 64), "CVE-1", tmp), [])          # not kept, so nothing is said
            self.assertEqual(early._unmarked({"observations": {}}, "CVE-1", tmp), [])


class OneRecord(unittest.TestCase):
    def test_a_trace_of_one_cve_knows_what_the_news_knows(self):
        """Signal Trace once told that a product entry had changed, and not that the record was marked as exploited."""
        asked = []

        class Traced(World):
            def __call__(self, method, host, path, *, params=(), **kw):
                if host == "vulnerability.circl.lu":
                    assert X.allowed(host, path, params), params
                    asked.append(dict(params))
                    return self.ok({"data": [{"vulnerability": {"vulnId": "CVE-2026-95606"}, "status": {"exploited": True}, "timestamps": {"first_seen_at": "2026-12-23T21:50:19+00:00"}, "evidence": [{"source": "previdian"}]}]})
                if host == "cveawg.mitre.org":
                    return self.ok(record())
                if host == "www.cisa.gov":
                    return self.ok({"title": "x", "catalogVersion": "1", "dateReleased": "2026-12-23T17:48:00.000Z", "count": 0, "vulnerabilities": []})
                if host in {"api.github.com", "raw.githubusercontent.com"}:
                    return self.ok({"items": []} if path.startswith("/search/") else [], "application/json")
                return ApiReply("no_result", http_status=404)

        with tempfile.TemporaryDirectory() as tmp:
            p = QuestionPipeline(interpret("CVE-2026-95606"), Path(tmp) / "r", transport=Traced(issue_text=""), sleep=lambda s: None)
            p.run()
            f, report = validate(p.dir, build(p, final=True, run_id="r1"), p.cfg["lineage_edges"], final=True)
        self.assertIsNotNone(f, report)
        self.assertEqual(asked, [{"vuln_id": "CVE-2026-95606", "per_page": 100}])
        self.assertIn("marked as used in attacks: a vulnerability in The Events Calendar", f["fixes"][0]["title"])

    def test_only_one_record_or_one_day_can_be_asked(self):
        ok = lambda *q: X.allowed("vulnerability.circl.lu", "/api/kev/", q)      # noqa: E731
        self.assertTrue(ok(("vuln_id", "CVE-2026-95606"), ("per_page", 100)))
        for q in ([("vuln_id", "x"), ("per_page", 100)], [("vuln_id", "CVE-2026-95606"), ("per_page", 1000)], [("author", "x"), ("per_page", 100)]):
            self.assertFalse(ok(*q), q)


CHROME = [{"version": "159.0.8154.58", "lessThan": "159.0.8154.58", "status": "affected", "versionType": "custom"}]


class Hollow(unittest.TestCase):
    def chrome(self, end, text, day, cve="CVE-2026-141841"):
        return record(cve, tag=False, by="Chrome", product="Chrome", published="2026-12-08T23:45:41.822Z", changed=f"{day}T23:01:57.025Z", text=text, versions_=[{**CHROME[0], "version": end, "lessThan": end}])

    def test_the_text_of_the_record_says_which_versions_are_meant(self):
        doc = record(product="Chrome", versions_=CHROME, text="Out of bounds write in ANGLE in Google Chrome on on Android prior to 159.0.8154.58 allowed code.")
        [entry] = fixes.affected(doc)
        self.assertEqual([fixes.status(entry, v)[0] for v in ("150.0.1.1", "159.0.8154.57", "159.0.8154.58")], ["affected", "affected", "unknown"])
        [line] = versions.listed([doc])
        self.assertEqual((line["product"], line["clear"], line["rows"][0]["from"]), ("Chrome on Android", True, "0"))          # for that system alone, as the text says

    def test_without_the_text_nothing_is_guessed(self):
        for text in ("A flaw in Chrome.", "Fixed before 159.0.8154.580.", "A flaw prior to 158.0.1.1."):
            doc = record(product="Chrome", versions_=CHROME, text=text)
            [entry] = fixes.affected(doc)
            self.assertIsNone(fixes.status(entry, "150.0.1.1")[0], text)
            self.assertFalse(versions.listed([doc])[0]["clear"], text)
        self.assertEqual(fixes.ends(fixes.affected(doc)[0]), ["159.0.8154.58"])

    def test_ordinary_ranges_stay_as_they_are(self):
        doc = record(text="Affected prior to 2.0.", versions_=[{"version": "1.0", "lessThan": "2.0", "status": "affected"}])
        self.assertEqual(fixes.affected(doc), doc["containers"]["cna"]["affected"])

    def test_a_fix_that_moved_is_news_and_told_once(self):
        """On 23 December 2026 Chrome moved the first fixed version of several records from 158 to 159 within a minute."""
        old, new = "158.0.8127.107", "159.0.8154.58"
        docs = {f"CVE-2026-{i}": [self.chrome(old, f"A flaw in Google Chrome prior to {old}.", "2026-12-09", f"CVE-2026-{i}"), self.chrome(new, f"A flaw in Google Chrome prior to {new}.", "2026-12-23", f"CVE-2026-{i}")] for i in (131081, 141833, 131012)}
        [n] = news(docs)
        self.assertEqual(n["title"], "Updated Chrome to 158.0.8127.107? It is still affected by at least 3 vulnerabilities.")
        self.assertEqual((len(n["records"]), len(n["affected"]), n["trail"][2]["value"]), (3, 3, new))
        self.assertIn("Read to the letter it holds no version", n["behind"][-1]["text"])
        alone = copy.deepcopy(dict(list(docs.items())[:1]))
        for d, v in zip(next(iter(alone.values())), (old, new)):
            d["containers"]["cna"]["descriptions"][0]["value"] = f"A flaw in Google Chrome on Android prior to {v}."
        self.assertEqual(news(alone)[0]["title"], "Updated Chrome on Android to 158.0.8127.107? It is still affected by CVE-2026-131081.")

    def test_a_story_is_readable_and_never_says_that_nothing_is_known(self):
        self.assertEqual(story._versions([["listed_open", ["from 158.0.1.1 and before 158.0.1.1", "from 1.0 and before 1.05", "3.1"]]]), ["before 158.0.1.1", "from 1.0 and before 1.05", "3.1"])


class Together(unittest.TestCase):
    def row(self, n, at, name="Chrome", before="158.0.1.1", after="159.0.1.1"):
        says = lambda v: [("listed_open", [f"from {v} and before {v}"])]      # noqa: E731
        return {"record": f"CVE-2026-{n}", "without_version": [], "versions_read": 2, "steps": [
            {"at": "2026-12-01T00:00:00+00:00", "state": "PUBLISHED", "was": None, "url": "u", "capture": "a" * 64, "changes": [], "packages": 1, "says": [{"name": name, "says": says(before)}]},
            {"at": at, "state": "PUBLISHED", "was": "PUBLISHED", "url": "u", "capture": f"{n:064d}", "packages": 1, "says": [{"name": name, "says": says(after)}], "changes": [{"kind": "other_versions", "name": name, "before": says(before), "after": says(after)}]}]}

    def told(self, rows):
        with patch("sil_explorer.inquiry.severity_context", return_value=[]):
            return story.tell(rows, {"observations": {}, "sources": {}}, lambda oid: "")

    def test_records_that_changed_together_are_one_story(self):
        [s] = self.told([self.row(n, f"2026-12-23T23:0{n}:00+00:00") for n in (1, 2, 3)])
        self.assertEqual(s["title"], "3 CVE records of Chrome changed their affected versions, within 2 minutes.")
        self.assertEqual((s["records"], len(s["steps"])), (["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"], 3))
        self.assertEqual(s["steps"][0]["text"], "CVE-2026-1: Chrome: before 158.0.1.1 became before 159.0.1.1.")
        self.assertIn("starts and ends at 159.0.1.1", s["means"])

    def test_what_is_far_apart_or_about_something_else_stays_apart(self):
        self.assertEqual(len(self.told([self.row(1, "2026-12-23T23:01:00+00:00"), self.row(2, "2026-12-23T23:02:00+00:00")])), 2)
        self.assertEqual(len(self.told([self.row(n, f"2026-12-2{n}T23:01:00+00:00") for n in (1, 2, 3)])), 3)
        self.assertEqual(len(self.told([self.row(n, "2026-12-23T23:01:00+00:00", name=f"P{n}") for n in (1, 2, 3)])), 3)

    def test_one_publisher_that_rewrote_the_ranges_of_several_products_is_one_story(self):
        """Four records of VulnCheck, changed within four seconds on 25 December 2026, were told as four separate changes."""
        real = [("136915", "24.521", "hortusfox-web", "up to 6.4", "before 6.5"), ("136916", "25.810", "hortusfox-web", "up to 6.4", "before 6.5"),
                ("145083", "27.113", "MONAI", "up to 1.5.2", "before 1.6.1"), ("149508", "28.423", "uv", "from 0.1.29 up to 0.13.9", "from 0.1.29 and before 0.13.10")]
        rows = []
        for n, at, name, before, after in real:
            row = self.row(int(n), f"2026-12-25T12:30:{at}000+00:00", name=name)
            row["steps"][0]["says"] = [{"name": name, "says": [("listed", [before])]}]
            row["steps"][1].update(says=[{"name": name, "says": [("listed", [after])]}], changes=[{"kind": "other_versions", "name": name, "before": [("listed", [before])], "after": [("listed", [after])]}])
            rows.append(row)
        def tell(authors):
            observations = {f"obs:{i}": {"record": r["record"], "field": "assigner", "value": who} for i, (r, who) in enumerate(zip(rows, authors))}
            with patch("sil_explorer.inquiry.severity_context", return_value=[]):
                return story.tell(rows, {"observations": observations, "sources": {}}, lambda oid: "")
        [s] = tell(["VulnCheck"] * 4)
        self.assertEqual(s["title"], "4 CVE records of VulnCheck changed their affected versions in the same way: “up to” became “before”, within 1 minute.")
        self.assertEqual(len(s["steps"]), 4)
        self.assertIn("hortusfox-web, MONAI and uv", s["means"])
        self.assertEqual(len(tell(["VulnCheck", "VulnCheck", "Other", "Another"])), 4)
        asked = story.ask_once([{"record": r["record"], "subject": "versions", "text": "Why was it changed?"} for r in rows], [s])
        self.assertEqual(len(asked), 1)
        self.assertTrue(all(r["record"] in asked[0]["text"] for r in rows))

    def test_a_rejected_record_is_called_that(self):
        row = self.row(1, "2026-12-23T23:01:00+00:00")
        row["steps"][1].update(state="REJECTED", says=[], changes=[{"kind": "removed", "name": "Chrome", "before": [], "after": []}])
        [s] = self.told([row])
        self.assertEqual(s["title"], "The CVE record of CVE-2026-1 was rejected on 23 December 2026.")
        self.assertIn("should not be used any more", s["means"])

    def test_two_long_lists_show_what_differs(self):
        self.assertEqual(story._swap(["1", "2", "3", "4"], ["1", "2", "3", "5"]), "4 became 5; 3 lines stayed the same")
        self.assertEqual(story._swap(["1"], ["1", "2"]), "2 came in; 1 line stayed the same")


if __name__ == "__main__":
    unittest.main()
