"""Who takes a vulnerability up after the records: scanner data, public checks and detection rules. Invented values, no network."""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from world import CVE, World
from ngbse.public_transport import ApiReply
from sil_explorer import receivers as R
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline, guarded_transport
from sil_explorer.public import build
from sil_explorer.validate import validate

REF = datetime(2030, 1, 26, 12, 0, tzinfo=timezone.utc)
C1, C2 = "3" * 40, "4" * 40
BEFORE, AFTER = "2030-01-02T00:00:00Z", "2030-01-20T08:00:00Z"
FILE = R.scanner_path(CVE)


def scanner_file(end, built, ident=CVE, start="3.0.0"):
    return {"_annotation": {"cve_id": ident, "modified": built, "published": BEFORE, "reason": "Added CPE configurations because not yet analyzed by NVD."},
            "cve": {"configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:ex:widget:*:*:*:*:*:*:*:*", "versionStartIncluding": start, "versionEndExcluding": end, "vulnerable": True}]}]}]}}


def proposal(repo="SigmaHQ/sigma", number=7, title=f"new: Widget exploitation ({CVE})", body="", opened="2030-01-05T09:00:00Z", merged=None, labels=("Rules",), kind="User", state="open"):
    return {"html_url": f"https://github.com/{repo}/pull/{number}", "title": title, "body": body, "created_at": opened, "state": "closed" if merged else state, "comments": 0,
            "labels": [{"name": n} for n in labels], "user": {"login": "someone", "type": kind}, "pull_request": {"merged_at": merged}}


class ReceiverWorld(World):
    """The maker raised the fixed version from 3.0.24 to 3.0.25 on 20 January."""

    def __init__(self, scanner=None, rules=(), checks=(), ends=("3.0.24", "3.0.25"), start="3.0.0", listed=True, **kw):
        super().__init__(issue_text="Nothing.", **kw)
        self.scanner, self.rules, self.checks, self.ends, self.first, self.listed = scanner, list(rules), list(checks), ends, start, listed

    def record(self, later):
        end = self.ends[later]
        return {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED", "assignerShortName": "ex", "datePublished": "2030-01-01T00:00:00Z", "dateUpdated": AFTER if later else BEFORE},
                "containers": {"cna": {"providerMetadata": {"shortName": "ex"}, "affected": [{"vendor": "Ex", "product": "Widget", "defaultStatus": "unaffected", "versions": [
                    {"version": self.first, "lessThan": end, "status": "affected", "versionType": "semver"}]}]}}}

    def __call__(self, method, host, path, *, params=(), **kw):
        q = dict(params)
        if path == "/repos/CVEProject/cvelistV5/commits":
            self.calls.append((method, host, path))
            return self.ok([{"sha": s, "commit": {"committer": {"date": at}, "message": "update"}} for s, at in ((C2, AFTER), (C1, BEFORE)) if at <= q.get("until", "9")])
        if path.endswith(f"/{CVE}.json") and "cvelistV5" in path:
            return self.ok(self.record(C2 in path), "text/plain")
        if host == "cveawg.mitre.org":
            return self.ok(self.record(True))
        if path == FILE:
            self.calls.append((method, host, path))
            return self.ok(self.scanner, "text/plain") if self.scanner else ApiReply("no_result", http_status=404)
        if path == f"/repos/{R.CHECK_REPO}/commits":
            self.calls.append((method, host, path + "?" + q["path"]))
            return self.ok([{"sha": "5" * 40, "commit": {"committer": {"date": at}, "message": "x"}} for at in self.checks])
        if path == "/search/issues" and "repo:SigmaHQ/sigma" in q["q"]:
            self.calls.append((method, host, path + "?" + q["q"]))
            return self.ok({"total_count": len(self.rules), "items": self.rules})
        if host == "www.cisa.gov" and not self.listed:
            return self.ok({"catalogVersion": "x", "dateReleased": "2030-01-25T08:00:00Z", "vulnerabilities": [{"cveID": "CVE-2030-1", "dateAdded": "2030-01-01"}]})
        return super().__call__(method, host, path, params=params, **kw)


def run(world, question=CVE, scope=None):
    with tempfile.TemporaryDirectory() as tmp:
        p = QuestionPipeline(scope or interpret(question), Path(tmp) / "run", transport=world, reference=REF, sleep=lambda s: None)
        p.run()
        f, report = validate(p.dir, build(p, final=True, run_id="a" * 32), p.cfg["lineage_edges"], final=True)
        assert f is not None, report
        p.replayed = p.ledger.read()["state"]
        return p, f


def chain(f, subject):
    return next((c for c in f["chains"] if c["subject"] == subject), None)


def scanner(f):
    return next(s for s in chain(f, "versions")["stations"] if s["publisher"] == R.SCANNER_NAME)


class ScannerTests(unittest.TestCase):
    def test_a_file_from_before_the_correction_takes_an_affected_version_for_repaired(self):
        p, f = run(ReceiverWorld(scanner_file("3.0.24", BEFORE)))
        s = scanner(f)
        self.assertEqual((s["function"], s["state"], s["version_at"][:10]), ("N10", "stopped", "2030-01-02"))
        self.assertIn("still takes 3.0.24 for repaired", chain(f, "versions")["title"])
        # The question was the seed of the change itself, so it stands in the journal under the gap that the engine recorded.
        state = p.replayed
        [attempt] = [a for a in state["attempts"].values() if str(a["query"]).startswith("Scanner version data")]
        self.assertEqual(state["gaps"][state["seeds"][attempt["seed_id"]]["gap_id"]]["type"], "temporal_change")

    def test_an_old_range_that_still_counts_the_repaired_version(self):
        _, f = run(ReceiverWorld(scanner_file("4.0.0", BEFORE), ends=("4.0.0", "3.0.25")))
        self.assertIn("still counts 3.0.25 as vulnerable", chain(f, "versions")["title"])

    def test_what_the_old_data_means_is_never_cut_off(self):
        class Many(ReceiverWorld):
            def record(self, later):
                doc = super().record(later)
                doc["containers"]["cna"]["affected"][0]["versions"] += [{"version": f"{n}.0.0", "lessThan": f"{n}.1.{later}", "status": "affected", "versionType": "semver"} for n in range(5, 15)]
                return doc
        title = chain(run(Many(scanner_file("3.0.24", BEFORE)))[1], "versions")["title"]
        self.assertTrue(title.endswith("still takes 3.0.24 for repaired."), title)

    def test_a_file_built_after_the_correction(self):
        self.assertEqual(scanner(run(ReceiverWorld(scanner_file("3.0.25", AFTER)))[1])["state"], "followed")
        self.assertEqual(scanner(run(ReceiverWorld(scanner_file("3.0.26", AFTER)))[1])["state"], "third_value")

    def test_no_file_and_a_file_about_another_record_say_nothing(self):
        for file in (None, scanner_file("3.0.24", BEFORE, ident=CVE + "9"), {"cve": {}}):
            _, f = run(ReceiverWorld(file))
            self.assertNotIn(R.SCANNER_NAME, [s["publisher"] for s in chain(f, "versions")["stations"]])

    def test_without_a_changed_version_list_the_file_is_not_asked(self):
        w = ReceiverWorld(scanner_file("3.0.24", BEFORE), ends=("3.0.24", "3.0.24"))
        run(w)
        self.assertNotIn(FILE, [c[2] for c in w.calls])

    def test_only_the_exact_file_of_a_record_passes(self):
        self.assertTrue(R.scanner_allowed(FILE))
        for path in (FILE.replace("/2030/", "/2029/"), FILE.replace("data/", ""), FILE + ".bak", f"/{R.SCANNER_REPO}/main/README.md"):
            self.assertFalse(R.scanner_allowed(path))
            self.assertEqual(guarded_transport("GET", "raw.githubusercontent.com", path).status, "blocked")
        self.assertFalse(R.scanner_allowed(FILE, (("q", "x"),)))

    def test_a_range_without_a_version_is_named_as_such(self):
        _, f = run(ReceiverWorld(scanner_file("3.0.24", BEFORE), ends=("3.0.24", "3.0.0")))
        self.assertIn("holds no version", chain(f, "versions")["title"])
        self.assertNotIn("3.0.0 up to 3.0.0", json.dumps(f["chains"]))


class RuleTests(unittest.TestCase):
    def test_a_second_page_for_one_cve_has_its_own_capture_and_a_visible_limit(self):
        class Pages(ReceiverWorld):
            def __call__(self, method, host, path, *, params=(), **kw):
                q = dict(params)
                if path == "/search/issues" and "repo:SigmaHQ/sigma" in q["q"]:
                    page = q.get("page", 1)
                    pages.append(page)
                    items = [proposal(number=3, title="new: something unrelated")] * 100
                    if page == 2:
                        items[0] = proposal(number=42)
                    return self.ok({"total_count": 220, "items": items, "incomplete_results": False})
                return super().__call__(method, host, path, params=params, **kw)

        pages = []
        p, f = run(Pages())
        self.assertEqual(pages, [1, 2])
        self.assertTrue(any(s["url"].endswith("/pull/42") for s in chain(f, "detection")["stations"]))
        self.assertTrue(any("only 200" in n.get("detail", "") for n in p.negatives))

    def test_rules_and_a_check_next_to_the_day_of_the_list(self):
        _, f = run(ReceiverWorld(rules=[proposal(), proposal("elastic/detection-rules", 8, "[New] Widget", f"About {CVE}", "2030-01-06T09:00:00Z", "2030-01-07T09:00:00Z", ("Rule: New",))],
                                 checks=["2030-01-08T09:00:00Z", "2030-01-04T09:00:00Z"]))
        c = chain(f, "detection")
        self.assertEqual([s["function"] for s in c["stations"]], ["N05", "N08", "N10", "N13", "N13"])
        self.assertIn("earliest proposal found is of 5 January 2030, 4 days after CISA listed it", c["title"])
        self.assertIn("Exists since 4 January 2030", c["stations"][2]["value"])
        self.assertIn("not taken in yet", c["stations"][3]["value"])
        self.assertIn("taken in on 7 January 2030", c["stations"][4]["value"])
        self.assertEqual(f.get("gold", []), [])
        self.assertTrue(c["missing"])

    def test_what_is_no_rule_is_left_out(self):
        many = " ".join(f"CVE-2030-{n}" for n in range(1000, 1010))
        for row in (proposal(title=f"Bump semver ({CVE})", labels=("dependencies",)), proposal(kind="Bot"), proposal(title=f"Docs about {CVE}", labels=()), proposal(title="Many rules", body=f"{CVE} {many}"),
                    proposal("someone/else"), proposal(opened=None), proposal(title="A rule", body=CVE + "9")):
            self.assertIsNone(chain(run(ReceiverWorld(rules=[row]))[1], "detection"))

    def test_a_full_page_of_versions_gives_no_first_day(self):
        _, f = run(ReceiverWorld(checks=["2030-01-04T09:00:00Z"] * R.PAGE))
        self.assertIn("Existed on 4 January 2030", json.dumps(chain(f, "detection")))

    def test_a_source_that_refuses_is_no_absence(self):
        p, f = run(ReceiverWorld(fail_paths={}, rules=[]))
        self.assertIsNone(chain(f, "detection"))

        class Limited(ReceiverWorld):
            def __call__(self, method, host, path, *, params=(), **kw):
                return ApiReply("rate_limited", http_status=429) if path == "/search/issues" else super().__call__(method, host, path, params=params, **kw)
        p, f = run(Limited())
        self.assertEqual({t["status"] for t in p.trace if t["task"] == "detections" and t["route"] == "rules"}, {"rate_limited"})
        self.assertIsNone(chain(f, "detection"))

    def test_discovery_asks_the_window_and_then_the_whole_record(self):
        scope = {**interpret("last 7 days"), "mode": "inquiry", "identifiers": [], "focus": [], "keywords": [], "publishers": [], "window_days": 7}
        w = ReceiverWorld(rules=[proposal(opened="2030-01-24T09:00:00Z"), proposal(number=3)], listed=False)
        _, f = run(w, scope=scope)
        asked = [c[2] for c in w.calls if "repo:SigmaHQ/sigma" in c[2]]
        self.assertIn('"CVE-2030" created:>=2030-01-19', asked[0])
        self.assertIn(f'"{CVE}"', asked[1])
        [q] = [q for q in f["inquiry"]["inquiries"] if q["origin"] == "rule_before_list"]
        self.assertEqual(q["subject"], CVE)
        self.assertTrue(q["evidence_refs"])
        self.assertIn("Sigma proposed a rule for it from 5 January 2030", q["open_question"])


if __name__ == "__main__":
    unittest.main()
