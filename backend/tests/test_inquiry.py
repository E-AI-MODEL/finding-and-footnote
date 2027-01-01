import copy
import json
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_sil_explorer import World, CVE, REF
from world import OLD, NEW
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate
from sil_explorer.inquiry import candidates, digest, target_of


def kev_questions(rows):
    """Isolate the KEV trigger with captured-copy observations, not live sources."""
    observations, sources, evidence, comparisons = {}, {}, [], []
    for n, (record, added, version, publisher) in enumerate(rows):
        oid, sid, ref = f"obs:{n}", f"source:{n}", f"ev:{n}"
        sources[sid] = {"reference": f"https://example.org/{publisher}/{n}", "origin": publisher}
        observations[oid] = {"record": record, "field": "date_added", "value": added, "version_at": version, "source_id": sid}
        evidence.append({"observation": oid, "ref": ref, "record": record, "field": "date_added"})
        comparisons.append({"id": f"c:{n}", "record": record, "kind": "plain", "field": "date_added",
                            "panels": [{"evidence_ref": ref}], "sil_classification": None})
    snapshot = {"state": {"observations": observations, "sources": sources, "seed_candidates": {}, "attempts": {}}}
    finding = {"evidence": evidence, "comparisons": comparisons}
    result = {"window": {"window_start_utc": "2030-01-24T00:00:00Z", "reference_utc": "2030-01-26T12:00:00Z"}}
    with patch("sil_explorer.inquiry.detect", return_value=[]), patch("sil_explorer.inquiry.N.questions", return_value=[]), \
         patch("sil_explorer.inquiry.once_per_file", return_value={}), patch("sil_explorer.inquiry.receivers.chains", return_value=[]), \
         patch("sil_explorer.inquiry.same_base", return_value=False), patch("sil_explorer.inquiry.effective", return_value="equal"):
        return candidates(snapshot, result, finding, "/unused")


class DiscoveryWorld(World):
    def __call__(self, method, host, path, **kw):
        if host == "api.github.com" and path == "/repos/cisagov/kev-data/commits" and "since" in dict(kw.get("params", ())):
            return self.ok([{"sha": NEW, "commit": {"committer": {"date": "2030-01-25T08:00:00Z"}, "message": "Updated"}},
                            {"sha": OLD, "commit": {"committer": {"date": "2030-01-24T08:00:00Z"}, "message": "Previous"}}])
        return super().__call__(method, host, path, **kw)


def inquiry_run(tmp, world=None):
    scope = dict(interpret("recent changes"), mode="inquiry", keywords=[], window_days=3)
    p = QuestionPipeline(scope, Path(tmp)/"inquiry", transport=world or DiscoveryWorld(), reference=REF, sleep=lambda _: None)
    p.run()
    raw = build(p, final=True, run_id="i"*32)
    f, report = validate(p.dir, copy.deepcopy(raw), p.cfg["lineage_edges"], final=True)
    return p, raw, f, report


class InquiryTests(unittest.TestCase):
    def test_kev_copies_share_one_question_with_every_evidence_link(self):
        rows = [(CVE, "2030-01-24", f"2030-01-{day}T08:00:00Z", publisher)
                for day, publisher in ((24, "cisa"), (25, "cisa"), (26, "kev-mirror"))]
        # This is a producer rule in every run, independent of input order.
        for ordered in (rows, list(reversed(rows))):
            questions = kev_questions(ordered)
            self.assertEqual(len(questions), 1)
            q = questions[0]
            self.assertEqual(q["basis_ids"], ["obs:0", "obs:1", "obs:2"])
            self.assertEqual(q["evidence_refs"], ["ev:0", "ev:1", "ev:2"])
            self.assertEqual(q["comparison_ids"], ["c:0", "c:1", "c:2"])
            self.assertEqual(q["evidence_status_now"], "documents_compared")
            self.assertEqual(q["status"], "open")
            self.assertFalse(q["loss_claimed"])

    def test_kev_different_vulnerabilities_and_addition_dates_stay_separate(self):
        rows = [(CVE, "2030-01-24", "2030-01-26T08:00:00Z", "cisa"),
                (CVE, "2030-01-25", "2030-01-26T08:00:00Z", "cisa"),
                ("CVE-2030-99999", "2030-01-24", "2030-01-26T08:00:00Z", "cisa"),
                (CVE, "2030-01-20", "2030-01-26T08:00:00Z", "cisa")]
        questions = kev_questions(rows)
        self.assertEqual(len(questions), 3)
        self.assertEqual(sorted(q["basis_ids"] for q in questions), [["obs:0"], ["obs:1"], ["obs:2"]])
        self.assertEqual(len({q["id"] for q in questions}), 3)

    def test_validated_discovery_keeps_the_basis_of_all_kev_copies(self):
        world = DiscoveryWorld()
        for entry in world.kev.values():
            entry["dateAdded"] = "2030-01-24"
        with tempfile.TemporaryDirectory() as tmp:
            p, _, finding, report = inquiry_run(tmp, world)
            self.assertIsNotNone(finding, report)
            questions = [q for q in finding["inquiry"]["inquiries"] if q["origin"] == "new_kev"]
            self.assertEqual(len(questions), 1)
            q = questions[0]
            state = p.ledger.read()["state"]
            basis = {oid for oid, o in state["observations"].items()
                     if o["record"] == CVE and o["field"] == "date_added" and o["value"] == "2030-01-24"}
            self.assertGreater(len(basis), 1)
            self.assertEqual(set(q["basis_ids"]), basis)
            exported = [e for e in finding["evidence"] if e["observation"] in basis]
            self.assertEqual(set(q["evidence_refs"]), {e["ref"] for e in exported})
            self.assertFalse(q["loss_claimed"])

    def test_a_batch_of_http_references_has_one_place(self):
        places = {target_of(f"WEB http://www.openwall.com/lists/oss-security/2026/12/24/{n}") for n in (16, 17, 18)}
        self.assertEqual(places, {"www.openwall.com/lists/oss-security"})
        self.assertIsNone(target_of("WEB ftp://example.org/x"))

    def test_native_discovery_and_verified_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            p, raw, f, report = inquiry_run(tmp)
            self.assertIsNotNone(f, report)
            self.assertTrue(report["run_checks"]["ok"])
            r = f["inquiry"]
            self.assertGreater(r["candidates"], 0)
            self.assertEqual(r["candidates"], r["evaluated"]+r["omitted_by_budget"])
            self.assertEqual(r["request_limit"], 215)
            self.assertLessEqual(r["requests"], 215)
            self.assertEqual(r["sha256"], digest({k:v for k,v in r.items() if k != "sha256"}))
            self.assertEqual(f["scope"]["window_days"], 3)
            self.assertTrue(all(not q["loss_claimed"] and q["status"] == "open" for q in r["inquiries"]))
            native = p.ledger.read()["state"]
            self.assertTrue(any(i["origin_id"] in native["gaps"] for i in r["inquiries"]))
            self.assertTrue(all(ref in {e["ref"] for e in f["evidence"]} for q in r["inquiries"] for ref in q["evidence_refs"]))
            # Builder-supplied inquiry data does not become an authenticated result.
            mutated = copy.deepcopy(raw)
            mutated["inquiry"] = r | {"sha256": "0" * 64}
            again, report = validate(p.dir, mutated, p.cfg["lineage_edges"], final=True)
            self.assertEqual(again["inquiry"], r)

    def test_limit_has_explicit_deferred_candidates(self):
        with tempfile.TemporaryDirectory() as tmp, patch("sil_explorer.inquiry.LIMIT", 1):
            _, _, f, report = inquiry_run(tmp)
            self.assertIsNotNone(f, report)
            r = f["inquiry"]
            self.assertEqual(r["evaluated"], 1)
            self.assertGreater(r["omitted_by_budget"], 0)
            self.assertEqual(len(r["deferred"]), r["omitted_by_budget"])
            self.assertEqual(len({i["id"] for i in r["inquiries"]+r["deferred"]}), r["candidates"])

    def test_no_arbitrary_inquiry_window(self):
        for days, hours in ((90, None), (2, None), (1, 0), (1, 24), (1, True), (1, 1.5), (3, 12)):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                QuestionPipeline(dict(interpret("recent changes"), mode="inquiry", window_days=days, window_hours=hours), Path(tmp)/"r", transport=World())

    def test_hourly_discovery_bounds(self):
        for hours in range(1, 25):
            with self.subTest(hours=hours), tempfile.TemporaryDirectory() as tmp:
                p = QuestionPipeline(dict(interpret("recent changes"), mode="inquiry", keywords=[],
                                          window_days=1, window_hours=hours if hours < 24 else None),
                                     Path(tmp)/"run", transport=DiscoveryWorld(), reference=REF, sleep=lambda _: None)
                self.assertEqual((p.window.reference - p.window.start).total_seconds(), 3600 * hours)

    def test_twelve_hours_are_twelve_hours_in_every_request(self):
        asked = []

        class Watch(DiscoveryWorld):
            def __call__(self, method, host, path, **kw):
                asked.extend((k, v) for k, v in kw.get("params", ()) if k in {"since", "lastModStartDate"})
                return super().__call__(method, host, path, **kw)
        with tempfile.TemporaryDirectory() as tmp:
            p = QuestionPipeline(dict(interpret("recent changes"), mode="inquiry", keywords=[], window_days=1, window_hours=12),
                                 Path(tmp)/"inquiry", transport=Watch(), reference=REF, sleep=lambda _: None)
            p.run()
            f, report = validate(p.dir, build(p, final=True, run_id="i"*32), p.cfg["lineage_edges"], final=True)
            self.assertIsNotNone(f, report)
            self.assertEqual((f["scope"]["window_days"], f["scope"]["window_hours"]), (1, 12))
            self.assertIn("last 12 hours", f["conclusion"]["reach"])
        self.assertTrue(any(k == "since" for k, _ in asked) and any(k == "lastModStartDate" for k, _ in asked))
        self.assertEqual({v[:19] for _, v in asked}, {"2030-01-26T00:00:00"})       # the reference time is 12:00
