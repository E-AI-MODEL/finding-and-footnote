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
from sil_explorer.inquiry import digest, target_of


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
        for days, hours in ((90, None), (1, None), (1, 6), (3, 12)):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                QuestionPipeline(dict(interpret("recent changes"), mode="inquiry", window_days=days, window_hours=hours), Path(tmp)/"r", transport=World())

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
