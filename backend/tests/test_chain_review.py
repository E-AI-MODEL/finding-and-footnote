"""Cross-layer regressions on invented, local replies only."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from ngbse.public_transport import ApiReply
from sil_explorer import gold as G, carried, inquiry
from sil_explorer.pipeline import listing_priority
from sil_explorer.interpret import interpret
from test_gold import GoldWorld, checked, QuestionPipeline, chain_of, CVE
from test_origin import OriginWorld, run
from test_silence import SilentWorld, REF
from world import kev


class Older(QuestionPipeline):
    def finalize(self):
        raw, record, _ = self._kev_at({"sha": "c" * 40}, CVE)
        version = {"sha": "c" * 40, "date": "2030-01-02T08:00:00Z", "message": "Add"}
        rep = self._kev_rep(CVE, version, raw, record)
        self.finish(self.reserve(self.source(rep.reference, rep.publisher, rep.origin), "older version"), "observed", [rep])
        return super().finalize()


def timeline():
    world = GoldWorld()
    world.kev["c" * 40] = kev("2030-01-16")
    return checked(world, pipeline=Older)[0]


class ReviewTests(unittest.TestCase):
    def test_revision_history(self):
        f = timeline()
        c = chain_of(f, "deadline")
        by_id = {r["id"]: r for r in f["comparisons"]}
        steps = [[p["value"] for p in by_id[k]["panels"]] for k in c["comparison_ids"]]
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0][0], "2030-01-16")
        self.assertEqual(steps[0][1], steps[1][0])
        self.assertNotIn(steps[0][0], c["stations"][0]["value"])

    def test_incomplete_search_is_not_a_zero(self):
        class Incomplete(GoldWorld):
            def __call__(self, method, host, path, *, params=(), **kw):
                if path == "/search/issues" and dict(params).get("per_page") == 1:
                    return self.ok({"total_count": 0, "items": [], "incomplete_results": True})
                return super().__call__(method, host, path, params=params, **kw)
        f = checked(Incomplete())[0]
        self.assertNotIn("gold", f)
        self.assertIn("incomplete", chain_of(f, "deadline")["missing"])
        for bad in [{}, {"items": [{}]}, {"total_count": False}, {"total_count": -1}]:
            self.assertIsNone(G._count({"total_count": 0, "items": [], **({"incomplete_results": False} if bad else {}), **bad}))

    def test_unavailable_or_partial_history_cannot_rule_out_a_third_source(self):
        class Third(OriginWorld):
            partial = False

            def __call__(self, method, host, path, *, params=(), **kw):
                if path.endswith("/cvehistory/2.0"):
                    if not self.partial:
                        return ApiReply("unreachable")
                    return self.ok({"startIndex": 0, "totalResults": 2, "cveChanges": [{"change": {"cveId": CVE,
                                   "created": "2030-01-24T09:00:00", "eventName": "CVE Modified", "sourceIdentifier": "x",
                                   "details": [{"action": "Added", "type": "CWE", "newValue": "CWE-79"}]}}]})
                return super().__call__(method, host, path, params=params, **kw)
        for partial in (True, False):
            world = Third(by="Third-Party-ADP")
            world.partial = partial
            f = run(world, question=CVE + " cve program github")[1]
            self.assertNotIn("gold", f)
            self.assertIn("history", chain_of(f, "origin")["missing"])

    def test_only_a_verified_proposal_about_this_change_counts(self):
        url = "https://github.com/org/repo/pull/42"
        row = dict(gap="g", record=CVE, terms=["1.0", "2.0"])
        search = dict(provider="github-prs", basis=["g"], hits=[{"url": url}])
        obs = dict(field="issue_state:org/repo#42")
        state = dict(discovery_searches={"s": search}, observations={"o": obs})
        with tempfile.TemporaryDirectory() as tmp:
            for body, matches in [("unrelated", False), ("1.0 and 2.0.1", False), ("from 1.0 to 2.0", True)]:
                raw = json.dumps(dict(title=CVE, body=body, html_url=url)).encode()
                digest = G.sha256(raw)
                obs["locator"] = "#sha256=" + digest
                path = Path(tmp, digest + ".bin")
                path.write_bytes(raw)
                self.assertEqual(bool(G._proposal(row, state, tmp)), matches)
                path.write_bytes(raw + b" ")
                self.assertIsNone(G._proposal(row, state, tmp))

    def test_limits_keep_each_track_and_rotate_checks(self):
        base = dict(record=CVE, terms=["1.0", "2.0"], ordinary=None, gap="g", party=None, stations=[], phenomena=[])
        revisions = [dict(base, key=str(i), phenomena=["return"]) for i in range(66)]
        silent = dict(base, key="silent", phenomena=["omission"])
        detection = dict(base, key="detection")
        coverage = {}
        with patch.object(G.chain, "build", return_value=revisions), patch.object(G.silence, "chains", return_value=[silent]), patch.object(G.receivers, "chains", return_value=[detection]):
            rows = G._chains({}, [], None, None, coverage)
        self.assertEqual((len(rows), coverage), (64, {"chains_omitted": 4}))
        self.assertIn(detection, rows)
        self.assertIn(silent, [r for r, _ in G._candidates(rows, {})][:2])

    def test_batch_needs_three_records_with_one_dated_transition_on_the_same_channel(self):
        rows, evidence = [], []
        for i in range(3):
            panels = []
            for j, value in enumerate(["high", "critical"]):
                ref = f"e{i}{j}"
                panels.append(dict(evidence_ref=ref, channel="advisory-db-git", effective_at=f"2030-01-01T10:0{i}:00Z"))
                evidence.append(dict(ref=ref, observation="o" + ref, value_full=value))
            rows.append(dict(kind="revision", field="severity", record=str(i), panels=panels))
        f = dict(comparisons=rows, evidence=evidence)
        self.assertEqual(inquiry.shared_changes(f)[0]["records"], ["0", "1", "2"])
        evidence[0]["value_full"] = "medium"
        self.assertEqual(inquiry.shared_changes(f), [])
        evidence[0]["value_full"] = "high"
        rows[0]["panels"][0]["channel"] = "other"
        self.assertEqual(inquiry.shared_changes(f), [])

    def test_listing_uses_observed_gaps_within_the_same_allowance(self):
        complete = dict(cpe_criteria=["p"], cwes="CWE-77")
        rows = [SimpleNamespace(origin="nvd", fields=f) for f in [complete, {}, {**complete, "cisa_exploit_add": "2030-01-02"}]]
        self.assertEqual(sorted(rows, key=listing_priority), [rows[1], rows[2], rows[0]])

    def test_silent_question_survives_a_blocked_history(self):
        class Blocked(SilentWorld):
            def __call__(self, method, host, path, **kw):
                if path.endswith("/cvehistory/2.0"):
                    return ApiReply("unreachable")
                return super().__call__(method, host, path, **kw)
        with tempfile.TemporaryDirectory() as tmp:
            p = QuestionPipeline(dict(interpret("recent changes"), mode="inquiry", keywords=[], window_days=3),
                                 Path(tmp) / "run", transport=Blocked(), reference=REF, sleep=lambda s: None)
            p.run()
            state, journal = carried.pack(p.dir)
            self.assertTrue(any("iPadOS" in q["question"] for q in json.loads(state)["open"]))
            self.assertIsNone(carried.unpack(state, journal, Path(tmp) / "no", scope=interpret(CVE)))
            here = carried.unpack(state, journal, Path(tmp) / "yes", scope=interpret("CVE-2022-26771"))
            self.assertTrue(here)
            self.assertEqual((here / "journal.sqlite").read_bytes(), journal)
