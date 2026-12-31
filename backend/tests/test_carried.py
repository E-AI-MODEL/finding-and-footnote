"""Questions that travel from one Discovery to the next. No network; every value is invented."""
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from test_origin import OriginWorld
from test_sil_explorer import browser_fetch
from world import CVE, NEW, OLD
from ngbse.public_transport import ApiReply
from sil_explorer import browser, carried
from sil_explorer import pipeline as PL
from sil_explorer.interpret import interpret

REF = datetime(2030, 1, 26, 12, 0, tzinfo=timezone.utc)
SCOPE = json.dumps({**interpret("recent changes"), "mode": "inquiry", "keywords": [], "identifiers": [], "window_days": 3})


class TravelWorld(OriginWorld):
    """With `quiet` the advisory of the first run is no longer in any list: only its question is left."""
    quiet = False

    def __call__(self, method, host, path, *, params=(), **kw):
        if path == "/repos/cisagov/kev-data/commits" and "since" in dict(params):
            return self.ok([{"sha": sha, "commit": {"committer": {"date": at}, "message": "Updated"}} for sha, at in ((NEW, "2030-01-25T08:00:00Z"), (OLD, "2030-01-24T08:00:00Z"))])
        if self.quiet and (path == "/advisories" or path == "/repos/github/advisory-database/commits"):
            self.calls.append((method, host, path))
            return self.ok([])
        return super().__call__(method, host, path, params=params, **kw)


def travelled():
    """A second Discovery that asked a question of the first one, for the tests of the app."""
    case = CarriedTests()
    case.setUp()
    try:
        with patch.object(PL, "ORIGIN_LOOKUPS", 0):
            _, kept = case.go(TravelWorld())
            world = TravelWorld()
            world.quiet = True
            return case.go(world, kept, days=4)[0]
    finally:
        case.doCleanups()


class CarriedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root, self.n = Path(tmp.name), 0

    def go(self, world, earlier=None, scope=SCOPE, days=0, **kw):
        self.n += 1
        kept, sent = [], []
        state = browser.run(f"{self.n:032x}", scope, "2030-01-26T12:00:00+00:00", self.root, browser_fetch(world), lambda s, f=None: sent.append(f),
                            earlier=earlier, keep=lambda *files: kept.append(files), reference=REF + timedelta(days=days), sleep=lambda s: None, **kw)
        self.assertEqual(state, "finished")
        return json.loads(sent[-1]), (kept[0] if kept else None)

    def test_a_single_cve_revisits_its_own_open_questions_without_overwriting_discovery(self):
        from test_nuggets_run import scope
        first, kept = self.go(TravelWorld())
        for target in [browser.scope_of(CVE), json.dumps(scope(CVE))]:
            f, again = self.go(TravelWorld(), kept, scope=target)
            self.assertIsNone(again)
            self.assertEqual(f["carried"]["from_run"], first["run_id"])
            self.assertEqual({q["record"] for q in f["carried"]["asked"]}, {CVE})
        for target in [browser.scope_of(CVE + " severity"), json.dumps(scope())]:
            f, again = self.go(TravelWorld(), kept, scope=target)
            self.assertNotIn("carried", f)

    def test_a_question_is_asked_again_without_its_subject_in_any_list(self):
        first, kept = self.go(TravelWorld())
        self.assertNotIn("carried", first)
        world = TravelWorld()
        world.quiet = True
        second, again = self.go(world, kept, days=4)
        told = second["carried"]
        self.assertEqual((told["from_run"], told["readable"], told["expired"]), (first["run_id"], True, 0))
        self.assertEqual([(r["record"], r["outcome"]) for r in told["asked"]], [(CVE, "read")])
        self.assertIn("due_date", told["asked"][0]["question"])
        self.assertEqual(told["total"], len(told["asked"]) + told["waiting"] + told["no_step"])
        self.assertGreater(told["no_step"], 0)       # nothing could answer these, so they do not wait for anything
        # The step was taken, so it is not open any more for the run after this one.
        gap = next(e["origin_gap"] for e in json.loads(json.loads(kept[0])["carry"])["entries"] if "due_date" in e["question"])
        self.assertIn(gap, [o["gap"] for o in json.loads(kept[0])["open"]])
        self.assertFalse(any("due_date" in o["question"] for o in json.loads(again[0])["open"]))

    def test_the_same_reference_earlier_in_the_cve_record_is_told_as_a_possible_origin(self):
        row = travelled()["carried"]["asked"][0]
        self.assertIn("gained the same reference on 2030-01-24", row["found"])
        self.assertIn("not established", row["found"])
        self.assertTrue(row["url"].startswith("https://github.com/CVEProject/cvelistV5/commit/"))

    def test_an_origin_is_told_too_when_the_change_is_seen_again(self):
        """Seen live on 24 December: three origins came up, and the questions behind them only said that the source was read."""
        with patch.object(PL, "ORIGIN_LOOKUPS", 0):
            _, kept = self.go(TravelWorld())
            f, _ = self.go(TravelWorld(), kept)
        rows = [r for r in f["carried"]["asked"] if " / references between " in r["question"]]
        self.assertEqual(len(rows), 1)          # the list and its number are one question
        self.assertIn("gained the same reference on 2030-01-24", rows[0]["found"])
        self.assertFalse(any("references_count" in r["question"] for r in f["carried"]["asked"]))

    def test_a_step_without_an_answer_is_told_as_nothing_and_one_that_failed_stays_open(self):
        _, kept = self.go(TravelWorld())
        for status, outcome, still_open in (("no_result", "nothing", False), ("unreachable", "not_reached", True)):
            f, again = self.go(self.refusing(status), kept, days=4)
            self.assertEqual([r["outcome"] for r in f["carried"]["asked"]], [outcome], status)
            self.assertEqual(any("due_date" in o["question"] for o in json.loads(again[0])["open"]), still_open)

    @staticmethod
    def refusing(status):
        world = TravelWorld()
        world.quiet = True

        def call(method, host, path, **kw):
            if path == "/repos/CVEProject/cvelistV5/commits":
                return ApiReply(status)
            return world(method, host, path, **kw)
        return call

    def test_damaged_files_cost_the_questions_and_not_the_run(self):
        _, (state, journal) = self.go(TravelWorld())
        db = self.root / "changed.sqlite"
        db.write_bytes(journal)
        with sqlite3.connect(db) as conn:
            conn.execute("drop trigger no_event_update")
            changed = conn.execute("update events set payload = replace(payload, '2030-01-24', '2030-01-23') where payload like '%2030-01-24%'").rowcount
        self.assertGreater(changed, 0)
        conn.close()
        for earlier in ((state, db.read_bytes()), (state, b"no database"), ("{}", journal), ("not json", b"")):
            f, kept = self.go(TravelWorld(), earlier)
            self.assertEqual(f["carried"], {"from_run": "", "readable": False, "total": 0, "asked": [], "waiting": 0, "no_step": 0, "expired": 0})
            self.assertIsNotNone(kept)              # the next run starts from this one

    def test_a_trace_takes_the_one_question_it_was_started_from(self):
        _, kept = self.go(TravelWorld())
        gap = next(e["origin_gap"] for e in json.loads(json.loads(kept[0])["carry"])["entries"] if "due_date" in e["question"])
        f, again = self.go(TravelWorld(), kept, scope=browser.scope_of(CVE), only=gap)
        self.assertEqual((f["carried"]["total"], len(f["carried"]["asked"])), (1, 1))
        self.assertIsNone(again)                    # only a Discovery hands questions on

    def test_a_question_that_comes_back_is_known_by_its_wording(self):
        """The board of Discovery keeps the first run in which a question arose; the gap has another ID in the next."""
        first, _ = self.go(TravelWorld())
        _, later = self.go(TravelWorld(), days=1)
        shown = {q["open_question"] for q in first["inquiry"]["inquiries"]}
        waiting = json.loads(later[0])["open"]
        self.assertEqual(len(waiting), 2)
        self.assertEqual(sum(len(o["also"]) for o in waiting), 0)      # the number of references repeats the list, so it is no question of its own
        self.assertTrue(all(o["question"] in shown for o in waiting), waiting)

    def test_a_question_expires_when_it_earns_nothing(self):
        _, kept = self.go(TravelWorld())
        told = []
        world = TravelWorld()
        world.quiet = True
        for days in range(4, 9):
            f, kept = self.go(world, kept, days=days)
            told.append(f["carried"])
        self.assertGreater(sum(c["expired"] for c in told), 0)
        self.assertFalse(any(c["asked"] for c in told[1:]))

    def test_nothing_is_kept_when_the_files_are_too_large(self):
        with patch.object(carried, "MAX_BYTES", 10):
            self.assertIsNone(self.go(TravelWorld())[1])

    def test_the_last_checks_keep_their_room(self):
        """Without it a full run never asked whether others already know a finding."""
        p = PL.QuestionPipeline(json.loads(SCOPE), self.root / "room", transport=TravelWorld(), reference=REF, sleep=lambda s: None)
        used = {"actions_used": 97, "actions_max": 100, "requests_used": 10, "requests_max": 180, "searches_used": 16, "searches_max": 16}
        with patch.object(p, "budget_state", lambda: used):
            self.assertFalse(p.can_act())
            p.judging = True
            self.assertTrue(p.can_act(searches=True))
            used["actions_used"] = 100
            self.assertFalse(p.can_act())

    def test_a_full_discovery_still_asks_whether_others_know(self):
        from test_gold import GoldWorld

        class Full(GoldWorld):
            def __call__(self, method, host, path, *, params=(), **kw):
                if path == "/repos/cisagov/kev-data/commits" and "since" in dict(params):
                    return self.ok([{"sha": sha, "commit": {"committer": {"date": at}, "message": "Updated"}} for sha, at in ((NEW, "2030-01-25T08:00:00Z"), (OLD, "2030-01-24T08:00:00Z"))])
                return super().__call__(method, host, path, params=params, **kw)
        plenty = Full(nvd_due="2030-01-22")
        p = PL.QuestionPipeline(json.loads(SCOPE), self.root / "all", transport=plenty, reference=REF + timedelta(days=9), sleep=lambda s: None)
        p.run()
        self.assertTrue(plenty.asked)
        needed = p.budget_state()["actions_used"] - len(plenty.asked)
        for room in (3, 0):
            world = Full(nvd_due="2030-01-22")
            with patch.dict(PL.INQUIRY_BUDGET, max_actions=needed), patch.dict(PL.KEPT_FOR_CHECKS, actions=room):
                PL.QuestionPipeline(json.loads(SCOPE), self.root / f"full{room}", transport=world, reference=REF + timedelta(days=9), sleep=lambda s: None).run()
            self.assertEqual(bool(world.asked), room > 0)

    def test_the_cve_repository_is_a_publisher_and_no_party(self):
        self.assertIn("CVEProject/cvelistV5", PL.build_config(json.loads(SCOPE))["publisher_repos"])


if __name__ == "__main__":
    unittest.main()
