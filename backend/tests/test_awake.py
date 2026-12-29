"""A phone that sleeps costs a check no time, and a check that ran out of time does not blame the sources."""
import tempfile
import unittest
from unittest import mock

import test_inquiry as Q
from sil_explorer import pipeline as M
from sil_explorer.interpret import interpret
from sil_explorer.public import build
from sil_explorer.validate import validate
from world import World


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Sleeper(World):
    """The device sleeps for nine minutes during one request, which breaks it."""
    def __init__(self, clock, at, pause):
        super().__init__()
        self.clock, self.at, self.pause, self.n, self.broken = clock, at, pause, 0, None

    def __call__(self, method, host, path, **kw):
        self.n += 1
        self.clock.now += .5
        if self.n == self.at:
            self.clock.now += self.pause
            self.broken = (host, path)
            return M.ApiReply("unreachable", detail="network_error")
        return super().__call__(method, host, path, **kw)


def discovery(at, pause):
    clock = Clock()
    world = Sleeper(clock, at, pause)
    scope = {**interpret("last 3 days"), "identifiers": [], "focus": [], "keywords": [], "publishers": [], "mode": "inquiry", "window_days": 3}
    with tempfile.TemporaryDirectory() as tmp, mock.patch.object(M.time, "monotonic", clock):
        p = M.QuestionPipeline(scope, Q.Path(tmp) / "run", transport=world, reference=Q.REF, sleep=lambda s: None)
        p.run()
        finding, report = validate(p.dir, build(p, final=True, run_id="a" * 32), p.cfg["lineage_edges"], final=True)
    return p, world, finding, report


class Awake(unittest.TestCase):
    def test_only_what_is_longer_than_a_step_counts_as_sleep(self):
        clock = Clock()
        with mock.patch.object(M.time, "monotonic", clock):
            a = M.Awake()
            clock.now += 59
            self.assertFalse(a.mark())
            clock.now += 600
            self.assertTrue(a.mark())
            self.assertEqual(a.slept, 540)
            self.assertFalse(a.mark())

    def test_a_sleep_of_nine_minutes_changes_nothing_in_the_result(self):
        plain, _, before, _ = discovery(0, 0)
        p, world, after, _ = discovery(5, 540)
        self.assertGreater(p.awake.slept, 400)
        self.assertEqual(world.n, plain.fetcher.requests + 1)      # the broken request was asked once more
        self.assertEqual(after["outcome"], before["outcome"])
        self.assertEqual(p.fetcher.requests, plain.fetcher.requests)

    def test_time_that_ran_out_is_not_called_an_unreachable_source(self):
        clock = Clock()

        class Slow(World):
            def __call__(self, method, host, path, **kw):
                clock.now += 50
                return super().__call__(method, host, path, **kw) if "/search" in path else M.ApiReply("no_result", http_status=404)
        scope = {**interpret("last 3 days"), "identifiers": [], "focus": [], "keywords": [], "publishers": [], "mode": "inquiry", "window_days": 3}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(M.time, "monotonic", clock):
            p = M.QuestionPipeline(scope, Q.Path(tmp) / "run", transport=Slow(), reference=Q.REF, sleep=lambda s: None)
            p.run()
            finding, _ = validate(p.dir, build(p, final=True, run_id="a" * 32), p.cfg["lineage_edges"], final=True)
        self.assertEqual(finding["outcome"], "timeout")
        self.assertNotIn("unreachable", finding["answer"])


if __name__ == "__main__":
    unittest.main()
