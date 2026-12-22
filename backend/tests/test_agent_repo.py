"""Agent Trace on a public repository: its rules, and what GitHub recorded after them. No network."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sil_explorer import agent_repo as R
from sil_explorer import agent_signals as S
from sil_explorer import agent_trace as T
from sil_explorer.agent_trace import Unusable, trace, trace_json
from sil_explorer.validate import trace_problems
from ngbse.public_transport import ApiReply

NOW = "2030-03-20T12:00:00+00:00"
OLD, NEW, WORK, MERGE = "a" * 40, "b" * 40, "c" * 40, "d" * 40
CLAUDE = "Co-Authored-By: Claude <noreply@anthropic.com>"


def commit(sha, date, message="Work", name="Kim", mail="kim@example.org"):
    who = {"name": name, "email": mail, "date": date}
    return {"sha": sha, "commit": {"author": who, "committer": who, "message": message}, "author": {"login": "kim"}}


def pull(number, created, merged=None, *, login="kim", kind="User", body="", branch="work", merge=MERGE, state="closed"):
    return {"number": number, "title": f"Change {number}", "user": {"login": login, "type": kind}, "body": body, "created_at": created, "updated_at": merged or created,
            "merged_at": merged, "closed_at": merged, "merge_commit_sha": merge, "state": state if merged else "open", "head": {"ref": branch, "sha": WORK}}


class World:
    """acme/tool: one rule file with two versions, and pull request 7 of an agent."""

    def __init__(self):
        self.calls = []
        self.files = {"AGENTS.md": [(NEW, "2030-03-10T10:00:00Z", "Never push to the main branch.\n\nAn owner must approve each release.\n"), (OLD, "2030-01-01T10:00:00Z", "Never push to the main branch.\n")]}
        self.pulls = [pull(7, "2030-03-09T09:00:00Z", "2030-03-11T09:00:00Z")]
        self.commits = {7: [commit(WORK, "2030-03-09T08:00:00Z", f"Add a page\n\n{CLAUDE}")]}
        self.reviews, self.checks, self.main, self.apps = {}, [], [], {}

    def __call__(self, method, host, path, *, params=(), **kw):
        self.calls.append(path)
        q = dict(params)
        if host == "raw.githubusercontent.com":
            sha, name = path.removeprefix("/acme/tool/").split("/", 1)
            text = next((t for s, _, t in self.files.get(name, []) if s == sha), None)
            return ApiReply("observed", text.encode(), "text/plain", (), 200) if text else ApiReply("no_result", http_status=404)
        if not path.startswith("/repos/acme/tool/"):
            return ApiReply("no_result", http_status=404)
        rest = path.removeprefix("/repos/acme/tool/")
        parts = rest.split("/")
        if rest == "commits" and "path" in q:
            doc = [commit(s, d) for s, d, _ in self.files.get(q["path"], [])]
        elif rest == "commits":
            doc = self.main
        elif rest == "pulls":
            doc = self.pulls
        elif rest == "issues":
            doc = [{"number": p["number"], "pull_request": {}, "performed_via_github_app": {"slug": self.apps[p["number"]]} if p["number"] in self.apps else None} for p in self.pulls]
        elif rest.endswith("/check-runs"):
            doc = {"total_count": len(self.checks), "check_runs": self.checks}
        elif rest.endswith("/commits"):
            doc = self.commits.get(int(parts[1]), [])
        elif rest.endswith("/reviews"):
            doc = self.reviews.get(int(parts[1]), [])
        else:
            doc = {"merged_by": {"login": "kim"}, "changed_files": 3}
        return ApiReply("observed", json.dumps(doc).encode(), "application/json", (), 200)

    def trace(self, page="repo:acme/tool", **kw):
        with tempfile.TemporaryDirectory() as tmp:
            made = trace({"page": page, **kw}, self, Path(tmp) / "t", now=NOW, sleep=lambda s: None)
        assert trace_problems(made) == [], trace_problems(made)
        return made


class Many(World):
    """The linked repositories: work of agents in one, nothing in the others, and one that does not answer."""

    def __call__(self, method, host, path, *, params=(), **kw):
        repo = "/".join(path.split("/")[2:4])
        if repo == "cisagov/kev-data":
            return ApiReply("no_result", http_status=404)
        if repo != "github/docs":
            self.calls.append(path)
            return ApiReply("observed", b"[]", "application/json", (), 200)
        return super().__call__(method, host, path.replace(repo, "acme/tool"), params=params, **kw)


def linked():
    w = Many()
    w.apps = {7: "copilot-swe-agent"}
    w.main = [commit("e" * 40, "2030-03-15T08:00:00Z", CLAUDE)]
    return w


def asked(t):
    return [q["question"] for q in t["questions"]]


def step(t, stage, number=7):
    return next(s for s in t["steps"] if s["stage"] == stage and s["place"] == f"Pull request {number}")


class RepoTests(unittest.TestCase):
    def test_rule_start_control_and_action_share_one_trace(self):
        t = World().trace()
        self.assertEqual([(s["stage"], s["state"]) for s in t["steps"]], [("policy", "documented"), ("start", "observed"), ("control", "not_established"), ("action", "observed")])
        self.assertEqual([f["value"] for f in t["steps"][0]["facts"]], ["An owner must approve each release."])
        self.assertIn("Claude", step(t, "start")["headline"])
        self.assertIn(CLAUDE, next(f["value"] for f in step(t, "start")["facts"] if f["label"] == "Recognised by"))
        self.assertTrue(all(s["raw"] is None and s["url"] for s in t["steps"]))

    def test_a_rule_that_changed_during_the_work_is_a_question(self):
        self.assertIn("Which version of AGENTS.md did the agent follow in pull request 7?", asked(World().trace()))
        w = World()
        w.pulls = [pull(7, "2030-03-12T09:00:00Z", "2030-03-13T09:00:00Z")]
        self.assertFalse([q for q in asked(w.trace()) if q.startswith("Which version")])

    def test_a_rule_changed_by_an_agent_itself(self):
        w = World()
        w.commits[7].append(commit(NEW, "2030-03-10T10:00:00Z"))
        self.assertIn("Who decided on the last change of AGENTS.md, made in pull request 7 of an agent?", asked(w.trace()))
        w.reviews[7] = [{"user": {"login": "lee", "type": "User"}, "state": "APPROVED", "submitted_at": "2030-03-11T08:00:00Z"}]
        self.assertFalse([q for q in asked(w.trace()) if q.startswith("Who decided")])

    def test_only_a_review_by_another_person_before_the_merge_counts(self):
        w = World()
        w.reviews[7] = [{"user": {"login": "kim", "type": "User"}, "state": "COMMENTED", "submitted_at": "2030-03-10T08:00:00Z"},
                        {"user": {"login": "claude[bot]", "type": "Bot"}, "state": "APPROVED", "submitted_at": "2030-03-10T08:00:00Z"},
                        {"user": {"login": "lee", "type": "User"}, "state": "APPROVED", "submitted_at": "2030-03-12T08:00:00Z"}]
        t = w.trace()
        self.assertIn("Who reviewed pull request 7 of an agent before it was merged?", asked(t))
        self.assertIn("reviewed by an automatic account only", step(t, "control")["headline"])
        w.reviews[7][2]["submitted_at"] = "2030-03-11T08:00:00Z"
        self.assertFalse([q for q in asked(w.trace()) if q.startswith("Who reviewed")])

    def test_checks_and_a_failed_check(self):
        w = World()
        w.checks = [{"name": "tests", "status": "completed", "conclusion": "failure", "completed_at": "2030-03-10T08:00:00Z"}, {"name": "lint", "status": "completed", "conclusion": "success", "completed_at": "2030-03-10T08:01:00Z"}]
        t = w.trace()
        self.assertIn("Was it known that tests had not passed when pull request 7 was merged?", asked(t))
        self.assertFalse([q for q in asked(t) if q.startswith("What was tested")])
        w.checks = []
        self.assertIn("What was tested in pull request 7 of an agent before it was merged?", asked(w.trace()))

    def test_a_branch_makes_an_agent_likely_and_never_certain(self):
        w = World()
        w.commits[7] = [commit(WORK, "2030-03-09T08:00:00Z")]
        w.pulls = [pull(7, "2030-03-09T09:00:00Z", "2030-03-11T09:00:00Z", branch="claude/new-page"), pull(8, "2030-03-09T09:00:00Z", login="dependabot[bot]", kind="Bot")]
        t = w.trace()
        start = step(t, "start")
        self.assertEqual((start["state"], start["headline"][:13]), ("inferred", "Likely Claude"))
        self.assertIn("The branch is called claude/new-page", [f["value"] for f in start["facts"]])
        q = next(q for q in t["questions"] if q["question"] == "Did Claude make pull request 7?")
        self.assertIn("Nothing says so", q["why"])
        self.assertIn("Who reviewed pull request 7 of a likely agent before it was merged?", asked(t))
        self.assertIn("1 of other automatic accounts", " ".join(t["limits"]))

    def test_one_weak_trace_is_not_enough_and_two_are(self):
        w = World()
        w.commits[7] = [commit(f"{n:040x}", f"2030-03-09T08:0{n}:00Z") for n in range(6)]
        self.assertFalse([s for s in w.trace()["steps"] if s["stage"] == "start"])
        w.pulls[0]["body"] = "## Summary\nA page.\n\n## Test plan\nRun it."
        start = step(w.trace(), "start")
        self.assertEqual(start["state"], "inferred")
        self.assertEqual([f["value"] for f in start["facts"] if f["label"] == "Likely agent"], ["not known which one"])
        self.assertIn("6 commits were written with about 60 seconds between them", [f["value"] for f in start["facts"]])

    def test_pace_and_order_together_are_two_traces(self):
        w = World()
        texts = ("Add a page", "Test the page", "Fix the title", "Verify the title", "Document the page")
        w.commits[7] = [commit(f"{n:040x}", f"2030-03-09T08:0{n}:00Z", text) for n, text in enumerate(texts)]
        start = step(w.trace(), "start")
        self.assertEqual(start["state"], "inferred")
        told = {f["label"]: f["value"] for f in start["facts"]}
        self.assertEqual(told["Kind of work, by commit"], "make 2, check 2, combine 1")
        self.assertIn("back and forth between making and checking 3 times", " ".join(f["value"] for f in start["facts"]))

    def test_kinds_of_work_in_two_languages(self):
        for text, kind in (("Add a page", "make"), ("test(app): cover login", "check"), ("Controleer de links", "check"), ("Voeg pagina toe", "make"), ("WP6d: verify totals", "check"), ("Document the API", "combine"), ("Measure the delay", "analyse")):
            self.assertEqual(S.task(text), kind, text)

    def test_a_label_counts_for_what_it_says(self):
        told = lambda *names, **kw: S.likely({**pull(7, "2030-03-09T09:00:00Z", **kw), "labels": [{"name": n} for n in names]}, [], {})  # noqa: E731
        self.assertIsNone(told("ai-assisted"))
        self.assertIsNone(told("ai-assisted", "ai assisted"))
        self.assertIsNone(told("bug", "email"))
        self.assertEqual(told("ai-generated"), (None, ["It carries the label ai-generated"]))
        self.assertEqual(told("codex")[0], "Codex")
        self.assertIsNotNone(told("ai-assisted", body="## Summary\nA\n\n## Test plan\nB"))

    def test_a_long_day_counts_only_beside_a_trace_of_the_work_itself(self):
        day = [commit(f"{n:040x}", f"2030-03-09T{n:02d}:00:00Z") for n in range(15)]
        days = S.long_days(day)
        self.assertIn("15 different hours of 2030-03-09", days["kim"])
        self.assertEqual(S.long_days(day[:13]), {})
        p = pull(7, "2030-03-09T09:00:00Z")
        self.assertIsNone(S.likely(p, day[:1], {}, days))
        self.assertIsNotNone(S.likely({**p, "body": "## Summary\nA\n\n## Test plan\nB"}, day[:1], {}, days))

    def test_a_fingerprint_needs_two_known_agents_to_compare(self):
        a = [commit(f"{n:040x}", f"2030-03-09T08:0{n}:00Z") for n in range(6)]
        b = [commit("a" * 40, "2030-03-09T08:00:00Z", "Add a page\n\nIt was missing.")]
        fast, slow = pull(1, "x", branch="fix/a", body="Short."), pull(2, "x", branch="page", body="**Long** " * 60 + "\n- a")
        known = {"Codex": [(n, S.traits(fast, a)) for n in (1, 2, 3)], "Claude": [(n, S.traits(slow, b)) for n in (4, 5, 6)]}
        agent, words = S.fingerprint(S.traits(fast, a), known)
        self.assertEqual(agent, "Codex")
        self.assertIn("It was made like 1, 2, 3 of Codex", words)
        self.assertIsNone(S.fingerprint(S.traits(fast, a), {"Codex": known["Codex"]}))
        self.assertIsNone(S.fingerprint(S.traits(fast, a), {**known, "Claude": known["Claude"][:2]}))

    def test_the_app_that_github_recorded_names_the_agent(self):
        w = World()
        w.pulls = [pull(n, "2030-03-09T09:00:00Z", "2030-03-09T09:04:00Z", merge=f"{n:040x}") for n in (7, 8)]
        w.commits, w.apps = {}, {7: "chatgpt-codex-connector", 8: "chatgpt-codex-connector"}
        t = w.trace()
        self.assertEqual((step(t, "start")["state"], step(t, "start")["headline"][:5]), ("observed", "Codex"))
        self.assertIn("2 of the 2 recent pull requests came from an agent: Codex 2", [s["headline"] for s in t["steps"]])
        self.assertIn("Does a reader of acme/tool know that an agent opened 2 of these pull requests?", asked(t))
        self.assertIn("4 minutes", [f["value"] for f in step(t, "action")["facts"]])
        for p in w.pulls:
            p["body"] = "_Generated by [Claude Code](https://claude.ai/code)_"
        self.assertFalse([q for q in asked(w.trace()) if q.startswith("Does a reader")])

    def test_a_session_address_and_an_assignment_name_an_agent(self):
        self.assertEqual(S.named({"body": "See https://chatgpt.com/codex/tasks/task_e_1"})[0][0], "Codex")
        self.assertEqual(S.named({"assignees": [{"login": "Copilot"}]})[0][0], "GitHub Copilot")
        self.assertEqual(S.named({"body": "Read https://claude.ai/code for more"}), [])

    def test_a_record_that_is_not_in_the_list_is_read_by_itself(self):
        class Busy(World):
            def __call__(self, method, host, path, *, params=(), **kw):
                if path.endswith("/issues"):
                    return ApiReply("observed", json.dumps([{"number": 900}]).encode(), "application/json", (), 200)
                if path.endswith("/issues/7"):
                    return ApiReply("observed", json.dumps({"number": 7, "pull_request": {}, "performed_via_github_app": {"slug": "chatgpt-codex-connector"}}).encode(), "application/json", (), 200)
                return super().__call__(method, host, path, params=params, **kw)
        w = Busy()
        w.commits = {}
        start = step(w.trace(), "start")
        self.assertEqual((start["state"], start["headline"][:5]), ("observed", "Codex"))

    def test_every_counted_pull_request_shows_its_traces(self):
        w = World()
        w.pulls = [pull(n, "2030-03-09T09:00:00Z", branch=f"codex/page-{n}") for n in range(1, 16)]
        w.commits = {}
        t = w.trace()
        self.assertIn("15 are likely the work of one", " ".join(t["limits"]))
        shown = json.dumps(t["steps"])
        for n in range(1, 16):
            self.assertRegex(shown, rf"The branch is called codex/page-{n}\b")
        big = linked()
        big.apps, big.pulls = {}, w.pulls
        t = big.trace("linked")
        self.assertEqual(t["sources"][0]["likely"], 15)
        self.assertEqual(sum(f["field"] == "likely" for f in t["steps"][0]["facts"]), 15)

    def test_a_source_that_was_read_in_part_is_never_shown_as_empty(self):
        class Half(Many):
            def __call__(self, method, host, path, *, params=(), **kw):
                return ApiReply("unreachable", http_status=502) if path in {"/repos/xai-org/grok-build/pulls", "/repos/github/docs/issues"} else super().__call__(method, host, path, params=params, **kw)
        w = Half()
        w.apps, w.pulls = {}, linked().pulls
        t = w.trace("linked")
        row = next(s for s in t["sources"] if s["repo"] == "xai-org/grok-build")
        self.assertEqual((row["pulls"], row["commits"]), (None, 0))
        self.assertIn("Read in part: xai-org/grok-build, without its pull requests;", " ".join(t["limits"]))
        self.assertIn("xai-org/grok-build: no trace of an agent in 0 commits. Its pull requests could not be read", [s["headline"] for s in t["steps"]])
        self.assertIn("The record of the app could not be read, so there can be more", next(s["headline"] for s in t["steps"] if s["headline"].startswith("github/docs")))

    def test_an_unread_record_is_told(self):
        class NoRecord(World):
            def __call__(self, method, host, path, *, params=(), **kw):
                return ApiReply("rate_limited", http_status=429) if path.endswith("/issues") else super().__call__(method, host, path, params=params, **kw)
        self.assertIn("record of the app behind a pull request could not be read", " ".join(NoRecord().trace()["limits"]))

    def test_all_linked_sources_in_one_trace(self):
        w = linked()
        t = w.trace("linked")
        self.assertEqual(t["sources"][0], {"repo": "github/docs", "pulls": 1, "named": 1, "likely": 0, "commits": 1, "commits_named": 1})
        self.assertEqual(len(t["sources"]), len(R.LINKED) - 1)
        self.assertIn("Not read: cisagov/kev-data.", " ".join(t["limits"]))
        self.assertLessEqual(len(w.calls), 3 * len(R.LINKED))
        self.assertIn("does not show that no agent was used", t["steps"][1]["note"])

    def test_the_four_places_where_an_agent_is_named(self):
        self.assertEqual(R.in_commit(commit(WORK, "x", "Fix\n\nCo-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>"))[0], "GitHub Copilot")
        self.assertEqual(R.in_commit(commit(WORK, "x", name="Claude", mail="noreply@anthropic.com"))[0], "Claude")
        self.assertIsNone(R.in_commit(commit(WORK, "x", "Claude Monet page\n\nCo-authored-by: Claude Dupont <claude@example.org>")))
        w = World()
        w.commits = {}
        for given, name in (({"login": "copilot-swe-agent[bot]", "kind": "Bot"}, "GitHub Copilot"), ({"body": "Generated with [Claude Code](https://claude.ai/code)"}, "Claude Code")):
            w.pulls = [pull(7, "2030-03-09T09:00:00Z", **given)]
            self.assertIn(f"{name}: opened pull request 7", step(w.trace(), "start")["headline"])

    def test_no_rules_is_a_question_and_not_a_finding(self):
        w = World()
        w.files = {}
        t = w.trace()
        self.assertEqual((t["steps"][0]["id"], t["steps"][0]["state"]), ("rules-none", "not_established"))
        self.assertIn("Which rules apply to an agent that works in acme/tool?", asked(t))
        self.assertEqual(t["coverage"], [])

    def test_rules_that_could_not_be_read_are_not_called_absent(self):
        for broken in (lambda host, q: "path" in q, lambda host, q: host == "raw.githubusercontent.com"):
            class Broken(World):
                def __call__(self, method, host, path, *, params=(), **kw):
                    return ApiReply("rate_limited", http_status=429) if broken(host, dict(params)) else super().__call__(method, host, path, params=params, **kw)
            t = Broken().trace()
            self.assertIn("could not be read", t["steps"][0]["headline"])
            q = next(q for q in t["questions"] if q["question"].startswith("Which rules apply"))
            self.assertIn("does not show that there are no rules", q["why"])
            self.assertNotIn("holds a file with rules", json.dumps(t))

    def test_a_removed_file_is_absent_and_named(self):
        w = World()
        w.files = {"AGENTS.md": [(NEW, "2030-03-10T10:00:00Z", None), (OLD, "2030-01-01T10:00:00Z", "Never push to the main branch.\n")]}
        t = w.trace()
        self.assertIn("No file with rules", t["steps"][0]["headline"])
        self.assertIn("Removed by its last change: AGENTS.md.", t["limits"])

    def test_a_rule_that_only_names_another_target_is_a_change(self):
        w = World()
        w.files = {"AGENTS.md": [(NEW, "2030-03-10T10:00:00Z", "Never push to the release branch.\n"), (OLD, "2030-01-01T10:00:00Z", "Never push to the main branch.\n")]}
        first = w.trace()["steps"][0]
        self.assertIn("last change touched 1 rule: 1 changed", first["headline"])
        self.assertEqual([(f["label"], f["value"]) for f in first["facts"]], [("Before", "Never push to the main branch."), ("Now", "Never push to the release branch.")])

    def test_a_settings_file_gives_every_value(self):
        w = World()
        w.files = {".claude/settings.json": [(NEW, "2030-03-10T10:00:00Z", '{"permissions": {"deny": ["Bash(rm:*)"], "allow": ["Read", "WebFetch"]}}'), (OLD, "2030-01-01T10:00:00Z", '{"permissions": {"deny": ["Bash(rm:*)"], "allow": ["Read"]}}')]}
        self.assertEqual([f["value"] for f in w.trace()["steps"][0]["facts"]], ["permissions.allow: WebFetch"])

    def test_a_setting_that_leaves_the_name_out_is_told(self):
        w = World()
        w.commits = {}
        for text, told in (('{"attribution": {"commit": "", "pr": ""}}', "attribution.commit is empty, attribution.pr is empty"), ('{"includeCoAuthoredBy": false}', "includeCoAuthoredBy: false")):
            w.files = {".claude/settings.json": [(NEW, "2030-03-10T10:00:00Z", text)]}
            q = next(q for q in w.trace()["questions"] if q["question"].startswith("How can work of an agent be recognised here"))
            self.assertIn(told, q["why"])
            self.assertEqual(q["missing"], "origin")
        w.files = {".claude/settings.json": [(NEW, "2030-03-10T10:00:00Z", '{"attribution": {"commit": "By Claude"}}')]}
        self.assertFalse([q for q in asked(w.trace()) if q.startswith("How can work")])

    def test_commits_outside_a_pull_request(self):
        w = World()
        w.main = [commit("e" * 40, "2030-03-15T08:00:00Z", f"Quick fix\n\n{CLAUDE}"), commit(WORK, "2030-03-09T08:00:00Z", CLAUDE), commit("f" * 40, "2030-03-15T09:00:00Z")]
        last = w.trace()["steps"][-1]
        self.assertEqual((last["place"], len(last["facts"])), ("Commits", 1))
        self.assertIn("does not show that a review was skipped", last["note"])

    def test_a_log_can_be_put_next_to_it(self):
        row = {"time": "2030-03-04T09:20:00Z", "step": "action", "agent": "A", "action": "File created", "source": "SharePoint", "task": "1"}
        t = World().trace(log={"name": "log.json", "text": json.dumps([row])})
        self.assertEqual({i["kind"] for i in t["inputs"]}, {"log", "page", "repo"})

    def test_many_pull_requests_stay_within_the_limits(self):
        w = World()
        w.pulls = [pull(n, "2030-03-09T09:00:00Z", "2030-03-11T09:00:00Z", merge=f"{n:040x}") for n in range(1, 51)]
        w.commits = {n: [commit(f"{n + 100:040x}", "2030-03-09T08:00:00Z", CLAUDE)] for n in range(1, 51)}
        w.apps = {n: "claude" for n in range(1, 51)}        # so the overview and the pull requests that were not followed are both shown
        t = w.trace()
        self.assertEqual(sum(s["stage"] == "start" and s["place"].startswith("Pull request") for s in t["steps"]), R.FOLLOW)
        self.assertEqual(len({f["label"] for f in next(s for s in t["steps"] if s["place"] == "Read, not followed")["facts"]}), R.LOOK - R.FOLLOW)
        self.assertLessEqual(len(w.calls), R.REQUESTS)
        self.assertIn(f"Of the 50 newest pull requests that changed in the last 30 days, {R.LOOK} were read: {R.LOOK} name an agent", " ".join(t["limits"]))

    def test_every_value_points_at_the_reply_that_holds_it(self):
        w = World()
        w.reviews[7] = [{"user": {"login": "lee", "type": "User"}, "state": "APPROVED", "submitted_at": "2030-03-10T08:00:00Z"}]
        records = []
        with patch.object(T.Trace, "record", autospec=True, side_effect=lambda s, sid, source, query, rows, real=T.Trace.record: (records.extend(rows), real(s, sid, source, query, rows))):
            w.trace()
        where = {row[2].split()[1]: row[5] for row in records if row[1] == "pull request 7"}
        self.assertIn("/pulls/7/reviews?", where["review"])
        self.assertIn("/pulls/7/commits?", where["basis"])

    def test_a_trace_of_a_listed_pull_request_points_at_its_own_reply(self):
        w = World()
        w.pulls = [pull(n, "2030-03-09T09:00:00Z") for n in range(1, 13)]
        w.commits, w.apps = {n: [commit(f"{n + 100:040x}", "2030-03-09T08:00:00Z", CLAUDE)] for n in range(1, 13)}, {n: "claude" for n in range(1, 13)}
        records = []
        with patch.object(T.Trace, "record", autospec=True, side_effect=lambda s, sid, source, query, rows, real=T.Trace.record: (records.extend(rows), real(s, sid, source, query, rows))):
            w.trace()
        rows = [r for r in records if r[1] == "read, not followed"]
        self.assertEqual(len(rows), 8)
        for r in rows:
            self.assertIn("/commits?" if "says: Co-Authored-By" in r[3] else "/issues?", r[5], r[3])

    def test_the_overview_cites_a_record_that_was_read_by_itself(self):
        class Older(World):
            def __call__(self, method, host, path, *, params=(), **kw):
                if path.endswith("/issues"):
                    return ApiReply("observed", b"[]", "application/json", (), 200)
                if "/issues/" in path:
                    return ApiReply("observed", json.dumps({"number": int(path.split("/")[-1]), "performed_via_github_app": {"slug": "claude"}}).encode(), "application/json", (), 200)
                return super().__call__(method, host, path, params=params, **kw)
        w = Older()
        w.pulls, w.commits = [pull(n, "2030-03-09T09:00:00Z") for n in (7, 8)], {}
        records = []
        with patch.object(T.Trace, "record", autospec=True, side_effect=lambda s, sid, source, query, rows, real=T.Trace.record: (records.extend(rows), real(s, sid, source, query, rows))):
            t = w.trace()
        self.assertIn("2 of the 2 recent pull requests came from an agent: Claude 2", [s["headline"] for s in t["steps"]])
        cited = {r[3] + r[5].split("#")[0][-9:] for r in records if r[1] == "all recent pull requests"}
        self.assertEqual(cited, {"Pull request 7/issues/7", "Pull request 8/issues/8"})

    def test_many_labels_do_not_break_the_report(self):
        w = World()
        w.commits, w.pulls = {}, [{**pull(n, "2030-03-09T09:00:00Z", branch=f"codex/{n}"), "labels": [{"name": f"codex {i}"} for i in range(12)]} for n in range(1, 21)]
        t = w.trace()
        self.assertLessEqual(max(len(q["basis"]) for q in t["questions"]), 100)

    def test_every_kind_of_fact_cites_the_kind_of_reply_that_holds_it(self):
        w = World()
        w.apps = {7: "claude"}
        w.reviews[7] = [{"user": {"login": "lee", "type": "User"}, "state": "APPROVED", "submitted_at": "2030-03-10T08:00:00Z"}]
        w.checks = [{"name": "tests", "status": "completed", "conclusion": "success", "completed_at": "2030-03-10T08:00:00Z"}]
        records = []
        with patch.object(T.Trace, "record", autospec=True, side_effect=lambda s, sid, source, query, rows, real=T.Trace.record: (records.extend(rows), real(s, sid, source, query, rows))):
            w.trace()
        holds = {"start agent": "/pulls?", "start actor": "/pulls?", "start task": "/pulls?", "start result": "/pulls?", "start commits": "/pulls/7/commits?", "start work": "/pulls/7/commits?",
                 "control review": "/pulls/7/reviews?", "control checks": "/check-runs?", "action actor": "/pulls/7#", "action open": "/pulls?", "action size": "/pulls/7#"}
        found = {" ".join(r[2].split()[:2]): r[5] for r in records if r[1] == "pull request 7"}
        for field, part in holds.items():
            self.assertIn(part, found[field], field)

    def test_what_a_likely_one_is_compared_with_is_shown_with_its_own_source(self):
        w = World()
        fast = lambda n: [commit(f"{n * 100 + i:040x}", f"2030-03-09T08:0{i}:00Z", f"Add part {i}") for i in range(6)]  # noqa: E731
        slow = lambda n: [commit(f"{n * 100:040x}", "2030-03-09T08:00:00Z", "Add a page\n\nIt was missing.")]  # noqa: E731
        w.pulls = [pull(n, "2030-03-09T09:00:00Z", branch=f"fix/{n}" if n < 5 else f"page-{n}", body="Short." if n < 5 else "**Long** " * 60) for n in range(1, 8)]
        w.commits = {n: fast(n) if n < 5 else slow(n) for n in range(1, 8)}
        w.apps = {n: "chatgpt-codex-connector" if n < 4 else "claude" for n in (1, 2, 3, 5, 6, 7)}
        records = []
        with patch.object(T.Trace, "record", autospec=True, side_effect=lambda s, sid, source, query, rows, real=T.Trace.record: (records.extend(rows), real(s, sid, source, query, rows))):
            t = w.trace()
        self.assertIn("Likely Codex: opened pull request 4, “Change 4”", [s["headline"] for s in t["steps"]])
        self.assertIn("How Codex and Claude work here, from the pull requests that name them", [s["headline"] for s in t["steps"]])
        cited = [r[5].split("?")[0].split("acme/tool")[1] for r in records if r[1] == "compared work"]
        self.assertEqual(sorted(set(cited)), sorted(["/pulls", *(f"/pulls/{n}/commits" for n in (1, 2, 3, 5, 6, 7))]))

    def test_a_long_day_over_several_pull_requests_cites_each_of_them(self):
        w = World()
        w.pulls = [pull(n, "2030-03-09T09:00:00Z", body="## Summary\nA\n\n## Test plan\nB" if n == 1 else "") for n in range(1, 16)]
        w.commits = {n: [commit(f"{n:040x}", f"2030-03-09T{n:02d}:00:00Z")] for n in range(1, 16)}
        t = w.trace()
        day = next(s for s in t["steps"] if s["place"] == "Hours of kim")
        self.assertEqual(day["headline"], "The account kim wrote commits in 15 different hours of 2030-03-09")
        self.assertEqual(len(day["facts"]), 15)
        self.assertEqual(step(t, "start", 1)["state"], "inferred")

    def test_only_an_owner_and_a_name_are_taken(self):
        for typed in ("acme/tool", "https://github.com/acme/tool.git", "github.com/acme/tool/pull/7?x=1"):
            self.assertEqual(R.repo_name(typed), "acme/tool")
        for typed in ("", "acme", "https://example.com/acme/tool", "acme/..", "acme/../user", "https://github.com.evil.example/acme/tool", "acme/tool\nx/y z"):
            self.assertIsNone(R.repo_name(typed), typed)
        w = World()
        with self.assertRaises(Unusable):
            w.trace("repo:https://example.com/acme/tool")
        self.assertEqual(w.calls, [])

    def test_a_repository_that_cannot_be_read_gives_a_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            told = json.loads(trace_json(json.dumps({"page": "repo:acme/hidden"}), World(), Path(tmp) / "t"))
        self.assertFalse(told["ok"])
        self.assertIn("has to be a public repository", told["problem"])


if __name__ == "__main__":
    unittest.main()
