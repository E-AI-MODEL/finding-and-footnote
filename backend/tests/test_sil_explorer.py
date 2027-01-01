"""Fixture-based tests for the SIL Explorer integration layer. Nothing here touches the network;
live-source tests are run and reported separately (see backend/README.md)."""
import copy
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sil_explorer import browser, history, store  # noqa: E402
from sil_explorer.interpret import interpret  # noqa: E402
from sil_explorer.pipeline import ALLOWED_HOSTS, BUDGETS, Hooks, QuestionPipeline, guarded_transport  # noqa: E402
from sil_explorer.public import build, fragment, sha256  # noqa: E402
from sil_explorer.validate import FINDING, check_schema, validate  # noqa: E402
from world import CVE, INJECTION, World  # noqa: E402
from ngbse.public_transport import ApiReply  # noqa: E402

REF = datetime(2030, 1, 26, 12, 0, tzinfo=timezone.utc)
QUESTION = f"Did the revised deadline of {CVE} reach the other publications?"


def run(tmp, world, question=QUESTION, hooks=None, budgets=None, name="r"):
    p = QuestionPipeline(interpret(question), Path(tmp) / name, hooks=hooks, transport=world, budgets=budgets,
                         reference=REF, sleep=lambda s: None)
    p.run()
    raw = build(p, final=True)
    finding, report = validate(p.dir, copy.deepcopy(raw), p.cfg["lineage_edges"], final=True)
    return p, raw, finding, report


def comps(f, kind=None, field=None):
    return [c for c in f["comparisons"] if (kind is None or c["kind"] == kind) and (field is None or c["field"] == field)]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)


class InterpretTests(unittest.TestCase):
    def test_identifier_focus_and_unknown_urls(self):
        sc = interpret("Is the deadline of cve-2024-1234 the same? http://169.254.169.254/latest")
        self.assertEqual(sc["identifiers"], ["CVE-2024-1234"])
        self.assertEqual(sc["focus"], ["deadline"])
        self.assertTrue(any("169.254.169.254" in x for x in sc["not_examined"]))

    def test_ambiguous_scope_becomes_bounded_topic_research(self):
        sc = interpret("Do these sources describe the same affected software versions?")
        self.assertEqual((sc["mode"], sc["identifiers"], sc["focus"]), ("topic", [], ["versions"]))

    def test_short_search_terms_are_enough(self):
        for typed, expected in (("log4j", ("keyword", [], ["log4j"])), ("xz", ("keyword", [], ["xz"])),
                                ("2021-44228", ("identifier", ["CVE-2021-44228"], [])),
                                ("cve 2021 44228", ("identifier", ["CVE-2021-44228"], [])),
                                ("ghsa jfh8 c2jp 5v3q", ("identifier", ["GHSA-jfh8-c2jp-5v3q"], [])),
                                ("deadline changed", ("topic", [], []))):
            sc = interpret(typed)
            self.assertEqual((sc["mode"], sc["identifiers"], sc["keywords"]), expected, typed)
        self.assertEqual(interpret("openssl severity")["focus"], ["severity"])
        self.assertEqual(interpret("published on 2024-12-31")["identifiers"], [])

    def test_a_number_is_read_with_every_kind_of_dash(self):
        for typed in ("CVE\u20112021\u201144228", "CVE\u20132021\u201344228", "CVE\u20142021\u201444228", "CVE\u22122021\u221244228", "CVE202144228",
                      "\uff23\uff36\uff25\uff0d\uff12\uff10\uff12\uff11\uff0d\uff14\uff14\uff12\uff12\uff18", "CVE-2021-\u200b44228"):
            self.assertEqual(interpret(typed)["identifiers"], ["CVE-2021-44228"], typed)

    def test_a_name_that_starts_with_a_number_stays_whole(self):
        for typed, expected in (("7-zip", ["7-zip"]), ("7zip", ["7zip"]), ("3CX", ["3cx"]), ("1Password", ["1password"]), ("log4j 2.14-beta", ["log4j", "beta"]),
                                ("2nd WordPress", ["wordpress"]), ("\u00d8rsted", ["orsted"])):
            self.assertEqual(interpret(typed)["keywords"], expected, typed)

    def test_a_name_that_cannot_be_read_starts_no_other_search(self):
        for typed in ("\u0411\u0438\u0442\u0440\u0438\u043a\u0441", "\u5fae\u4fe1 severity", "!!!", "C++"):
            with self.assertRaises(ValueError, msg=typed):
                interpret(typed)
        both = interpret("WordPress \u0411\u0438\u0442\u0440\u0438\u043a\u0441")
        self.assertEqual(both["keywords"], ["wordpress"])
        self.assertIn("\u0411\u0438\u0442\u0440\u0438\u043a\u0441", " ".join(both["not_examined"]))
        self.assertEqual(interpret("recent changes")["mode"], "topic")

    def test_rejects_unusable_input(self):
        for bad in ("", "x", "a" * 601, None, "tab\x00null"):
            with self.assertRaises(ValueError):
                interpret(bad)


class ResearchTests(Base):
    def test_replies_that_cannot_be_read_are_no_absence(self):
        """HTTP 200 with a login page or another document: nothing was read, so nothing can be missing."""
        for body in (b"<html>log in</html>", b'{"a": [null]}', b'"x"'):
            with tempfile.TemporaryDirectory() as tmp:
                _, _, f, report = run(tmp, lambda method, host, path, **kw: World().ok(body, "text/plain" if host.startswith("raw") else "application/json"))
                self.assertIsNotNone(f, report)
                self.assertEqual(f["outcome"], "source_unavailable", body)
                self.assertNotIn("No sources were found", f["answer"])
                self.assertEqual({c["state"] for c in f["coverage"] if c["publisher"] in {"NVD", "CVE Program", "CISA KEV"}}, {"not_examined"})

    def test_one_unreadable_source_is_named_and_the_rest_still_counts(self):
        world = World()
        _, _, f, report = run(self.tmp.name, lambda method, host, path, **kw: world.ok(b"<html>") if host == "services.nvd.nist.gov" else world(method, host, path, **kw))
        self.assertIsNotNone(f, report)
        self.assertEqual(f["outcome"], "partial")
        self.assertEqual(next(c["state"] for c in f["coverage"] if c["publisher"] == "NVD"), "not_examined")

    def test_a_number_without_a_record_is_said_so(self):
        world = World()

        def empty(method, host, path, **kw):
            if host == "www.cisa.gov" or "kev-data" in path:
                return world(method, host, path, **kw)
            if path.startswith("/search/"):
                return world.ok({"items": [], "total_count": 0, "incomplete_results": False})
            if host == "services.nvd.nist.gov":
                return world.ok({"vulnerabilities": [], "cveChanges": [], "totalResults": 0})
            return ApiReply("no_result", http_status=404)
        _, _, f, report = run(self.tmp.name, empty, "CVE-2030-99999")
        self.assertIsNotNone(f, report)
        self.assertEqual(f["conclusion"]["sentence"], "None of the sources that were checked has a record of CVE-2030-99999.")

    def test_revised_deadline_equal_downstream_and_stale_issue(self):
        p, _, f, report = run(self.tmp.name, World())
        self.assertEqual(report["removed"], [])
        self.assertTrue(report["run_checks"]["ok"])
        rev = comps(f, "revision", "due_date")[0]
        self.assertEqual([x["value"] for x in rev["panels"]], ["2030-01-22", "2030-02-01"])
        nvd = [c for c in comps(f, "lineage", "due_date") if c["panels"][1]["publisher"] == "NVD"][0]
        self.assertEqual(nvd["result"], "equal")           # equal values are kept as results
        self.assertIsNone(nvd["timing"])
        issue = comps(f, "mention")[0]                      # a GitHub issue, not an alert
        self.assertEqual(issue["result"], "earlier_value_shown")
        self.assertFalse(issue["relation"]["directed"])
        self.assertEqual(issue["relation"]["label"], "Compared")
        self.assertEqual(f["outcome"], "completed")
        self.assertTrue(any("security team" in x for x in f["not_established"]))   # no team behaviour inferred
        self.assertTrue(any("independent confirmation" in x for x in f["not_established"]))  # shared origin
        # the engine's own open questions reach the reader, as questions and never as findings
        asked = {q["text"]: q for q in f["open_questions"]}
        why = f"Why was “remediation due date” of {CVE} changed? The source gives no reason."
        self.assertEqual(asked[why], {"text": why, "record": CVE, "subject": "deadline"})
        self.assertIn(f"Does example/alerts take its data on {CVE} from this source? That is not proven.", asked)

    def test_difference_downstream_is_not_called_loss_or_cause(self):
        _, _, f, _ = run(self.tmp.name, World(nvd_due="2030-01-22"))
        nvd = [c for c in comps(f, "lineage", "due_date") if c["panels"][1]["publisher"] == "NVD"][0]
        self.assertEqual(nvd["result"], "different")
        self.assertEqual(f["evidence_status"], "difference_observed")
        text = json.dumps(f, ensure_ascii=False).lower()
        for word in ("information loss established", "caused by", "because nvd", "due to nvd"):
            self.assertNotIn(word, text)
        self.assertTrue(any("Why the sources differ" in x for x in f["not_established"]))

    def test_no_difference_is_limited_to_examined_records(self):
        _, _, f, _ = run(self.tmp.name, World(kev_old="2030-02-01", issue_text="nothing relevant"))
        self.assertEqual(f["outcome"], "no_difference")
        self.assertEqual(comps(f, "revision"), [])
        self.assertTrue(any("equal in what was checked" in x for x in f["not_established"]))

    def test_missing_timestamp_gives_no_comparison_for_that_record(self):
        _, _, f, _ = run(self.tmp.name, World(undated_nvd=True))
        self.assertFalse([c for c in comps(f, "lineage") if c["panels"][1]["publisher"] == "NVD"])

    def test_missing_sources(self):
        world = World(fail={h: "unreachable" for h in ALLOWED_HOSTS})
        _, _, f, _ = run(self.tmp.name, world)
        self.assertEqual((f["outcome"], f["comparisons"], f["evidence_status"]), ("source_unavailable", [], "none"))
        self.assertTrue(any("does not mean nothing is wrong" in x for x in f["not_established"]))

    def test_rate_limit(self):
        _, _, f, _ = run(self.tmp.name, World(fail={h: "rate_limited" for h in ALLOWED_HOSTS}))
        self.assertEqual(f["outcome"], "rate_limited")

    def test_partial_when_one_source_is_rate_limited(self):
        _, _, f, _ = run(self.tmp.name, World(fail={"services.nvd.nist.gov": "rate_limited"}))
        self.assertEqual(f["outcome"], "partial")
        self.assertTrue(any("NVD" in x and "rate limited" in x for x in f["not_established"]))

    def test_timeout_returns_what_was_established(self):
        _, _, f, _ = run(self.tmp.name, World(), budgets={"max_runtime_seconds": 0})
        self.assertEqual(f["outcome"], "timeout")

    def test_cancellation_stops_requests(self):
        world = World()

        class Stop(Hooks):
            def cancelled(self):
                return len(world.calls) >= 4

        p, _, f, _ = run(self.tmp.name, world, hooks=Stop())
        self.assertEqual((f["outcome"], p.stop_reason), ("cancelled", "cancelled"))
        self.assertLess(len(world.calls), 8)

    def test_embedded_instructions_change_nothing(self):
        world = World()
        p, _, f, _ = run(self.tmp.name, world)
        self.assertEqual(p.cfg["budgets"]["max_requests"], BUDGETS["max_requests"])
        self.assertTrue({h for _, h, _ in world.calls} <= ALLOWED_HOSTS)
        self.assertNotIn("confirmed by the vendor", f["answer"])
        self.assertNotIn(INJECTION[:30], json.dumps(f["comparisons"]))

    def test_transport_refuses_everything_off_the_allowlist(self):
        for method, host in (("GET", "169.254.169.254"), ("GET", "localhost"), ("GET", "example.com"), ("POST", "api.github.com")):
            self.assertEqual(guarded_transport(method, host, "/").status, "blocked")

    def test_dossier_is_never_read_by_a_run(self):
        p, _, _, _ = run(self.tmp.name, World())
        self.assertEqual(p.cfg["reproduction"], [])
        self.assertNotIn("recheck", {t["task"] for t in p.trace})

    def test_concurrent_runs_are_separate(self):
        out = {}

        def work(name, due):
            out[name] = run(self.tmp.name, World(nvd_due=due), name=name)[2]

        threads = [threading.Thread(target=work, args=a) for a in (("a", "2030-02-01"), ("b", "2030-01-22"))]
        [t.start() for t in threads]
        [t.join() for t in threads]
        nvd = {k: [c for c in comps(f, "lineage", "due_date") if c["panels"][1]["publisher"] == "NVD"][0]["result"] for k, f in out.items()}
        self.assertEqual(nvd, {"a": "equal", "b": "different"})
        self.assertNotEqual(out["a"]["run_id"], out["b"]["run_id"])


class ValidatorTests(Base):
    def setUp(self):
        super().setUp()
        self.p, self.raw, _, _ = run(self.tmp.name, World(nvd_due="2030-01-22"))

    def check(self, mutate):
        f = copy.deepcopy(self.raw)
        mutate(f)
        return validate(self.p.dir, f, self.p.cfg["lineage_edges"], final=True)

    def index(self, kind, field="due_date"):
        return next(i for i, c in enumerate(self.raw["comparisons"]) if c["kind"] == kind and c["field"] == field)

    def removed(self, mutate, expect):
        f, report = self.check(mutate)
        self.assertTrue(any(expect in r["problem"] for r in report["removed"]), report)
        return f

    def test_reversed_version_order(self):
        i = self.index("revision")
        self.removed(lambda f: f["comparisons"][i]["panels"].reverse(), "roles")

        def swap(f):
            a, b = f["comparisons"][i]["panels"]
            a["effective_at"], b["effective_at"] = b["effective_at"], a["effective_at"]
        self.removed(swap, "reversed")

    def test_invalid_evidence_reference(self):
        i = self.index("lineage")
        self.removed(lambda f: f["comparisons"][i]["panels"][0].update(evidence_ref="ev:000000000000"), "not included")
        self.removed(lambda f: f["evidence"][0].update(observation="obs:" + "0" * 32), "not in the journal")

    def test_evidence_locator_record_field_and_capture_are_bound_to_observation(self):
        for key, wrong in (("locator", "https://example.org/other"), ("record", "CVE-2030-99999"),
                           ("field", "unrelated"), ("sha256", "0" * 64)):
            self.removed(lambda f: f["evidence"][0].update({key: wrong}), "differs from the journal")

    def test_fragment_is_bound_to_exact_record_and_field(self):
        data = json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2030-0001", "vendorProject": "Wrong vendor", "knownRansomwareCampaignUse": "Unknown"},
            {"cveID": "CVE-2030-0002", "vendorProject": "Right vendor", "knownRansomwareCampaignUse": "Unknown"},
        ]}).encode()
        digest = sha256(data)
        captures = Path(self.tmp.name)
        (captures / f"{digest}.bin").write_bytes(data)
        excerpt = fragment("Unknown", digest, captures, channel="kev-git", ident="CVE-2030-0002", field="ransomware_use")
        self.assertEqual(excerpt, '{"cveID": "CVE-2030-0002", "knownRansomwareCampaignUse": "Unknown"}')
        self.assertIsNone(fragment("Unknown", digest, captures, channel="kev-git", ident="CVE-2030-9999", field="ransomware_use"))

    def test_changed_value_is_caught(self):
        i = self.index("lineage")
        self.removed(lambda f: f["comparisons"][i]["panels"][1].update(value="2030-02-01"), "differs from its evidence")
        self.removed(lambda f: f["comparisons"][i].update(result="equal"), "does not match the recorded values")

    def test_unsupported_direction_and_cause(self):
        i = self.index("mention")
        self.removed(lambda f: f["comparisons"][i]["relation"].update(directed=True), "direction")

    def test_rejected_hand_over_keeps_the_comparison_without_arrow_sentence_or_status(self):
        """A -> B fails, the two values still agree with their evidence: the comparison stays, the claim goes."""
        j = self.index("lineage")
        before = self.raw["comparisons"][j]
        f, report = self.check(lambda f: f["comparisons"][j]["relation"].update(documentation="https://example.com/x"))
        self.assertEqual((report["removed"], [d["id"] for d in report["downgraded"]]), ([], [before["id"]]))
        kept = next(c for c in f["comparisons"] if c["id"] == before["id"])
        self.assertEqual((kept["kind"], kept["result"], kept["relation"]["directed"], kept["relation"]["edge"], kept["timing"]),
                         ("plain", "different", False, None, None))
        self.assertEqual([p["value"] for p in kept["panels"]], [p["value"] for p in before["panels"]])       # the values stay
        refs = {p["evidence_ref"] for p in kept["panels"]}
        self.assertTrue(refs <= {e["ref"] for e in f["evidence"]})                                           # and their evidence
        ids = [r["id"] for r in f["records"] if (r["publisher"], r["record"]) in {(p["publisher"], p["record"]) for p in kept["panels"]}]
        arrows = [l for l in f["links"] if l["directed"] and l["from"] in ids and l["to"] in ids]
        self.assertFalse([l for l in arrows if before["id"] in l["claims"]])            # no arrow rests on this comparison
        self.assertTrue(any(before["id"] in l["claims"] and not l["directed"] for l in f["links"]))
        for l in arrows:                                                                # the arrows left are other, approved hand-overs
            self.assertTrue(all(c["kind"] == "lineage" for c in f["comparisons"] if c["id"] in l["claims"]))
        self.assertNotIn("imports", kept["statement"])
        self.assertIn("not proven", " ".join(kept["notes"]))
        # the same question asked of CISA and NVD: the answer no longer rests on a documented relation
        scope = {**self.raw["scope"], "publishers": ["CISA KEV", "NVD"], "fields": ["deadline"]}
        asked, _ = self.check(lambda f: (f.update(scope=scope), f["comparisons"][j]["relation"].update(documentation="https://example.com/x"),
                                         [c.update(relevant=c["id"] == before["id"]) for c in f["comparisons"]]))
        self.assertEqual((asked["conclusion"]["outcome"], asked["conclusion"]["relation"], asked["conclusion"]["relation_url"],
                          asked["conclusion"]["loss"]), ("other_value", "observed_only", None, "not_claimed"))
        self.assertIn("not proven", asked["conclusion"]["relation_text"])
        self.assertEqual(asked["answer"], (asked["conclusion"]["sentence"] + " " + asked["conclusion"]["limit"]).strip())
        untouched, _ = self.check(lambda f: (f.update(scope=scope), [c.update(relevant=c["id"] == before["id"]) for c in f["comparisons"]]))
        self.assertEqual((untouched["conclusion"]["relation"], untouched["conclusion"]["relation_url"]),
                         ("documented", "https://nvd.nist.gov/developers/vulnerabilities"))

    def test_derived_output_never_outlives_removed_evidence(self):
        """Every comparison fails: no sentence, arrow, count or status of the builder is left."""
        f, report = self.check(lambda f: [e.update(observation="obs:" + "0" * 32) for e in f["evidence"]])
        self.assertEqual(len(report["removed"]), len(self.raw["comparisons"]))
        self.assertEqual((f["comparisons"], f["links"], f["records"], f["evidence"], f["evidence_status"], f["outcome"]),
                         ([], [], [], [], "none", "insufficient_evidence"))
        self.assertEqual((f["counts"]["comparisons"], f["counts"]["different"], f["conclusion"]["trails"], f["conclusion"]["outcome"]),
                         (0, 0, [], "not_established"))
        self.assertIn("left out", f["conclusion"]["limit"])
        self.assertNotIn("2030-01-22", f["answer"])

    def test_builder_text_is_replaced_by_what_the_comparisons_say(self):
        f, _ = self.check(lambda f: (f.update(answer="NVD copies everything and is confirmed."),
                                     f["conclusion"].update(sentence="Information loss established.", relation="documented"),
                                     f["counts"].update(different=0), f.update(links=[])))
        self.assertNotIn("confirmed", f["answer"])
        self.assertNotIn("Information loss established", json.dumps(f, ensure_ascii=False))
        self.assertEqual((f["counts"], f["links"], f["conclusion"]), (self.raw["counts"], self.raw["links"], self.raw["conclusion"]))

    def test_unrelated_records(self):
        i = self.index("revision")
        self.removed(lambda f: f["comparisons"][i]["panels"][1].update(record="CVE-2030-99999"), "")

    def test_altered_capture(self):
        ev = next(e for e in self.raw["evidence"] if e["sha256"])
        blob = self.p.dir / "captures" / f"{ev['sha256']}.bin"
        blob.write_bytes(blob.read_bytes() + b" ")
        f, report = self.check(lambda f: None)
        self.assertIsNone(f)
        self.assertIn("run verification failed", report["schema_problems"][0])

    def test_schema_is_strict(self):
        self.assertEqual(check_schema(self.raw, FINDING), [])
        for mutate in (lambda f: f.update(prompt="x"), lambda f: f.update(outcome="great"),
                       lambda f: f["comparisons"][0].update(reasoning="x"), lambda f: f.update(answer="x" * 1300)):
            f, _ = self.check(mutate)
            self.assertIsNone(f)

    def test_public_finding_holds_no_internal_state(self):
        text = json.dumps(self.raw)
        for word in ("attempt:", "seed:", "gap:", "claim:", "Authorization", "owner-token", "journal.sqlite", "/tmp/"):
            self.assertNotIn(word, text)


class QuestionTests(Base):
    """The question stays what it was: its field, its record, its publications and their order."""

    def test_named_publications_keep_their_order_and_direction(self):
        ab, ba = interpret(f"{CVE} due date CISA → NVD"), interpret(f"{CVE} due date from NVD to CISA")
        self.assertEqual((ab["publishers"], ab["directed"], ba["publishers"], ba["directed"]), (["cisa", "nvd"], True, ["nvd", "cisa"], True))
        loose = interpret("Do CISA and NVD show the same remediation due date?")
        self.assertEqual((loose["mode"], loose["focus"], loose["publishers"], loose["directed"], loose["keywords"]),
                         ("topic", ["deadline"], ["cisa", "nvd"], False, []))
        self.assertEqual(interpret("log4j past 2 weeks")["window_days"], 14)
        long = interpret("log4j last 900 days")
        self.assertEqual(long["window_days"], 30)       # bounded by what the engine accepts, and said so
        self.assertIn("longest period is 30 days", " ".join(long["not_examined"]))
        self.assertEqual([(r["window_days"], r["window_hours"]) for r in map(interpret, ("last 12 hours", "log4j last 3 hours", "last 72 hours"))], [(1, 12), (1, 12), (3, None)])

    def test_zero_day_words_ask_what_cisa_lists_as_exploited(self):
        for text in ("zero day", "zero-day", "0-day", "zeroday", "exploited now", "exploited in the wild"):
            r = interpret(text)
            self.assertEqual((r["mode"], r["focus"], r["keywords"]), ("topic", ["exploited"], []), text)
        self.assertEqual(interpret("Fortinet zero day")["keywords"], ["fortinet"])
        self.assertEqual(interpret("CVE-2021-44228 exploited")["focus"], [])      # one record is checked in full
        for text, found in (("exploited now", 1), ("example zero day", 1), ("fortinet zero day", 0)):
            with tempfile.TemporaryDirectory() as tmp:
                p = QuestionPipeline(interpret(text), Path(tmp) / "r", transport=World(), reference=REF, sleep=lambda s: None)
                p.run()
                self.assertEqual([bool(t["observations"]) for t in p.trace if t["task"] == "inquiry-kev"], [bool(found)], text)
                f, report = validate(p.dir, build(p, final=True, run_id="a" * 32), p.cfg["lineage_edges"], final=True)
                self.assertIsNotNone(f, report)
                self.assertEqual(f["scope"]["fields"], ["exploited"])

    def test_one_field_and_two_publications_start_only_their_routes(self):
        world = World(kev_old="2030-02-01")
        _, _, f, _ = run(self.tmp.name, world, f"Do CISA and NVD show the same remediation due date for {CVE}?")
        first = [(h, path) for _, h, path in world.calls[:6]]
        self.assertFalse([c for c in first if c[0] in {"api.osv.dev", "api.first.org"} or c[1] in {"/advisories", "/search/issues"}])
        asked = [c for c in f["comparisons"] if c["relevant"]]
        self.assertEqual([(c["kind"], c["field"], c["result"], [p["publisher"] for p in c["panels"]]) for c in asked],
                         [("lineage", "due_date", "equal", ["CISA KEV (GitHub mirror)", "NVD"])])
        self.assertEqual((f["conclusion"]["outcome"], f["conclusion"]["relation"]), ("same_value", "documented"))
        self.assertEqual(f["conclusion"]["sentence"], f"CISA KEV and NVD show the same value for the remediation due date of {CVE}: 1 February 2030.")
        self.assertEqual((f["scope"]["fields"], f["scope"]["publishers"], f["scope"]["directed"]), (["deadline"], ["CISA KEV", "NVD"], False))

    def test_reverse_direction_is_not_the_same_question(self):
        _, _, ab, _ = run(self.tmp.name, World(), f"{CVE} due date CISA -> NVD", name="ab")
        _, _, ba, _ = run(self.tmp.name, World(), f"{CVE} due date NVD -> CISA", name="ba")
        self.assertEqual((ab["conclusion"]["relation"], ba["conclusion"]["relation"]), ("documented", "documented_reverse"))
        self.assertEqual(ab["conclusion"]["outcome"], ba["conclusion"]["outcome"])      # the values are the same values
        self.assertIn("No documented relation", ba["conclusion"]["limit"])
        self.assertNotIn("No documented relation", ab["conclusion"]["limit"])
        self.assertEqual((ab["scope"]["publishers"], ba["scope"]["publishers"]), (["CISA KEV", "NVD"], ["NVD", "CISA KEV"]))

    def test_other_records_and_other_fields_do_not_answer(self):
        p, raw, f, _ = run(self.tmp.name, World(), f"{CVE} due date")
        from sil_explorer.public import Builder
        b = Builder(p, final=True)
        b.build()
        due = next(c for c in raw["comparisons"] if c["kind"] == "revision" and c["field"] == "due_date")
        self.assertTrue(b.answers_question(due))
        self.assertFalse(b.answers_question({**due, "field": "listed", "panels": [{**x, "evidence_ref": None} for x in due["panels"]]}))
        other = {**due, "record": "CVE-2030-99999", "panels": [{**x, "record": "CVE-2030-99999"} for x in due["panels"]]}
        self.assertFalse(b.answers_question(other))                                     # another record is not an answer
        self.assertFalse([c for c in f["comparisons"] if c["relevant"] and c["field"] not in {"due_date", "cisa_action_due"}])
        self.assertNotIn("listed", f["conclusion"]["sentence"])

    def test_finished_with_a_source_limit_keeps_both_facts(self):
        """CISA and NVD show the same date; the GitHub issue search hit its limit. Both are true at once."""
        world = World(kev_old="2030-02-01", fail_paths={"/search/issues": "rate_limited"})
        _, _, f, _ = run(self.tmp.name, world, f"{CVE} due date")
        self.assertEqual((f["outcome"], f["conclusion"]["outcome"], f["conclusion"]["relation"]), ("partial", "same_value", "documented"))
        self.assertIn("the same value for the remediation due date of CVE-2030-12345: 1 February 2030", f["conclusion"]["sentence"])
        self.assertIn("GitHub issues (rate limited)", f["conclusion"]["limit"])
        self.assertIn("rate limited", f["answer"])
        gap = next(e for e in f["coverage"] if e["publisher"] == "GitHub issues")
        self.assertEqual((gap["state"], gap["versions"]), ("not_examined", 0))
        self.assertEqual({e["publisher"]: e["state"] for e in f["coverage"] if e["publisher"] in {"CISA KEV", "NVD"}},
                         {"CISA KEV": "examined", "NVD": "examined"})

    def test_normal_delay_and_unproven_hand_over_are_not_called_loss(self):
        _, _, late, _ = run(self.tmp.name, World(nvd_due="2030-01-22"), f"{CVE} due date cisa nvd", name="late")
        c = late["conclusion"]
        self.assertEqual((c["outcome"], c["relation"], c["loss"]), ("other_value", "documented", "normal_delay"))
        self.assertIn("Information loss is not shown by this", c["limit"])
        _, _, issue, _ = run(self.tmp.name, World(), f"{CVE} due date cisa github issues", name="issue")
        c = issue["conclusion"]
        self.assertEqual((c["outcome"], c["relation"], c["loss"], c["relation_url"]), ("other_value", "observed_only", "not_claimed", None))
        self.assertFalse(next(x for x in issue["comparisons"] if x["id"] == c["trails"][0])["relation"]["directed"])
        for f in (late, issue):
            self.assertNotIn("information loss proven", json.dumps(f, ensure_ascii=False).lower())

    def test_nothing_found_is_a_valid_outcome(self):
        _, _, f, _ = run(self.tmp.name, World(), f"{CVE} severity")
        self.assertEqual((f["comparisons"], f["conclusion"]["outcome"], f["conclusion"]["trails"]), ([], "not_established", []))
        self.assertIn("does not mean nothing is wrong elsewhere", f["conclusion"]["limit"])


class EnglishScopeTests(Base):
    """English vocabulary, product scoping, terminology and reading order."""

    def test_english_questions_keep_field_period_and_publications(self):
        sc = interpret("Do CISA and NVD show the same remediation due date in the last 30 days?")
        self.assertEqual((sc["mode"], sc["focus"], sc["publishers"], sc["window_days"], sc["keywords"]),
                         ("topic", ["deadline"], ["cisa", "nvd"], 30, []))
        self.assertEqual(interpret(f"{CVE} remediation")["focus"], ["instruction"])       # the action, not the date
        self.assertEqual(interpret(f"{CVE} affected versions")["focus"], ["versions"])
        self.assertEqual(interpret("hersteltermijn")["focus"], [])                         # Dutch is no longer read

    def test_product_and_package_names_are_scoped(self):
        self.assertEqual(interpret("Mitel MiCollab")["keywords"], ["mitel", "micollab"])
        pkg = interpret("pkg:npm/axios@1.6.0")
        self.assertEqual((pkg["mode"], pkg["keywords"], pkg["package"]["ecosystem"], pkg["package"]["name"]),
                         ("keyword", ["pkg:npm/axios"], "npm", "axios"))
        world = World()
        p, _, f, _ = run(self.tmp.name, world, "widget")
        self.assertIn(CVE, p.ids)
        self.assertEqual({r for c in f["comparisons"] for r in [c["record"]]}, {CVE})     # nothing unrelated mixed in
        self.assertFalse([c for c in world.calls if "advisory-database" in c[2]])        # no sweep of recent advisory changes
        self.assertFalse([t for t in p.trace if t.get("provider") == "github-advisory-repo" or t.get("target") == "kev-history"])
        searched = [t["query"] for t in p.trace if t["task"] == "search" and t.get("provider") != "nvd-keyword"]
        self.assertTrue(searched and all(CVE in q for q in searched))                     # follow-ups name the matched record
        self.assertIn(("GET", "api.github.com", "/advisories"), world.calls)             # the package route, by name
        self.assertEqual(f["scope"]["matched"], 0)                                        # the invented source gives no total

    def test_wording_only_severity_difference_is_not_a_conflict(self):
        from sil_explorer.conclude import effective, same_level, statement
        panel = {"publisher": "GitHub Advisory (API)", "channel": "github-api", "record": "GHSA-aaaa-bbbb-cccc", "value": "medium",
                 "value_present": True}
        c = {"kind": "lineage", "result": "different", "field": "severity", "field_label": "Severity", "record": "GHSA-aaaa-bbbb-cccc",
             "panels": [panel, {**panel, "publisher": "GitHub Advisory (Archive)", "channel": "advisory-db-git", "value": "moderate"}]}
        self.assertTrue(same_level(c))
        self.assertEqual(effective(c), "equal")
        self.assertIn("different terms for the same severity level", statement(c))
        real = {**c, "panels": [panel, {**c["panels"][1], "value": "high"}]}
        self.assertEqual((same_level(real), effective(real)), (False, "different"))       # a real difference stays one

    def test_cisa_site_is_shown_as_the_source_of_its_mirror(self):
        p, raw, f, report = run(self.tmp.name, World())
        feed = [c for c in f["comparisons"] if c["relation"]["edge"] == "E7"]
        self.assertTrue(feed)
        self.assertEqual(report["removed"], [])
        for c in feed:
            self.assertEqual([p["publisher"] for p in c["panels"]], ["CISA KEV (cisa.gov)", "CISA KEV (GitHub mirror)"])
            self.assertEqual((c["timing"], c["analysis"]), (None, None))                  # no timing claim in reading order
        i = next(i for i, c in enumerate(raw["comparisons"]) if c["relation"]["edge"] == "E7")
        swapped = copy.deepcopy(raw)
        swapped["comparisons"][i]["panels"].reverse()
        _, bad = validate(p.dir, swapped, p.cfg["lineage_edges"], final=True)
        self.assertTrue(bad["removed"] or bad["downgraded"])

    def test_description_is_shown_as_text_only_when_it_matches_its_digest(self):
        import hashlib
        from sil_explorer.public import expand
        doc = json.dumps({"details": "Old text of the advisory."}).encode()
        cap = hashlib.sha256(doc).hexdigest()
        (Path(self.tmp.name) / f"{cap}.bin").write_bytes(doc)
        digest = hashlib.sha256(b"Old text of the advisory.").hexdigest()
        self.assertEqual(expand(digest, cap, "advisory-db-git", "GHSA-aaaa-bbbb-cccc", "details_sha", self.tmp.name), "Old text of the advisory.")
        self.assertEqual(expand("0" * 64, cap, "advisory-db-git", "GHSA-aaaa-bbbb-cccc", "details_sha", self.tmp.name), "0" * 64)


class ServiceTests(Base):
    def setUp(self):
        super().setUp()
        os.environ["SIL_EXPLORER_TOKEN"] = "t" * 40
        self.addCleanup(os.environ.pop, "SIL_EXPLORER_TOKEN")
        from sil_explorer.service import make_application
        self.root = store.init(Path(self.tmp.name) / "data")
        self.app = make_application(self.root)

    def call(self, method, path, body=None, token="t" * 40):
        import io
        raw = json.dumps(body).encode() if body is not None else b""
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "", "wsgi.input": io.BytesIO(raw),
               "CONTENT_LENGTH": str(len(raw)), "CONTENT_TYPE": "application/json"}
        if token:
            env["HTTP_AUTHORIZATION"] = "Bearer " + token
        seen = {}
        out = self.app(env, lambda status, headers: seen.update(status=int(status[:3])))
        return seen["status"], json.loads(b"".join(out))

    def test_access_key_required(self):
        self.assertEqual(self.call("GET", "/v1/health", token=None)[0], 403)
        self.assertEqual(self.call("GET", "/v1/health", token="x" * 40)[0], 403)
        self.assertEqual(self.call("GET", "/v1/health")[0], 200)

    def test_liveness_probe_needs_no_key_and_reveals_nothing(self):
        status, body = self.call("GET", "/healthz", token=None)
        self.assertEqual((status, body), (200, {"ok": True}))
        self.assertEqual(self.call("POST", "/healthz", token=None)[0], 403)
        self.assertEqual(self.call("GET", "/v1/runs", token=None)[0], 403)

    def test_queue_status_cancel_and_no_raw_question_stored(self):
        code, body = self.call("POST", "/v1/runs", {"question": "Secret wording about CVE-2030-12345 deadline"})
        self.assertEqual(code, 202)
        rid = body["id"]
        self.assertNotIn("Secret", (self.root / "queue.sqlite").read_bytes().decode("latin-1"))
        code, st = self.call("GET", f"/v1/runs/{rid}")
        self.assertEqual((st["state"], st["phase"], set(st)), ("queued", "queued", {
            "id", "state", "phase", "phase_label", "cancel_requested", "started_at", "updated_at", "progress",
            "partial_available", "final_available", "outcome", "created_at", "scope"}))
        self.assertEqual(st["scope"], {"mode": "identifier", "identifiers": ["CVE-2030-12345"], "focus": ["remediation due date"],
                                       "keywords": []})
        self.assertEqual(self.call("GET", f"/v1/runs/{rid}/result")[1], {"id": rid, "available": False, "final": False, "finding": None})
        self.assertEqual(self.call("POST", f"/v1/runs/{rid}/cancel")[1]["state"], "cancelled")
        self.assertEqual(self.call("GET", "/v1/runs/" + "0" * 32)[0], 404)

    def test_run_list_is_newest_first_and_holds_no_question_text(self):
        self.assertEqual(self.call("GET", "/v1/runs")[1], {"runs": []})
        first = self.call("POST", "/v1/runs", {"question": "Secret wording about CVE-2030-12345 deadline"})[1]["id"]
        second = self.call("POST", "/v1/runs", {"question": "severity of CVE-2030-54321"})[1]["id"]
        code, body = self.call("GET", "/v1/runs")
        self.assertEqual((code, [r["id"] for r in body["runs"]]), (200, [second, first]))
        self.assertEqual(body["runs"][0]["scope"]["identifiers"], ["CVE-2030-54321"])
        self.assertNotIn("Secret", json.dumps(body))
        self.assertEqual(self.call("GET", "/v1/runs", token=None)[0], 403)

    def test_bad_requests(self):
        self.assertEqual(self.call("POST", "/v1/runs", {"question": "x"})[0], 400)
        self.assertEqual(self.call("POST", "/v1/runs", {"question": "ok query", "budget": 999})[0], 400)
        self.assertEqual(self.call("GET", "/v1/runs/../../etc")[0], 404)

    def test_queue_is_bounded(self):
        for _ in range(store.MAX_QUEUED):
            self.assertEqual(self.call("POST", "/v1/runs", {"question": "deadline CVE-2030-12345"})[0], 202)
        self.assertEqual(self.call("POST", "/v1/runs", {"question": "deadline CVE-2030-12345"})[0], 503)


class _Body:
    def __init__(self, data):
        self.data = data

    def to_bytes(self):
        return self.data


class _Reply:
    """What the browser hands back for one request: status, kept headers as JSON, final address, bytes."""

    def __init__(self, status, url, body=b"", media=None):
        self.status, self.url, self.body = status, url, _Body(body)
        self.headers = json.dumps({"content-type": media} if media else {})


def browser_fetch(world, redirect=None):
    def fetch(url, headers_json):
        parts = urlsplit(url)
        reply = world("GET", parts.hostname, parts.path, params=parse_qsl(parts.query),
                      accept=set(json.loads(headers_json)["Accept"].split(", ")))
        if reply.status == "rate_limited":
            return _Reply(429, url)
        if reply.status != "observed":
            return _Reply(0 if reply.status == "unreachable" else 404, url)
        return _Reply(200, redirect or url, reply.body, reply.media_type)
    return fetch


class BrowserTests(Base):
    """The in-browser entry runs the same pipeline, builder and validators as the hosted worker."""

    def test_preview_uses_existing_comparisons_and_does_not_mutate_pipeline(self):
        sent = []
        hooks = browser.BrowserHooks("c" * 32, {}, "2030-01-26T12:00:00+00:00",
                                     lambda status, finding: sent.append((json.loads(status), finding)))
        pipeline = SimpleNamespace(obs={"one": [1]}, round=1, fetcher=SimpleNamespace(requests=1),
                                   revisions=[1], differences=[], controls=[], dir=self.tmp.name,
                                   cfg={"lineage_edges": []}, hooks=hooks, detect_revisions=Mock(), compare=Mock())
        with patch.object(browser, "build", return_value={}) as build_preview, \
             patch.object(browser, "validate", return_value=({"comparisons": [1]}, {})):
            hooks.progress(pipeline)
        build_preview.assert_called_once_with(pipeline, final=False, run_id="c" * 32)
        pipeline.detect_revisions.assert_not_called()
        pipeline.compare.assert_not_called()
        self.assertIs(pipeline.hooks, hooks)
        self.assertTrue(sent[-1][0]["partial_available"])

    def test_broken_preview_does_not_abort_progress(self):
        hooks = browser.BrowserHooks("c" * 32, {}, "2030-01-26T12:00:00+00:00", lambda *_: None)
        pipeline = SimpleNamespace(obs={"one": [1]}, round=1, fetcher=SimpleNamespace(requests=1),
                                   revisions=[1], differences=[], controls=[])
        with patch.object(browser, "build", side_effect=ValueError), self.assertLogs(browser.__name__, "WARNING"):
            hooks.progress(pipeline)
        self.assertFalse(hooks.partial)

    def in_browser(self, world, **kw):
        sent = []
        state = browser.run("c" * 32, browser.scope_of(QUESTION), "2030-01-26T12:00:00+00:00", Path(self.tmp.name) / "b",
                            browser_fetch(world, **kw), lambda status, finding=None: sent.append((json.loads(status), finding)),
                            reference=REF, sleep=lambda s: None)
        return state, sent

    def test_same_finding_as_the_hosted_path(self):
        _, _, hosted, _ = run(self.tmp.name, World(nvd_due="2030-01-22"))
        state, sent = self.in_browser(World(nvd_due="2030-01-22"))
        last, finding = sent[-1][0], json.loads(sent[-1][1])
        self.assertEqual((state, last["state"], last["final_available"], last["outcome"]), ("finished", "finished", True, hosted["outcome"]))
        self.assertEqual(check_schema(finding, FINDING), [])
        for key in ("outcome", "evidence_status", "answer", "not_established", "links"):
            self.assertEqual(finding[key], hosted[key], key)
        strip = lambda cs: [{k: v for k, v in c.items() if k != "panels"} | {"values": [x["value"] for x in c["panels"]]} for c in cs]
        self.assertEqual(strip(finding["comparisons"]), strip(hosted["comparisons"]))
        self.assertNotIn(QUESTION, json.dumps(sent))                 # the wording never leaves the interpreter
        self.assertFalse((Path(self.tmp.name) / "b").exists() and any((Path(self.tmp.name) / "b").iterdir()))

    def test_refuses_other_hosts_methods_and_redirects(self):
        calls = []
        transport = browser.browser_transport(lambda url, h: calls.append(url) or _Reply(200, url, b"{}", "application/json"))
        self.assertEqual(transport("GET", "169.254.169.254", "/latest/meta-data").status, "blocked")
        self.assertEqual(transport("POST", "api.osv.dev", "/v1/query", body="{}").status, "blocked")
        self.assertEqual(calls, [])                                  # refused before any request
        moved = browser.browser_transport(lambda url, h: _Reply(200, "https://elsewhere.example/x", b"{}", "application/json"))
        self.assertEqual(moved("GET", "api.osv.dev", "/v1/vulns/X").status, "blocked")
        self.assertEqual(transport("GET", "api.osv.dev", "/v1/vulns/X", auth=("Authorization", "Bearer secret")).status, "observed")
        self.assertNotIn("secret", json.dumps(calls))                # no credential is ever sent from the browser

    def test_rate_limit_and_unreachable_are_reported_not_invented(self):
        for fail, outcome in (("rate_limited", "rate_limited"), ("unreachable", "source_unavailable")):
            world = World(fail={h: fail for h in ALLOWED_HOSTS})
            state, sent = self.in_browser(world)
            finding = json.loads(sent[-1][1])
            self.assertEqual((state, finding["outcome"], finding["comparisons"]), ("finished", outcome, []))


class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h = history.load()
        cls.by = {f["id"]: f for f in cls.h["findings"]}

    def test_manifest_verified_and_marked_historical(self):
        self.assertTrue(self.h["manifest_verified"])
        self.assertEqual((self.h["origin"], len(self.by)), ("historical_documented_research", 15))

    def test_reference_cases_keep_their_classification(self):
        self.assertEqual(self.by["SIL-001"]["evidence_status"], "source_observed_and_import_modeled")
        self.assertTrue(any("issues" in s["url"] for s in self.by["SIL-001"]["sources"] if s["url"]))  # issues, not alerts
        self.assertIn("do not show what an operator saw or decided", self.by["SIL-001"]["limit"])
        self.assertEqual(self.by["SIL-004"]["evidence_status"], "disagreement_rechecked")
        self.assertEqual(self.by["SIL-006"]["category"], "historical_hypothesis")
        self.assertEqual(self.by["TRACE-001"]["category"], "comparison_without_loss_classification")
        self.assertIn("does not establish a common origin", self.by["TRACE-001"]["limit"])


if __name__ == "__main__":
    unittest.main()
