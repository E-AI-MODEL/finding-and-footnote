"""Agent Trace on one vulnerability record. The replies are those of CVE-2025-55182, shortened. No network."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from unittest.mock import patch

from sil_explorer import agent_record as V
from sil_explorer import agent_trace as T
from sil_explorer.agent_trace import Unusable, trace
from sil_explorer.validate import trace_problems
from ngbse.public_transport import ApiReply

NOW, CVE = "2026-12-22T16:00:00+00:00", "CVE-2025-55182"
META, CISA, PROGRAM = "4fc57720-52fe-4431-a0fb-3d2c8747b827", "134c704f-9b21-4f2e-91b3-4a467353bcc0", "af854a3a-2127-422b-91ae-364da2661108"
RECORD = {"cveMetadata": {"cveId": CVE, "assignerShortName": "Meta", "dateReserved": "2025-08-08T18:21:47.119Z", "datePublished": "2025-12-03T15:40:56.894Z", "dateUpdated": "2026-10-07T17:58:00.859Z"},
          "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Remote code execution."}], "providerMetadata": {"orgId": META, "shortName": "Meta", "dateUpdated": "2025-12-11T20:15:37.699Z"}},
                         "adp": [{"title": "CISA ADP Vulnrichment", "providerMetadata": {"orgId": CISA, "shortName": "CISA-ADP", "dateUpdated": "2026-10-07T17:58:00.859Z"}},
                                 {"title": "CVE Program Container", "providerMetadata": {"orgId": PROGRAM, "shortName": "CVE", "dateUpdated": "2025-12-04T17:32:12.884Z"}, "x_generator": {"engine": "ADPogram 0.0.1"}}]}}
PATCH, SITE = "https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-55182"
RUN = "2026-10-07T18:17:14.330"


def change(at, event, source, *details):
    return {"change": {"cveId": CVE, "eventName": event, "sourceIdentifier": source, "created": at, "details": [dict(zip(("action", "type", "oldValue", "newValue"), d)) for d in details]}}


HISTORY = [change("2025-12-03T16:15:56.463", "New CVE Received", "cve-assign@fb.com", ("Added", "Reference", None, PATCH)),
           change("2025-12-05T17:44:58.770", "Initial Analysis", "nvd@nist.gov", ("Added", "Reference Type", None, f"Facebook, Inc.: {PATCH} Types: Patch, Vendor Advisory")),
           change("2025-12-06T02:00:02.770", "CVE CISA KEV Update", "9119a7d8", ("Added", "Due Date", None, "2025-12-26")),
           change("2025-12-10T02:00:02.987", "CVE CISA KEV Update", "9119a7d8", ("Changed", "Due Date", "2025-12-26", "2025-12-12")),
           change(RUN, "CVE Modified", "cve-assign@fb.com", ("Added", "Reference", None, PATCH), ("Removed", "Reference", PATCH, None), ("Removed", "Reference Type", f"{PATCH} Types: Patch, Vendor Advisory", None)),
           change(RUN, "CVE Modified", CISA, ("Added", "Reference", None, SITE), ("Removed", "Reference", SITE, None)),
           change("2026-10-08T10:35:43.847", "Modified Analysis", "nvd@nist.gov")]
RED_HAT = {"name": CVE, "public_date": "2025-12-03T15:40:56Z", "threat_severity": "Critical"}
UBUNTU = {"id": CVE, "published": "2025-12-03T16:00:00", "updated_at": "2025-12-05T10:00:00", "priority": "high"}
SUSE = {"document": {"tracking": {"initial_release_date": "2025-12-04T00:00:00Z", "current_release_date": "2025-12-20T00:00:00Z", "generator": {"engine": {"name": "cve-database.git:bin/generate-csaf-vex.pl", "version": "1"}},
                                  "revision_history": [{"number": "2", "date": "2025-12-04T00:00:00Z", "summary": "current version"}]}}, "vulnerabilities": [{"cve": CVE, "product_status": {}}]}
ADVISORY = {"ghsa_id": "GHSA-fv66-9v8q-g76r", "cve_id": CVE, "published_at": "2025-12-03T19:07:11Z", "updated_at": "2025-12-09T16:53:25Z", "github_reviewed_at": "2025-12-03T19:07:11Z", "credits": []}


class World:
    def __init__(self):
        self.calls = []
        self.record, self.history, self.advisory = copy.deepcopy(RECORD), copy.deepcopy(HISTORY), copy.deepcopy(ADVISORY)
        self.commits = [{"sha": "a" * 40, "commit": {"author": {"name": "cvelistV5 Github Action", "email": "github_action@example.com", "date": "2025-12-03T15:41:00Z"}, "committer": {"date": "2025-12-03T15:41:00Z"}, "message": "1 changes"}}]
        self.down = set()

    def __call__(self, method, host, path, *, params=(), **kw):
        self.calls.append(host + path)
        doc = {"cveawg.mitre.org": self.record, "services.nvd.nist.gov": {"cveChanges": self.history}, "access.redhat.com": RED_HAT, "ubuntu.com": UBUNTU, "ftp.suse.com": SUSE}.get(host)
        if host == "api.github.com":
            doc = [self.advisory] if path == "/advisories" else self.commits
        if doc is None or host in self.down:
            return ApiReply("no_result", http_status=404)
        return ApiReply("observed", json.dumps(doc).encode(), "application/json", (), 200)

    def trace(self, page=f"cve:{CVE}"):
        with tempfile.TemporaryDirectory() as tmp:
            made = trace({"page": page}, self, Path(tmp) / "t", now=NOW, sleep=lambda s: None)
        assert trace_problems(made) == [], trace_problems(made)
        return made


def heads(t, state=None):
    return [s["headline"] for s in t["steps"] if state in {None, s["state"]}]


def lead(t, label):
    return [f["value"] for f in t["steps"][0]["facts"] if f["label"] == label]


def asked(t):
    return [q["question"] for q in t["questions"]]


class RecordTests(unittest.TestCase):
    def test_every_party_program_and_moment_is_told(self):
        w = World()
        t = w.trace()
        self.assertEqual(set(lead(t, "Party")), {"Meta", "CISA-ADP", "CVE", "NVD", "CISA KEV", "GitHub", "Red Hat", "Ubuntu", "SUSE"})
        self.assertIn("ADPogram 0.0.1, part of CVE", lead(t, "Program"))
        self.assertIn("generate-csaf-vex.pl", " ".join(lead(t, "Program")))
        self.assertEqual(lead(t, "Agent"), [])
        self.assertIn("No agent is named", t["steps"][0]["note"])
        self.assertEqual(t["steps"][0]["headline"], "9 parties, 2 programs and 2 likely automatic runs left a trace in CVE-2025-55182")
        self.assertIn("Meta reserved the number CVE-2025-55182", heads(t))
        self.assertIn("Meta: New CVE Received, 1 added", heads(t))
        self.assertLessEqual(len(w.calls), V.REQUESTS)
        times = [s["at"] for s in t["steps"][1:]]
        self.assertEqual(times, sorted(times))

    def test_every_summary_line_points_at_the_reply_that_holds_it(self):
        records = []
        with patch.object(T.Trace, "record", autospec=True, side_effect=lambda s, sid, source, query, rows, real=T.Trace.record: (records.extend(rows), real(s, sid, source, query, rows))):
            t = World().trace()
        where = {r[0]: r[5] for r in records}
        hosts = {f["value"]: where[f["observation"]].split("/")[2] for f in t["steps"][0]["facts"]}
        self.assertEqual((hosts["Meta"], hosts["NVD"], hosts["Red Hat"], hosts["analyse: 2"]), ("cveawg.mitre.org", "services.nvd.nist.gov", "access.redhat.com", "services.nvd.nist.gov"))
        self.assertEqual(next(h for v, h in hosts.items() if "csaf" in v), "ftp.suse.com")

    def test_a_changed_deadline_is_followed_to_its_copies(self):
        self.assertIn("Did everyone who copied due date “2025-12-26” get “2025-12-12”?", asked(World().trace()))

    def test_a_label_that_fell_out_is_found_and_a_link_that_came_back_is_not(self):
        t = World().trace()
        q = next(q for q in t["questions"] if q["question"].startswith("What happened"))
        self.assertEqual(q["question"], "What happened to 2 reference labels that left NVD on 2026-10-07?")
        self.assertIn(f"Patch, at {PATCH}", q["why"])
        w = World()
        w.history.append(change("2026-10-09T10:00:00.000", "Reanalysis", "nvd@nist.gov", ("Added", "Reference Type", None, f"Meta: {PATCH} Types: Patch")))
        q = next(q for q in w.trace()["questions"] if q["question"].startswith("What happened"))
        self.assertEqual(q["question"], "What happened to 1 reference label that left NVD on 2026-10-07?")
        self.assertIn("Vendor Advisory, at", q["why"])
        w.history[-1]["change"]["details"][0]["newValue"] += ", Vendor Advisory"
        self.assertFalse([q for q in asked(w.trace()) if q.startswith("What happened")])

    def test_the_order_of_entries_at_one_moment_does_not_matter(self):
        for turn in (1, -1):
            w = World()
            w.history = [change(RUN, "CVE Modified", "cve-assign@fb.com", ("Added", "Reference", None, SITE)), change(RUN, "CVE Modified", CISA, ("Removed", "Reference", SITE, None))][::turn]
            self.assertFalse([q for q in asked(w.trace()) if q.startswith("What happened")])

    def test_a_difference_at_the_end_of_a_long_text_is_a_difference(self):
        old, new = "A flaw in the parser. " * 20 + "Versions before 1.2.", "A flaw in the parser. " * 20 + "Versions before 1.3."
        w = World()
        w.history = [change("2026-01-01T10:00:00.000", "CVE Modified", CISA, ("Removed", "Description", old, None), ("Added", "Description", None, new))]
        t = w.trace()
        self.assertIn("What happened to 1 description that left NVD on 2026-01-01?", asked(t))
        self.assertNotIn("write again", json.dumps(t))
        w.history = [change("2026-01-01T10:00:00.000", "CVE Modified", CISA, ("Changed", "Description", old, new))]
        q = next(q for q in asked(w.trace()) if q.startswith("Did everyone"))
        self.assertIn("before 1.2.", q)
        self.assertIn("before 1.3.", q)

    def test_a_label_can_also_fall_out_in_a_changed_entry(self):
        w = World()
        w.history = [change("2026-01-01T10:00:00.000", "CVE Modified", CISA, ("Changed", "Reference Type", f"{PATCH} Types: Patch, Vendor Advisory", f"{PATCH} Types: Patch"), ("Changed", "SSVC", "active", "poc"))]
        found = [q for q in w.trace()["questions"] if q["question"].startswith("What happened")]
        self.assertEqual([q["question"] for q in found], ["What happened to 1 reference label that left NVD on 2026-01-01?"])
        self.assertIn("Vendor Advisory", found[0]["why"])

    def test_one_moment_for_several_parties_is_likely_one_run(self):
        t = World().trace()
        self.assertEqual(heads(t, "inferred"), ["A scheduled run likely brings in CVE CISA KEV Update", "One automatic run likely wrote the entries of Meta and CISA-ADP"])
        w = World()
        w.history = [c for c in w.history if c["change"]["created"] != RUN][:3]
        self.assertEqual(heads(w.trace(), "inferred"), [])

    def test_an_agent_is_named_only_by_its_name(self):
        w = World()
        self.assertIn(f"Which part of {CVE} did an agent write or change?", asked(w.trace()))
        w.record["containers"]["cna"]["credits"] = [{"lang": "en", "value": "Google Big Sleep", "type": "finder"}, {"lang": "en", "value": "Claude Dupont", "type": "reporter"}]
        t = w.trace()
        told = " ".join(lead(t, "Agent"))
        self.assertIn("Big Sleep", told)
        self.assertNotIn("Dupont", told)
        for text, found in (("Found with Claude, by Kim", True), ("Kim in collaboration with Claude and Acme Research", True), ("Claude and Marie", False), ("with Claude Dupont", False), ("Claude", True), ("Claude Code", True), ("Jean-Claude", False), ("Devin Smith of Acme", False), ("Kim (using ChatGPT)", True)):
            self.assertEqual(bool(V.AGENTS.search(text)), found, text)
        self.assertFalse([q for q in asked(t) if q.startswith("Which part")])

    def test_the_kind_of_work_behind_each_entry(self):
        w = World()
        w.history.append(change("2026-10-18T17:10:00.110", "CVE Translated", "nvd@nist.gov", ("Added", "Translation", None, "Existe una vulnerabilidad")))
        t = w.trace()
        told = lead(t, "Kind of work in NVD")
        for kind in ("take over: 1", "analyse: 2", "add from another source: 2", "write again with less: 1", "write again without a change: 1", "translate: 1"):
            self.assertIn(kind, told)
        self.assertIn("Did a person check the translation of 2026-10-18?", asked(t))

    def test_a_copy_older_than_the_last_change(self):
        q = next(q for q in asked(World().trace()) if "take in the change" in q)
        self.assertEqual(q, "Did the GitHub advisory and Ubuntu take in the change that Meta made on 2025-12-11?")

    def test_ubuntu_fallback_keeps_missing_api_and_separate_capture(self):
        from sil_explorer import external_sources as X
        class FallbackWorld(World):
            def __call__(self, method, host, path, **kw):
                if host == "ubuntu.com":
                    return ApiReply("no_result", http_status=404)
                if host == "raw.githubusercontent.com" and path == X.ubuntu_osv_path(CVE):
                    return ApiReply("observed", json.dumps({"id": "UBUNTU-" + CVE, "published": "2025-12-03T16:00:00Z", "modified": "2025-12-05T16:00:00Z", "affected": []}).encode(), "application/json", (), 200)
                return super().__call__(method, host, path, **kw)
        t = FallbackWorld().trace()
        self.assertIn("Ubuntu", lead(t, "Party"))
        step = next(s for s in t["steps"] if "Alternate Canonical OSV record" in s["note"])
        self.assertIn("canonical/ubuntu-security-notices/", step["url"])
        self.assertIn("Ubuntu", next(x for x in t["limits"] if x.startswith("No record from")))

    def test_a_silent_source_is_told_and_no_source_is_an_answer(self):
        w = World()
        w.down = {"services.nvd.nist.gov"}
        self.assertIn("NVD", next(x for x in w.trace()["limits"] if x.startswith("No record from")))
        w.down = {"cveawg.mitre.org", "services.nvd.nist.gov", "access.redhat.com", "ubuntu.com", "ftp.suse.com", "api.github.com"}
        with self.assertRaises(Unusable):
            w.trace()

    def marked(self, *history):
        w = World()
        w.record["containers"]["cna"]["tags"] = ["x_known-exploited-vulnerability"]
        w.record["containers"]["cna"]["providerMetadata"]["dateUpdated"] = "2026-10-07T17:00:00.000Z"
        w.history = w.history[:1] + list(history)
        return w.trace()

    def test_a_mark_that_nvd_leaves_out_comes_first(self):
        t = self.marked(change(RUN, "CVE Modified", "cve-assign@fb.com", ("Changed", "Description", "A flaw in React from 1.0.", "A flaw in react, from 1.0"), ("Added", "Affected", None, "x")))
        self.assertIn(f"Meta marks {CVE} as known to be exploited", heads(t))
        self.assertIn("NVD took a change of Meta over, and its history does not mention the mark", heads(t))
        self.assertIn("Meta marks it as exploited", heads(t)[0])
        self.assertEqual(asked(t)[0], f"Do the tools that you use see that Meta marks {CVE} as exploited?")
        self.assertFalse([q for q in asked(t) if "description" in q])          # the same words in another form are no news

    def test_nothing_is_said_about_a_copy_that_is_older_or_that_shows_the_mark(self):
        for t in (self.marked(), self.marked(change(RUN, "CVE Modified", "cve-assign@fb.com", ("Added", "Tag", None, "x_known-exploited-vulnerability")))):
            self.assertIn(f"Meta marks {CVE} as known to be exploited", heads(t))
            self.assertFalse([h for h in heads(t) if "does not mention the mark" in h])
            self.assertFalse([q for q in asked(t) if "marks" in q])

    def test_a_text_with_other_words_is_still_asked_about(self):
        t = self.marked(change(RUN, "CVE Modified", "cve-assign@fb.com", ("Changed", "Description", "Affected from 1.0.", "Affected from 2.0.")))
        self.assertTrue([q for q in asked(t) if "description" in q])

    def test_only_a_cve_number_is_taken(self):
        self.assertEqual(V.cve_id(" cve-2025-55182 "), CVE)
        w = World()
        for typed in ("cve:CVE-2025-1", "cve:../x", "cve:CVE-2025-55182/x"):
            with self.assertRaises(Unusable):
                w.trace(typed)
        self.assertEqual(w.calls, [])


if __name__ == "__main__":
    unittest.main()
