"""From recorded versions to a readable account, on the real versions of CVE-2026-134923 and on cases that must stay quiet. No network."""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from world import World
from ngbse.public_transport import ApiReply
from sil_explorer import story
from sil_explorer.conclude import same_base
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import QuestionPipeline
from sil_explorer.public import build
from sil_explorer.validate import validate

REAL = json.loads((Path(__file__).parent / "fixtures" / "versions.json").read_text())["versions"]
RED_HAT, REF = "CVE-2026-134923", datetime(2026, 12, 25, 14, tzinfo=timezone.utc)
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:H"


def record(row):
    """One real version of the record, back in the form in which the CVE Program publishes it."""
    status = {tuple(d[:3]): d[3] for d in row["defaults"] or []}
    affected = [{"vendor": v, "product": p, "packageName": k, "versions": [json.loads(x) for x in listed], **({"defaultStatus": s} if (s := status.get((v, p, k))) else {})}
                for v, p, k, listed in row["affected"]]
    return {"cveMetadata": {"cveId": row["record"], "state": row["state"] or "PUBLISHED", "assignerShortName": "redhat", "datePublished": "2026-12-12T18:21:08.276Z", "dateUpdated": row["at"]},
            "containers": {"cna": {"providerMetadata": {"shortName": "redhat", "dateUpdated": row["at"]}, "affected": affected, "metrics": [{"cvssV3_1": {"vectorString": VECTOR}}], "references": []}}}


class Real(World):
    """The versions of one real record; NVD waits for its analysis. Every other source is silent."""

    def __init__(self, cve=RED_HAT, refuse_after=None, keep=None):
        super().__init__(issue_text="Nothing.")
        rows = sorted((r for r in REAL if r["record"] == cve), key=lambda r: r["at"])
        self.cve, self.rows, self.refuse_after = cve, rows if keep is None else rows[:keep], refuse_after
        self.shas = [f"{i:040x}" for i in range(1, len(self.rows) + 1)]

    def __call__(self, method, host, path, *, params=(), **kw):
        q = dict(params)
        if path == "/repos/CVEProject/cvelistV5/commits" and self.cve in str(q.get("path")):
            rows = [{"sha": s, "commit": {"committer": {"date": r["at"][:19] + "Z"}, "message": "update"}} for s, r in zip(self.shas, self.rows) if r["at"][:19] + "Z" <= q.get("until", "9")]
            return self.ok(rows[::-1][:q.get("per_page", 100)])
        if "/CVEProject/cvelistV5/" in path and path.endswith(f"{self.cve}.json"):
            n = self.shas.index(path.split("/")[3])
            return ApiReply("unreachable") if self.refuse_after is not None and n < self.refuse_after else self.ok(record(self.rows[n]), "text/plain")
        if host == "cveawg.mitre.org":
            return self.ok(record(self.rows[-1]))
        if path == "/rest/json/cves/2.0":
            return self.ok({"vulnerabilities": [{"cve": {"id": self.cve, "published": "2026-11-30T06:17:22.883", "lastModified": "2026-12-25T00:21:04.250", "vulnStatus": "Awaiting Analysis",
                                                         "metrics": {"cvssMetricV31": [{"type": "Secondary", "source": "secalert@redhat.com", "cvssData": {"vectorString": VECTOR}}]}}}]})
        if host in {"api.github.com", "raw.githubusercontent.com"} and path not in {"/search/issues"}:
            return self.ok({"items": []} if path.startswith("/search/") else [], "application/json")
        if host == "services.nvd.nist.gov":
            return self.ok({"cveChanges": []})
        return self.ok({"items": []}) if path.startswith("/search/") else ApiReply("no_result", http_status=404)


def run(world, spoil=None):
    with tempfile.TemporaryDirectory() as tmp:
        p = QuestionPipeline(interpret(world.cve), Path(tmp) / "run", transport=world, reference=REF, sleep=lambda s: None)
        p.run()
        raw = build(p, final=True, run_id="a" * 32)
        if spoil:
            spoil(raw)
        f, report = validate(p.dir, raw, p.cfg["lineage_edges"], final=True)
        assert f is not None, report
        return p, f


class RedHatStory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p, cls.f = run(Real())
        cls.s = cls.f["stories"][0]

    def test_the_account_holds_every_change_of_meaning_in_order(self):
        self.assertEqual(self.s["title"], f"For 12 days, the CVE record of {RED_HAT} said that packages are affected without naming the versions.")
        told = " ".join(x["text"] for x in self.s["steps"])
        parts = ["The record was rejected.", "The record was published after all.", "The 5 listed versions (snr-0.9, snr-0.10, snr-0.11, snr-0.12 and snr-0.13) disappeared.",
                 "self-node-remediation-rhel8-operator went from affected to not affected.", "New in the list: fence-agents", "For 4 packages a fixed version was named, next to entries that still counted every version.",
                 "Every affected package now has a fixed version: 14 in total, for 4 packages."]
        at = [told.index(p) for p in parts]
        self.assertEqual(at, sorted(at))
        self.assertEqual(len(self.s["steps"]), 7)       # the version of 21 December, 00:28 repeats the one before

    def test_the_status_at_nvd_is_an_observation_and_no_effect_is_claimed(self):
        self.assertEqual([p["text"] for p in self.s["places"] if p["publisher"] == "NVD"], ["No product list of its own yet (status: Awaiting Analysis)."])
        everything = json.dumps(self.f["stories"]).lower()
        for word in ("missed the vulnerability", "information loss", "harm", "critical", "urgent", "because"):
            self.assertNotIn(word, everything)

    def test_every_step_rests_on_a_captured_version_in_the_evidence(self):
        shas = {e["sha256"] for e in self.f["evidence"]}
        self.assertLessEqual({x["sha256"] for x in self.s["steps"]}, shas)
        self.assertLessEqual({p["observation"] for p in self.s["places"]}, {e["observation"] for e in self.f["evidence"]})

    def test_what_a_builder_writes_is_not_taken_over(self):
        def spoil(raw): raw["stories"] = [{**self.s, "title": "Proven loss"}]
        self.assertEqual([s["title"] for s in run(Real(), spoil)[1]["stories"]], [s["title"] for s in self.f["stories"]])


class Limits(unittest.TestCase):
    def test_older_versions_that_did_not_answer_make_the_start_uncertain(self):
        f = run(Real(refuse_after=4))[1]
        self.assertIn("For at least 3 days", f["stories"][0]["title"])

    def test_a_period_that_has_not_ended_says_since(self):
        f = run(Real(keep=4))[1]
        self.assertEqual(f["stories"][0]["title"], f"The CVE record of {RED_HAT} says that packages are affected without naming the versions, since 12 December 2026.")

    def test_replaced_versions_are_named_with_what_the_record_no_longer_says(self):
        s = run(Real("CVE-2026-150432"))[1]["stories"][0]
        self.assertEqual(s["title"], "The CVE record of CVE-2026-150432 replaced its affected versions: 3.0.1, 3.1.0 and 4.0.0 became 14.0.0, 14.0.1, 15.0.0 and 15.0.1.")
        self.assertIn("neither affected nor safe", s["means"])

    def test_a_record_that_never_changed_has_no_story(self):
        self.assertNotIn("stories", run(Real(keep=1))[1])

    def test_a_version_is_only_found_as_a_whole_number(self):
        state = {"observations": {"o": {"record": "CVE-1", "field": "vendor_affected", "value": "patch: 11.2.3", "version_at": "2026-01-01", "locator": "https://x/#sha256=" + "a" * 64, "source_id": "s"}},
                 "sources": {"s": {"publisher": "EUVD"}}}
        row = {"record": "CVE-1", "steps": [{"says": [{"name": "p", "says": [["fixed_from", ["1.2 and later"]]]}]}]}
        self.assertIn("Shows 0 of the 1", story._elsewhere(row, state, lambda i: state["observations"][i]["value"])[0]["text"])


class Headline(unittest.TestCase):
    def test_the_same_score_in_another_notation_never_leads(self):
        c = {"kind": "lineage", "result": "different", "field": "cna_cvssv3_1_vector", "panels": [{"value": VECTOR + "/E:X/RL:O/RC:C"}, {"value": VECTOR}]}
        self.assertTrue(same_base(c))
        self.assertFalse(same_base({**c, "panels": [{"value": VECTOR.replace("AV:N", "AV:L")}, {"value": VECTOR}]}))
        self.assertFalse(same_base({**c, "field": "severity", "panels": [{"value": "high"}, {"value": "medium"}]}))


if __name__ == "__main__":
    unittest.main()
