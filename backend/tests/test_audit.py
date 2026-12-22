"""Audit regression and publisher-adapter tests; all records in this file are invented."""
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_sil_explorer import run, World, CVE
from sil_explorer.public import Builder, expand, sha256
from sil_explorer.validate import validate
from sil_explorer.audit import audit_value, cvss_base
from sil_explorer import external_sources as X
import sil_sources as S


class AuditTests(unittest.TestCase):
    def test_limit_applied_after_validation_and_retains_omitted_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            p, _, _, _ = run(tmp, World())
            for n in (14, 15, 40, 41, 54):
                b = Builder(p, final=True)
                samples = b.revisions() + b.mentions() + b.lineage() + b.side_by_side()
                rows = [{**copy.deepcopy(samples[i % len(samples)]), "id": f"c:{i:012x}"} for i in range(n)]
                with patch.object(b, "revisions", return_value=rows), patch.object(b, "mentions", return_value=[]), patch.object(b, "lineage", return_value=[]), patch.object(b, "side_by_side", return_value=[]):
                    raw = b.build()
                self.assertEqual(len(raw["comparisons"]), n)
                with patch.dict(os.environ, {"SIL_MAX_COMPARISONS": "80"}):
                    f, report = validate(p.dir, copy.deepcopy(raw), p.cfg["lineage_edges"], final=True)
                self.assertIsNotNone(f, report)
                self.assertEqual(f["integrity"]["retained"], n)
                self.assertTrue(f["integrity"]["complete"])
                self.assertEqual(f["integrity"]["generated"], n)
                if n == 54:
                    with patch.dict(os.environ, {"SIL_MAX_COMPARISONS": "40"}):
                        capped, report = validate(p.dir, copy.deepcopy(raw), p.cfg["lineage_edges"], final=True)
                    self.assertIsNotNone(capped, report)
                    self.assertFalse(capped["integrity"]["complete"])
                    self.assertEqual(capped["integrity"]["omitted_by_safety_limit"], 14)
                    self.assertEqual(capped["integrity"]["validated"], 54)
                    self.assertEqual(capped["integrity"]["omitted_reason"], "safety_limit")
                    self.assertEqual({e["ref"] for e in f["evidence"]}, {e["ref"] for e in capped["evidence"]})

    def test_all_93_reference_values_recovered_by_digest(self):
        doc = {"id": "GHSA-xxxx-xxxx-xxxx", "references": [{"type": "WEB", "url": f"https://example.org/{i:03d}/" + "x" * 50} for i in range(93)]}
        value = S.osv_fields(doc)["references"]
        recorded = S.compact(value)
        self.assertTrue(recorded.startswith("sha256:"))
        data = json.dumps(doc).encode()
        with tempfile.TemporaryDirectory() as tmp:
            digest = sha256(data)
            (Path(tmp) / (digest + ".bin")).write_bytes(data)
            full = expand(recorded, digest, "osv-api", doc["id"], "references", tmp)
            a = audit_value(recorded, full, "references", 4000)
            self.assertEqual(len(json.loads(a["value_full"])), 93)
            self.assertTrue(a["truncated_for_display"])
            self.assertEqual(a["value_sha256"], sha256(a["value_full"].encode()))
            (Path(tmp) / (digest + ".bin")).write_bytes(b"tampered")
            self.assertIsNone(audit_value(recorded, expand(recorded, digest, "osv-api", doc["id"], "references", tmp), "references", 4000)["value_full"])

    def test_cvss_same_base_temporal_and_different_versions(self):
        a = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(cvss_base(a + "/E:P/RL:O"), cvss_base(a + "/RL:T/E:F"))
        self.assertNotEqual(cvss_base(a), cvss_base(a.replace("CVSS:3.1", "CVSS:3.0")))
        self.assertIsNone(cvss_base(a + "/AV:A"))
        self.assertIsNone(cvss_base("CVSS:4.0/AV:N"))


class AdapterTests(unittest.TestCase):
    def test_every_publisher_requires_exact_record(self):
        c = CVE
        date = "2030-01-03T00:00:00Z"
        cases = {
            "euvd": {"items": [{"aliases": c, "datePublished": date, "dateUpdated": date, "baseScore": "8.0"}]},
            "redhat": {"name": c, "public_date": date, "statement": "Apply vendor updates."},
            "ubuntu": {"id": c, "published": date, "updated_at": date, "priority": "high"},
            "suse": {"document": {"tracking": {"current_release_date": date}}, "vulnerabilities": [{"cve": c, "product_status": {"known_affected": ["example"]}}]},
            "cisa-ics": {"document": {"tracking": {"current_release_date": date}}, "vulnerabilities": [{"cve": c, "remediations": [{"details": "Apply vendor updates."}]}]},
            "msrc": {"cveNumber": c, "latestRevisionDate": date, "releaseDate": date, "customerActionRequired": True},
            "metasploit": {"example": {"references": [c], "mod_time": date, "disclosure_date": "2030-01-01"}},
        }
        for channel, doc in cases.items():
            raw = json.dumps(doc).encode()
            self.assertIsNotNone(X.extract(channel, c, raw), channel)
            self.assertIsNone(X.extract(channel, c + "9", raw), channel)
        csv = f"id,date_published,date_updated,codes\n1,2030-01-01,2030-01-02,{c}\n".encode()
        self.assertEqual(X.extract("exploitdb", c, csv)[0]["matching_record_count"], 1)
        self.assertIsNone(X.extract("exploitdb", c + "9", csv))

    def test_fixed_routes(self):
        self.assertTrue(X.allowed("euvdservices.enisa.europa.eu", "/api/search", (("text", CVE), ("page", 0), ("size", 10))))
        self.assertFalse(X.allowed("euvdservices.enisa.europa.eu", "/api/search", (("text", CVE), ("page", 0), ("size", 999))))
        self.assertFalse(X.allowed("access.redhat.com", "/hydra/rest/securitydata/cve/../../other.json"))
        self.assertFalse(X.allowed("gitlab.com", "/another/repo/raw/main/file"))
        self.assertFalse(X.allowed("127.0.0.1", "/api/search"))

    def test_extra_publisher_uses_native_capture_and_evidence(self):
        class ExtraWorld(World):
            def __call__(self, method, host, path, **kw):
                if host == "euvdservices.enisa.europa.eu":
                    return self.ok({"items": [{"aliases": CVE, "datePublished": "Jan 3, 2030, 3:00:00 AM",
                                              "dateUpdated": "Jan 5, 2030, 3:00:00 AM", "baseScore": "8.0"}]})
                return super().__call__(method, host, path, **kw)
        with tempfile.TemporaryDirectory() as tmp:
            _, _, f, report = run(tmp, ExtraWorld(), question=CVE + " EUVD")
            self.assertIsNotNone(f, report)
            row = next(s for s in f["external_sources"] if s["channel"] == "euvd")
            self.assertEqual(row["status"], "observed")
            self.assertTrue(row["panels"])
            self.assertTrue(all(any(e["ref"] == p["evidence_ref"] and e["value_full"] is not None for e in f["evidence"]) for p in row["panels"]))
            self.assertTrue(f["integrity"]["verification"]["journal_ok"])
