"""Offline regression for the separate Canonical OSV (not a second independent publisher) fallback."""
import json
import tempfile
import unittest
from test_sil_explorer import run, World, CVE
from sil_explorer import external_sources as X
from ngbse.public_transport import ApiReply

DATE = '2030-01-03T00:00:00Z'
DOC = {'id': 'UBUNTU-' + CVE, 'published': DATE, 'modified': DATE,
       'aliases': [], 'affected': [{'package': {'ecosystem': 'Ubuntu:TEST', 'name': 'example'},
                                   'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2'}]}]}]}

class UbuntuWorld(World):
    def __init__(self, primary_ok=False, fallback=DOC):
        super().__init__(); self.primary_ok = primary_ok; self.fallback = fallback; self.alternate = 0
    def __call__(self, method, host, path, **kw):
        if host == 'ubuntu.com':
            return self.ok({'id': CVE, 'published': DATE, 'priority': 'low'}) if self.primary_ok else ApiReply('unreachable', http_status=503)
        if host == 'raw.githubusercontent.com' and path == X.ubuntu_osv_path(CVE):
            self.alternate += 1
            return self.ok(self.fallback)
        return super().__call__(method, host, path, **kw)

class UbuntuFallback(unittest.TestCase):
    def test_strict_route_and_exact_identity(self):
        path = X.ubuntu_osv_path(CVE)
        self.assertTrue(X.allowed('raw.githubusercontent.com', path))
        self.assertFalse(X.allowed('raw.githubusercontent.com', path.replace('/2030/', '/2029/')))
        self.assertFalse(X.allowed('raw.githubusercontent.com', path, (('q','foo'),)))
        self.assertIsNone(X.extract('ubuntu-osv', CVE, json.dumps({**DOC, 'id': 'UBUNTU-' + CVE + '9'}).encode()))
        self.assertEqual(X.extract('ubuntu-osv', CVE, json.dumps(DOC).encode())[2], X.date(DATE))
    def test_failure_retained_and_fallback_evidence_replayed(self):
        w = UbuntuWorld()
        with tempfile.TemporaryDirectory() as tmp:
            _, _, f, report = run(tmp, w, question=CVE + ' Ubuntu')
            self.assertIsNotNone(f, report)
            rows = {r['channel']: r for r in f['external_sources']}
            self.assertEqual(rows['ubuntu']['status'], 'unreachable')
            self.assertEqual(rows['ubuntu-osv']['status'], 'observed')
            self.assertTrue(rows['ubuntu-osv']['panels'])
            self.assertTrue(all('canonical/ubuntu-security-notices/' in p['url'] for p in rows['ubuntu-osv']['panels']))
            self.assertTrue(f['integrity']['verification']['journal_ok'])
            self.assertEqual(w.alternate, 1)
    def test_primary_success_does_not_trigger_extra_request(self):
        w = UbuntuWorld(primary_ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            _, _, f, report = run(tmp, w, question=CVE + ' Ubuntu')
            self.assertIsNotNone(f, report)
            self.assertEqual(w.alternate, 0)
            self.assertFalse(any(r['channel']=='ubuntu-osv' for r in f['external_sources']))
    def test_wrong_record_does_not_create_evidence(self):
        w = UbuntuWorld(fallback={**DOC, 'id':'UBUNTU-' + CVE + '9'})
        with tempfile.TemporaryDirectory() as tmp:
            _, _, f, report = run(tmp, w, question=CVE + ' Ubuntu')
            self.assertIsNotNone(f, report)
            row=next(r for r in f['external_sources'] if r['channel']=='ubuntu-osv')
            self.assertEqual((row['status'], row['panels']), ('no_match', []))
