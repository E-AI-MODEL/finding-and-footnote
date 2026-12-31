"""One engine version for the web worker, scheduled news and optional service."""
import hashlib
import json
import re
import unittest
from pathlib import Path

from sil_explorer import PINNED_COMMIT, ngbse_root

ROOT = Path(__file__).resolve().parents[2]


class EngineContractTests(unittest.TestCase):
    def test_browser_and_service_share_the_exact_sources(self):
        manifest = (ROOT / "src/lib/engine/manifest.ts").read_text()
        data = json.loads(manifest.split("export const manifest: EngineManifest = ", 1)[1].strip().removesuffix(";"))
        self.assertEqual(data["commit"], PINNED_COMMIT)
        self.assertEqual(data["repository"], "E-AI-MODEL/NGBSE20.3")
        root = ngbse_root()
        for kind in ("engine", "history"):
            self.assertTrue(data[kind])
            for item in data[kind]:
                with self.subTest(path=item["path"]):
                    raw = (root / item["path"]).read_bytes()
                    self.assertEqual(len(raw), item["size"])
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), item["sha256"])

    def test_scheduled_news_and_container_use_the_same_pin(self):
        for path, pattern in [("backend/scripts/fetch_ngbse.sh", r'^COMMIT="([a-f0-9]{40})"$'),
                              ("backend/Dockerfile", r'^ARG NGBSE_COMMIT=([a-f0-9]{40})$')]:
            self.assertEqual(re.findall(pattern, (ROOT / path).read_text(), re.M), [PINNED_COMMIT], path)
        self.assertIn("sh backend/scripts/fetch_ngbse.sh", (ROOT / ".github/workflows/news.yml").read_text())
