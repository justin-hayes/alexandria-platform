import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_renderer():
    spec = importlib.util.spec_from_file_location(
        "render_sources", ROOT / "scripts/render_sources.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class MouseionChartDigestTests(unittest.TestCase):
    MANIFEST = b'{"schemaVersion":2,"layers":[]}'

    @classmethod
    def setUpClass(cls) -> None:
        cls.renderer = load_renderer()

    def fetch(self, manifest: bytes):
        self.requests = []

        def fetch(url: str, headers: dict) -> bytes:
            self.requests.append((url, headers))
            if "/token?" in url:
                return json.dumps({"token": "anonymous"}).encode()
            return manifest

        return fetch

    def test_digest_is_the_hash_of_the_anonymously_fetched_manifest(self) -> None:
        digest = self.renderer.oci_manifest_digest(
            "oci://ghcr.io/owner/chart", "1.2.3", self.fetch(self.MANIFEST)
        )
        self.assertEqual(
            digest, "sha256:" + hashlib.sha256(self.MANIFEST).hexdigest()
        )
        (token_url, token_headers), (url, headers) = self.requests
        self.assertEqual(
            token_url, "https://ghcr.io/token?scope=repository:owner/chart:pull"
        )
        self.assertEqual(token_headers, {})
        self.assertEqual(url, "https://ghcr.io/v2/owner/chart/manifests/1.2.3")
        self.assertEqual(headers["Authorization"], "Bearer anonymous")
        self.assertIn("application/vnd.oci.image.manifest.v1+json", headers["Accept"])

    def test_a_response_that_is_not_a_manifest_is_refused(self) -> None:
        for body in (b"<html></html>", b'{"errors":[]}'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.renderer.oci_manifest_digest(
                    "oci://ghcr.io/owner/chart", "1.2.3", self.fetch(body)
                )


if __name__ == "__main__":
    unittest.main()
