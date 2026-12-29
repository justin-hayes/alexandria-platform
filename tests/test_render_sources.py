import contextlib
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]


def load_renderer():
    spec = importlib.util.spec_from_file_location(
        "render_sources", ROOT / "scripts/render_sources.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class MouseionChartPullTests(unittest.TestCase):
    ARCHIVE = b"chart archive"
    MANIFEST = json.dumps(
        {
            "schemaVersion": 2,
            "layers": [
                {
                    "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                    "digest": "sha256:" + hashlib.sha256(ARCHIVE).hexdigest(),
                }
            ],
        }
    ).encode()

    @classmethod
    def setUpClass(cls) -> None:
        cls.renderer = load_renderer()

    def fetch(self, manifest: bytes, archive: bytes = ARCHIVE):
        self.requests = []

        def fetch(url: str, headers: dict) -> bytes:
            self.requests.append((url, headers))
            if "/token?" in url:
                return json.dumps({"token": "anonymous"}).encode()
            return archive if "/blobs/" in url else manifest

        return fetch

    def pull(self, manifest: bytes, pinned: bytes, archive: bytes = ARCHIVE) -> bytes:
        return self.renderer.pinned_chart(
            "oci://ghcr.io/owner/chart",
            "1.2.3",
            "sha256:" + hashlib.sha256(pinned).hexdigest(),
            self.fetch(manifest, archive),
        )

    def test_the_archive_named_by_the_pinned_manifest_is_pulled(self) -> None:
        self.assertEqual(self.pull(self.MANIFEST, self.MANIFEST), self.ARCHIVE)
        (token, manifest, blob) = self.requests
        self.assertEqual(
            token,
            ("https://ghcr.io/token?scope=repository:owner/chart:pull", {}),
        )
        self.assertEqual(manifest[0], "https://ghcr.io/v2/owner/chart/manifests/1.2.3")
        self.assertIn("image.manifest.v1+json", manifest[1]["Accept"])
        self.assertEqual(
            blob,
            (
                "https://ghcr.io/v2/owner/chart/blobs/sha256:"
                + hashlib.sha256(self.ARCHIVE).hexdigest(),
                {"Authorization": "Bearer anonymous"},
            ),
        )

    def test_another_manifest_or_archive_is_refused(self) -> None:
        for manifest, pinned, archive, expected in (
            (self.MANIFEST, b"other", self.ARCHIVE, "not the digest"),
            (self.MANIFEST, self.MANIFEST, b"changed", "archive does not match"),
            (b'{"errors":[]}', b'{"errors":[]}', b"", "chart manifest"),
            (b"<html></html>", b"<html></html>", b"", "Expecting value"),
        ):
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(ValueError, expected):
                    self.pull(manifest, pinned, archive)

    def test_the_token_is_not_forwarded_to_a_redirect(self) -> None:
        with mock.patch("urllib.request.urlopen") as urlopen:
            self.renderer.anonymous_fetch(
                "https://ghcr.io/x", {"Authorization": "Bearer t", "Accept": "a"}
            )
        request = urlopen.call_args.args[0]
        self.assertEqual(request.unredirected_hdrs["Authorization"], "Bearer t")
        self.assertNotIn("Authorization", request.headers)

    def test_helm_renders_the_pulled_archive_without_a_registry(self) -> None:
        rendered = []

        def run(command, **options):
            rendered.append((command, Path(command[3]).read_bytes()))
            return subprocess.CompletedProcess(command, 1, "", "stop here")

        chart = {
            "version": "1.2.3",
            "digest": "sha256:" + hashlib.sha256(self.MANIFEST).hexdigest(),
        }
        with (
            tempfile.TemporaryDirectory() as output,
            mock.patch.object(
                self.renderer, "check_mouseion_release", return_value=[]
            ),
            mock.patch.object(
                self.renderer,
                "load_mouseion_release",
                return_value=({"chart": chart}, []),
            ),
            mock.patch.object(self.renderer.subprocess, "run", run),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertIsNone(
                self.renderer.render_mouseion(
                    Path(output),
                    ROOT,
                    self.fetch(self.MANIFEST),
                    release_name="declared-release",
                    namespace="mouseion",
                    value_files=[ROOT / "workloads/mouseion/values.yaml"],
                )
            )
        ((command, archive),) = rendered
        self.assertEqual(command[:3], ["helm", "template", "declared-release"])
        self.assertEqual(
            command[command.index("--namespace") + 1], "mouseion"
        )
        self.assertEqual(
            command[command.index("--values") + 1],
            str(ROOT / "workloads/mouseion/values.yaml"),
        )
        self.assertEqual(archive, self.ARCHIVE)
        self.assertFalse([part for part in command if part.startswith("oci://")])
        self.assertNotIn("--version", command)


class ValueLoaderTests(unittest.TestCase):
    def test_a_bare_equals_sign_loads_as_a_string(self) -> None:
        renderer = load_renderer()
        with mock.patch.object(
            Path, "read_text", return_value="enum: ['!=', =]\n"
        ):
            documents = renderer.load_documents(ROOT / "values.yaml")
        self.assertEqual(documents, [{"enum": ["!=", "="]}])


class CatalogRootTests(unittest.TestCase):
    def test_the_rendered_mouseion_project_is_judged(self) -> None:
        renderer = load_renderer()
        documents = list(
            yaml.safe_load_all(
                (ROOT / "clusters/homelab/bootstrap/projects.yaml").read_text(
                    encoding="utf-8"
                )
            )
        )
        self.assertEqual(renderer.catalog_root_failures(documents, "root"), [])
        project = next(
            item for item in documents if item["metadata"]["name"] == "mouseion"
        )
        project["spec"]["namespaceResourceWhitelist"].append(
            {"group": "", "kind": "Secret"}
        )
        self.assertIn(
            "root: AppProject mouseion namespaceResourceWhitelist must not allow /Secret",
            renderer.catalog_root_failures(documents, "root"),
        )


if __name__ == "__main__":
    unittest.main()
