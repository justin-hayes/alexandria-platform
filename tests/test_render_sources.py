import contextlib
import hashlib
import importlib.util
import io
import json
import shutil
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
                return_value=({"follow": "hold", "chart": chart}, []),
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


class ProjectKindTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.renderer = load_renderer()

    def check(
        self,
        documents: list[dict],
        projects: dict[str, dict],
        *,
        project: str = "platform",
        crd_scopes: dict[tuple[str, str], str] | None = None,
        application: str = "demo",
    ) -> list[str]:
        return self.renderer.project_kind_failures(
            application,
            {
                "kind": "Application",
                "metadata": {"name": application},
                "spec": {"project": project},
            },
            documents,
            projects,
            crd_scopes or {},
        )

    @staticmethod
    def project(
        name: str,
        *,
        cluster: list[dict] | None = None,
        namespace: list[dict] | None = None,
    ) -> dict:
        return {
            "kind": "AppProject",
            "metadata": {"name": name},
            "spec": {
                "clusterResourceWhitelist": cluster or [],
                "namespaceResourceWhitelist": namespace or [],
            },
        }

    def test_disallowed_namespaced_kind_fails(self) -> None:
        projects = {"platform": self.project("platform")}
        failures = self.check(
            [{"apiVersion": "v1", "kind": "ConfigMap"}], projects
        )
        self.assertEqual(
            failures,
            [
                "Application 'demo': group '' kind 'ConfigMap' is not allowed "
                "by AppProject 'platform' namespaceResourceWhitelist"
            ],
        )

    def test_disallowed_cluster_kind_fails(self) -> None:
        projects = {"platform": self.project("platform")}
        failures = self.check(
            [
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "ClusterRole",
                }
            ],
            projects,
        )
        self.assertEqual(
            failures,
            [
                "Application 'demo': group 'rbac.authorization.k8s.io' kind "
                "'ClusterRole' is not allowed by AppProject 'platform' "
                "clusterResourceWhitelist"
            ],
        )

    def test_networking_cluster_kinds_in_the_namespace_list_fail(self) -> None:
        for kind in ("IPAddress", "ServiceCIDR"):
            with self.subTest(kind=kind):
                projects = {
                    "platform": self.project(
                        "platform",
                        cluster=[],
                        namespace=[
                            {"group": "networking.k8s.io", "kind": kind}
                        ],
                    )
                }
                failures = self.check(
                    [{"apiVersion": "networking.k8s.io/v1", "kind": kind}],
                    projects,
                )
                self.assertEqual(
                    failures,
                    [
                        f"Application 'demo': group 'networking.k8s.io' kind "
                        f"'{kind}' is not allowed by AppProject 'platform' "
                        "clusterResourceWhitelist"
                    ],
                )

    def test_allowed_kind_in_the_wrong_list_fails(self) -> None:
        cases = (
            (
                {"apiVersion": "v1", "kind": "Service"},
                {
                    "cluster": [{"group": "", "kind": "Service"}],
                    "namespace": [],
                },
                "namespaceResourceWhitelist",
            ),
            (
                {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole"},
                {
                    "cluster": [],
                    "namespace": [
                        {"group": "rbac.authorization.k8s.io", "kind": "ClusterRole"}
                    ],
                },
                "clusterResourceWhitelist",
            ),
        )
        for document, whitelists, expected_field in cases:
            with self.subTest(field=expected_field):
                projects = {"platform": self.project("platform", **whitelists)}
                failures = self.check([document], projects)
                self.assertEqual(len(failures), 1)
                api_version = document["apiVersion"]
                group = api_version.split("/", 1)[0] if "/" in api_version else ""
                self.assertIn("Application 'demo'", failures[0])
                self.assertIn(f"group '{group}'", failures[0])
                self.assertIn(f"kind '{document['kind']}'", failures[0])
                self.assertIn(expected_field, failures[0])

    def test_allowed_kinds_pass(self) -> None:
        projects = {
            "platform": self.project(
                "platform",
                cluster=[
                    {"group": "", "kind": "Namespace"},
                    {"group": "rbac.authorization.k8s.io", "kind": "ClusterRole"},
                ],
                namespace=[
                    {"group": "", "kind": "Namespace"},
                    {"group": "", "kind": "Service"},
                    {"group": "example.io", "kind": "Widget"},
                ],
            )
        }
        documents = [
            {"apiVersion": "v1", "kind": "Namespace"},
            {"apiVersion": "v1", "kind": "Service"},
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
            },
            {"apiVersion": "example.io/v1", "kind": "Widget"},
        ]
        self.assertEqual(
            self.check(
                documents,
                projects,
                crd_scopes={("example.io", "Widget"): "Namespaced"},
            ),
            [],
        )
        mouseion_projects = {
            "mouseion": self.project(
                "mouseion",
                cluster=[],
                namespace=[{"group": "", "kind": "Service"}],
            )
        }
        self.assertEqual(
            self.check(
                [{"apiVersion": "v1", "kind": "Service"}],
                mouseion_projects,
                project="mouseion",
            ),
            [],
        )

    def test_unknown_custom_kind_fails_naming_application_group_and_kind(self) -> None:
        projects = {"platform": self.project("platform")}
        failures = self.check(
            [{"apiVersion": "example.io/v1", "kind": "Widget"}], projects
        )
        self.assertEqual(
            failures,
            [
                "Application 'demo': no CRD scope known for group 'example.io' "
                "kind 'Widget'"
            ],
        )

    def test_missing_project_fails_naming_application_and_project(self) -> None:
        projects = {"platform": self.project("platform")}
        failures = self.check(
            [{"apiVersion": "v1", "kind": "Service"}],
            projects,
            project="absent",
        )
        self.assertEqual(
            failures,
            ["Application 'demo': AppProject 'absent' is missing"],
        )

    def test_rendered_application_project_is_judged(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            catalog = Path(temp) / "catalog"
            shutil.copytree(ROOT / "clusters/homelab", catalog)
            kustomization = catalog / "kustomization.yaml"
            kustomization.write_text(
                kustomization.read_text(encoding="utf-8")
                + "patches:\n"
                "  - target:\n"
                "      kind: Application\n"
                "      name: monitoring\n"
                "    patch: |\n"
                "      - op: replace\n"
                "        path: /spec/project\n"
                "        value: absent\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                ["kubectl", "kustomize", str(catalog)],
                capture_output=True,
                text=True,
                check=True,
            )
            rendered_path = Path(temp) / "rendered.yaml"
            rendered_path.write_text(result.stdout, encoding="utf-8")
            catalog_documents = self.renderer.load_documents(rendered_path)
        projects = {
            document["metadata"]["name"]: document
            for document in catalog_documents
            if document.get("kind") == "AppProject"
        }
        self.assertEqual(
            self.renderer.rendered_project_kind_failures(
                catalog_documents,
                {"monitoring": [{"apiVersion": "v1", "kind": "ConfigMap"}]},
                projects,
                {},
            ),
            ["Application 'monitoring': AppProject 'absent' is missing"],
        )

    def test_missing_rendered_application_fails(self) -> None:
        failures = self.renderer.rendered_project_kind_failures(
            [],
            {"demo": [{"apiVersion": "v1", "kind": "Service"}]},
            {"platform": self.project("platform")},
            {},
        )
        self.assertEqual(
            failures,
            ["Application 'demo': rendered Application document is missing"],
        )

    def test_crd_scope_is_read_from_the_crd(self) -> None:
        scopes = self.renderer.extract_crd_scopes(
            [
                {
                    "kind": "CustomResourceDefinition",
                    "spec": {
                        "group": "example.io",
                        "scope": "Namespaced",
                        "names": {"kind": "Widget"},
                    },
                }
            ]
        )
        self.assertEqual(scopes, {("example.io", "Widget"): "Namespaced"})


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
