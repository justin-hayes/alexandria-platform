from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / "scripts/crd_schemas.py"
FIXTURES = ROOT / "tests/fixtures/policies"
PINNED_SCHEMAS = ROOT / "validation/schemas/crd"


def load_crd_schemas():
    spec = importlib.util.spec_from_file_location("crd_schemas_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class CrdSchemaValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.crd_schemas = load_crd_schemas()
        cls.kubeconform = shutil.which("kubeconform")

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.tmp = Path(self.temp_dir.name)

    def run_kubeconform(self, schema_dir: Path, manifest: Path) -> subprocess.CompletedProcess:
        if self.kubeconform is None:
            self.skipTest("kubeconform is not installed")
        schema_location = str(schema_dir) + "/{{ .ResourceKind }}{{ .KindSuffix }}.json"
        return subprocess.run(
            [
                self.kubeconform,
                "-strict",
                "-summary",
                "-schema-location",
                schema_location,
                str(manifest),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_extract_crd_schemas_preserves_validation_constraints(self) -> None:
        crd = {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.com"},
            "spec": {
                "group": "example.com",
                "names": {"kind": "Widget", "plural": "widgets"},
                "scope": "Namespaced",
                "versions": [
                    {
                        "name": "v1",
                        "served": True,
                        "storage": True,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "required": ["spec"],
                                "properties": {
                                    "spec": {
                                        "type": "object",
                                        "required": ["mode"],
                                        "properties": {
                                            "mode": {
                                                "type": "string",
                                                "enum": ["fast", "slow"],
                                            },
                                            "count": {
                                                "type": "integer",
                                                "nullable": True,
                                            },
                                            "selector": {
                                                "x-kubernetes-int-or-string": True
                                            },
                                            "extra": {
                                                "x-kubernetes-preserve-unknown-fields": True
                                            },
                                        },
                                    }
                                },
                            }
                        },
                    }
                ],
            },
        }
        schemas = self.crd_schemas.extract_crd_schemas([crd])
        self.assertIn("widget-example-v1.json", schemas)
        schema = schemas["widget-example-v1.json"]
        spec = schema["properties"]["spec"]
        self.assertEqual(spec["required"], ["mode"])
        self.assertEqual(spec["properties"]["mode"]["enum"], ["fast", "slow"])
        self.assertEqual(spec["properties"]["count"]["type"], ["integer", "null"])
        self.assertIn("anyOf", spec["properties"]["selector"])
        self.assertIs(spec["properties"]["extra"]["additionalProperties"], True)
        self.assertNotIn("x-kubernetes-int-or-string", json.dumps(schema))

    def test_invalid_cr_is_rejected_by_extracted_schema(self) -> None:
        crd = {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "widgets.example.com"},
            "spec": {
                "group": "example.com",
                "names": {"kind": "Widget", "plural": "widgets"},
                "scope": "Namespaced",
                "versions": [
                    {
                        "name": "v1",
                        "served": True,
                        "storage": True,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "required": ["spec"],
                                "properties": {
                                    "spec": {
                                        "type": "object",
                                        "required": ["mode"],
                                        "properties": {
                                            "mode": {
                                                "type": "string",
                                                "enum": ["fast", "slow"],
                                            },
                                            "count": {"type": "integer"},
                                        },
                                    }
                                },
                            }
                        },
                    }
                ],
            },
        }
        schema_dir = self.tmp / "schemas"
        self.crd_schemas.write_schemas(
            self.crd_schemas.extract_crd_schemas([crd]), schema_dir
        )
        valid = self.tmp / "valid.yaml"
        valid.write_text(
            yaml.safe_dump(
                {
                    "apiVersion": "example.com/v1",
                    "kind": "Widget",
                    "metadata": {"name": "ok"},
                    "spec": {"mode": "fast", "count": 2},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        result = self.run_kubeconform(schema_dir, valid)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        invalid_cases = {
            "wrong-enum": {"mode": "turbo", "count": 2},
            "wrong-type": {"mode": "fast", "count": "two"},
            "missing-required": {"count": 2},
        }
        for name, spec in invalid_cases.items():
            with self.subTest(case=name):
                manifest = self.tmp / f"{name}.yaml"
                manifest.write_text(
                    yaml.safe_dump(
                        {
                            "apiVersion": "example.com/v1",
                            "kind": "Widget",
                            "metadata": {"name": name},
                            "spec": spec,
                        },
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )
                result = self.run_kubeconform(schema_dir, manifest)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("is invalid", result.stdout + result.stderr)

    def test_pinned_gateway_and_cilium_schemas_reject_invalid_resources(self) -> None:
        valid_gateway = ROOT / "components/gateway/gateway.yaml"
        result = self.run_kubeconform(PINNED_SCHEMAS, valid_gateway)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        invalid_gateway = FIXTURES / "gateway-invalid-type.yaml"
        result = self.run_kubeconform(PINNED_SCHEMAS, invalid_gateway)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("is invalid", result.stdout + result.stderr)

        invalid_policy = self.tmp / "invalid-policy.yaml"
        invalid_policy.write_text(
            yaml.safe_dump(
                {
                    "apiVersion": "cilium.io/v2",
                    "kind": "CiliumNetworkPolicy",
                    "metadata": {"name": "bad", "namespace": "platform-smoke"},
                    "spec": {"endpointSelector": {}, "ingress": "not-a-list"},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        result = self.run_kubeconform(PINNED_SCHEMAS, invalid_policy)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("is invalid", result.stdout + result.stderr)

    def test_pinned_sources_are_exact_and_schemas_are_committed(self) -> None:
        sources = json.loads(
            (ROOT / "validation/crd-sources.json").read_text(encoding="utf-8")
        )
        self.assertTrue(sources)
        for name, entry in sources.items():
            with self.subTest(source=name):
                self.assertRegex(entry["url"], r"/v1\.6\.3/|/v1\.20\.6/")
                self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")
        for filename in (
            "gateway-gateway-v1.json",
            "httproute-gateway-v1.json",
            "ciliumnetworkpolicy-cilium-v2.json",
        ):
            self.assertTrue((PINNED_SCHEMAS / filename).is_file(), filename)


if __name__ == "__main__":
    unittest.main()
