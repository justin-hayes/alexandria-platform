from __future__ import annotations

import configparser
import copy
import hashlib
import importlib.util
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml


ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / "scripts/validate_repository.py"
FIXTURES = ROOT / "tests/fixtures/policies"
PLATFORM_REPO_URL = "https://github.com/justin-hayes/alexandria-platform.git"


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_repository_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def load_renderer():
    spec = importlib.util.spec_from_file_location(
        "render_sources_under_test", ROOT / "scripts/render_sources.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ESO_PLACEHOLDER = re.compile(r"\{\{\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def render_eso_template(template: str, values: dict[str, str]) -> str:
    placeholders = set(ESO_PLACEHOLDER.findall(template))
    if placeholders != set(values):
        raise AssertionError(
            f"expected placeholders {sorted(values)}, found {sorted(placeholders)}"
        )

    def substitute(match: re.Match[str]) -> str:
        return values[match.group(1)]

    rendered = ESO_PLACEHOLDER.sub(substitute, template)
    if "{{" in rendered or "}}" in rendered:
        raise AssertionError("unresolved placeholder remains in rendered template")
    return rendered


def alertmanager_matcher_matches(matcher: str, labels: dict[str, str]) -> bool:
    match = re.fullmatch(
        r'([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|=|!=)\s*(?:"([^"]*)"|(\S+))',
        matcher.strip(),
    )
    if not match:
        raise AssertionError(f"unsupported Alertmanager matcher {matcher!r}")
    name, operator, quoted, bare = match.groups()
    expected = quoted if quoted is not None else bare
    actual = labels.get(name, "")
    if operator == "=":
        return actual == expected
    if operator == "!=":
        return actual != expected
    matched = re.fullmatch(expected, actual) is not None
    return matched if operator == "=~" else not matched


def alertmanager_route_receiver(route: dict, labels: dict[str, str]) -> str:
    for child in route.get("routes") or []:
        matchers = child.get("matchers") or []
        if all(alertmanager_matcher_matches(item, labels) for item in matchers):
            return alertmanager_route_receiver(child, labels)
    return route["receiver"]


def alertmanager_matching_route(
    route: dict, labels: dict[str, str]
) -> dict | None:
    for child in route.get("routes") or []:
        matchers = child.get("matchers") or []
        if all(alertmanager_matcher_matches(item, labels) for item in matchers):
            nested = alertmanager_matching_route(child, labels)
            return nested if nested is not None else child
    return None


def alertmanager_group_key(
    route: dict, labels: dict[str, str]
) -> tuple[str, ...]:
    return tuple(labels.get(name, "") for name in route.get("group_by", []))


def _mouseion_pods(component: str) -> dict:
    return {
        "matchLabels": {
            "app.kubernetes.io/name": "mouseion",
            "app.kubernetes.io/component": component,
        }
    }


def _ports(port: str, *protocols: str) -> list[dict]:
    return [{"ports": [{"port": port, "protocol": p} for p in protocols or ("TCP",)]}]


def _dns_egress(*hosts: str) -> list[dict]:
    rule = _ports("53", "UDP", "TCP")[0]
    rule["rules"] = {
        "dns": [{"matchName": h} for h in hosts]
        + [{"matchPattern": "**.cluster.local"}]
    }
    return [
        {
            "toEndpoints": [
                {
                    "matchLabels": {
                        "k8s:io.kubernetes.pod.namespace": "kube-system",
                        "k8s-app": "kube-dns",
                    }
                }
            ],
            "toPorts": [rule],
        }
    ]


def _fqdn_egress(*hosts: str) -> list[dict]:
    return [{"toFQDNs": [{"matchName": h} for h in hosts], "toPorts": _ports("443")}]


MOUSEION_ALLOW_POLICIES = {
    "allow-gateway-to-web": {
        "endpointSelector": _mouseion_pods("web"),
        "ingress": [{"fromEntities": ["ingress"], "toPorts": _ports("8080")}],
    },
    "allow-web-egress-to-nlp": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": [
            {"toEndpoints": [_mouseion_pods("nlp")], "toPorts": _ports("50051")}
        ],
    },
    "allow-nlp-ingress-from-web": {
        "endpointSelector": _mouseion_pods("nlp"),
        "ingress": [
            {"fromEndpoints": [_mouseion_pods("web")], "toPorts": _ports("50051")}
        ],
    },
    "allow-web-egress-to-data-services": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": [
            {"toCIDR": ["192.168.0.15/32"], "toPorts": _ports("5432")},
            {"toCIDR": ["192.168.0.16/32"], "toPorts": _ports("443")},
        ],
    },
    "allow-web-dns-egress": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": _dns_egress(
            "raw.githubusercontent.com", "zenodo.org", "api.openai.com"
        ),
    },
    "allow-nlp-dns-egress": {
        "endpointSelector": _mouseion_pods("nlp"),
        "egress": _dns_egress(
            "raw.githubusercontent.com",
            "huggingface.co",
            "cas-server.xethub.hf.co",
            "us.aws.cdn.hf.co",
        ),
    },
    "allow-web-egress-to-classical-hosts": {
        "endpointSelector": _mouseion_pods("web"),
        "egress": _fqdn_egress(
            "raw.githubusercontent.com", "zenodo.org", "api.openai.com"
        ),
    },
    "allow-nlp-egress-to-model-hosts": {
        "endpointSelector": _mouseion_pods("nlp"),
        "egress": _fqdn_egress(
            "raw.githubusercontent.com",
            "huggingface.co",
            "cas-server.xethub.hf.co",
            "us.aws.cdn.hf.co",
        ),
    },
}
MONITORING_POLICIES = {
    ("monitoring", "default-deny"): {
        "endpointSelector": {},
        "ingress": [{}],
    },
    ("monitoring-node", "default-deny"): {
        "endpointSelector": {},
        "ingress": [{}],
    },
    ("monitoring", "allow-monitoring-internal"): {
        "endpointSelector": {},
        "ingress": [
            {
                "fromEndpoints": [
                    {"matchLabels": {"k8s:io.kubernetes.pod.namespace": "monitoring"}}
                ]
            }
        ],
    },
    ("monitoring", "allow-apiserver-to-operator"): {
        "endpointSelector": {
            "matchLabels": {
                "app.kubernetes.io/name": "kube-prometheus-stack-prometheus-operator",
                "app.kubernetes.io/component": "prometheus-operator",
            }
        },
        "ingress": [
            {
                "fromEntities": ["kube-apiserver", "remote-node"],
                "toPorts": [{"ports": [{"port": "10250", "protocol": "TCP"}]}],
            }
        ],
    },
    ("monitoring", "allow-gateway-to-grafana"): {
        "endpointSelector": {
            "matchLabels": {
                "app.kubernetes.io/name": "grafana",
                "app.kubernetes.io/instance": "monitoring",
            }
        },
        "ingress": [
            {
                "fromEntities": ["ingress"],
                "toPorts": [{"ports": [{"port": "3000", "protocol": "TCP"}]}],
            }
        ],
    },
}
def mouseion_release(root: Path = ROOT) -> dict:
    return yaml.safe_load(
        (root / "workloads/mouseion/release.yaml").read_text(encoding="utf-8")
    )


MOUSEION_RELEASE = mouseion_release()
MOUSEION_CA_SHA256 = "d8afb03ddc698b79b2607ed451d2df8297e6dabad818465ca6a45f0c4051c22c"


LOG_COLLECTOR_AGENTS = (
    ("log-collector-agent-a", "node01"),
    ("log-collector-agent-b", "node02"),
    ("log-collector-agent-c", "node03"),
)
LOG_COLLECTOR_NODES = ("node01", "node02", "node03")


def logs_not_arriving_series(
    *,
    node_values: dict[str, str | None] | None = None,
    pod_values: dict[str, str | None] | None = None,
    sent_values: dict[str, str | None] | None = None,
) -> list[dict[str, str]]:
    node_overrides = node_values or {}
    pod_overrides = pod_values or {}
    sent_overrides = sent_values or {}
    series: list[dict[str, str]] = []
    for node in LOG_COLLECTOR_NODES:
        values = node_overrides.get(node, "1x200")
        if values is not None:
            series.append(
                {
                    "series": f'kube_node_info{{node="{node}"}}',
                    "values": values,
                }
            )
    for agent, node in LOG_COLLECTOR_AGENTS:
        values = pod_overrides.get(agent, "1x200")
        if values is not None:
            series.append(
                {
                    "series": (
                        f'kube_pod_info{{pod="{agent}", '
                        f'namespace="monitoring-node", node="{node}"}}'
                    ),
                    "values": values,
                }
            )
    exporter_values = pod_overrides.get("node-exporter-node03", "1x200")
    if exporter_values is not None:
        series.append(
            {
                "series": (
                    'kube_pod_info{pod="node-exporter-node03", '
                    'namespace="monitoring-node", node="node03"}'
                ),
                "values": exporter_values,
            }
        )
    for agent, _node in LOG_COLLECTOR_AGENTS:
        values = sent_overrides.get(agent, "0+1x200")
        if values is not None:
            series.append(
                {
                    "series": (
                        "otelcol_exporter_sent_log_records{"
                        f'pod="{agent}", namespace="monitoring-node"}}'
                    ),
                    "values": values,
                }
            )
    return series


def logs_not_arriving_alert(node: str) -> dict:
    return {
        "exp_labels": {"severity": "warning", "node": node},
        "exp_annotations": {
            "summary": f"No logs arrive from {node}",
            "description": f"No collector on {node} has sent logs for 2 hours.",
        },
    }


VM_HEALTH_CHECKS = {
    "db01": (
        "mounts",
        "postgresql",
        "archive",
        "backup",
        "logical_dump",
        "capacity",
        "tls",
    ),
    "obj01": (
        "mounts",
        "garage",
        "s3",
        "backup",
        "backup_check",
        "capacity",
        "tls",
    ),
}


def vm_health_check_ok_series(
    service: str = "db01",
    *,
    failing: str | None = None,
    samples: int = 60,
) -> list[dict[str, str]]:
    series: list[dict[str, str]] = []
    for check in VM_HEALTH_CHECKS[service]:
        value = "0" if check == failing else "1"
        series.append(
            {
                "series": (
                    f'alexandria_health_check_ok{{check="{check}", '
                    f'instance="{service}", service="{service}", '
                    'job="node-exporter"}'
                ),
                "values": f"{value}x{samples}",
            }
        )
    return series


def vm_health_check_failing_alert(service: str, check: str) -> dict:
    return {
        "exp_labels": {
            "check": check,
            "instance": service,
            "job": "node-exporter",
            "service": service,
            "severity": "warning",
        },
        "exp_annotations": {
            "summary": f"Check {check} on {service} is failing",
            "description": f"Check {check} on {service} has failed for 10 minutes.",
        },
    }


def vm_health_check_not_running_alert(service: str) -> dict:
    return {
        "exp_labels": {
            "instance": service,
            "job": "node-exporter",
            "service": service,
            "severity": "warning",
        },
        "exp_annotations": {
            "summary": f"Health checks on {service} are not running",
            "description": (
                f"Health checks on {service} have not run for over 15 minutes, "
                "or never ran."
            ),
        },
    }


def bucket_almost_full_alert(bucket: str, service: str, percentage: str) -> dict:
    return {
        "exp_labels": {
            "bucket": bucket,
            "instance": service,
            "job": "node-exporter",
            "service": service,
            "severity": "warning",
        },
        "exp_annotations": {
            "summary": f"Bucket {bucket} on {service} is almost full",
            "description": (
                f"Bucket {bucket} on {service} is using {percentage} of its quota."
            ),
        },
    }


def bucket_almost_full_series(
    labels: str, *, usage: int, samples: int = 30
) -> list[dict[str, str]]:
    return [
        {
            "series": f"alexandria_bucket_bytes{{{labels}}}",
            "values": f"{usage}x{samples}",
        },
        {
            "series": f"alexandria_bucket_quota_bytes{{{labels}}}",
            "values": f"100x{samples}",
        },
    ]


class PlatformRepositoryValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.validator = load_validator()

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.tmp = Path(self.temp_dir.name)

    def make_root(
        self,
        application: dict,
        *,
        catalog_application: dict | None = None,
        projects: dict | None = None,
        include_schema_policy: bool = True,
    ) -> Path:
        metadata = application["metadata"]
        spec = application["spec"]
        name = metadata["name"]
        destination = spec.get("destination", {})
        if catalog_application is None:
            annotations = metadata.get("annotations", {})
            wave = int(annotations.get("argocd.argoproj.io/sync-wave", 0))
            sources = spec.get("sources")
            if isinstance(sources, list):
                local = next(
                    source for source in sources if "path" in source and "chart" not in source
                )
                chart = next(source for source in sources if "chart" in source)
                catalog_application = {
                    "name": name,
                    "path": local["path"],
                    "project": spec["project"],
                    "namespace": destination["namespace"],
                    "wave": wave,
                    "chart": {
                        "repoURL": chart["repoURL"],
                        "chart": chart["chart"],
                        "version": "v1.22.0",
                    },
                }
            else:
                source = spec["source"]
                catalog_application = {
                    "name": name,
                    "path": source["path"],
                    "project": spec["project"],
                    "namespace": destination["namespace"],
                    "wave": wave,
                }
        (self.tmp / "validation").mkdir(parents=True, exist_ok=True)
        catalog = {
            "roots": ["clusters/homelab/bootstrap", "clusters/homelab"],
            "lifecycle_units": ["certificates"],
            "workload_bindings": [],
            "applications": [catalog_application],
        }
        (self.tmp / "validation/catalog.json").write_text(
            json.dumps(catalog), encoding="utf-8"
        )
        if include_schema_policy:
            (self.tmp / "validation/schema-policy.json").write_text(
                (ROOT / "validation/schema-policy.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        bootstrap = self.tmp / "clusters/homelab/bootstrap"
        bootstrap.mkdir(parents=True, exist_ok=True)
        projects_document = (
            projects
            if projects is not None
            else list(
                yaml.safe_load_all(
                    (ROOT / "clusters/homelab/bootstrap/projects.yaml").read_text(
                        encoding="utf-8"
                    )
                )
            )
        )
        if isinstance(projects_document, list):
            (bootstrap / "projects.yaml").write_text(
                yaml.safe_dump_all(projects_document, sort_keys=False), encoding="utf-8"
            )
        else:
            (bootstrap / "projects.yaml").write_text(
                yaml.safe_dump(projects_document, sort_keys=False), encoding="utf-8"
            )
        local_path = catalog_application.get("path", "components/certificates")
        component = self.tmp / local_path
        component.mkdir(parents=True, exist_ok=True)
        (component / "kustomization.yaml").write_text(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: []\n",
            encoding="utf-8",
        )
        applications = self.tmp / "clusters/homelab/applications"
        applications.mkdir(parents=True, exist_ok=True)
        (applications / "application.yaml").write_text(
            yaml.safe_dump(application, sort_keys=False), encoding="utf-8"
        )
        (self.tmp / "clusters/homelab/kustomization.yaml").write_text(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"
            "resources:\n  - applications/application.yaml\n",
            encoding="utf-8",
        )
        return self.tmp

    def load_fixture(self, name: str) -> dict:
        return yaml.safe_load((FIXTURES / name).read_text(encoding="utf-8"))

    def test_repository_policy_passes(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "all"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_applications_require_prune_confirmation_finalizer_and_unique_waves(
        self,
    ) -> None:
        expected_waves = {
            "cert-manager": 0,
            "external-secrets": 1,
            "cert-manager-desec-webhook": 2,
            "tailscale-operator": 3,
            "private-dns": 4,
            "gateway": 5,
            "tailnet-route": 6,
            "platform-smoke-boundary": 7,
            "platform-smoke": 8,
            "readonly-access": 9,
            "access": 10,
            "kubelet-serving-cert-approver": 11,
            "local-path-storage": 12,
            "metrics-server": 13,
            "mouseion-boundary": 14,
            "mouseion": 15,
            "monitoring": 16,
            "loki": 17,
            "log-collector": 18,
        }
        found: dict[str, int] = {}
        for path in sorted((ROOT / "clusters/homelab/applications").glob("*.yaml")):
            application = yaml.safe_load(path.read_text(encoding="utf-8"))
            name = application["metadata"]["name"]
            self.assertEqual(
                application["metadata"]["annotations"][
                    "argocd.argoproj.io/sync-options"
                ],
                "Prune=confirm",
            )
            self.assertIn(
                "resources-finalizer.argocd.argoproj.io",
                application["metadata"]["finalizers"],
            )
            self.assertIn(
                "Prune=confirm",
                application["spec"]["syncPolicy"]["syncOptions"],
            )
            found[name] = int(
                application["metadata"]["annotations"][
                    "argocd.argoproj.io/sync-wave"
                ]
            )
        self.assertEqual(found, expected_waves)

    def test_only_the_revocable_application_turns_self_heal_off(self) -> None:
        applications = ROOT / "clusters/homelab/applications"
        paths_key = "argocd.argoproj.io/manifest-generate-paths"

        def failures(name: str, mutate=lambda application: None) -> str:
            application = yaml.safe_load(
                (applications / f"{name}.yaml").read_text(encoding="utf-8")
            )
            mutate(application)
            return "\n".join(
                self.validator.application_policy_document_failures(application)
            )

        def self_heal(value: bool):
            def mutate(application: dict) -> None:
                application["spec"]["syncPolicy"]["automated"]["selfHeal"] = value

            return mutate

        self.assertEqual(failures("readonly-access"), "")
        self.assertEqual(failures("access"), "")
        self.assertIn(
            "access must enable safe automated sync",
            failures("access", self_heal(False)),
        )
        self.assertIn(
            "readonly-access must enable automated sync without selfHeal",
            failures("readonly-access", self_heal(True)),
        )
        self.assertIn(
            paths_key,
            failures(
                "readonly-access",
                lambda application: application["metadata"]["annotations"].pop(
                    paths_key
                ),
            ),
        )

    def test_repository_check_rejects_self_heal_off_elsewhere(self) -> None:
        repo = self.tmp / "repo"
        shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(".git"))
        self.assertEqual(self.validator.check_argo_graph(repo), [])
        application = repo / "clusters/homelab/applications/access.yaml"
        application.write_text(
            application.read_text(encoding="utf-8").replace(
                "selfHeal: true", "selfHeal: false"
            ),
            encoding="utf-8",
        )
        self.assertIn(
            "access must enable safe automated sync",
            "\n".join(self.validator.check_argo_graph(repo)),
        )

    def test_high_blast_resources_require_prune_confirmation_annotation(self) -> None:
        self.assertEqual(self.validator.check_prune_confirmation(ROOT), [])
        high_blast_kinds = {
            "Namespace",
            "Gateway",
            "Certificate",
            "ClusterSecretStore",
        }
        found = 0
        for path in self.validator.yaml_files(ROOT / "components"):
            if path.name == "kustomization.yaml":
                continue
            for document in self.validator.load_documents(path):
                if document.get("kind") not in high_blast_kinds:
                    continue
                found += 1
                self.assertEqual(
                    document["metadata"]["annotations"].get(
                        "argocd.argoproj.io/sync-options"
                    ),
                    "Prune=confirm",
                    str(path),
                )
        self.assertGreater(found, 0)

        bad_root = self.tmp / "bad"
        namespace = bad_root / "components/private-dns/namespace.yaml"
        namespace.parent.mkdir(parents=True)
        namespace.write_text(
            (ROOT / "components/private-dns/namespace.yaml")
            .read_text(encoding="utf-8")
            .replace(
                "    argocd.argoproj.io/sync-options: Prune=confirm\n", ""
            ),
            encoding="utf-8",
        )
        joined = "\n".join(
            self.validator.check_prune_confirmation(bad_root)
        )
        self.assertIn("argocd.argoproj.io/sync-options", joined)
        self.assertIn("Prune=confirm", joined)

    def test_rendered_roles_outside_platform_gateway_cannot_read_platform_secrets(
        self,
    ) -> None:
        bad = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "reader", "namespace": "cert-manager"},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["secrets"],
                    "resourceNames": ["desec-io-token"],
                    "verbs": ["get", "watch"],
                }
            ],
        }
        self.assertIn(
            "platform Secret desec-io-token",
            "\n".join(self.validator.check_rendered_documents([bad], "chart")),
        )
        broad = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "reader", "namespace": "platform-gateway"},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["secrets"],
                    "verbs": ["get"],
                }
            ],
        }
        self.assertIn(
            "explicit resourceNames",
            "\n".join(self.validator.check_rendered_documents([broad], "local")),
        )
        allowed = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "reader", "namespace": "platform-gateway"},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["secrets"],
                    "resourceNames": ["desec-io-token"],
                    "verbs": ["get"],
                }
            ],
        }
        self.assertEqual(
            self.validator.check_rendered_documents([allowed], "local"), []
        )
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/webhook.yaml").read_text(
                encoding="utf-8"
            )
        )
        chart_source = next(
            source for source in application["spec"]["sources"] if "chart" in source
        )
        values = yaml.safe_load(chart_source["helm"]["values"])
        chart_role = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {
                "name": "desec-webhook-cert-manager-desec-webhook:secret-reader",
                "namespace": "cert-manager",
            },
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["secrets"],
                    "resourceNames": values["secretName"],
                    "verbs": ["get", "watch"],
                }
            ],
        }
        self.assertEqual(
            self.validator.check_rendered_documents([chart_role], "chart"), []
        )
        role_namespaces = {
            "local-path-storage": "local-path-storage",
            "log-collector": "monitoring-node",
        }
        role_secret_exceptions = {"platform-gateway"}
        for component in sorted((ROOT / "components").iterdir()):
            if not (component / "kustomization.yaml").is_file():
                continue
            rendered = self.render_component(str(component.relative_to(ROOT)))
            for document in rendered:
                if document.get("kind") != "Role":
                    continue
                namespace = document.get("metadata", {}).get("namespace")
                self.assertEqual(
                    namespace,
                    role_namespaces.get(component.name, "platform-gateway"),
                    str(component),
                )
                if component.name in role_secret_exceptions:
                    continue
                for rule in document.get("rules", []):
                    resources = rule.get("resources", [])
                    self.assertNotIn("secrets", resources, str(component))
                    self.assertNotIn("*", resources, str(component))
            self.assertEqual(
                self.validator.check_rendered_documents(
                    rendered, str(component.relative_to(ROOT))
                ),
                [],
            )

    def test_multi_source_chart_and_local_application_is_accepted(self) -> None:
        application = self.load_fixture("application-multi-source.yaml")
        root = self.make_root(application)
        self.assertEqual(self.validator.check_yaml_documents(root), [])
        self.assertEqual(self.validator.check_schema_policy(root), [])
        self.assertEqual(self.validator.check_argo_graph(root), [])

    def test_single_local_source_application_is_accepted(self) -> None:
        application = self.load_fixture("application-single-source.yaml")
        root = self.make_root(application)
        self.assertEqual(self.validator.check_yaml_documents(root), [])
        self.assertEqual(self.validator.check_schema_policy(root), [])
        self.assertEqual(self.validator.check_argo_graph(root), [])

    def test_chart_version_range_fixture_is_rejected(self) -> None:
        application = self.load_fixture("application-range-version.yaml")
        root = self.make_root(application)
        failures = self.validator.check_argo_graph(root)
        self.assertTrue(failures)
        joined = "\n".join(failures)
        self.assertIn("chart version must be exact", joined)

    def test_missing_or_invalid_fields_are_rejected(self) -> None:
        missing = self.load_fixture("application-missing-fields.yaml")
        root = self.make_root(
            missing,
            catalog_application={
                "name": "cert-manager",
                "path": "components/certificates",
                "project": "platform",
                "namespace": "cert-manager",
                "wave": 0,
                "chart": {
                    "repoURL": "https://charts.jetstack.io",
                    "chart": "cert-manager",
                    "version": "v1.22.0",
                },
            },
        )
        self.assertTrue(self.validator.check_schema_policy(root))
        self.assertTrue(self.validator.check_argo_graph(root))

        base = self.load_fixture("application-multi-source.yaml")

        without_annotations = copy.deepcopy(base)
        without_annotations["metadata"].pop("annotations")
        root = self.make_root(without_annotations)
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("prune confirmation", joined)

        without_finalizer = copy.deepcopy(base)
        without_finalizer["metadata"].pop("finalizers")
        root = self.make_root(without_finalizer)
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("resources-finalizer.argocd.argoproj.io", joined)

        without_sync_options = copy.deepcopy(base)
        without_sync_options["spec"]["syncPolicy"].pop("syncOptions")
        root = self.make_root(without_sync_options)
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("spec.syncPolicy.syncOptions", joined)

        without_sync = copy.deepcopy(base)
        without_sync["spec"]["syncPolicy"]["automated"].pop("allowEmpty")
        root = self.make_root(without_sync)
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("safe automated sync", joined)

        wrong_path = copy.deepcopy(base)
        wrong_path["spec"]["sources"][1]["path"] = "components/other"
        root = self.make_root(
            wrong_path,
            catalog_application={
                "name": "cert-manager",
                "path": "components/certificates",
                "project": "platform",
                "namespace": "cert-manager",
                "wave": 0,
                "chart": {
                    "repoURL": "https://charts.jetstack.io",
                    "chart": "cert-manager",
                    "version": "v1.22.0",
                },
            },
        )
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("path is incomplete", joined)

        three_sources = copy.deepcopy(base)
        three_sources["spec"]["sources"].append(
            {
                "repoURL": PLATFORM_REPO_URL,
                "targetRevision": "main",
                "path": "components/certificates",
            }
        )
        root = self.make_root(three_sources)
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("exactly two sources", joined)

        catalog_mismatch = copy.deepcopy(base)
        root = self.make_root(
            catalog_mismatch,
            catalog_application={
                "name": "cert-manager",
                "path": "components/certificates",
                "project": "platform",
                "namespace": "cert-manager",
                "wave": 0,
                "chart": {
                    "repoURL": "https://charts.jetstack.io",
                    "chart": "cert-manager",
                    "version": "v1.21.0",
                },
            },
        )
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("does not match the catalog", joined)

    def secret_policy_failures(self, fixture_name: str) -> list[str]:
        target = self.tmp / "components/external-secrets" / fixture_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            (FIXTURES / fixture_name).read_text(encoding="utf-8"), encoding="utf-8"
        )
        return self.validator.check_secret_policy(self.tmp)

    def test_secret_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_secret_policy(ROOT), [])

    def test_component_scoped_external_secret_is_accepted(self) -> None:
        self.assertEqual(
            self.secret_policy_failures("external-secret-component-scope.yaml"), []
        )

    def test_data_from_find_is_rejected(self) -> None:
        joined = "\n".join(
            self.secret_policy_failures("external-secret-data-from-find.yaml")
        )
        self.assertIn("dataFrom.find is forbidden", joined)

    def test_push_secret_is_rejected(self) -> None:
        joined = "\n".join(self.secret_policy_failures("push-secret.yaml"))
        self.assertIn("PushSecret is forbidden", joined)

    def test_cluster_secret_store_namespace_regex_is_rejected(self) -> None:
        joined = "\n".join(
            self.secret_policy_failures("cluster-secret-store-namespace-regex.yaml")
        )
        self.assertIn("namespace regex allowlist is forbidden", joined)

    def test_cluster_secret_store_namespace_selector_is_rejected(self) -> None:
        joined = "\n".join(
            self.secret_policy_failures("cluster-secret-store-namespace-selector.yaml")
        )
        self.assertIn("namespace selector allowlist is forbidden", joined)

    def test_cluster_secret_store_inline_ca_is_rejected(self) -> None:
        joined = "\n".join(
            self.secret_policy_failures("cluster-secret-store-inline-ca.yaml")
        )
        self.assertIn("inline caBundle is forbidden", joined)

    def test_external_secret_missing_settings_are_rejected(self) -> None:
        joined = "\n".join(
            self.secret_policy_failures("external-secret-missing-settings.yaml")
        )
        self.assertIn("refreshPolicy must be Periodic", joined)
        self.assertIn("creationPolicy: Owner", joined)
        self.assertIn("deletionPolicy: Retain", joined)

    def test_external_secret_non_hour_refresh_is_rejected(self) -> None:
        joined = "\n".join(
            self.secret_policy_failures("external-secret-non-hour-refresh.yaml")
        )
        self.assertIn("refreshInterval must be 1h0m0s", joined)

    def test_external_secret_missing_data_is_rejected(self) -> None:
        joined = "\n".join(
            self.secret_policy_failures("external-secret-missing-data.yaml")
        )
        self.assertIn("requires explicit spec.data", joined)

    def test_external_secrets_package_declares_expected_store_and_canary(self) -> None:
        store = yaml.safe_load(
            (ROOT / "components/external-secrets/store.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(store["metadata"]["name"], "bitwarden-platform")
        self.assertEqual(
            store["spec"]["conditions"],
            [
                {
                    "namespaces": [
                        "external-secrets",
                        "platform-gateway",
                        "tailscale",
                        "argocd",
                        "monitoring",
                    ]
                }
            ],
        )
        canary = yaml.safe_load(
            (ROOT / "components/external-secrets/platform-canary.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(canary["metadata"]["namespace"], "external-secrets")
        self.assertEqual(canary["spec"]["data"][0]["secretKey"], "value")
        self.assertEqual(
            canary["spec"]["data"][0]["remoteRef"]["key"], "platform.canary.value"
        )

    def test_external_secrets_package_declares_mouseion_store_and_canary(self) -> None:
        store = yaml.safe_load(
            (ROOT / "components/external-secrets/store-mouseion.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(store["metadata"]["name"], "bitwarden-mouseion")
        self.assertEqual(
            store["spec"]["conditions"],
            [
                {
                    "namespaces": [
                        "external-secrets",
                        "mouseion",
                    ]
                }
            ],
        )
        provider = store["spec"]["provider"]["bitwardensecretsmanager"]
        self.assertEqual(provider["apiURL"], "https://vault.bitwarden.eu/api")
        self.assertEqual(provider["identityURL"], "https://vault.bitwarden.eu/identity")
        self.assertEqual(
            provider["organizationID"], "ec7302c3-8c90-4f85-9167-b4e800fc3206"
        )
        self.assertEqual(provider["projectID"], "e15e2d44-2708-4305-abb4-b4f2013616d0")
        self.assertEqual(
            provider["bitwardenServerSDKURL"],
            "https://bitwarden-sdk-server.external-secrets.svc.cluster.local:9998",
        )
        credentials = provider["auth"]["secretRef"]["credentials"]
        self.assertEqual(
            credentials,
            {
                "name": "bitwarden-mouseion-token",
                "key": "token",
                "namespace": "external-secrets",
            },
        )
        self.assertEqual(
            provider["caProvider"],
            {
                "type": "Secret",
                "name": "bitwarden-tls-certs",
                "key": "ca.crt",
                "namespace": "external-secrets",
            },
        )
        canary = yaml.safe_load(
            (ROOT / "components/external-secrets/mouseion-canary.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(canary["metadata"]["name"], "mouseion-canary")
        self.assertEqual(canary["metadata"]["namespace"], "external-secrets")
        self.assertEqual(canary["spec"]["refreshInterval"], "1h0m0s")
        self.assertEqual(canary["spec"]["refreshPolicy"], "Periodic")
        self.assertEqual(
            canary["spec"]["secretStoreRef"],
            {"name": "bitwarden-mouseion", "kind": "ClusterSecretStore"},
        )
        self.assertEqual(
            canary["spec"]["target"],
            {
                "name": "mouseion-canary",
                "creationPolicy": "Owner",
                "deletionPolicy": "Retain",
            },
        )
        self.assertEqual(
            canary["spec"]["data"],
            [
                {
                    "secretKey": "value",
                    "remoteRef": {"key": "mouseion.canary.value"},
                }
            ],
        )
        self.assertNotIn("dataFrom", canary["spec"])

    def test_secret_stores_limit_namespaces_to_their_project_scope(self) -> None:
        platform = yaml.safe_load(
            (ROOT / "components/external-secrets/store.yaml").read_text(
                encoding="utf-8"
            )
        )
        mouseion = yaml.safe_load(
            (ROOT / "components/external-secrets/store-mouseion.yaml").read_text(
                encoding="utf-8"
            )
        )
        platform_namespaces = platform["spec"]["conditions"][0]["namespaces"]
        mouseion_namespaces = mouseion["spec"]["conditions"][0]["namespaces"]
        self.assertEqual(platform_namespaces, ["external-secrets", "platform-gateway", "tailscale", "argocd", "monitoring"])
        self.assertEqual(mouseion_namespaces, ["external-secrets", "mouseion"])
        self.assertEqual(
            set(platform_namespaces) & set(mouseion_namespaces), {"external-secrets"}
        )

    def certificate_policy_failures(self, fixture_name: str) -> list[str]:
        target = self.tmp / "components/platform-gateway" / fixture_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            (FIXTURES / fixture_name).read_text(encoding="utf-8"), encoding="utf-8"
        )
        return self.validator.check_certificate_policy(self.tmp)

    def test_cluster_issuer_is_rejected(self) -> None:
        joined = "\n".join(self.certificate_policy_failures("cluster-issuer.yaml"))
        self.assertIn("ClusterIssuer is forbidden", joined)

    def test_http01_solver_is_rejected(self) -> None:
        joined = "\n".join(self.certificate_policy_failures("issuer-http01.yaml"))
        self.assertIn("HTTP-01 solver is forbidden", joined)

    def signer_policy_failures(self, fixture_name: str) -> list[str]:
        target = self.tmp / "components/approver/fixture.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            (FIXTURES / fixture_name).read_text(encoding="utf-8"), encoding="utf-8"
        )
        return self.validator.check_signer_approval(self.tmp)

    def test_signer_approval_rejects_other_signers_and_missing_names(self) -> None:
        self.assertEqual(self.validator.check_signer_approval(ROOT), [])
        for fixture in (
            "approver-role-second-signer.yaml",
            "approver-role-wildcard-signer.yaml",
            "approver-role-missing-resource-names.yaml",
        ):
            with self.subTest(fixture=fixture):
                failures = self.signer_policy_failures(fixture)
                joined = "\n".join(failures)
                self.assertIn(
                    "must name resourceNames exactly kubernetes.io/kubelet-serving",
                    joined,
                )
                document = self.load_fixture(fixture)
                rendered = "\n".join(
                    self.validator.check_rendered_documents([document], fixture)
                )
                self.assertIn(
                    "must name resourceNames exactly kubernetes.io/kubelet-serving",
                    rendered,
                )
                self.assertIn(document["metadata"]["name"], joined)
                self.assertIn(document["metadata"]["name"], rendered)

    def test_signer_approval_check_applies_to_list_documents(self) -> None:
        fixture = "approver-role-list.yaml"
        document = self.load_fixture(fixture)
        rendered = "\n".join(
            self.validator.check_rendered_documents([document], fixture)
        )
        joined = "\n".join(self.signer_policy_failures(fixture))
        for output in (rendered, joined):
            with self.subTest(output=output):
                self.assertIn(
                    "must name resourceNames exactly kubernetes.io/kubelet-serving",
                    output,
                )
                self.assertIn("approver-list-second-signer", output)
                self.assertNotIn("allowed-approver", output)

    def test_signer_approval_applies_to_roles_and_wildcard_rules(self) -> None:
        def role(kind: str, rules: list[dict]) -> dict:
            return {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": kind,
                "metadata": {"name": "approver", "namespace": "approver"},
                "rules": rules,
            }

        allowed_rules = [
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["signers"],
                "resourceNames": ["kubernetes.io/kubelet-serving"],
                "verbs": ["approve"],
            },
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["certificatesigningrequests/approval"],
                "verbs": ["update"],
            },
            {
                "apiGroups": ["authorization.k8s.io"],
                "resources": ["subjectaccessreviews"],
                "verbs": ["create"],
            },
            {
                "apiGroups": ["*"],
                "resources": ["*"],
                "resourceNames": ["kubernetes.io/kubelet-serving"],
                "verbs": ["approve"],
            },
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["*"],
                "resourceNames": ["kubernetes.io/kubelet-serving"],
                "verbs": ["approve"],
            },
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["signers"],
                "resourceNames": ["kubernetes.io/kubelet-serving"],
                "verbs": ["*"],
            },
        ]
        rejected_rules = [
            {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["signers"],
                "resourceNames": [],
                "verbs": ["approve"],
            },
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["signers"],
                "resourceNames": ["kubernetes.io/kubelet-serving", "example.com/other"],
                "verbs": ["approve"],
            },
        ]
        for kind in ("Role", "ClusterRole"):
            with self.subTest(kind=kind):
                self.assertEqual(
                    self.validator.signer_approval_document_failures(
                        role(kind, allowed_rules)
                    ),
                    [],
                )
            for rule in rejected_rules:
                with self.subTest(kind=kind, rules=rule):
                    failures = self.validator.signer_approval_document_failures(
                        role(kind, [rule])
                    )
                    self.assertIn(
                        "must name resourceNames exactly kubernetes.io/kubelet-serving",
                        "\n".join(failures),
                    )
                    self.assertIn("approver", "\n".join(failures))

    def readonly_access_failures(self, document: str) -> str:
        target = self.tmp / "components/readonly-access/fixture.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(document, encoding="utf-8")
        return "\n".join(self.validator.check_readonly_access(self.tmp))

    def test_readonly_role_bad_fixtures_fail_all(self) -> None:
        for fixture, expected in (
            ("readonly-role-wildcard.yaml", "wildcard in resources"),
            ("readonly-role-secrets.yaml", "must not grant secrets"),
            ("readonly-role-pods-exec.yaml", "must not grant pods/exec"),
        ):
            with self.subTest(fixture=fixture):
                repo = self.tmp / fixture.removesuffix(".yaml")
                shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(".git"))
                (repo / "components/readonly-access/clusterrole.yaml").write_text(
                    (FIXTURES / fixture).read_text(encoding="utf-8"), encoding="utf-8"
                )
                result = subprocess.run(
                    [sys.executable, "scripts/validate_repository.py", "all"],
                    cwd=repo,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stdout + result.stderr)

    def test_readonly_role_rejects_each_excluded_grant(self) -> None:
        role = (ROOT / "components/readonly-access/clusterrole.yaml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(self.readonly_access_failures(role), "")

        def rule(group: str, resource: str, verb: str = "get") -> dict:
            return {"apiGroups": [group], "resources": [resource], "verbs": [verb]}

        cases = [
            rule(group, resource)
            for group, resource in (
                ("", "secrets"),
                ("", "serviceaccounts/token"),
                ("", "pods/exec"),
                ("", "pods/attach"),
                ("", "pods/portforward"),
                ("", "pods/proxy"),
                ("", "services/proxy"),
                ("", "nodes/proxy"),
                ("cert-manager.io", "certificaterequests"),
                ("certificates.k8s.io", "certificatesigningrequests"),
                ("rbac.authorization.k8s.io", "roles"),
                ("*", "pods"),
                ("", "*"),
                ("", "pods/*"),
            )
        ]
        cases.append(rule("", "pods", "*"))
        cases.append(rule("", "pods", "create"))
        cases.append(rule("", "pods/log", "list"))
        cases.append({"nonResourceURLs": ["/metrics"], "verbs": ["get"]})
        documents = []
        for case in cases:
            document = yaml.safe_load(role)
            document["rules"].append(case)
            documents.append(document)
        aggregated = yaml.safe_load(role)
        aggregated["aggregationRule"] = {"clusterRoleSelectors": []}
        documents.append(aggregated)
        for document in documents:
            with self.subTest(added=document["rules"][-1]):
                self.assertNotEqual(
                    self.readonly_access_failures(yaml.safe_dump(document)), ""
                )

    def test_readonly_role_grants_only_the_metrics_and_storage_reads(self) -> None:
        role = yaml.safe_load(
            (ROOT / "components/readonly-access/clusterrole.yaml").read_text(
                encoding="utf-8"
            )
        )

        def rule(api_group: str, resources: list[str], verbs: list[str]) -> dict:
            return {
                "apiGroups": [api_group],
                "resources": resources,
                "verbs": verbs,
            }

        reads = ["get", "list", "watch"]
        self.assertEqual(
            role["rules"],
            [
                rule(
                    "",
                    [
                        "configmaps",
                        "endpoints",
                        "events",
                        "limitranges",
                        "namespaces",
                        "nodes",
                        "persistentvolumeclaims",
                        "pods",
                        "resourcequotas",
                        "serviceaccounts",
                        "services",
                    ],
                    reads,
                ),
                rule("", ["pods/log"], ["get"]),
                rule(
                    "apps",
                    ["daemonsets", "deployments", "replicasets", "statefulsets"],
                    reads,
                ),
                rule("batch", ["jobs"], reads),
                rule("discovery.k8s.io", ["endpointslices"], reads),
                rule("events.k8s.io", ["events"], reads),
                rule("apiextensions.k8s.io", ["customresourcedefinitions"], reads),
                rule("apiregistration.k8s.io", ["apiservices"], reads),
                rule(
                    "admissionregistration.k8s.io",
                    [
                        "mutatingwebhookconfigurations",
                        "validatingwebhookconfigurations",
                    ],
                    reads,
                ),
                rule("networking.k8s.io", ["networkpolicies"], reads),
                rule("argoproj.io", ["applications", "appprojects"], reads),
                rule("cert-manager.io", ["certificates", "issuers"], reads),
                rule("acme.cert-manager.io", ["challenges", "orders"], reads),
                rule(
                    "external-secrets.io",
                    ["clustersecretstores", "externalsecrets"],
                    reads,
                ),
                rule(
                    "gateway.networking.k8s.io",
                    ["gatewayclasses", "gateways", "httproutes"],
                    reads,
                ),
                rule(
                    "cilium.io",
                    [
                        "ciliumendpoints",
                        "ciliumidentities",
                        "ciliumnetworkpolicies",
                        "ciliumnodes",
                    ],
                    reads,
                ),
                rule(
                    "tailscale.com",
                    ["connectors", "proxyclasses", "proxygroups"],
                    reads,
                ),
                rule("metrics.k8s.io", ["nodes", "pods"], reads),
                rule("storage.k8s.io", ["storageclasses"], reads),
            ],
        )

    def test_readonly_binding_has_exactly_the_one_user(self) -> None:
        binding = yaml.safe_load(
            (ROOT / "components/readonly-access/clusterrolebinding.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(self.readonly_access_failures(yaml.safe_dump(binding)), "")
        user = binding["subjects"][0]
        for subjects in (
            [],
            [user, user],
            [{**user, "name": "system:authenticated"}],
            [{**user, "kind": "Group"}],
            [{**user, "apiGroup": ""}],
        ):
            with self.subTest(subjects=subjects):
                self.assertIn(
                    "exactly one subject",
                    self.readonly_access_failures(
                        yaml.safe_dump({**binding, "subjects": subjects})
                    ),
                )

    def test_committed_token_is_rejected(self) -> None:
        target = self.tmp / "components/platform-gateway/leak.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            (FIXTURES / "committed-token.yaml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        failures = self.validator.check_secrets(self.tmp)
        self.assertTrue(any("secret-like material" in item for item in failures))

    def test_platform_gateway_package_declares_production_certificate(self) -> None:
        component = ROOT / "components/platform-gateway"
        self.assertFalse((component / "issuer-staging.yaml").exists())
        namespace = yaml.safe_load(
            (component / "namespace.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(namespace["metadata"]["name"], "platform-gateway")

        issuer = yaml.safe_load(
            (component / "issuer-production.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(issuer["kind"], "Issuer")
        self.assertEqual(issuer["metadata"]["name"], "letsencrypt-production")
        self.assertEqual(issuer["metadata"]["namespace"], "platform-gateway")
        self.assertEqual(
            issuer["spec"]["acme"]["server"],
            "https://acme-v02.api.letsencrypt.org/directory",
        )
        self.assertEqual(
            issuer["spec"]["acme"]["privateKeySecretRef"]["name"],
            "letsencrypt-production-account-key",
        )
        solvers = issuer["spec"]["acme"]["solvers"]
        self.assertEqual(len(solvers), 1)
        self.assertNotIn("http01", solvers[0])
        webhook = solvers[0]["dns01"]["webhook"]
        self.assertEqual(webhook["groupName"], "de.su541.acme")
        self.assertEqual(webhook["solverName"], "desec")
        self.assertEqual(
            webhook["config"]["apiKeySecretRef"],
            {"name": "desec-io-token", "key": "token"},
        )

        certificate = yaml.safe_load(
            (component / "certificate-wildcard.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(certificate["kind"], "Certificate")
        self.assertEqual(certificate["metadata"]["name"], "wildcard-apps")
        self.assertEqual(certificate["metadata"]["namespace"], "platform-gateway")
        self.assertEqual(certificate["spec"]["secretName"], "wildcard-apps-tls")
        self.assertEqual(certificate["spec"]["dnsNames"], ["*.apps.justinhayes.me"])
        self.assertEqual(
            certificate["spec"]["issuerRef"],
            {
                "name": "letsencrypt-production",
                "kind": "Issuer",
                "group": "cert-manager.io",
            },
        )
        self.assertEqual(certificate["spec"]["privateKey"]["rotationPolicy"], "Always")

        external_secret = yaml.safe_load(
            (component / "desec-token-external-secret.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(external_secret["kind"], "ExternalSecret")
        self.assertEqual(
            external_secret["metadata"]["namespace"], "platform-gateway"
        )
        self.assertEqual(
            external_secret["spec"]["secretStoreRef"],
            {"name": "bitwarden-platform", "kind": "ClusterSecretStore"},
        )
        self.assertEqual(external_secret["spec"]["target"]["name"], "desec-io-token")
        self.assertEqual(
            external_secret["spec"]["data"],
            [
                {
                    "secretKey": "token",
                    "remoteRef": {"key": "platform-gateway.desec.token"},
                }
            ],
        )
        self.assertNotIn("dataFrom", external_secret["spec"])

        rbac = list(
            yaml.safe_load_all((component / "rbac.yaml").read_text(encoding="utf-8"))
        )
        role = next(document for document in rbac if document["kind"] == "Role")
        binding = next(
            document for document in rbac if document["kind"] == "RoleBinding"
        )
        self.assertEqual(role["metadata"]["namespace"], "platform-gateway")
        self.assertEqual(
            role["rules"],
            [
                {
                    "apiGroups": [""],
                    "resources": ["secrets"],
                    "resourceNames": ["desec-io-token"],
                    "verbs": ["get"],
                }
            ],
        )
        self.assertEqual(binding["metadata"]["namespace"], "platform-gateway")
        self.assertEqual(
            binding["subjects"],
            [
                {
                    "kind": "ServiceAccount",
                    "name": "desec-webhook-cert-manager-desec-webhook",
                    "namespace": "cert-manager",
                }
            ],
        )

    def test_webhook_application_pins_chart_and_image_digest(self) -> None:
        application = yaml.safe_load(
            (
                ROOT
                / "clusters/homelab/applications/webhook.yaml"
            ).read_text(encoding="utf-8")
        )
        chart_source = next(
            source for source in application["spec"]["sources"] if "chart" in source
        )
        self.assertEqual(chart_source["repoURL"], "ghcr.io/su541/helm")
        self.assertEqual(chart_source["chart"], "cert-manager-desec-webhook")
        self.assertEqual(chart_source["targetRevision"], "2.0.2")
        self.assertEqual(chart_source["helm"]["releaseName"], "desec-webhook")
        values = yaml.safe_load(chart_source["helm"]["values"])
        self.assertEqual(
            values["image"]["tag"],
            "2.0.2@sha256:5a196a9553b0eaa3cc597afe65188dcc180072638d70862e8d61e30ae7add591",
        )
        self.assertEqual(
            values["certManager"],
            {"namespace": "cert-manager", "serviceAccountName": "cert-manager"},
        )
        self.assertEqual(values["groupName"], "de.su541.acme")
        self.assertEqual(values["secretName"], ["desec-webhook-unused-token"])
        self.assertNotIn("desec-io-token", values["secretName"])

    def test_rendered_platform_gateway_has_no_forbidden_resources_or_material(self) -> None:
        result = subprocess.run(
            ["kubectl", "kustomize", "components/platform-gateway"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        documents = [
            document
            for document in yaml.safe_load_all(result.stdout)
            if document is not None
        ]
        self.assertNotIn("ClusterIssuer", {doc["kind"] for doc in documents})
        issuers = [doc for doc in documents if doc["kind"] == "Issuer"]
        self.assertEqual(
            [(doc["metadata"]["name"], doc["spec"]["acme"]["server"]) for doc in issuers],
            [
                (
                    "letsencrypt-production",
                    "https://acme-v02.api.letsencrypt.org/directory",
                )
            ],
        )
        for document in documents:
            if document["kind"] in {"Issuer", "ClusterIssuer"}:
                for solver in document["spec"]["acme"]["solvers"]:
                    self.assertNotIn("http01", solver)
        self.assertNotIn("PRIVATE KEY", result.stdout)
        self.assertNotIn("acme-staging", result.stdout)

    def test_tailscale_package_declares_expected_chart_and_values(self) -> None:
        application = yaml.safe_load(
            (
                ROOT / "clusters/homelab/applications/tailscale-operator.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(application["metadata"]["name"], "tailscale-operator")
        self.assertEqual(application["metadata"]["namespace"], "argocd")
        self.assertEqual(
            application["metadata"]["annotations"][
                "argocd.argoproj.io/sync-wave"
            ],
            "3",
        )
        self.assertEqual(application["spec"]["project"], "platform")
        self.assertEqual(
            application["spec"]["destination"]["namespace"], "tailscale"
        )
        sources = application["spec"]["sources"]
        chart = next(source for source in sources if "chart" in source)
        local = next(source for source in sources if "chart" not in source)
        self.assertEqual(chart["repoURL"], "https://pkgs.tailscale.com/helmcharts")
        self.assertEqual(chart["chart"], "tailscale-operator")
        self.assertEqual(chart["targetRevision"], "1.106.6")
        self.assertEqual(local["path"], "components/tailscale")
        self.assertEqual(local["repoURL"], PLATFORM_REPO_URL)
        self.assertEqual(local["targetRevision"], "main")
        values = yaml.safe_load(chart["helm"]["values"])
        self.assertEqual(
            values["operatorConfig"]["defaultTags"], ["tag:k8s-operator"]
        )
        self.assertEqual(
            values["proxyConfig"]["defaultTags"], "tag:alexandria-platform"
        )
        self.assertEqual(values["apiServerProxyConfig"]["mode"], "false")
        self.assertEqual(
            values["apiServerProxyConfig"]["allowImpersonation"], "false"
        )
        self.assertIs(values["ingressClass"]["enabled"], False)
        self.assertNotIn("oauth", values)

    def test_tailscale_external_secret_uses_explicit_remote_keys(self) -> None:
        secret = yaml.safe_load(
            (ROOT / "components/tailscale/operator-oauth.yaml").read_text(
                encoding="utf-8"
            )
        )
        namespace = yaml.safe_load(
            (ROOT / "components/tailscale/namespace.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(namespace["metadata"]["name"], "tailscale")
        self.assertEqual(secret["metadata"]["name"], "operator-oauth")
        # The chart's operator (wave 0) mounts this Secret and becomes healthy only
        # with it. In a later wave an empty cluster would wait for ever.
        self.assertLess(
            int(secret["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"]), 0
        )
        self.assertEqual(secret["metadata"]["namespace"], "tailscale")
        spec = secret["spec"]
        self.assertEqual(spec["refreshInterval"], "1h0m0s")
        self.assertEqual(spec["refreshPolicy"], "Periodic")
        self.assertEqual(
            spec["secretStoreRef"],
            {"name": "bitwarden-platform", "kind": "ClusterSecretStore"},
        )
        self.assertEqual(
            spec["target"],
            {
                "name": "operator-oauth",
                "creationPolicy": "Owner",
                "deletionPolicy": "Retain",
            },
        )
        self.assertNotIn("dataFrom", spec)
        self.assertEqual(
            spec["data"],
            [
                {
                    "secretKey": "client_id",
                    "remoteRef": {
                        "key": "tailscale.operator-oauth.client_id"
                    },
                },
                {
                    "secretKey": "client_secret",
                    "remoteRef": {
                        "key": "tailscale.operator-oauth.client_secret"
                    },
                },
            ],
        )

    def test_tailscale_namespace_declares_privileged_pod_security_label(self) -> None:
        documents = self.render_component("components/tailscale")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        namespace = by_kind_name[("Namespace", "tailscale")]
        self.assertEqual(
            namespace["metadata"]["labels"],
            {"pod-security.kubernetes.io/enforce": "privileged"},
        )
        self.assertEqual(
            namespace["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
            "Prune=confirm",
        )

    def test_tailscale_rendered_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_tailscale_policy(ROOT), [])

    def test_tailscale_connector_route_policy_passes(self) -> None:
        self.assertEqual(
            self.tailscale_policy_failures("tailscale-connector.yaml"), []
        )

    def tailscale_policy_failures(self, fixture_name: str) -> list[str]:
        target = self.tmp / "components/tailnet-route" / "connector.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            (FIXTURES / fixture_name).read_text(encoding="utf-8"), encoding="utf-8"
        )
        return self.validator.check_tailscale_policy(self.tmp)

    def test_tailscale_connector_other_routes_are_rejected(self) -> None:
        for fixture in (
            "tailscale-connector-wide-route.yaml",
            "tailscale-connector-multiple-routes.yaml",
        ):
            with self.subTest(fixture=fixture):
                joined = "\n".join(self.tailscale_policy_failures(fixture))
                self.assertIn(
                    "Tailscale Connector must advertise only 192.168.0.240/32",
                    joined,
                )

    def test_tailscale_connector_without_route_is_rejected(self) -> None:
        document = self.load_fixture("tailscale-connector.yaml")
        document["spec"] = {"replicas": 2, "tags": ["tag:alexandria-platform"]}
        joined = "\n".join(
            self.validator.check_rendered_documents([document], "fixture")
        )
        self.assertIn(
            "Tailscale Connector must advertise only 192.168.0.240/32", joined
        )

    def test_tailscale_connector_exit_node_is_rejected(self) -> None:
        document = self.load_fixture("tailscale-connector.yaml")
        document["spec"]["exitNode"] = True
        joined = "\n".join(
            self.validator.check_rendered_documents([document], "fixture")
        )
        self.assertIn(
            "Tailscale Connector must not configure an exit node", joined
        )

    def test_validate_repository_all_fails_on_wide_route_fixture(self) -> None:
        root = self.tmp / "repo"
        (root / "scripts").mkdir(parents=True)
        (root / "scripts/validate_repository.py").write_text(
            SCRIPT.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (root / "validation").mkdir()
        (root / "validation/schema-policy.json").write_text(
            (ROOT / "validation/schema-policy.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (root / "validation/catalog.json").write_text(
            json.dumps(
                {
                    "roots": [],
                    "lifecycle_units": [],
                    "workload_bindings": [],
                    "applications": [],
                }
            ),
            encoding="utf-8",
        )
        (root / "validation/ownership.json").write_text(
            json.dumps(
                {
                    "bootstrap": ["test"],
                    "reconciled": [],
                    "resource_claims": {},
                }
            ),
            encoding="utf-8",
        )
        target = root / "components/tailnet-route/connector.yaml"
        target.parent.mkdir(parents=True)
        target.write_text(
            (FIXTURES / "tailscale-connector-wide-route.yaml").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        result = subprocess.run(
            [sys.executable, str(root / "scripts/validate_repository.py"), "all"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "Tailscale Connector must advertise only 192.168.0.240/32",
            result.stderr,
        )

    def test_tailscale_forbidden_rendered_resources_are_rejected(self) -> None:
        cases = (
            (
                "tailscale-connector-wide-route.yaml",
                "must advertise only 192.168.0.240/32",
            ),
            (
                "tailscale-connector-multiple-routes.yaml",
                "must advertise only 192.168.0.240/32",
            ),
            ("tailscale-ingress.yaml", "Tailscale Ingress is forbidden"),
            (
                "tailscale-oauth-secret.yaml",
                "Tailscale OAuth Secret or values must not be rendered",
            ),
        )
        for fixture, expected in cases:
            with self.subTest(fixture=fixture):
                document = self.load_fixture(fixture)
                joined = "\n".join(
                    self.validator.check_rendered_documents([document], fixture)
                )
                self.assertIn(expected, joined)
        ingress = self.load_fixture("tailscale-ingress.yaml")
        ingress["spec"] = {"rules": []}
        ingress["metadata"]["annotations"] = {
            "kubernetes.io/ingress.class": "tailscale"
        }
        joined = "\n".join(
            self.validator.check_rendered_documents([ingress], "fixture")
        )
        self.assertIn("Tailscale Ingress is forbidden", joined)

    def test_tailscale_connector_is_accepted_when_rendered(self) -> None:
        document = self.load_fixture("tailscale-connector.yaml")
        self.assertEqual(
            self.validator.check_rendered_documents([document], "fixture"), []
        )

    def test_tailscale_crd_is_not_a_connector_resource(self) -> None:
        crd = {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "connectors.tailscale.com"},
            "spec": {"names": {"kind": "Connector"}},
        }
        self.assertEqual(
            self.validator.check_rendered_documents([crd], "rendered"), []
        )

    def gateway_policy_failures(self, fixture_name: str) -> list[str]:
        target = self.tmp / "components/gateway" / fixture_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            (FIXTURES / fixture_name).read_text(encoding="utf-8"), encoding="utf-8"
        )
        return self.validator.check_gateway_policy(self.tmp)

    def test_gateway_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_gateway_policy(ROOT), [])

    def test_gateway_negative_fixtures_are_rejected(self) -> None:
        cases = (
            ("gateway-http-listener.yaml", "exactly one HTTPS listener"),
            ("gateway-wrong-address.yaml", "only address 192.168.0.240"),
            ("gateway-wrong-certificate.yaml", "wildcard-apps-tls"),
            ("gateway-unselected-routes.yaml", "gateway-access"),
        )
        for fixture, expected in cases:
            with self.subTest(fixture=fixture):
                joined = "\n".join(self.gateway_policy_failures(fixture))
                self.assertIn(expected, joined)

    def test_second_gateway_is_rejected(self) -> None:
        component = self.tmp / "components/gateway"
        component.mkdir(parents=True, exist_ok=True)
        gateway = (ROOT / "components/gateway/gateway.yaml").read_text(
            encoding="utf-8"
        )
        (component / "gateway.yaml").write_text(gateway, encoding="utf-8")
        (component / "second-gateway.yaml").write_text(gateway, encoding="utf-8")
        joined = "\n".join(self.validator.check_gateway_policy(self.tmp))
        self.assertIn("only one shared Gateway is permitted", joined)

    def test_gateway_package_declares_single_https_listener_and_certificate(self) -> None:
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/gateway.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(application["metadata"]["name"], "gateway")
        self.assertEqual(application["metadata"]["namespace"], "argocd")
        self.assertEqual(
            application["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": "5",
            },
        )
        self.assertEqual(application["spec"]["project"], "platform")
        self.assertEqual(
            application["spec"]["source"],
            {
                "repoURL": PLATFORM_REPO_URL,
                "targetRevision": "main",
                "path": "components/gateway",
            },
        )
        self.assertNotIn("sources", application["spec"])
        self.assertEqual(
            application["spec"]["destination"],
            {
                "server": "https://kubernetes.default.svc",
                "namespace": "platform-gateway",
            },
        )

        result = subprocess.run(
            ["kubectl", "kustomize", "components/gateway"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        documents = [
            document
            for document in yaml.safe_load_all(result.stdout)
            if document is not None
        ]
        self.assertEqual(
            [document["kind"] for document in documents], ["Gateway"]
        )
        gateway = documents[0]
        self.assertEqual(gateway["apiVersion"], "gateway.networking.k8s.io/v1")
        self.assertEqual(
            gateway["metadata"],
            {
                "name": "shared",
                "namespace": "platform-gateway",
                "annotations": {
                    "argocd.argoproj.io/sync-options": "Prune=confirm"
                },
            },
        )
        self.assertEqual(gateway["spec"]["gatewayClassName"], "cilium")
        self.assertEqual(
            gateway["spec"]["addresses"],
            [{"type": "IPAddress", "value": "192.168.0.240"}],
        )
        listeners = gateway["spec"]["listeners"]
        self.assertEqual(len(listeners), 1)
        listener = listeners[0]
        self.assertEqual(
            listener,
            {
                "name": "https",
                "protocol": "HTTPS",
                "port": 443,
                "hostname": "*.apps.justinhayes.me",
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [
                        {"kind": "Secret", "name": "wildcard-apps-tls"}
                    ],
                },
                "allowedRoutes": {
                    "namespaces": {
                        "from": "Selector",
                        "selector": {
                            "matchLabels": {
                                "alexandria.io/gateway-access": "true"
                            }
                        },
                    }
                },
            },
        )
        self.assertEqual(
            [item["port"] for item in listeners if item.get("port") == 80], []
        )
        self.assertNotIn(
            "HTTP", {item.get("protocol") for item in listeners}
        )
        self.assertNotIn("HTTPRoute", {document["kind"] for document in documents})

    def test_private_dns_package_declares_coredns_and_tailscale_service(self) -> None:
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/private-dns.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(application["metadata"]["name"], "private-dns")
        self.assertEqual(
            application["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"],
            "4",
        )
        self.assertEqual(
            application["spec"]["source"],
            {
                "repoURL": PLATFORM_REPO_URL,
                "targetRevision": "main",
                "path": "components/private-dns",
            },
        )
        self.assertEqual(
            application["spec"]["destination"]["namespace"], "platform-dns"
        )

        namespace = yaml.safe_load(
            (ROOT / "components/private-dns/namespace.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(namespace["metadata"]["name"], "platform-dns")

        config = yaml.safe_load(
            (ROOT / "components/private-dns/configmap.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(config["metadata"]["namespace"], "platform-dns")
        corefile = config["data"]["Corefile"]
        self.assertIn("file /etc/coredns/apps.justinhayes.me.zone apps.justinhayes.me", corefile)
        self.assertNotIn("forward", corefile)
        self.assertNotIn("proxy", corefile)
        self.assertNotIn("loop", corefile)
        zone = config["data"]["apps.justinhayes.me.zone"]
        self.assertIn("$TTL 300", zone)
        self.assertIn("*.apps.justinhayes.me. 300 IN A 192.168.0.240", zone)
        self.assertNotIn("AAAA", zone)

        deployment = yaml.safe_load(
            (ROOT / "components/private-dns/deployment.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(deployment["spec"]["replicas"], 2)
        template = deployment["spec"]["template"]["spec"]
        anti_affinity = template["affinity"]["podAntiAffinity"][
            "requiredDuringSchedulingIgnoredDuringExecution"
        ]
        self.assertEqual(anti_affinity[0]["topologyKey"], "kubernetes.io/hostname")
        container = template["containers"][0]
        self.assertEqual(
            container["image"],
            "registry.k8s.io/coredns/coredns:v1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26",
        )
        self.assertEqual(
            {(port["containerPort"], port["protocol"]) for port in container["ports"]},
            {(53, "UDP"), (53, "TCP")},
        )

        service = yaml.safe_load(
            (ROOT / "components/private-dns/service.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(service["metadata"]["namespace"], "platform-dns")
        self.assertEqual(service["metadata"]["annotations"]["tailscale.com/hostname"], "private-dns")
        self.assertEqual(
            service["metadata"]["annotations"]["tailscale.com/proxy-group"],
            "private-dns",
        )
        self.assertEqual(
            service["metadata"]["annotations"]["tailscale.com/tags"],
            "tag:alexandria-platform",
        )
        self.assertEqual(service["spec"]["type"], "LoadBalancer")
        self.assertEqual(service["spec"]["loadBalancerClass"], "tailscale")
        self.assertIs(service["spec"]["allocateLoadBalancerNodePorts"], False)
        self.assertEqual(
            {(port["port"], port["protocol"]) for port in service["spec"]["ports"]},
            {(53, "UDP"), (53, "TCP")},
        )

        proxy_group = yaml.safe_load(
            (ROOT / "components/private-dns/proxygroup.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(proxy_group["apiVersion"], "tailscale.com/v1alpha1")
        self.assertEqual(proxy_group["kind"], "ProxyGroup")
        self.assertEqual(proxy_group["metadata"]["name"], "private-dns")
        self.assertNotIn("namespace", proxy_group["metadata"])
        self.assertEqual(
            proxy_group["spec"],
            {
                "type": "ingress",
                "replicas": 2,
                "tags": ["tag:alexandria-platform"],
                "proxyClass": "private-dns",
            },
        )
        proxy_class = yaml.safe_load(
            (ROOT / "components/private-dns/proxyclass.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(proxy_class["apiVersion"], "tailscale.com/v1alpha1")
        self.assertEqual(proxy_class["kind"], "ProxyClass")
        self.assertEqual(proxy_class["metadata"], {"name": "private-dns"})
        self.assertEqual(
            proxy_class["spec"],
            {
                "statefulSet": {
                    "pod": {
                        "affinity": {
                            "podAntiAffinity": {
                                "requiredDuringSchedulingIgnoredDuringExecution": [
                                    {
                                        "labelSelector": {
                                            "matchLabels": {
                                                "tailscale.com/parent-resource": "private-dns",
                                                "tailscale.com/parent-resource-type": "proxygroup",
                                            }
                                        },
                                        "topologyKey": "kubernetes.io/hostname",
                                    }
                                ]
                            }
                        }
                    }
                }
            },
        )
        rendered = self.render_component("components/private-dns")
        self.assertEqual(
            {(doc["kind"], doc["metadata"]["name"]) for doc in rendered},
            {
                ("Namespace", "platform-dns"),
                ("ConfigMap", "private-dns"),
                ("Deployment", "private-dns"),
                ("Service", "private-dns"),
                ("ProxyClass", "private-dns"),
                ("ProxyGroup", "private-dns"),
            },
        )

    def test_platform_project_allows_private_dns_destination_and_proxy_group(self) -> None:
        project = next(
            document
            for document in yaml.safe_load_all(
                (
                    ROOT / "clusters/homelab/bootstrap/projects.yaml"
                ).read_text(encoding="utf-8")
            )
            if isinstance(document, dict) and document["metadata"]["name"] == "platform"
        )
        self.assertIn(
            {"namespace": "platform-dns", "server": "https://kubernetes.default.svc"},
            project["spec"]["destinations"],
        )
        self.assertIn(
            {"group": "tailscale.com", "kind": "ProxyGroup"},
            project["spec"]["clusterResourceWhitelist"],
        )
        self.assertIn(
            {"group": "tailscale.com", "kind": "Connector"},
            project["spec"]["clusterResourceWhitelist"],
        )
        self.assertIn(
            {"group": "tailscale.com", "kind": "ProxyClass"},
            project["spec"]["clusterResourceWhitelist"],
        )

    def test_tailnet_route_package_declares_connector_and_spread(self) -> None:
        application = yaml.safe_load(
            (
                ROOT / "clusters/homelab/applications/tailnet-route.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(application["metadata"]["name"], "tailnet-route")
        self.assertEqual(application["metadata"]["namespace"], "argocd")
        self.assertEqual(
            application["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": "6",
            },
        )
        self.assertEqual(application["spec"]["project"], "platform")
        self.assertEqual(
            application["spec"]["source"],
            {
                "repoURL": PLATFORM_REPO_URL,
                "targetRevision": "main",
                "path": "components/tailnet-route",
            },
        )
        self.assertNotIn("sources", application["spec"])
        self.assertEqual(
            application["spec"]["destination"],
            {
                "server": "https://kubernetes.default.svc",
                "namespace": "tailscale",
            },
        )

        connector = yaml.safe_load(
            (ROOT / "components/tailnet-route/connector.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(connector["apiVersion"], "tailscale.com/v1alpha1")
        self.assertEqual(connector["kind"], "Connector")
        self.assertEqual(connector["metadata"], {"name": "gateway-route"})
        self.assertEqual(
            connector["spec"],
            {
                "replicas": 2,
                "hostnamePrefix": "gateway-route",
                "tags": ["tag:alexandria-platform"],
                "proxyClass": "gateway-route",
                "subnetRouter": {
                    "advertiseRoutes": ["192.168.0.240/32"]
                },
            },
        )

        proxy_class = yaml.safe_load(
            (ROOT / "components/tailnet-route/proxyclass.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(proxy_class["apiVersion"], "tailscale.com/v1alpha1")
        self.assertEqual(proxy_class["kind"], "ProxyClass")
        self.assertEqual(proxy_class["metadata"], {"name": "gateway-route"})
        self.assertEqual(
            proxy_class["spec"],
            {
                "statefulSet": {
                    "pod": {
                        "affinity": {
                            "podAntiAffinity": {
                                "requiredDuringSchedulingIgnoredDuringExecution": [
                                    {
                                        "labelSelector": {
                                            "matchLabels": {
                                                "tailscale.com/parent-resource": "gateway-route",
                                                "tailscale.com/parent-resource-type": "connector",
                                            }
                                        },
                                        "topologyKey": "kubernetes.io/hostname",
                                    }
                                ]
                            }
                        }
                    }
                }
            },
        )

        result = subprocess.run(
            ["kubectl", "kustomize", "components/tailnet-route"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        documents = [
            document
            for document in yaml.safe_load_all(result.stdout)
            if document is not None
        ]
        self.assertEqual(
            [(document["kind"], document["metadata"]["name"]) for document in documents],
            [
                ("Connector", "gateway-route"),
                ("ProxyClass", "gateway-route"),
            ],
        )
        self.assertNotIn("Ingress", {document["kind"] for document in documents})

    def test_platform_smoke_workload_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_workload_policy(ROOT), [])

    def render_component(self, path: str) -> list[dict]:
        result = subprocess.run(
            ["kubectl", "kustomize", path],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return [
            document
            for document in yaml.safe_load_all(result.stdout)
            if document is not None
        ]

    def render_application_chart(self, name: str) -> list[dict]:
        application = yaml.safe_load(
            (
                ROOT / f"clusters/homelab/applications/{name}.yaml"
            ).read_text(encoding="utf-8")
        )
        chart_source = next(
            source for source in application["spec"]["sources"] if "chart" in source
        )
        command = [
            "helm",
            "template",
            chart_source["helm"]["releaseName"],
            chart_source["chart"],
            "--repo",
            chart_source["repoURL"],
            "--version",
            chart_source["targetRevision"],
            "--namespace",
            application["spec"]["destination"]["namespace"],
            "--include-crds",
        ]
        with tempfile.TemporaryDirectory() as temp:
            values_path = Path(temp) / "values.yaml"
            values_path.write_text(chart_source["helm"]["values"], encoding="utf-8")
            command.extend(["--values", str(values_path)])
            result = subprocess.run(
                command,
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        return [
            document
            for document in yaml.load_all(
                result.stdout, Loader=load_renderer().ValueSafeLoader
            )
            if document is not None
        ]

    def test_mouseion_boundary_package_declares_exact_guardrails(self) -> None:
        documents = self.render_component("components/mouseion-boundary")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertEqual(len(documents), 19)
        self.assertEqual(
            set(by_kind_name),
            {
                ("Namespace", "mouseion"),
                ("ResourceQuota", "mouseion"),
                ("LimitRange", "mouseion"),
                ("ServiceAccount", "mouseion"),
                ("ConfigMap", "alexandria-ca"),
                ("PersistentVolumeClaim", "mouseion-stanza"),
                ("PersistentVolumeClaim", "mouseion-huggingface"),
                ("ExternalSecret", "mouseion-database"),
                ("ExternalSecret", "mouseion-object-store"),
                ("ExternalSecret", "mouseion-llm"),
                ("CiliumNetworkPolicy", "default-deny"),
                *(("CiliumNetworkPolicy", name) for name in MOUSEION_ALLOW_POLICIES),
            },
        )
        namespace = by_kind_name[("Namespace", "mouseion")]
        self.assertEqual(
            namespace["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": "-1",
            },
        )
        self.assertEqual(
            namespace["metadata"]["labels"],
            {
                "alexandria.io/tenancy": "workload",
                "alexandria.io/workload": "mouseion",
                "alexandria.io/lifecycle": "active",
                "alexandria.io/gateway-access": "true",
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/enforce-version": "v1.36",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/audit-version": "v1.36",
                "pod-security.kubernetes.io/warn": "restricted",
                "pod-security.kubernetes.io/warn-version": "v1.36",
            },
        )
        for key, document in by_kind_name.items():
            if key[0] != "Namespace":
                self.assertEqual(document["metadata"]["namespace"], "mouseion", key)
        self.assertEqual(
            by_kind_name[("ResourceQuota", "mouseion")]["spec"],
            {
                "hard": {
                    "pods": "30",
                    "services": "10",
                    "configmaps": "20",
                    "secrets": "20",
                    "count/jobs.batch": "20",
                    "persistentvolumeclaims": "2",
                    "requests.storage": "15Gi",
                    "requests.cpu": "6",
                    "requests.memory": "12Gi",
                    "requests.ephemeral-storage": "10Gi",
                    "limits.cpu": "10",
                    "limits.memory": "18Gi",
                    "limits.ephemeral-storage": "30Gi",
                }
            },
        )
        self.assertEqual(
            by_kind_name[("LimitRange", "mouseion")]["spec"]["limits"],
            [
                {
                    "type": "Container",
                    "defaultRequest": {
                        "cpu": "100m",
                        "memory": "128Mi",
                        "ephemeral-storage": "256Mi",
                    },
                    "default": {
                        "cpu": "1",
                        "memory": "1Gi",
                        "ephemeral-storage": "2Gi",
                    },
                    "max": {
                        "cpu": "4",
                        "memory": "8Gi",
                        "ephemeral-storage": "10Gi",
                    },
                }
            ],
        )
        self.assertIs(
            by_kind_name[("ServiceAccount", "mouseion")][
                "automountServiceAccountToken"
            ],
            False,
        )
        self.assertEqual(
            by_kind_name[("CiliumNetworkPolicy", "default-deny")]["spec"],
            {"endpointSelector": {}, "ingress": [{}], "egress": [{}]},
        )

    def test_mouseion_boundary_allows_exactly_the_mouseion_connections(self) -> None:
        policies = {
            document["metadata"]["name"]: document["spec"]
            for document in self.render_component("components/mouseion-boundary")
            if document["kind"] == "CiliumNetworkPolicy"
        }
        del policies["default-deny"]
        self.assertEqual(policies, MOUSEION_ALLOW_POLICIES)

    def test_mouseion_boundary_publishes_the_platform_ca(self) -> None:
        documents = self.render_component("components/mouseion-boundary")
        config = next(d for d in documents if d["kind"] == "ConfigMap")
        self.assertEqual(config["metadata"]["namespace"], "mouseion")
        self.assertEqual(set(config["data"]), {"ca.crt"})
        der = ssl.PEM_cert_to_DER_cert(config["data"]["ca.crt"])
        self.assertEqual(hashlib.sha256(der).hexdigest(), MOUSEION_CA_SHA256)

    def test_mouseion_values_bind_the_host_aliases_and_ca(self) -> None:
        values = yaml.safe_load(
            (ROOT / "workloads/mouseion/values.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(
            values["web"]["hostAliases"],
            [
                {
                    "ip": "192.168.0.15",
                    "hostnames": ["postgres.infra.justinhayes.me"],
                },
                {"ip": "192.168.0.16", "hostnames": ["s3.infra.justinhayes.me"]},
            ],
        )
        self.assertEqual(values["web"]["caConfigMapName"], "alexandria-ca")
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        self.assertEqual(catalog["workload_bindings"], ["workloads/mouseion"])

    def test_mouseion_values_are_chart_inputs_not_kubernetes_resources(self) -> None:
        target = self.tmp / "workloads/mouseion/values.yaml"
        target.parent.mkdir(parents=True)
        target.write_text("web: {}\n", encoding="utf-8")
        (self.tmp / "validation").mkdir()
        (self.tmp / "validation/schema-policy.json").write_text(
            '{"schemas": {}}', encoding="utf-8"
        )
        self.assertEqual(self.validator.check_yaml_documents(self.tmp), [])
        self.assertEqual(self.validator.check_schema_policy(self.tmp), [])
        elsewhere = self.tmp / "workloads/other/values.yaml"
        elsewhere.parent.mkdir(parents=True)
        elsewhere.write_text("web: {}\n", encoding="utf-8")
        self.assertNotEqual(self.validator.check_yaml_documents(self.tmp), [])

    def mouseion_bindings_root(self, name: str) -> Path:
        root = self.tmp / name
        for relative in ("components/mouseion-boundary", "workloads/mouseion"):
            shutil.copytree(ROOT / relative, root / relative)
        return root

    def test_mouseion_bindings_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_mouseion_bindings(ROOT), [])

    def test_mouseion_bindings_policy_rejects_extra_and_widened_rules(self) -> None:
        cases = (
            (
                "mouseion-policy-extra.yaml",
                "components/mouseion-boundary/extra.yaml",
                "CiliumNetworkPolicy mouseion/allow-web-egress-to-openai is not allowed",
            ),
            (
                "mouseion-policy-broad.yaml",
                "components/mouseion-boundary/fqdn-egress.yaml",
                "CiliumNetworkPolicy mouseion/allow-web-egress-to-classical-hosts differs",
            ),
            (
                "mouseion-values-wrong-alias.yaml",
                "workloads/mouseion/values.yaml",
                "web.hostAliases must map",
            ),
        )
        for fixture, relative, expected in cases:
            with self.subTest(fixture=fixture):
                root = self.mouseion_bindings_root(fixture)
                (root / relative).write_text(
                    (FIXTURES / fixture).read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
                joined = "\n".join(self.validator.check_mouseion_bindings(root))
                self.assertIn(expected, joined)

    def test_mouseion_bindings_policy_rejects_one_more_allowed_host(self) -> None:
        for name, relative, old, new, expected in (
            (
                "web-dns",
                "components/mouseion-boundary/dns-egress.yaml",
                "              - matchName: api.openai.com\n",
                "              - matchName: api.openai.com\n"
                "              - matchName: example.com\n",
                "CiliumNetworkPolicy mouseion/allow-web-dns-egress differs",
            ),
            (
                "web-fqdn",
                "components/mouseion-boundary/fqdn-egress.yaml",
                "        - matchName: api.openai.com\n",
                "        - matchName: api.openai.com\n"
                "        - matchName: example.com\n",
                "CiliumNetworkPolicy mouseion/"
                "allow-web-egress-to-classical-hosts differs",
            ),
        ):
            with self.subTest(case=name):
                root = self.mouseion_bindings_root(name)
                path = root / relative
                text = path.read_text(encoding="utf-8")
                self.assertEqual(text.count(old), 1)
                path.write_text(text.replace(old, new), encoding="utf-8")
                self.assertIn(
                    expected,
                    "\n".join(self.validator.check_mouseion_bindings(root)),
                )

    def test_mouseion_bindings_policy_requires_exact_dns_names(self) -> None:
        relative = "components/mouseion-boundary/dns-egress.yaml"
        web_line = "              - matchName: api.openai.com\n"
        nlp_line = "              - matchName: huggingface.co\n"
        cluster_line = '              - matchPattern: "**.cluster.local"\n'
        web_tail = web_line + cluster_line
        cases = (
            ("web-extra", "web", web_line, web_line + nlp_line),
            ("web-missing", "web", web_line, ""),
            ("web-pattern", "web", web_line, '              - matchPattern: "*"\n'),
            ("nlp-extra", "nlp", nlp_line, nlp_line + web_line),
            ("nlp-missing", "nlp", nlp_line, ""),
            ("web-no-cluster", "web", web_tail, web_line),
            (
                "web-one-label-cluster",
                "web",
                web_tail,
                web_line + cluster_line.replace("**", "*"),
            ),
        )
        for name, component, old, new in cases:
            with self.subTest(case=name):
                root = self.mouseion_bindings_root(name)
                text = (root / relative).read_text(encoding="utf-8")
                self.assertEqual(text.count(old), 1)
                (root / relative).write_text(
                    text.replace(old, new), encoding="utf-8"
                )
                self.assertIn(
                    f"CiliumNetworkPolicy mouseion/allow-{component}-dns-egress differs",
                    "\n".join(self.validator.check_mouseion_bindings(root)),
                )

    def test_mouseion_bindings_policy_rejects_misplaced_or_wrong_version_objects(
        self,
    ) -> None:
        root = self.mouseion_bindings_root("misplaced")
        boundary = root / "components/mouseion-boundary"
        (root / "components/other").mkdir()
        (boundary / "web-to-nlp.yaml").rename(root / "components/other/web-to-nlp.yaml")
        gateway = boundary / "allow-gateway-to-web.yaml"
        gateway.write_text(
            gateway.read_text(encoding="utf-8").replace(
                "cilium.io/v2", "cilium.io/v2alpha1"
            ),
            encoding="utf-8",
        )
        joined = "\n".join(self.validator.check_mouseion_bindings(root))
        for expected in (
            "components/other/web-to-nlp.yaml: CiliumNetworkPolicy "
            "mouseion/allow-web-egress-to-nlp must be in components/mouseion-boundary",
            "mouseion/allow-gateway-to-web differs from the allowed rules",
        ):
            self.assertIn(expected, joined)

    def test_mouseion_bindings_policy_rejects_missing_objects_and_names(self) -> None:
        root = self.mouseion_bindings_root("missing-rule")
        (root / "components/mouseion-boundary/web-to-nlp.yaml").unlink()
        (root / "components/mouseion-boundary/alexandria-ca.yaml").unlink()
        values = root / "workloads/mouseion/values.yaml"
        values.write_text(
            values.read_text(encoding="utf-8").replace(
                "caConfigMapName: alexandria-ca", "caConfigMapName: other"
            ),
            encoding="utf-8",
        )
        joined = "\n".join(self.validator.check_mouseion_bindings(root))
        for expected in (
            "mouseion/allow-web-egress-to-nlp must be declared exactly once",
            "mouseion/allow-nlp-ingress-from-web must be declared exactly once",
            "ConfigMap mouseion/alexandria-ca must be declared exactly once",
            "web.caConfigMapName must be alexandria-ca",
        ):
            self.assertIn(expected, joined)

    def repository_copy(self, name: str) -> Path:
        root = self.tmp / name
        shutil.copytree(
            ROOT, root, ignore=shutil.ignore_patterns(".git", "__pycache__")
        )
        return root

    def validate_all(self, root: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(root / "scripts/validate_repository.py"), "all"],
            capture_output=True,
            text=True,
            check=False,
        )

    def git_commit(self, repo: Path, message: str) -> str:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.com",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.com",
        }
        subprocess.run(
            ["git", "add", "-A"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(
            ["git", "commit", "-q", "-m", message],
            cwd=repo,
            check=True,
            capture_output=True,
            env=env,
        )
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def updater_repo(self, name: str) -> tuple[Path, str]:
        repo = self.tmp / name
        for relative in (
            "clusters/homelab/applications/mouseion.yaml",
            "clusters/homelab/applications/access.yaml",
            "validation/catalog.json",
            "workloads/mouseion/release.yaml",
            "workloads/mouseion/values.yaml",
            ".github/workflows/validate.yml",
        ):
            target = repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        subprocess.run(
            ["git", "init", "-q"], cwd=repo, check=True, capture_output=True
        )
        base = self.git_commit(repo, "base")
        return repo, base

    def run_updater_diff(
        self, repo: Path, base: str
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/validate_repository.py"),
                "updater-diff",
                base,
            ],
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_mouseion_release_pins_the_published_release(self) -> None:
        release = yaml.safe_load(
            (ROOT / "workloads/mouseion/release.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(release, MOUSEION_RELEASE)
        self.assertIn(release["follow"], {"main", "hold"})
        values = yaml.safe_load(
            (ROOT / "workloads/mouseion/values.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(self.validator.check_mouseion_release(ROOT), [])
        self.assertTrue(values["web"]["objectStore"]["accessKeyId"])
        self.assertEqual(values["nlp"]["languages"], ["de", "it", "el", "fr"])
        self.assertEqual(
            values["web"]["publicUrl"], "https://mouseion.apps.justinhayes.me"
        )
        self.assertEqual(
            values["web"]["llm"],
            {
                "enabled": True,
                "model": "gpt-5.6-luna",
                "baseUrl": "",
                "timeout": "",
                "reasoningEffort": "low",
                "idiomReasoningEffort": "medium",
                "supportsReasoningEffort": True,
                "idiomCardLanguages": "",
                "apiKeySecretName": "mouseion-llm",
                "apiKeySecretKey": "api-key",
            },
        )

    def test_all_rejects_a_digest_in_values_and_an_over_quota_value(self) -> None:
        control = self.validate_all(self.repository_copy("control"))
        self.assertEqual(control.returncode, 0, control.stderr)
        for case, old, new, expected in (
            (
                "web-digest",
                "web:\n  publicUrl:",
                "web:\n  image:\n    digest: "
                + MOUSEION_RELEASE["web"]["digest"]
                + "\n  publicUrl:",
                "web.image must not be set",
            ),
            # With web's default, this request exceeds the 10Gi aggregate.
            (
                "over-quota",
                "ephemeral-storage: 2Gi",
                "ephemeral-storage: 10Gi",
                "requests.ephemeral-storage exceeds ResourceQuota mouseion",
            ),
        ):
            with self.subTest(case=case):
                root = self.repository_copy(case)
                values = root / "workloads/mouseion/values.yaml"
                text = values.read_text(encoding="utf-8")
                self.assertIn(old, text)
                values.write_text(text.replace(old, new, 1), encoding="utf-8")
                result = self.validate_all(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

    def mouseion_release_failures(self, file: str, old: str, new: str) -> str:
        root = self.tmp / "release"
        shutil.rmtree(root, ignore_errors=True)
        for relative in (
            "components/mouseion-boundary",
            "workloads/mouseion",
            "clusters/homelab/bootstrap",
        ):
            shutil.copytree(ROOT / relative, root / relative)
        target = root / "workloads/mouseion" / file
        text = target.read_text(encoding="utf-8")
        self.assertIn(old, text)
        target.write_text(text.replace(old, new, 1), encoding="utf-8")
        return "\n".join(self.validator.check_mouseion_release(root))

    def test_mouseion_release_rejects_wrong_pins_and_references(self) -> None:
        web = MOUSEION_RELEASE["web"]["digest"]
        nlp = MOUSEION_RELEASE["nlp"]["digest"]
        dictionary = MOUSEION_RELEASE["dictionary"]["digest"]
        version = MOUSEION_RELEASE["chart"]["version"]
        follow = MOUSEION_RELEASE["follow"]
        for file, old, new, expected in (
            (
                "release.yaml",
                f'"{version}"',
                f'"^{version}"',
                "chart.version must be exact",
            ),
            ("release.yaml", web, "latest", "web.digest must be a sha256 digest"),
            ("release.yaml", "nlp:", "extra: {}\nnlp:", "must hold exactly"),
            ("release.yaml", f"follow: {follow}\n", "", "must hold exactly follow"),
            ("release.yaml", f"follow: {follow}", "follow: other", "follow must be main or hold"),
            (
                "values.yaml",
                "web:\n  publicUrl:",
                f"web:\n  image:\n    digest: {web}\n  publicUrl:",
                "web.image must not be set",
            ),
            (
                "values.yaml",
                "nlp:\n  resources:",
                f"nlp:\n  image:\n    digest: {nlp}\n  resources:",
                "nlp.image must not be set",
            ),
            (
                "values.yaml",
                "web:\n  publicUrl:",
                "web:\n  image: {}\n  publicUrl:",
                "web.image must not be set",
            ),
            (
                "values.yaml",
                "nlp:\n  resources:",
                "nlp:\n  image: null\n  resources:",
                "nlp.image must not be set",
            ),
            (
                "values.yaml",
                f"digest: {dictionary}",
                "digest: " + "sha256:" + "1" * 64,
                "dictionary.image must be exactly the digest that release.yaml pins",
            ),
            (
                "values.yaml",
                "enabled: true",
                "enabled: false",
                "web.llm.enabled must be True",
            ),
            (
                "values.yaml",
                "apiKeySecretName: mouseion-llm",
                "apiKeySecretName: other",
                "web.llm.apiKeySecretName must be mouseion-llm",
            ),
            (
                "values.yaml",
                "apiKeySecretKey: api-key",
                "apiKeySecretKey: other",
                "web.llm.apiKeySecretKey must be api-key",
            ),
            (
                "values.yaml",
                "passwordSecretName: mouseion-database",
                "passwordSecretName: other",
                "web.database.passwordSecretName must be mouseion-database",
            ),
            (
                "values.yaml",
                "stanzaClaimName: mouseion-stanza",
                "stanzaClaimName: other",
                "nlp.stanzaClaimName must be mouseion-stanza",
            ),
            (
                "values.yaml",
                "host: postgres.infra.justinhayes.me",
                "host: other.infra.justinhayes.me",
                "web.database.host must be postgres.infra.justinhayes.me",
            ),
            (
                "values.yaml",
                "endpoint: https://s3.infra.justinhayes.me",
                "endpoint: http://s3.infra.justinhayes.me",
                "web.objectStore.endpoint must be https://s3.infra.justinhayes.me",
            ),
            (
                "values.yaml",
                "serviceAccountName: mouseion",
                "serviceAccountName: default",
                "serviceAccountName must be mouseion",
            ),
            ("values.yaml", 'cpu: "4"', 'cpu: "5"', "exceeds the LimitRange maximum"),
            ("values.yaml", 'cpu: "4"', "cpu: 4.5", "exceeds the LimitRange maximum"),
            ("values.yaml", "cpu: 500m", "cpu: nonsense", "is not a quantity"),
            (
                "values.yaml",
                "memory: 5Gi",
                "memory: 6Gi",
                "nlp.resources.limits.memory must not exceed 5Gi",
            ),
            (
                "values.yaml",
                "memory: 5Gi",
                "memory: 4Gi",
                "nlp.resources.limits.memory must be 5Gi",
            ),
            (
                "values.yaml",
                "memory: 3Gi",
                "memory: 4Gi",
                "nlp.resources.requests.memory must not exceed 3Gi",
            ),
            (
                "values.yaml",
                "memory: 3Gi",
                "memory: 2Gi",
                "nlp.resources.requests.memory must be 3Gi",
            ),
            (
                "values.yaml",
                "memory: 3Gi",
                "memory: small",
                "nlp.resources.requests.memory must be a quantity",
            ),
            (
                "values.yaml",
                "      memory: 3Gi\n",
                "",
                "nlp.resources.requests.memory must be a quantity",
            ),
            (
                "values.yaml",
                "      memory: 5Gi\n",
                "",
                "nlp.resources.limits.memory must be a quantity",
            ),
        ):
            with self.subTest(new=new):
                self.assertIn(expected, self.mouseion_release_failures(file, old, new))

    def test_updater_diff_allows_only_the_six_pin_values(self) -> None:
        repo, base = self.updater_repo("updater-pins")
        release_path = repo / "workloads/mouseion/release.yaml"
        release = yaml.safe_load(release_path.read_text(encoding="utf-8"))
        new_version = (
            "9.9.9" if release["chart"]["version"] != "9.9.9" else "9.9.8"
        )
        new_chart_digest = "sha256:" + "1" * 64
        new_web_digest = "sha256:" + "2" * 64
        new_nlp_digest = "sha256:" + "3" * 64
        release_text = release_path.read_text(encoding="utf-8")
        for old, new in (
            (
                f'  version: "{release["chart"]["version"]}"',
                f'  version: "{new_version}"',
            ),
            (release["chart"]["digest"], new_chart_digest),
            (release["web"]["digest"], new_web_digest),
            (release["nlp"]["digest"], new_nlp_digest),
        ):
            self.assertIn(old, release_text)
            release_text = release_text.replace(old, new, 1)
        release_path.write_text(release_text, encoding="utf-8")
        application_path = repo / "clusters/homelab/applications/mouseion.yaml"
        application_text = application_path.read_text(encoding="utf-8")
        old_revision = f'targetRevision: "{release["chart"]["version"]}"'
        self.assertIn(old_revision, application_text)
        application_path.write_text(
            application_text.replace(
                old_revision, f'targetRevision: "{new_version}"', 1
            ),
            encoding="utf-8",
        )
        catalog_path = repo / "validation/catalog.json"
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        for entry in catalog["applications"]:
            if entry.get("name") == "mouseion":
                entry["chart"]["version"] = new_version
        catalog_path.write_text(
            json.dumps(catalog, indent=2) + "\n", encoding="utf-8"
        )
        self.git_commit(repo, "pins")
        result = self.run_updater_diff(repo, base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_updater_diff_allows_a_comment_only_change(self) -> None:
        repo, base = self.updater_repo("updater-comment")
        for relative in (
            "workloads/mouseion/release.yaml",
            "clusters/homelab/applications/mouseion.yaml",
        ):
            path = repo / relative
            path.write_text(
                "# comment-only edit\n" + path.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        self.git_commit(repo, "comment")
        result = self.run_updater_diff(repo, base)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_updater_diff_refuses_changes_outside_the_pins(self) -> None:
        def change_follow(repo: Path) -> None:
            path = repo / "workloads/mouseion/release.yaml"
            follow = yaml.safe_load(path.read_text(encoding="utf-8"))["follow"]
            other = "main" if follow == "hold" else "hold"
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    f"follow: {follow}", f"follow: {other}", 1
                ),
                encoding="utf-8",
            )

        def change_dictionary_version(repo: Path) -> None:
            path = repo / "workloads/mouseion/release.yaml"
            dictionary = yaml.safe_load(path.read_text(encoding="utf-8"))[
                "dictionary"
            ]
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    f'  version: "{dictionary["version"]}"',
                    '  version: "99-2099-01-01"',
                    1,
                ),
                encoding="utf-8",
            )

        def change_dictionary_digest(repo: Path) -> None:
            path = repo / "workloads/mouseion/release.yaml"
            dictionary = yaml.safe_load(path.read_text(encoding="utf-8"))[
                "dictionary"
            ]
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    dictionary["digest"], "sha256:" + "4" * 64, 1
                ),
                encoding="utf-8",
            )

        def change_values(repo: Path) -> None:
            path = repo / "workloads/mouseion/values.yaml"
            path.write_text(
                path.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8"
            )

        def change_other_application(repo: Path) -> None:
            path = repo / "clusters/homelab/applications/access.yaml"
            path.write_text(
                path.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8"
            )

        def change_other_catalog_entry(repo: Path) -> None:
            path = repo / "validation/catalog.json"
            catalog = json.loads(path.read_text(encoding="utf-8"))
            for entry in catalog["applications"]:
                if entry.get("name") != "mouseion" and "chart" in entry:
                    entry["chart"]["version"] = "v9.9.9"
                    break
            path.write_text(
                json.dumps(catalog, indent=2) + "\n", encoding="utf-8"
            )

        def change_local_source_revision(repo: Path) -> None:
            path = repo / "clusters/homelab/applications/mouseion.yaml"
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    "targetRevision: main", "targetRevision: other", 1
                ),
                encoding="utf-8",
            )

        def change_workflow(repo: Path) -> None:
            path = repo / ".github/workflows/validate.yml"
            path.write_text(
                path.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8"
            )

        def change_mode(repo: Path) -> None:
            os.chmod(repo / "workloads/mouseion/release.yaml", 0o755)

        def change_file_type(repo: Path) -> None:
            path = repo / "workloads/mouseion/release.yaml"
            path.unlink()
            path.symlink_to("values.yaml")

        def delete_allowed_file(repo: Path) -> None:
            (repo / "workloads/mouseion/release.yaml").unlink()

        def add_file(repo: Path) -> None:
            (repo / "workloads/mouseion/extra.yaml").write_text(
                "extra: true\n", encoding="utf-8"
            )

        def break_release_yaml(repo: Path) -> None:
            (repo / "workloads/mouseion/release.yaml").write_text(
                "chart: [\n", encoding="utf-8"
            )

        def break_catalog_json(repo: Path) -> None:
            (repo / "validation/catalog.json").write_text(
                "{", encoding="utf-8"
            )

        for case, mutate, expected in (
            (
                "follow",
                change_follow,
                "workloads/mouseion/release.yaml: updater may change only "
                "the pin values (follow differs)",
            ),
            (
                "dictionary-version",
                change_dictionary_version,
                "dictionary.version differs",
            ),
            (
                "dictionary-digest",
                change_dictionary_digest,
                "dictionary.digest differs",
            ),
            (
                "values",
                change_values,
                "workloads/mouseion/values.yaml: updater may change only "
                "the pin values",
            ),
            (
                "other-application",
                change_other_application,
                "clusters/homelab/applications/access.yaml: updater may change "
                "only the pin values",
            ),
            (
                "other-catalog-entry",
                change_other_catalog_entry,
                "chart.version differs",
            ),
            (
                "local-source",
                change_local_source_revision,
                "targetRevision differs",
            ),
            (
                "workflow",
                change_workflow,
                ".github/workflows/validate.yml: updater may change only "
                "the pin values",
            ),
            (
                "mode-change",
                change_mode,
                "workloads/mouseion/release.yaml: updater may not change file "
                "mode or type",
            ),
            (
                "type-change",
                change_file_type,
                "workloads/mouseion/release.yaml: updater may not change file "
                "mode or type",
            ),
            (
                "deleted-file",
                delete_allowed_file,
                "workloads/mouseion/release.yaml: missing from HEAD version",
            ),
            (
                "new-file",
                add_file,
                "workloads/mouseion/extra.yaml: updater may change only "
                "the pin values",
            ),
            (
                "broken-release",
                break_release_yaml,
                "workloads/mouseion/release.yaml: invalid YAML/JSON",
            ),
            (
                "broken-catalog",
                break_catalog_json,
                "validation/catalog.json: invalid YAML/JSON",
            ),
        ):
            with self.subTest(case=case):
                repo, base = self.updater_repo(f"updater-{case}")
                mutate(repo)
                self.git_commit(repo, case)
                result = self.run_updater_diff(repo, base)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

    def test_updater_diff_requires_a_base_revision(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "updater-diff"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("updater-diff requires a base revision", result.stderr)

    def test_a_pin_only_change_passes_validator_and_pin_tests(self) -> None:
        root = self.repository_copy("changed-pins")
        release = mouseion_release(root)
        new_version = (
            "9.9.9" if release["chart"]["version"] != "9.9.9" else "9.9.8"
        )
        new_digests = {
            "chart": "sha256:" + "1" * 64,
            "web": "sha256:" + "2" * 64,
            "nlp": "sha256:" + "3" * 64,
        }
        release_path = root / "workloads/mouseion/release.yaml"
        release_text = release_path.read_text(encoding="utf-8")
        for old, new in (
            (
                f'  version: "{release["chart"]["version"]}"',
                f'  version: "{new_version}"',
            ),
            (release["chart"]["digest"], new_digests["chart"]),
            (release["web"]["digest"], new_digests["web"]),
            (release["nlp"]["digest"], new_digests["nlp"]),
        ):
            self.assertIn(old, release_text)
            release_text = release_text.replace(old, new, 1)
        release_path.write_text(release_text, encoding="utf-8")
        application_path = root / "clusters/homelab/applications/mouseion.yaml"
        application_text = application_path.read_text(encoding="utf-8")
        old_revision = f'targetRevision: "{release["chart"]["version"]}"'
        self.assertIn(old_revision, application_text)
        application_path.write_text(
            application_text.replace(
                old_revision, f'targetRevision: "{new_version}"', 1
            ),
            encoding="utf-8",
        )
        catalog_path = root / "validation/catalog.json"
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        for entry in catalog["applications"]:
            if entry.get("name") == "mouseion":
                entry["chart"]["version"] = new_version
        catalog_path.write_text(
            json.dumps(catalog, indent=2) + "\n", encoding="utf-8"
        )
        result = self.validate_all(root)
        self.assertEqual(result.returncode, 0, result.stderr)
        pin_tests = [
            "tests.test_validate_repository.PlatformRepositoryValidationTests."
            + name
            for name in (
                "test_mouseion_release_pins_the_published_release",
                "test_mouseion_release_rejects_wrong_pins_and_references",
                "test_mouseion_activation_declares_application_route_and_catalog",
                "test_mouseion_chart_checks_accept_the_rendered_shape",
                "test_readme_package_table_matches_catalog",
            )
        ]
        unit = subprocess.run(
            [sys.executable, "-m", "unittest", *pin_tests],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(unit.returncode, 0, unit.stderr)

    def rendered_mouseion(self) -> list[dict]:
        release = MOUSEION_RELEASE
        security = {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        }
        repository = "ghcr.io/justin-hayes/mouseion"
        resources = {
            "requests": {"cpu": "500m", "memory": "3Gi", "ephemeral-storage": "2Gi"},
            "limits": {"cpu": "4", "memory": "5Gi", "ephemeral-storage": "10Gi"},
        }

        def deployment(name: str, pod: dict) -> dict:
            component = name.removeprefix("mouseion-")
            labels = {
                "app.kubernetes.io/name": "mouseion",
                "app.kubernetes.io/component": component,
            }
            pod.update(
                serviceAccountName="mouseion",
                automountServiceAccountToken=False,
                securityContext={
                    "runAsNonRoot": True,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
            )
            return {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": name, "labels": dict(labels)},
                "spec": {
                    "replicas": 1,
                    "strategy": {"type": "Recreate"},
                    "template": {
                        "metadata": {"labels": dict(labels)},
                        "spec": pod,
                    },
                },
            }

        def container(image: str, **extra: object) -> dict:
            return {
                "name": image,
                "image": f"{repository}/{image}@{release[image]['digest']}",
                "securityContext": copy.deepcopy(security),
                **extra,
            }

        web = deployment(
            "mouseion-web",
            {
                "hostAliases": [
                    {"ip": ip, "hostnames": [f"{host}.infra.justinhayes.me"]}
                    for ip, host in (
                        ("192.168.0.15", "postgres"),
                        ("192.168.0.16", "s3"),
                    )
                ],
                "containers": [
                    container(
                        "web",
                        env=[
                            {
                                "name": "MOUSEION_DATABASE_URL",
                                "value": "postgres://mouseion:$(MOUSEION_DB_PASSWORD)"
                                "@postgres.infra.justinhayes.me:5432/mouseion"
                                "?sslmode=verify-full"
                                "&sslrootcert=/etc/mouseion/ca/ca.crt",
                            },
                            {
                                "name": "MOUSEION_S3_ENDPOINT",
                                "value": "https://s3.infra.justinhayes.me",
                            },
                            {
                                "name": "AWS_CA_BUNDLE",
                                "value": "/etc/mouseion/ca/ca.crt",
                            },
                            {
                                "name": "MOUSEION_LLM_ENABLED",
                                "value": "true",
                            },
                            {
                                "name": "MOUSEION_LLM_MODEL",
                                "value": "gpt-5.6-luna",
                            },
                            {
                                "name": "MOUSEION_LLM_API_KEY",
                                "valueFrom": {
                                    "secretKeyRef": {
                                        "name": "mouseion-llm",
                                        "key": "api-key",
                                    }
                                },
                            },
                            {
                                "name": "MOUSEION_LLM_REASONING_EFFORT",
                                "value": "low",
                            },
                            {
                                "name": "MOUSEION_LLM_IDIOM_REASONING_EFFORT",
                                "value": "medium",
                            },
                            {
                                "name": "MOUSEION_LLM_SUPPORTS_REASONING_EFFORT",
                                "value": "true",
                            },
                        ],
                        volumeMounts=[
                            {
                                "name": "ca",
                                "mountPath": "/etc/mouseion/ca",
                                "readOnly": True,
                            },
                            {
                                "name": "dictionary",
                                "mountPath": "/opt/mouseion/dictionary",
                                "readOnly": True,
                            },
                        ],
                    )
                ],
                "volumes": [
                    {"name": "ca", "configMap": {"name": "alexandria-ca"}},
                    {
                        "name": "dictionary",
                        "image": {
                            "reference": f"{repository}/dictionary@"
                            + release["dictionary"]["digest"]
                        },
                    }
                ],
            },
        )
        nlp = deployment(
            "mouseion-nlp",
            {
                "initContainers": [
                    container(
                        "nlp",
                        name="provision",
                        resources=copy.deepcopy(resources),
                    )
                ],
                "containers": [container("nlp", resources=copy.deepcopy(resources))],
            },
        )
        services = [
            {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name}}
            for name in ("mouseion-web", "mouseion-nlp")
        ]
        return [web, nlp, *services]

    def test_mouseion_chart_checks_accept_the_rendered_shape(self) -> None:
        self.assertEqual(
            self.validator.mouseion_chart_failures(self.rendered_mouseion(), ROOT), []
        )

    def test_mouseion_chart_checks_reject_violations(self) -> None:
        def web_pod(documents: list[dict]) -> dict:
            return documents[0]["spec"]["template"]["spec"]

        def nlp_pod(documents: list[dict]) -> dict:
            return documents[1]["spec"]["template"]["spec"]

        def tag(documents: list[dict]) -> None:
            web_pod(documents)["containers"][0]["image"] = (
                "ghcr.io/justin-hayes/mouseion/web:"
                + MOUSEION_RELEASE["chart"]["version"]
            )

        def wrong_web_digest(documents: list[dict]) -> None:
            web_pod(documents)["containers"][0]["image"] = (
                "ghcr.io/justin-hayes/mouseion/web@sha256:" + "0" * 64
            )

        def wrong_nlp_digest(documents: list[dict]) -> None:
            nlp_pod(documents)["containers"][0]["image"] = (
                "ghcr.io/justin-hayes/mouseion/nlp@sha256:" + "0" * 64
            )

        def web_uses_nlp(documents: list[dict]) -> None:
            web_pod(documents)["containers"][0]["image"] = nlp_pod(documents)[
                "containers"
            ][0]["image"]

        def nlp_uses_web(documents: list[dict]) -> None:
            nlp_pod(documents)["containers"][0]["image"] = web_pod(documents)[
                "containers"
            ][0]["image"]

        def nlp_init_uses_web(documents: list[dict]) -> None:
            nlp_pod(documents)["initContainers"][0]["image"] = web_pod(documents)[
                "containers"
            ][0]["image"]

        def dictionary_uses_web(documents: list[dict]) -> None:
            web_pod(documents)["volumes"][1]["image"]["reference"] = web_pod(
                documents
            )["containers"][0]["image"]

        def pull_secret(documents: list[dict]) -> None:
            web_pod(documents)["imagePullSecrets"] = [{"name": "registry"}]

        def secret(documents: list[dict]) -> None:
            documents.append(
                {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "x"}}
            )

        def namespace(documents: list[dict]) -> None:
            documents[2]["metadata"]["namespace"] = "default"

        def privileged(documents: list[dict]) -> None:
            nlp_pod(documents)["initContainers"][0]["securityContext"][
                "privileged"
            ] = True

        def root_user(documents: list[dict]) -> None:
            web_pod(documents)["securityContext"]["runAsNonRoot"] = False

        def writable_root(documents: list[dict]) -> None:
            del web_pod(documents)["containers"][0]["securityContext"][
                "readOnlyRootFilesystem"
            ]

        def host_path(documents: list[dict]) -> None:
            web_pod(documents)["volumes"].append(
                {"name": "host", "hostPath": {"path": "/"}}
            )

        def no_dictionary(documents: list[dict]) -> None:
            del web_pod(documents)["volumes"][1]

        def inverted(documents: list[dict]) -> None:
            nlp_pod(documents)["containers"][0]["resources"]["requests"]["cpu"] = "4"
            nlp_pod(documents)["containers"][0]["resources"]["limits"]["cpu"] = "1"

        def replicas(documents: list[dict]) -> None:
            documents[1]["spec"]["replicas"] = 3

        def services(documents: list[dict]) -> None:
            documents.extend(
                {"apiVersion": "v1", "kind": "Service", "metadata": {"name": f"s{n}"}}
                for n in range(9)
            )

        for mutate, expected in (
            (tag, "must be pinned by digest"),
            (wrong_web_digest, "differs from release.yaml"),
            (wrong_nlp_digest, "differs from release.yaml"),
            (web_uses_nlp, "must be the pinned web image"),
            (nlp_uses_web, "must be the pinned nlp image"),
            (nlp_init_uses_web, "must be the pinned nlp image"),
            (dictionary_uses_web, "must be the pinned dictionary image"),
            (pull_secret, "imagePullSecrets"),
            (secret, "must not supply /Secret"),
            (namespace, "namespace mouseion"),
            (privileged, "privileged"),
            (root_user, "runAsNonRoot"),
            (writable_root, "read-only root filesystem"),
            (host_path, "volume host"),
            (no_dictionary, "does not use"),
            (inverted, "request exceeds its limit"),
            (replicas, "limits.cpu exceeds ResourceQuota"),
            (services, "services exceeds ResourceQuota"),
        ):
            with self.subTest(case=mutate.__name__):
                documents = self.rendered_mouseion()
                mutate(documents)
                self.assertIn(
                    expected,
                    "\n".join(
                        self.validator.mouseion_chart_failures(documents, ROOT)
                    ),
                )

    def chart_failures(self, mutate) -> str:
        documents = self.rendered_mouseion()
        mutate(
            documents,
            documents[0]["spec"]["template"]["spec"],
            documents[0]["spec"]["template"]["spec"]["containers"][0],
        )
        return "\n".join(self.validator.mouseion_chart_failures(documents, ROOT))

    def test_mouseion_chart_supplies_only_deployments_and_services(self) -> None:
        # The project allows these two kinds, but the chart may not supply them.
        for api_version, kind in (
            ("gateway.networking.k8s.io/v1", "HTTPRoute"),
            ("external-secrets.io/v1", "ExternalSecret"),
        ):
            with self.subTest(kind=kind):
                extra = {"apiVersion": api_version, "kind": kind, "metadata": {}}
                self.assertIn(
                    f"the chart must not supply {api_version.split('/')[0]}/{kind}",
                    self.chart_failures(lambda d, pod, web: d.append(extra)),
                )

    def test_mouseion_chart_checks_the_restricted_profile(self) -> None:
        def context(owner: dict, key: str, value: object) -> None:
            owner.setdefault("securityContext", {})[key] = value

        def annotate(documents, pod, web) -> None:
            documents[0]["spec"]["template"]["metadata"]["annotations"] = {
                "container.apparmor.security.beta.kubernetes.io/web": "unconfined"
            }

        localhost = {"type": "Localhost", "localhostProfile": "x"}
        for case, mutate, expected in (
            (
                "pod seccomp",
                lambda d, pod, web: context(pod, "seccompProfile", localhost),
                "seccompProfile must be RuntimeDefault",
            ),
            (
                "container seccomp",
                lambda d, pod, web: context(web, "seccompProfile", localhost),
                "container web seccompProfile must be RuntimeDefault",
            ),
            (
                "token projection",
                lambda d, pod, web: pod["volumes"].append(
                    {
                        "name": "token",
                        "projected": {"sources": [{"serviceAccountToken": {}}]},
                    }
                ),
                "volume token must not project serviceAccountToken",
            ),
            (
                "procMount",
                lambda d, pod, web: context(web, "procMount", "Unmasked"),
                "default procMount",
            ),
            (
                "sysctl",
                lambda d, pod, web: context(
                    pod, "sysctls", [{"name": "kernel.msgmax", "value": "1"}]
                ),
                "must not set sysctl kernel.msgmax",
            ),
            (
                "apparmor field",
                lambda d, pod, web: context(
                    web, "appArmorProfile", {"type": "Unconfined"}
                ),
                "AppArmor",
            ),
            ("apparmor annotation", annotate, "AppArmor"),
            (
                "selinux type",
                lambda d, pod, web: context(pod, "seLinuxOptions", {"type": "spc_t"}),
                "SELinux type spc_t",
            ),
            (
                "selinux user",
                lambda d, pod, web: context(web, "seLinuxOptions", {"user": "root"}),
                "SELinux user or role",
            ),
            (
                "host process",
                lambda d, pod, web: context(
                    pod, "windowsOptions", {"hostProcess": True}
                ),
                "hostProcess",
            ),
            (
                "probe host",
                lambda d, pod, web: web.update(
                    livenessProbe={"httpGet": {"host": "10.0.0.1", "port": 1}}
                ),
                "probe or lifecycle hook host",
            ),
        ):
            with self.subTest(case=case):
                self.assertIn(expected, self.chart_failures(mutate))

    def test_mouseion_chart_accepts_safe_restricted_settings(self) -> None:
        def mutate(documents, pod, web) -> None:
            pod["securityContext"]["sysctls"] = [
                {"name": "net.ipv4.tcp_rmem", "value": "1"}
            ]
            web["securityContext"]["procMount"] = "Default"
            web["securityContext"]["appArmorProfile"] = {"type": "RuntimeDefault"}

        self.assertEqual(self.chart_failures(mutate), "")

    def test_mouseion_chart_verifies_the_data_service_connections(self) -> None:
        def environment(name: str, old: str, new: str):
            def mutate(documents, pod, web) -> None:
                item = next(item for item in web["env"] if item["name"] == name)
                self.assertIn(old, item["value"])
                item["value"] = item["value"].replace(old, new)

            return mutate

        url = "MOUSEION_DATABASE_URL"
        for case, mutate, expected in (
            ("database host", environment(url, "@postgres", "@other"), url),
            ("sslmode", environment(url, "verify-full", "require"), url),
            ("root certificate", environment(url, "/ca/ca.crt", "/x.crt"), url),
            (
                "endpoint",
                environment("MOUSEION_S3_ENDPOINT", "https:", "http:"),
                "MOUSEION_S3_ENDPOINT must be",
            ),
            (
                "bundle",
                environment("AWS_CA_BUNDLE", "ca.crt", "other.crt"),
                "AWS_CA_BUNDLE must be",
            ),
            (
                "aliases",
                lambda d, pod, web: pod.pop("hostAliases"),
                "hostAliases must map",
            ),
            (
                "mount",
                lambda d, pod, web: web.pop("volumeMounts"),
                "must mount ConfigMap alexandria-ca",
            ),
        ):
            with self.subTest(case=case):
                self.assertIn(expected, self.chart_failures(mutate))

    def test_mouseion_chart_verifies_the_llm_connection(self) -> None:
        def environment(web: dict) -> dict:
            return {item["name"]: item for item in web["env"]}

        def llm_off(documents, pod, web) -> None:
            environment(web)["MOUSEION_LLM_ENABLED"]["value"] = "false"

        def no_llm_flag(documents, pod, web) -> None:
            web["env"] = [
                item
                for item in web["env"]
                if item["name"] != "MOUSEION_LLM_ENABLED"
            ]

        def wrong_secret(documents, pod, web) -> None:
            environment(web)["MOUSEION_LLM_API_KEY"]["valueFrom"]["secretKeyRef"][
                "name"
            ] = "other"

        def wrong_key(documents, pod, web) -> None:
            environment(web)["MOUSEION_LLM_API_KEY"]["valueFrom"]["secretKeyRef"][
                "key"
            ] = "other"

        def no_key(documents, pod, web) -> None:
            web["env"] = [
                item
                for item in web["env"]
                if item["name"] != "MOUSEION_LLM_API_KEY"
            ]

        for case, mutate, expected in (
            ("llm off", llm_off, "MOUSEION_LLM_ENABLED must be true"),
            ("no LLM flag", no_llm_flag, "MOUSEION_LLM_ENABLED must be true"),
            (
                "wrong secret",
                wrong_secret,
                "MOUSEION_LLM_API_KEY must come from Secret mouseion-llm key api-key",
            ),
            (
                "wrong key",
                wrong_key,
                "MOUSEION_LLM_API_KEY must come from Secret mouseion-llm key api-key",
            ),
            (
                "no key",
                no_key,
                "MOUSEION_LLM_API_KEY must come from Secret mouseion-llm key api-key",
            ),
        ):
            with self.subTest(case=case):
                self.assertIn(expected, self.chart_failures(mutate))

    def test_mouseion_chart_checks_component_deployments(self) -> None:
        def template_labels(documents: list[dict], index: int) -> dict:
            return documents[index]["spec"]["template"]["metadata"]["labels"]

        def remove_web(documents, pod, web) -> None:
            del documents[0]

        def remove_nlp(documents, pod, web) -> None:
            del documents[1]

        def duplicate_web(documents, pod, web) -> None:
            duplicate = copy.deepcopy(documents[0])
            duplicate["metadata"]["name"] = "mouseion-web-extra"
            documents.append(duplicate)

        def duplicate_nlp(documents, pod, web) -> None:
            duplicate = copy.deepcopy(documents[1])
            duplicate["metadata"]["name"] = "mouseion-nlp-extra"
            documents.append(duplicate)

        def missing_component(documents, pod, web) -> None:
            del template_labels(documents, 0)["app.kubernetes.io/component"]

        def unknown_component(documents, pod, web) -> None:
            template_labels(documents, 1)["app.kubernetes.io/component"] = "worker"

        for case, mutate, expected in (
            (
                "missing web Deployment",
                remove_web,
                "the chart must supply exactly one web Deployment",
            ),
            (
                "missing nlp Deployment",
                remove_nlp,
                "the chart must supply exactly one nlp Deployment",
            ),
            (
                "duplicate web Deployment",
                duplicate_web,
                "the chart must supply exactly one web Deployment",
            ),
            (
                "duplicate nlp Deployment",
                duplicate_nlp,
                "the chart must supply exactly one nlp Deployment",
            ),
            (
                "missing component label",
                missing_component,
                "must set app.kubernetes.io/component to web or nlp",
            ),
            (
                "unknown component label",
                unknown_component,
                "Deployment mouseion-nlp must set app.kubernetes.io/component "
                "to web or nlp",
            ),
        ):
            with self.subTest(case=case):
                self.assertIn(expected, self.chart_failures(mutate))

    def test_mouseion_chart_checks_the_dictionary_mount(self) -> None:
        def dictionary_mount(web: dict) -> dict:
            return next(
                mount
                for mount in web["volumeMounts"]
                if mount["name"] == "dictionary"
            )

        def unmounted(documents, pod, web) -> None:
            web["volumeMounts"] = [
                mount
                for mount in web["volumeMounts"]
                if mount["name"] != "dictionary"
            ]

        def not_read_only(documents, pod, web) -> None:
            dictionary_mount(web)["readOnly"] = False

        def missing_read_only(documents, pod, web) -> None:
            dictionary_mount(web).pop("readOnly")

        def empty_mount_path(documents, pod, web) -> None:
            dictionary_mount(web)["mountPath"] = ""

        for case, mutate in (
            ("unmounted", unmounted),
            ("not read-only", not_read_only),
            ("missing readOnly", missing_read_only),
            ("empty mountPath", empty_mount_path),
        ):
            with self.subTest(case=case):
                self.assertIn(
                    "must mount its dictionary image volume read-only",
                    self.chart_failures(mutate),
                )

    def test_mouseion_chart_checks_nlp_containers_and_memory(self) -> None:
        repository = "ghcr.io/justin-hayes/mouseion"

        def nlp_pod(documents: list[dict]) -> dict:
            return documents[1]["spec"]["template"]["spec"]

        def init_container(documents: list[dict]) -> dict:
            return nlp_pod(documents)["initContainers"][0]

        def serving_container(documents: list[dict]) -> dict:
            return nlp_pod(documents)["containers"][0]

        def change_memory(
            target, side: str, value: object = None, remove: bool = False
        ):
            def mutate(documents, pod, web) -> None:
                resources = target(documents)["resources"]
                if remove:
                    resources[side].pop("memory")
                else:
                    resources[side]["memory"] = value

            return mutate

        wrong_nlp_image = f"{repository}/web@{MOUSEION_RELEASE['web']['digest']}"
        for case, mutate, expected in (
            (
                "missing init container",
                lambda d, pod, web: nlp_pod(d).pop("initContainers"),
                "must declare an NLP init container",
            ),
            (
                "missing serving container",
                lambda d, pod, web: nlp_pod(d).pop("containers"),
                "must declare an NLP serving container",
            ),
            (
                "wrong serving image with correct init",
                lambda d, pod, web: serving_container(d).update(
                    image=wrong_nlp_image
                ),
                "must be the pinned nlp image",
            ),
            (
                "wrong init image with correct serving",
                lambda d, pod, web: init_container(d).update(
                    image=wrong_nlp_image
                ),
                "must be the pinned nlp image",
            ),
            (
                "init limit too high",
                change_memory(init_container, "limits", "6Gi"),
                "Deployment mouseion-nlp container provision "
                "limits.memory must not exceed 5Gi",
            ),
            (
                "init request wrong",
                change_memory(init_container, "requests", "2Gi"),
                "Deployment mouseion-nlp container provision "
                "requests.memory must be 3Gi",
            ),
            (
                "init request missing",
                change_memory(init_container, "requests", remove=True),
                "Deployment mouseion-nlp container provision "
                "requests.memory must be a quantity",
            ),
            (
                "init limit missing",
                change_memory(init_container, "limits", remove=True),
                "Deployment mouseion-nlp container provision "
                "limits.memory must be a quantity",
            ),
            (
                "serving limit too high",
                change_memory(serving_container, "limits", "6Gi"),
                "Deployment mouseion-nlp container nlp "
                "limits.memory must not exceed 5Gi",
            ),
            (
                "serving limit wrong",
                change_memory(serving_container, "limits", "4Gi"),
                "Deployment mouseion-nlp container nlp "
                "limits.memory must be 5Gi",
            ),
            (
                "serving request too high",
                change_memory(serving_container, "requests", "4Gi"),
                "Deployment mouseion-nlp container nlp "
                "requests.memory must not exceed 3Gi",
            ),
            (
                "serving request missing",
                change_memory(serving_container, "requests", remove=True),
                "Deployment mouseion-nlp container nlp "
                "requests.memory must be a quantity",
            ),
        ):
            with self.subTest(case=case):
                self.assertIn(expected, self.chart_failures(mutate))

    def test_mouseion_quota_rejects_shapes_it_does_not_model(self) -> None:
        def nlp(documents: list) -> dict:
            return documents[1]["spec"]["template"]["spec"]

        for case, mutate, expected in (
            (
                "restartable init container",
                lambda d, *_: nlp(d)["initContainers"][0].update(
                    restartPolicy="Always"
                ),
                "restartable container",
            ),
            (
                "pod resources",
                lambda d, *_: nlp(d).update(resources={}),
                "Pod-level resources",
            ),
            (
                "overhead",
                lambda d, *_: nlp(d).update(overhead={"cpu": "1"}),
                "Pod-level overhead",
            ),
            (
                "runtime class",
                lambda d, *_: nlp(d).update(runtimeClassName="x"),
                "runtimeClassName",
            ),
            (
                "ephemeral volume",
                lambda d, *_: nlp(d).update(
                    volumes=[{"name": "x", "ephemeral": {}}]
                ),
                "an ephemeral volume",
            ),
            (
                "rolling update",
                lambda d, *_: d[1]["spec"].pop("strategy"),
                "a strategy other than Recreate",
            ),
        ):
            with self.subTest(case=case):
                self.assertIn(expected, self.chart_failures(mutate))

    def test_mouseion_quota_takes_the_larger_of_init_and_app_containers(
        self,
    ) -> None:
        documents = self.rendered_mouseion()
        pod = documents[1]["spec"]["template"]["spec"]
        # Summing init and app containers would exceed the 10Gi request quota.
        for container in pod["initContainers"] + pod["containers"]:
            container["resources"]["requests"]["ephemeral-storage"] = "6Gi"
        self.assertEqual(
            self.validator.mouseion_chart_failures(documents, ROOT), []
        )

    def test_mouseion_boundary_declares_the_two_disposable_cache_claims(
        self,
    ) -> None:
        claims = {
            document["metadata"]["name"]: document
            for document in self.render_component("components/mouseion-boundary")
            if document["kind"] == "PersistentVolumeClaim"
        }
        self.assertEqual(
            set(claims), {"mouseion-stanza", "mouseion-huggingface"}
        )
        for name, size in (
            ("mouseion-stanza", "10Gi"),
            ("mouseion-huggingface", "5Gi"),
        ):
            with self.subTest(claim=name):
                self.assertEqual(
                    claims[name],
                    {
                        "apiVersion": "v1",
                        "kind": "PersistentVolumeClaim",
                        "metadata": {
                            "name": name,
                            "namespace": "mouseion",
                            "annotations": {
                                "argocd.argoproj.io/ignore-healthcheck": "true"
                            },
                            "labels": {"alexandria.io/disposable": "true"},
                        },
                        "spec": {
                            "accessModes": ["ReadWriteOnce"],
                            "storageClassName": "local-path",
                            "resources": {"requests": {"storage": size}},
                        },
                    },
                )

    def test_mouseion_boundary_reads_only_the_three_mouseion_secrets(self) -> None:
        secrets = {
            document["metadata"]["name"]: document
            for document in self.render_component("components/mouseion-boundary")
            if document["kind"] == "ExternalSecret"
        }
        self.assertEqual(
            set(secrets),
            {"mouseion-database", "mouseion-object-store", "mouseion-llm"},
        )
        for name, key, remote in (
            ("mouseion-database", "password", "mouseion.database.password"),
            (
                "mouseion-object-store",
                "secret-access-key",
                "mouseion.object-store.secret-access-key",
            ),
            ("mouseion-llm", "api-key", "mouseion.llm.api-key"),
        ):
            with self.subTest(secret=name):
                self.assertEqual(
                    secrets[name]["metadata"],
                    {"name": name, "namespace": "mouseion"},
                )
                self.assertEqual(
                    secrets[name]["spec"],
                    {
                        "refreshInterval": "1h0m0s",
                        "refreshPolicy": "Periodic",
                        "secretStoreRef": {
                            "name": "bitwarden-mouseion",
                            "kind": "ClusterSecretStore",
                        },
                        "target": {
                            "name": name,
                            "creationPolicy": "Owner",
                            "deletionPolicy": "Retain",
                        },
                        "data": [{"secretKey": key, "remoteRef": {"key": remote}}],
                    },
                )

    def mouseion_inputs_output(self, name: str, fixture: str | None) -> list[str]:
        """Return the local-file and rendered failures with the fixture added."""
        root = self.mouseion_bindings_root(name)
        documents = self.render_component("components/mouseion-boundary")
        if fixture:
            text = (FIXTURES / fixture).read_text(encoding="utf-8")
            (root / "components/mouseion-boundary/extra.yaml").write_text(
                text, encoding="utf-8"
            )
            documents += list(yaml.safe_load_all(text))
        return [
            "\n".join(self.validator.check_mouseion_inputs(root)),
            "\n".join(self.validator.check_rendered_set(documents, "fixture")),
        ]

    def test_mouseion_inputs_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_mouseion_inputs(ROOT), [])
        for output in self.mouseion_inputs_output("clean", None):
            self.assertNotIn("mouseion/", output)

    def test_mouseion_inputs_policy_rejects_extra_and_unlabelled_objects(
        self,
    ) -> None:
        for fixture, expected in (
            (
                "mouseion-inputs-third-claim.yaml",
                "PersistentVolumeClaim mouseion/mouseion-data is not allowed",
            ),
            (
                "mouseion-inputs-readonly-database.yaml",
                "ExternalSecret mouseion/mouseion-database-readonly is not allowed",
            ),
            (
                "mouseion-inputs-access-key-id.yaml",
                "ExternalSecret mouseion/mouseion-object-store-access-key "
                "is not allowed",
            ),
            (
                "mouseion-inputs-raw-secret.yaml",
                "Secret mouseion/mouseion-database is not allowed",
            ),
        ):
            for output in self.mouseion_inputs_output(fixture, fixture):
                with self.subTest(fixture=fixture, output=output):
                    self.assertIn(expected, output)

    def test_mouseion_inputs_policy_rejects_changed_and_missing_objects(
        self,
    ) -> None:
        root = self.mouseion_bindings_root("changed")
        boundary = root / "components/mouseion-boundary"
        claims = boundary / "claims.yaml"
        original = claims.read_text(encoding="utf-8")
        for label, old, new, expected in (
            (
                "no disposable label",
                'alexandria.io/disposable: "true"',
                'alexandria.io/disposable: "false"',
                'must carry the label alexandria.io/disposable: "true"',
            ),
            ("size", "10Gi", "11Gi", "mouseion-stanza differs"),
            ("class", "local-path", "other", "mouseion-stanza differs"),
            (
                "health check",
                "argocd.argoproj.io/ignore-healthcheck",
                "argocd.argoproj.io/other",
                "mouseion-stanza differs",
            ),
        ):
            with self.subTest(label=label):
                claims.write_text(original.replace(old, new, 1), encoding="utf-8")
                self.assertIn(
                    expected, "\n".join(self.validator.check_mouseion_inputs(root))
                )
        claims.write_text(original, encoding="utf-8")
        secrets = boundary / "external-secrets.yaml"
        text = secrets.read_text(encoding="utf-8")
        secrets.write_text(
            text.replace(
                "mouseion.database.password", "mouseion.database-readonly.password"
            ),
            encoding="utf-8",
        )
        self.assertIn(
            "ExternalSecret mouseion/mouseion-database differs",
            "\n".join(self.validator.check_mouseion_inputs(root)),
        )
        secrets.write_text(
            text.replace("mouseion.llm.api-key", "mouseion.llm.other-key"),
            encoding="utf-8",
        )
        self.assertIn(
            "ExternalSecret mouseion/mouseion-llm differs",
            "\n".join(self.validator.check_mouseion_inputs(root)),
        )
        secrets.write_text(text.rsplit("---\n", 1)[0], encoding="utf-8")
        self.assertIn(
            "ExternalSecret mouseion/mouseion-llm must be declared exactly once",
            "\n".join(self.validator.check_mouseion_inputs(root)),
        )
        secrets.write_text(text, encoding="utf-8")
        (root / "components/other").mkdir()
        claims.rename(root / "components/other/claims.yaml")
        self.assertIn(
            "must be in components/mouseion-boundary",
            "\n".join(self.validator.check_mouseion_inputs(root)),
        )
        (root / "components/other/claims.yaml").unlink()
        joined = "\n".join(self.validator.check_mouseion_inputs(root))
        for name in ("mouseion-stanza", "mouseion-huggingface"):
            self.assertIn(
                f"PersistentVolumeClaim mouseion/{name} must be declared exactly once",
                joined,
            )

    def test_mouseion_inputs_policy_requires_all_inputs_without_the_namespace(
        self,
    ) -> None:
        claim = next(
            document
            for document in self.render_component("components/mouseion-boundary")
            if document["kind"] == "PersistentVolumeClaim"
        )
        self.assertIn(
            "ExternalSecret mouseion/mouseion-database must be declared exactly once",
            "\n".join(self.validator.mouseion_inputs_failures([claim])),
        )

    def test_mouseion_inputs_policy_names_a_missing_namespace(self) -> None:
        root = self.mouseion_bindings_root("no-namespace")
        claims = root / "components/mouseion-boundary/claims.yaml"
        claims.write_text(
            claims.read_text(encoding="utf-8").replace(
                "  namespace: mouseion\n", "", 1
            ),
            encoding="utf-8",
        )
        self.assertIn(
            "PersistentVolumeClaim mouseion/mouseion-stanza must set "
            "namespace: mouseion",
            "\n".join(self.validator.check_mouseion_inputs(root)),
        )

    def test_mouseion_boundary_application_is_a_platform_lifecycle_unit(self) -> None:
        application = yaml.safe_load(
            (
                ROOT / "clusters/homelab/applications/mouseion-boundary.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(application["metadata"]["name"], "mouseion-boundary")
        self.assertEqual(application["metadata"]["namespace"], "argocd")
        self.assertEqual(
            application["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": "14",
            },
        )
        self.assertEqual(
            application["spec"],
            {
                "project": "platform",
                "source": {
                    "repoURL": PLATFORM_REPO_URL,
                    "targetRevision": "main",
                    "path": "components/mouseion-boundary",
                },
                "destination": {
                    "server": "https://kubernetes.default.svc",
                    "namespace": "mouseion",
                },
                "syncPolicy": {
                    "automated": {
                        "allowEmpty": False,
                        "prune": True,
                        "selfHeal": True,
                    },
                    "syncOptions": ["Prune=confirm"],
                },
            },
        )
        self.assertIn("mouseion-boundary", self.validator.LOCAL_ONLY_APPLICATIONS)
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        self.assertIn("mouseion-boundary", catalog["lifecycle_units"])
        ownership = json.loads(
            (ROOT / "validation/ownership.json").read_text(encoding="utf-8")
        )
        self.assertIn("mouseion-boundary", ownership["reconciled"])
        for claim in (
            "argoproj.io/v1alpha1/Application/argocd/mouseion-boundary",
            "v1/Namespace//mouseion",
        ):
            self.assertIn(claim, ownership["resource_claims"]["reconciled"])

    def test_mouseion_activation_declares_application_route_and_catalog(
        self,
    ) -> None:
        release_version = MOUSEION_RELEASE["chart"]["version"]
        self.assertEqual(self.validator.check_mouseion_route(ROOT), [])
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/mouseion.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(application["metadata"]["name"], "mouseion")
        self.assertEqual(application["metadata"]["annotations"], {
            "argocd.argoproj.io/sync-options": "Prune=confirm",
            "argocd.argoproj.io/sync-wave": "15",
        })
        self.assertEqual(application["spec"]["project"], "mouseion")
        self.assertEqual(
            application["spec"]["sources"],
            [
                {
                    "repoURL": "oci://ghcr.io/justin-hayes/mouseion/chart",
                    "path": ".",
                    "targetRevision": release_version,
                    "helm": {
                        "releaseName": "mouseion",
                        "valueFiles": ["$values/workloads/mouseion/values.yaml"],
                    },
                },
                {
                    "repoURL": PLATFORM_REPO_URL,
                    "targetRevision": "main",
                    "path": "workloads/mouseion",
                    "ref": "values",
                },
            ],
        )
        self.assertEqual(
            application["spec"]["destination"],
            {
                "server": "https://kubernetes.default.svc",
                "namespace": "mouseion",
            },
        )
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        mouseion = next(
            entry for entry in catalog["applications"] if entry["name"] == "mouseion"
        )
        self.assertEqual(
            mouseion,
            {
                "name": "mouseion",
                "path": "workloads/mouseion",
                "project": "mouseion",
                "namespace": "mouseion",
                "wave": 15,
                "chart": {
                    "repoURL": "oci://ghcr.io/justin-hayes/mouseion/chart",
                    "path": ".",
                    "version": release_version,
                },
            },
        )
        ownership = json.loads(
            (ROOT / "validation/ownership.json").read_text(encoding="utf-8")
        )
        self.assertIn("mouseion", ownership["reconciled"])
        for claim in (
            "argoproj.io/v1alpha1/Application/argocd/mouseion",
            "gateway.networking.k8s.io/v1/HTTPRoute/mouseion/mouseion",
        ):
            self.assertIn(claim, ownership["resource_claims"]["reconciled"])
        (route,) = self.render_component("workloads/mouseion")
        self.assertEqual(route["apiVersion"], "gateway.networking.k8s.io/v1")
        self.assertEqual(route["kind"], "HTTPRoute")
        self.assertEqual(route["metadata"]["name"], "mouseion")
        self.assertEqual(route["metadata"]["namespace"], "mouseion")
        self.assertEqual(
            route["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "0"},
        )
        self.assertEqual(
            self.validator.mouseion_route_backend_failures(
                [
                    route,
                    {
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {"name": "mouseion-web", "namespace": "mouseion"},
                    },
                ]
            ),
            [],
        )
        self.assertIn(
            "HTTPRoute mouseion backend Service mouseion-web is not among the "
            "rendered Services",
            "\n".join(
                self.validator.check_rendered_set(
                    [
                        route,
                        {
                            "apiVersion": "v1",
                            "kind": "Service",
                            "metadata": {
                                "name": "other-web",
                                "namespace": "mouseion",
                            },
                        },
                    ],
                    "fixture",
                    require_prune=False,
                )
            ),
        )
        self.assertEqual(
            route["spec"],
            {
                "parentRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": "shared",
                        "namespace": "platform-gateway",
                    }
                ],
                "hostnames": ["mouseion.apps.justinhayes.me"],
                "rules": [
                    {
                        "backendRefs": [
                            {
                                "group": "",
                                "kind": "Service",
                                "name": "mouseion-web",
                                "port": 8080,
                            }
                        ]
                    }
                ],
            },
        )
        self.assertEqual(
            self.validator.mouseion_route_document_failures(route), []
        )
        for mutation, expected in (
            (
                lambda document: document["spec"]["hostnames"].__setitem__(
                    0, "other.apps.justinhayes.me"
                ),
                "HTTPRoute mouseion must serve only mouseion.apps.justinhayes.me",
            ),
            (
                lambda document: document["spec"]["rules"][0]["backendRefs"][0].__setitem__(
                    "port", 80
                ),
                "HTTPRoute mouseion must route all paths to Service "
                "mouseion/mouseion-web port 8080",
            ),
        ):
            mutated = copy.deepcopy(route)
            mutation(mutated)
            joined = "\n".join(
                self.validator.mouseion_route_document_failures(mutated)
            )
            self.assertIn(expected, joined)
            self.assertIn(
                expected,
                "\n".join(
                    self.validator.check_rendered_documents([mutated], "fixture")
                ),
            )

    def test_mouseion_route_is_checked_while_chart_inputs_are_not_resources(
        self,
    ) -> None:
        root = self.tmp / "mouseion-route-checks"
        mouseion = root / "workloads/mouseion"
        mouseion.mkdir(parents=True)
        (mouseion / "values.yaml").write_text("web: {}\n", encoding="utf-8")
        (mouseion / "release.yaml").write_text("chart: {}\n", encoding="utf-8")
        (root / "validation").mkdir()
        (root / "validation/schema-policy.json").write_text(
            (ROOT / "validation/schema-policy.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self.assertEqual(self.validator.check_yaml_documents(root), [])
        self.assertEqual(self.validator.check_schema_policy(root), [])
        (mouseion / "route.yaml").write_text(
            "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\n",
            encoding="utf-8",
        )
        self.assertIn(
            "resource must declare metadata.name",
            "\n".join(self.validator.check_yaml_documents(root)),
        )
        self.assertIn(
            "schema requires metadata.name",
            "\n".join(self.validator.check_schema_policy(root)),
        )

    def test_chart_backed_local_resources_stay_out_of_wave_zero_except_mouseion(
        self,
    ) -> None:
        self.assertEqual(self.validator.check_argo_graph(ROOT), [])
        route = yaml.safe_load(
            (ROOT / "workloads/mouseion/route.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(
            route["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"],
            "0",
        )
        application = self.load_fixture("application-multi-source.yaml")
        root = self.make_root(application)
        resource = root / "components/certificates/order.yaml"
        resource.write_text(
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: order\n"
            "  namespace: cert-manager\n"
            "  annotations:\n"
            '    argocd.argoproj.io/sync-wave: "0"\n'
            "data: {}\n",
            encoding="utf-8",
        )
        self.assertIn(
            "cert-manager local resource ConfigMap order sync-wave must not be 0 "
            "so it orders against chart resources",
            "\n".join(self.validator.check_argo_graph(root)),
        )

    def test_mouseion_activation_policy_rejects_route_version_project_and_values_file(
        self,
    ) -> None:
        route_root = self.repository_copy("route-other-host")
        route = route_root / "workloads/mouseion/route.yaml"
        route.write_text(
            route.read_text(encoding="utf-8").replace(
                "mouseion.apps.justinhayes.me", "other.apps.justinhayes.me"
            ),
            encoding="utf-8",
        )
        result = self.validate_all(route_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(
            result.stderr.count(
                "HTTPRoute mouseion must serve only mouseion.apps.justinhayes.me"
            ),
            1,
            result.stderr,
        )

        wave_root = self.repository_copy("route-nonzero-wave")
        wave_route = wave_root / "workloads/mouseion/route.yaml"
        wave_route.write_text(
            wave_route.read_text(encoding="utf-8").replace(
                'argocd.argoproj.io/sync-wave: "0"',
                'argocd.argoproj.io/sync-wave: "1"',
            ),
            encoding="utf-8",
        )
        self.assertIn(
            "mouseion local resource HTTPRoute mouseion sync-wave must be 0 "
            "so it applies with the chart and does not wait for NLP",
            "\n".join(self.validator.check_argo_graph(wave_root)),
        )

        project_root = self.repository_copy("mouseion-project-platform")
        application_path = project_root / "clusters/homelab/applications/mouseion.yaml"
        application_path.write_text(
            application_path.read_text(encoding="utf-8").replace(
                "  project: mouseion\n", "  project: platform\n"
            ),
            encoding="utf-8",
        )
        result = self.validate_all(project_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mouseion has an unexpected AppProject", result.stderr)
        self.assertIn("uses a source outside its AppProject", result.stderr)

        pin_root = self.repository_copy("mouseion-chart-version-pin")
        current_version = MOUSEION_RELEASE["chart"]["version"]
        other_version = "9.9.9" if current_version != "9.9.9" else "9.9.8"
        application_path = pin_root / "clusters/homelab/applications/mouseion.yaml"
        application_path.write_text(
            application_path.read_text(encoding="utf-8").replace(
                f'targetRevision: "{current_version}"',
                f'targetRevision: "{other_version}"',
            ),
            encoding="utf-8",
        )
        catalog_path = pin_root / "validation/catalog.json"
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        for entry in catalog["applications"]:
            if entry.get("name") == "mouseion":
                entry["chart"]["version"] = other_version
        catalog_path.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        result = self.validate_all(pin_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            f"mouseion chart version must equal the release pin {current_version}",
            result.stderr,
        )

        chart_root = self.repository_copy("mouseion-other-chart")
        application_path = chart_root / "clusters/homelab/applications/mouseion.yaml"
        application = yaml.safe_load(application_path.read_text(encoding="utf-8"))
        application["spec"]["sources"][0][
            "repoURL"
        ] = "oci://ghcr.io/justin-hayes/mouseion/other"
        application_path.write_text(
            yaml.safe_dump(application, sort_keys=False), encoding="utf-8"
        )
        catalog_path = chart_root / "validation/catalog.json"
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        for entry in catalog["applications"]:
            if entry.get("name") == "mouseion":
                entry["chart"]["repoURL"] = "oci://ghcr.io/justin-hayes/mouseion/other"
        catalog_path.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        result = self.validate_all(chart_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "mouseion chart source must use oci://ghcr.io/justin-hayes/mouseion/chart",
            result.stderr,
        )

        path_root = self.repository_copy("mouseion-chart-path")
        application_path = path_root / "clusters/homelab/applications/mouseion.yaml"
        application = yaml.safe_load(application_path.read_text(encoding="utf-8"))
        application["spec"]["sources"][0]["path"] = "chart"
        application_path.write_text(
            yaml.safe_dump(application, sort_keys=False), encoding="utf-8"
        )
        result = self.validate_all(path_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "mouseion chart source must set path '.'",
            result.stderr,
        )

        name_root = self.repository_copy("mouseion-release-name")
        application_path = name_root / "clusters/homelab/applications/mouseion.yaml"
        application_path.write_text(
            application_path.read_text(encoding="utf-8").replace(
                "        releaseName: mouseion\n",
                "        releaseName: other\n",
            ),
            encoding="utf-8",
        )
        result = self.validate_all(name_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "mouseion helm.releaseName must be mouseion",
            result.stderr,
        )

        missing_root = self.repository_copy("mouseion-missing-values-file")
        application_path = missing_root / "clusters/homelab/applications/mouseion.yaml"
        application = yaml.safe_load(application_path.read_text(encoding="utf-8"))
        del application["spec"]["sources"][0]["helm"]["valueFiles"]
        application_path.write_text(
            yaml.safe_dump(application, sort_keys=False), encoding="utf-8"
        )
        result = self.validate_all(missing_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "mouseion helm.valueFiles must be exactly "
            "[$values/workloads/mouseion/values.yaml]",
            result.stderr,
        )

        values_root = self.repository_copy("mouseion-inline-values")
        application_path = values_root / "clusters/homelab/applications/mouseion.yaml"
        application = yaml.safe_load(application_path.read_text(encoding="utf-8"))
        chart_source = application["spec"]["sources"][0]
        chart_source["helm"]["values"] = "web: {}\n"
        application_path.write_text(
            yaml.safe_dump(application, sort_keys=False), encoding="utf-8"
        )
        result = self.validate_all(values_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "mouseion must not set helm.values; its values live in the separate values file",
            result.stderr,
        )

        path_root = self.repository_copy("mouseion-other-values-file")
        application_path = path_root / "clusters/homelab/applications/mouseion.yaml"
        application = yaml.safe_load(application_path.read_text(encoding="utf-8"))
        application["spec"]["sources"][0]["helm"]["valueFiles"] = [
            "$values/workloads/mouseion/other.yaml"
        ]
        application_path.write_text(
            yaml.safe_dump(application, sort_keys=False), encoding="utf-8"
        )
        result = self.validate_all(path_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "mouseion helm.valueFiles must be exactly "
            "[$values/workloads/mouseion/values.yaml]",
            result.stderr,
        )

        extra_root = self.repository_copy("second-application-values-file")
        extra = {
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": {
                "name": "extra",
                "namespace": "argocd",
                "finalizers": ["resources-finalizer.argocd.argoproj.io"],
                "annotations": {
                    "argocd.argoproj.io/sync-options": "Prune=confirm",
                    "argocd.argoproj.io/sync-wave": "16",
                },
            },
            "spec": {
                "project": "platform",
                "sources": [
                    {
                        "repoURL": "https://charts.jetstack.io",
                        "chart": "cert-manager",
                        "targetRevision": "v1.22.0",
                        "helm": {
                            "releaseName": "cert-manager",
                            "valueFiles": [
                                "$values/workloads/mouseion/values.yaml"
                            ],
                        },
                    },
                    {
                        "repoURL": PLATFORM_REPO_URL,
                        "targetRevision": "main",
                        "path": "components/certificates",
                    },
                ],
                "destination": {
                    "server": "https://kubernetes.default.svc",
                    "namespace": "cert-manager",
                },
                "syncPolicy": {
                    "automated": {
                        "allowEmpty": False,
                        "prune": True,
                        "selfHeal": True,
                    },
                    "syncOptions": ["Prune=confirm"],
                },
            },
        }
        (extra_root / "clusters/homelab/applications/extra.yaml").write_text(
            yaml.safe_dump(extra, sort_keys=False), encoding="utf-8"
        )
        kustomization = extra_root / "clusters/homelab/kustomization.yaml"
        kustomization.write_text(
            kustomization.read_text(encoding="utf-8")
            + "  - applications/extra.yaml\n",
            encoding="utf-8",
        )
        catalog_path = extra_root / "validation/catalog.json"
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        catalog["applications"].append(
            {
                "name": "extra",
                "path": "components/certificates",
                "project": "platform",
                "namespace": "cert-manager",
                "wave": 16,
                "chart": {
                    "repoURL": "https://charts.jetstack.io",
                    "chart": "cert-manager",
                    "version": "v1.22.0",
                },
            }
        )
        catalog_path.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        result = self.validate_all(extra_root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "extra Helm option valueFiles is not supported by the renderer",
            result.stderr,
        )

    def test_mouseion_project_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_mouseion_project(ROOT), [])

    def test_mouseion_project_negative_fixtures_are_rejected(self) -> None:
        cases = (
            ("mouseion-project-secret.yaml", "must not allow /Secret"),
            (
                "mouseion-project-role.yaml",
                "must not allow rbac.authorization.k8s.io/Role",
            ),
            ("mouseion-project-namespace.yaml", "must not allow /Namespace"),
        )
        for fixture, expected in cases:
            with self.subTest(fixture=fixture):
                root = self.tmp / fixture.replace(".yaml", "")
                target = root / "clusters/homelab/bootstrap/projects.yaml"
                target.parent.mkdir(parents=True)
                target.write_text(
                    (FIXTURES / fixture).read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
                failures = self.validator.check_mouseion_project(root)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn(expected, failures[0])

    def test_mouseion_project_policy_rejects_widened_or_missing_project(self) -> None:
        projects = list(
            yaml.safe_load_all(
                (ROOT / "clusters/homelab/bootstrap/projects.yaml").read_text(
                    encoding="utf-8"
                )
            )
        )
        mouseion = next(p for p in projects if p["metadata"]["name"] == "mouseion")
        mutations = {
            "cluster kind": (
                "clusterResourceWhitelist",
                [{"group": "", "kind": "Namespace"}],
                "must not allow /Namespace",
            ),
            "no kind list": (
                "namespaceResourceWhitelist",
                None,
                "namespaceResourceWhitelist must list exactly",
            ),
            "source": ("sourceRepos", ["*"], "sourceRepos must be exactly"),
            "chart path source": (
                "sourceRepos",
                [
                    PLATFORM_REPO_URL,
                    "ghcr.io/justin-hayes/mouseion",
                ],
                "sourceRepos must be exactly",
            ),
            "other chart source": (
                "sourceRepos",
                [
                    PLATFORM_REPO_URL,
                    "oci://ghcr.io/justin-hayes/mouseion/other",
                ],
                "sourceRepos must be exactly",
            ),
            "non-string source": (
                "sourceRepos",
                [*mouseion["spec"]["sourceRepos"], 1],
                "sourceRepos must be exactly",
            ),
            "junk kind entry": (
                "namespaceResourceWhitelist",
                [*mouseion["spec"]["namespaceResourceWhitelist"], "*"],
                "namespaceResourceWhitelist has a malformed entry",
            ),
            "destination": (
                "destinations",
                [{"namespace": "*", "server": "*"}],
                "destinations must be exactly",
            ),
        }
        target = self.tmp / "clusters/homelab/bootstrap/projects.yaml"
        target.parent.mkdir(parents=True)
        for label, (field, value, expected) in mutations.items():
            with self.subTest(label=label):
                widened = copy.deepcopy(mouseion)
                if value is None:
                    del widened["spec"][field]
                else:
                    widened["spec"][field] = value
                target.write_text(yaml.safe_dump(widened), encoding="utf-8")
                joined = "\n".join(self.validator.check_mouseion_project(self.tmp))
                self.assertIn(expected, joined)
        target.write_text("", encoding="utf-8")
        self.assertIn(
            "AppProject mouseion is not declared exactly once",
            "\n".join(self.validator.check_mouseion_project(self.tmp)),
        )

    def test_platform_smoke_boundary_package_declares_exact_guardrails(self) -> None:
        documents = self.render_component("components/platform-smoke-boundary")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertEqual(
            {(kind, name) for kind, name in by_kind_name},
            {
                ("Namespace", "platform-smoke"),
                ("ResourceQuota", "platform-smoke"),
                ("LimitRange", "platform-smoke"),
                ("ServiceAccount", "platform-smoke"),
                ("CiliumNetworkPolicy", "default-deny"),
                ("CiliumNetworkPolicy", "allow-gateway-to-front"),
                ("CiliumNetworkPolicy", "allow-front-egress-to-back"),
                ("CiliumNetworkPolicy", "allow-back-ingress-from-front"),
                ("CiliumNetworkPolicy", "allow-dns-egress"),
            },
        )
        namespace = by_kind_name[("Namespace", "platform-smoke")]
        self.assertEqual(
            namespace["metadata"]["labels"],
            {
                "alexandria.io/tenancy": "platform",
                "alexandria.io/workload": "platform-smoke",
                "alexandria.io/lifecycle": "active",
                "alexandria.io/gateway-access": "true",
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/enforce-version": "v1.36",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/audit-version": "v1.36",
                "pod-security.kubernetes.io/warn": "restricted",
                "pod-security.kubernetes.io/warn-version": "v1.36",
            },
        )
        quota = by_kind_name[("ResourceQuota", "platform-smoke")]
        self.assertEqual(quota["metadata"]["namespace"], "platform-smoke")
        self.assertEqual(
            quota["spec"]["hard"],
            {
                "pods": "3",
                "services": "2",
                "persistentvolumeclaims": "0",
                "requests.cpu": "250m",
                "requests.memory": "256Mi",
                "limits.cpu": "500m",
                "limits.memory": "512Mi",
            },
        )
        limit_range = by_kind_name[("LimitRange", "platform-smoke")]
        self.assertEqual(limit_range["metadata"]["namespace"], "platform-smoke")
        self.assertEqual(
            limit_range["spec"]["limits"],
            [
                {
                    "type": "Container",
                    "defaultRequest": {"cpu": "125m", "memory": "128Mi"},
                    "default": {"cpu": "250m", "memory": "256Mi"},
                    "max": {"cpu": "250m", "memory": "256Mi"},
                }
            ],
        )
        service_account = by_kind_name[("ServiceAccount", "platform-smoke")]
        self.assertEqual(service_account["metadata"]["namespace"], "platform-smoke")
        self.assertIs(service_account["automountServiceAccountToken"], False)
        self.assertEqual(
            by_kind_name[("CiliumNetworkPolicy", "default-deny")]["spec"],
            {"endpointSelector": {}, "ingress": [{}], "egress": [{}]},
        )
        self.assertEqual(
            by_kind_name[("CiliumNetworkPolicy", "allow-gateway-to-front")]["spec"],
            {
                "endpointSelector": {
                    "matchLabels": {"app.kubernetes.io/component": "front"}
                },
                "ingress": [
                    {
                        "fromEntities": ["ingress"],
                        "toPorts": [
                            {
                                "ports": [{"port": "8080", "protocol": "TCP"}],
                                "rules": {
                                    "http": [
                                        {
                                            "method": "^GET$",
                                            "path": r"^/dial(\?[^#]*)?$",
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                ],
            },
        )
        self.assertEqual(
            by_kind_name[("CiliumNetworkPolicy", "allow-front-egress-to-back")][
                "spec"
            ],
            {
                "endpointSelector": {
                    "matchLabels": {"app.kubernetes.io/component": "front"}
                },
                "egress": [
                    {
                        "toEndpoints": [
                            {
                                "matchLabels": {
                                    "app.kubernetes.io/component": "back"
                                }
                            }
                        ],
                        "toPorts": [
                            {
                                "ports": [{"port": "8080", "protocol": "TCP"}],
                                "rules": {
                                    "http": [
                                        {
                                            "method": "^GET$",
                                            "path": "^/hostname$",
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                ],
            },
        )
        self.assertEqual(
            by_kind_name[("CiliumNetworkPolicy", "allow-back-ingress-from-front")][
                "spec"
            ],
            {
                "endpointSelector": {
                    "matchLabels": {"app.kubernetes.io/component": "back"}
                },
                "ingress": [
                    {
                        "fromEndpoints": [
                            {
                                "matchLabels": {
                                    "app.kubernetes.io/component": "front"
                                }
                            }
                        ],
                        "toPorts": [
                            {
                                "ports": [{"port": "8080", "protocol": "TCP"}],
                                "rules": {
                                    "http": [
                                        {
                                            "method": "^GET$",
                                            "path": "^/hostname$",
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                ],
            },
        )
        self.assertEqual(
            by_kind_name[("CiliumNetworkPolicy", "allow-dns-egress")]["spec"],
            {
                "endpointSelector": {},
                "egress": [
                    {
                        "toEndpoints": [
                            {
                                "matchLabels": {
                                    "k8s:io.kubernetes.pod.namespace": "kube-system",
                                    "k8s-app": "kube-dns",
                                }
                            }
                        ],
                        "toPorts": [
                            {
                                "ports": [
                                    {"port": "53", "protocol": "UDP"},
                                    {"port": "53", "protocol": "TCP"},
                                ]
                            }
                        ],
                    }
                ],
            },
        )
        self.assertNotIn("NetworkPolicy", {document["kind"] for document in documents})
        self.assertNotIn(
            "PersistentVolumeClaim", {document["kind"] for document in documents}
        )

    def test_platform_smoke_gateway_policy_allows_dial_query_string_only(self) -> None:
        documents = self.render_component("components/platform-smoke-boundary")
        policy = next(
            document
            for document in documents
            if document["kind"] == "CiliumNetworkPolicy"
            and document["metadata"]["name"] == "allow-gateway-to-front"
        )
        http_rule = policy["spec"]["ingress"][0]["toPorts"][0]["rules"]["http"][0]
        self.assertIsNotNone(re.fullmatch(http_rule["method"], "GET"))
        self.assertIsNone(re.fullmatch(http_rule["method"], "POST"))
        for allowed in (
            "/dial",
            "/dial?host=back&port=8080&request=hostname",
        ):
            self.assertIsNotNone(
                re.fullmatch(http_rule["path"], allowed),
                f"{allowed!r} should match {http_rule['path']!r}",
            )
        for denied in (
            "/shell",
            "/shutdown",
            "/dialx",
            "/dial/shell",
            "/dial?host=back#fragment",
        ):
            self.assertIsNone(
                re.fullmatch(http_rule["path"], denied),
                f"{denied!r} should not match {http_rule['path']!r}",
            )

    def test_platform_smoke_workload_package_declares_pinned_agnhost_spread_and_route(
        self,
    ) -> None:
        documents = self.render_component("components/platform-smoke")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertEqual(
            set(by_kind_name),
            {
                ("Deployment", "front"),
                ("Deployment", "back"),
                ("Service", "front"),
                ("Service", "back"),
                ("HTTPRoute", "smoke"),
            },
        )
        expected_image = (
            "registry.k8s.io/e2e-test-images/agnhost:2.53@"
            "sha256:99c6b4bb4a1e1df3f0b3752168c89358794d02258ebebc26bf21c29399011a85"
        )
        for component in ("front", "back"):
            deployment = by_kind_name[("Deployment", component)]
            self.assertEqual(deployment["metadata"]["namespace"], "platform-smoke")
            self.assertEqual(deployment["spec"]["replicas"], 1)
            self.assertEqual(deployment["spec"]["strategy"], {"type": "Recreate"})
            template = deployment["spec"]["template"]
            self.assertEqual(
                template["metadata"]["labels"],
                {
                    "app.kubernetes.io/name": "platform-smoke",
                    "app.kubernetes.io/component": component,
                    "alexandria.io/workload": "platform-smoke",
                },
            )
            pod_spec = template["spec"]
            self.assertEqual(pod_spec["serviceAccountName"], "platform-smoke")
            self.assertIs(pod_spec["automountServiceAccountToken"], False)
            self.assertNotIn("hostNetwork", pod_spec)
            pod_security = pod_spec["securityContext"]
            self.assertIs(pod_security["runAsNonRoot"], True)
            self.assertEqual(
                pod_security["seccompProfile"], {"type": "RuntimeDefault"}
            )
            affinity = pod_spec["affinity"]["podAntiAffinity"][
                "requiredDuringSchedulingIgnoredDuringExecution"
            ]
            self.assertEqual(
                affinity,
                [
                    {
                        "labelSelector": {
                            "matchLabels": {
                                "alexandria.io/workload": "platform-smoke"
                            }
                        },
                        "topologyKey": "kubernetes.io/hostname",
                    }
                ],
            )
            containers = pod_spec["containers"]
            self.assertEqual(len(containers), 1)
            container = containers[0]
            self.assertEqual(container["image"], expected_image)
            self.assertEqual(container["command"], ["/agnhost"])
            self.assertEqual(
                container["args"],
                ["netexec", "--http-port=8080", "--udp-port=8081"],
            )
            self.assertEqual(
                container["ports"],
                [{"name": "http", "containerPort": 8080, "protocol": "TCP"}],
            )
            self.assertEqual(
                container["readinessProbe"]["httpGet"],
                {"path": "/readyz", "port": "http"},
            )
            self.assertEqual(
                container["livenessProbe"]["httpGet"],
                {"path": "/healthz", "port": "http"},
            )
            self.assertEqual(
                container["resources"],
                {
                    "requests": {"cpu": "125m", "memory": "128Mi"},
                    "limits": {"cpu": "250m", "memory": "256Mi"},
                },
            )
            security = container["securityContext"]
            self.assertNotIn("privileged", security)
            self.assertIs(security["allowPrivilegeEscalation"], False)
            self.assertEqual(security["capabilities"], {"drop": ["ALL"]})
            service = by_kind_name[("Service", component)]
            self.assertEqual(service["metadata"]["namespace"], "platform-smoke")
            self.assertEqual(
                service["spec"]["selector"],
                {
                    "app.kubernetes.io/name": "platform-smoke",
                    "app.kubernetes.io/component": component,
                },
            )
            self.assertEqual(
                service["spec"]["ports"],
                [
                    {
                        "name": "http",
                        "port": 8080,
                        "targetPort": "http",
                        "protocol": "TCP",
                    }
                ],
            )
        route = by_kind_name[("HTTPRoute", "smoke")]
        self.assertEqual(route["metadata"]["namespace"], "platform-smoke")
        self.assertEqual(
            route["spec"],
            {
                "parentRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": "shared",
                        "namespace": "platform-gateway",
                    }
                ],
                "hostnames": ["smoke.apps.justinhayes.me"],
                "rules": [
                    {
                        "matches": [
                            {
                                "method": "GET",
                                "path": {
                                    "type": "Exact",
                                    "value": "/dial",
                                },
                            }
                        ],
                        "backendRefs": [
                            {
                                "group": "",
                                "kind": "Service",
                                "name": "front",
                                "port": 8080,
                            }
                        ],
                    }
                ],
            },
        )
        self.assertNotIn(
            "PersistentVolumeClaim", {document["kind"] for document in documents}
        )

    def test_platform_smoke_applications_are_ordered_after_catalog(self) -> None:
        expected = {
            "platform-smoke-boundary": (
                "7",
                "components/platform-smoke-boundary",
            ),
            "platform-smoke": ("8", "components/platform-smoke"),
        }
        for name, (wave, path) in expected.items():
            application = yaml.safe_load(
                (
                    ROOT / f"clusters/homelab/applications/{name}.yaml"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(application["metadata"]["name"], name)
            self.assertEqual(application["metadata"]["namespace"], "argocd")
            self.assertEqual(
                application["metadata"]["annotations"],
                {
                    "argocd.argoproj.io/sync-options": "Prune=confirm",
                    "argocd.argoproj.io/sync-wave": wave,
                },
            )
            self.assertEqual(application["spec"]["project"], "platform")
            self.assertEqual(
                application["spec"]["source"],
                {
                    "repoURL": PLATFORM_REPO_URL,
                    "targetRevision": "main",
                    "path": path,
                },
            )
            self.assertEqual(
                application["spec"]["destination"],
                {
                    "server": "https://kubernetes.default.svc",
                    "namespace": "platform-smoke",
                },
            )
            self.assertEqual(
                application["spec"]["syncPolicy"]["automated"],
                {"allowEmpty": False, "prune": True, "selfHeal": True},
            )
            self.assertEqual(
                application["spec"]["syncPolicy"]["syncOptions"],
                ["Prune=confirm"],
            )
            self.assertIn(
                "resources-finalizer.argocd.argoproj.io",
                application["metadata"]["finalizers"],
            )

    def test_access_package_declares_argocd_route_and_dex_secret(self) -> None:
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/access.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(application["spec"]["source"]["path"], "components/access")
        self.assertEqual(application["spec"]["destination"]["namespace"], "argocd")

        documents = self.render_component("components/access")
        self.assertEqual(len(documents), 3)
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        route = by_kind_name[("HTTPRoute", "argocd-server")]
        self.assertEqual(route["metadata"]["namespace"], "argocd")
        self.assertEqual(
            route["spec"],
            {
                "parentRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": "shared",
                        "namespace": "platform-gateway",
                    }
                ],
                "hostnames": ["argocd.apps.justinhayes.me"],
                "rules": [
                    {
                        "backendRefs": [
                            {
                                "group": "",
                                "kind": "Service",
                                "name": "argocd-server",
                                "port": 80,
                            }
                        ]
                    }
                ],
            },
        )
        for name, data in (
            (
                "argocd-dex-github",
                {
                    "clientID": "argocd.dex-github.client_id",
                    "clientSecret": "argocd.dex-github.client_secret",
                },
            ),
            (
                "argocd-notifications-healthchecks",
                {"healthchecks-url": "argocd.notifications.healthchecks_url"},
            ),
        ):
            with self.subTest(name=name):
                secret = by_kind_name[("ExternalSecret", name)]
                self.assertEqual(secret["apiVersion"], "external-secrets.io/v1")
                self.assertEqual(secret["metadata"]["namespace"], "argocd")
                self.assertEqual(
                    secret["spec"]["secretStoreRef"],
                    {
                        "name": "bitwarden-platform",
                        "kind": "ClusterSecretStore",
                    },
                )
                self.assertEqual(secret["spec"]["refreshInterval"], "1h0m0s")
                self.assertEqual(secret["spec"]["refreshPolicy"], "Periodic")
                self.assertEqual(secret["spec"]["target"]["name"], name)
                self.assertEqual(
                    secret["spec"]["target"]["creationPolicy"], "Owner"
                )
                self.assertEqual(
                    secret["spec"]["target"]["deletionPolicy"], "Retain"
                )
                self.assertEqual(
                    secret["spec"]["target"]["template"]["metadata"]["labels"],
                    {"app.kubernetes.io/part-of": "argocd"},
                )
                self.assertEqual(
                    {
                        item["secretKey"]: item["remoteRef"]["key"]
                        for item in secret["spec"]["data"]
                    },
                    data,
                )
                self.assertEqual(self.validator._check_external_secret(secret), [])

    def test_platform_project_allows_platform_smoke_destination_and_kinds(
        self,
    ) -> None:
        project = next(
            document
            for document in yaml.safe_load_all(
                (
                    ROOT / "clusters/homelab/bootstrap/projects.yaml"
                ).read_text(encoding="utf-8")
            )
            if isinstance(document, dict)
            and document["metadata"]["name"] == "platform"
        )
        self.assertIn(
            {"namespace": "platform-smoke", "server": "https://kubernetes.default.svc"},
            project["spec"]["destinations"],
        )
        kinds = project["spec"]["namespaceResourceWhitelist"]
        for expected in (
            {"group": "", "kind": "ResourceQuota"},
            {"group": "", "kind": "LimitRange"},
            {"group": "", "kind": "ServiceAccount"},
            {"group": "", "kind": "Service"},
            {"group": "apps", "kind": "Deployment"},
            {"group": "cilium.io", "kind": "CiliumNetworkPolicy"},
            {"group": "gateway.networking.k8s.io", "kind": "HTTPRoute"},
        ):
            self.assertIn(expected, kinds)
        # Mouseion's claims need the kind; platform-smoke still forbids it.
        self.assertIn({"group": "", "kind": "PersistentVolumeClaim"}, kinds)

    def test_platform_project_allows_scrape_configs(self) -> None:
        projects = {
            document["metadata"]["name"]: document
            for document in yaml.safe_load_all(
                (
                    ROOT / "clusters/homelab/bootstrap/projects.yaml"
                ).read_text(encoding="utf-8")
            )
            if isinstance(document, dict)
        }
        scrape_config = {"group": "monitoring.coreos.com", "kind": "ScrapeConfig"}
        self.assertIn(
            scrape_config,
            projects["platform"]["spec"]["namespaceResourceWhitelist"],
        )
        self.assertNotIn(
            scrape_config,
            projects["mouseion"]["spec"]["namespaceResourceWhitelist"],
        )

    def test_platform_smoke_negative_fixtures_are_rejected(self) -> None:
        cases = (
            (
                "platform-smoke-privileged.yaml",
                "must not run privileged",
            ),
            (
                "platform-smoke-pvc.yaml",
                "PersistentVolumeClaims are forbidden in platform-smoke",
            ),
            (
                "platform-smoke-wrong-labels.yaml",
                "labels must match WORKLOAD-02 exactly",
            ),
            (
                "platform-smoke-quota.yaml",
                "ResourceQuota platform-smoke hard limits differ: persistentvolumeclaims",
            ),
            (
                "platform-smoke-policy-broad.yaml",
                "must not allow any outbound entity",
            ),
            (
                "platform-smoke-policy-egress.yaml",
                "toEndpoints may select only kube-system, platform-smoke pods",
            ),
            (
                "platform-smoke-wrong-route.yaml",
                "HTTPRoute must serve only smoke.apps.justinhayes.me",
            ),
            (
                "platform-smoke-route-prefix.yaml",
                "HTTPRoute must match only GET /dial exactly",
            ),
            (
                "platform-smoke-policy-l7-wide.yaml",
                "may allow only the exact proof HTTP rule",
            ),
            (
                "platform-smoke-rolling.yaml",
                "must use strategy type Recreate",
            ),
        )
        for fixture, expected in cases:
            with self.subTest(fixture=fixture):
                root = self.tmp / fixture.replace(".yaml", "")
                target = root / "components/platform-smoke" / fixture
                target.parent.mkdir(parents=True)
                target.write_text(
                    (FIXTURES / fixture).read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
                joined = "\n".join(self.validator.check_workload_policy(root))
                self.assertIn(expected, joined)

    def test_application_omitted_from_root_kustomization_is_rejected(self) -> None:
        application = self.load_fixture("application-multi-source.yaml")
        root = self.make_root(application)
        (root / "clusters/homelab/kustomization.yaml").write_text(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: []\n",
            encoding="utf-8",
        )
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("not reachable from the root Kustomization", joined)

    def test_unsupported_argo_source_options_are_rejected(self) -> None:
        for fixture in (
            "application-unsupported-helm-parameters.yaml",
            "application-unsupported-kustomize.yaml",
        ):
            with self.subTest(fixture=fixture):
                application = self.load_fixture(fixture)
                root = self.make_root(application)
                joined = "\n".join(self.validator.check_argo_graph(root))
                self.assertIn("not supported by the renderer", joined)
        base = self.load_fixture("application-multi-source.yaml")
        base["spec"]["sources"][0]["helm"]["valueFiles"] = ["values.yaml"]
        root = self.make_root(base)
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn("Helm option valueFiles is not supported", joined)

    def test_package_shape_is_enforced(self) -> None:
        chart_single = self.load_fixture("application-chart-single-source.yaml")
        root = self.make_root(
            chart_single,
            catalog_application={
                "name": "cert-manager",
                "path": "components/certificates",
                "project": "platform",
                "namespace": "cert-manager",
                "wave": 0,
                "chart": {
                    "repoURL": "https://charts.jetstack.io",
                    "chart": "cert-manager",
                    "version": "v1.22.0",
                },
            },
        )
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn(
            "must use spec.sources with one chart and one local source", joined
        )

        local_two = self.load_fixture("application-local-two-sources.yaml")
        root = self.make_root(
            local_two,
            catalog_application={
                "name": "gateway",
                "path": "components/gateway",
                "project": "platform",
                "namespace": "platform-gateway",
                "wave": 0,
            },
        )
        joined = "\n".join(self.validator.check_argo_graph(root))
        self.assertIn(
            "local-only catalog unit and must use a single local Git source", joined
        )

    def test_duplicate_rendered_resources_are_rejected(self) -> None:
        document = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "cert-manager",
                "annotations": {
                    "argocd.argoproj.io/sync-options": "Prune=confirm"
                },
            },
        }
        joined = "\n".join(
            self.validator.check_rendered_set([document, copy.deepcopy(document)], "fixture")
        )
        self.assertIn("duplicate resource identity", joined)

    def test_duplicate_ownership_claims_are_rejected(self) -> None:
        root = self.tmp / "ownership"
        (root / "validation").mkdir(parents=True)
        (root / "validation/ownership.json").write_text(
            json.dumps(
                {
                    "bootstrap": ["test"],
                    "reconciled": [],
                    "resource_claims": {
                        "bootstrap": [],
                        "reconciled": [
                            "v1/Namespace//cert-manager",
                            "v1/Namespace//cert-manager",
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        joined = "\n".join(self.validator.check_ownership(root))
        self.assertIn("duplicate reconciled resource claim", joined)

    def test_rendered_policy_checks_cover_all_relevant_kinds(self) -> None:
        certificate = yaml.safe_load(
            (ROOT / "components/platform-gateway/certificate-wildcard.yaml").read_text(
                encoding="utf-8"
            )
        )
        certificate["metadata"].pop("annotations")
        joined = "\n".join(
            self.validator.check_rendered_documents([certificate], "fixture")
        )
        self.assertIn("high-blast resource Certificate", joined)
        self.assertIn("Prune=confirm", joined)

        for fixture, expected in (
            ("cluster-issuer.yaml", "ClusterIssuer is forbidden"),
            ("external-secret-data-from-find.yaml", "dataFrom.find is forbidden"),
            (
                "platform-smoke-policy-broad.yaml",
                "must not allow any outbound entity",
            ),
            (
                "private-dns-service-nodeport.yaml",
                "allocateLoadBalancerNodePorts: false",
            ),
            (
                "proxyclass-no-spread.yaml",
                "must require parent Pods spread across Nodes",
            ),
        ):
            with self.subTest(fixture=fixture):
                document = self.load_fixture(fixture)
                joined = "\n".join(
                    self.validator.check_rendered_documents([document], fixture)
                )
                self.assertIn(expected, joined)

        application = self.load_fixture("application-multi-source.yaml")
        application["spec"]["syncPolicy"].pop("syncOptions")
        application["metadata"].pop("finalizers")
        joined = "\n".join(
            self.validator.check_rendered_documents([application], "fixture")
        )
        self.assertIn("spec.syncPolicy.syncOptions", joined)
        self.assertIn("resources-finalizer.argocd.argoproj.io", joined)

        namespace = yaml.safe_load(
            (ROOT / "components/platform-smoke-boundary/namespace.yaml").read_text(
                encoding="utf-8"
            )
        )
        joined = "\n".join(
            self.validator.check_rendered_set([namespace], "fixture")
        )
        self.assertIn("ResourceQuota platform-smoke must be declared once", joined)
        self.assertIn("Deployment platform-smoke/front missing", joined)

    def test_private_dns_service_and_proxyclass_policy_passes_for_repository(self) -> None:
        self.assertEqual(self.validator.check_service_policy(ROOT), [])
        self.assertEqual(self.validator.check_tailscale_policy(ROOT), [])
        service_root = self.tmp / "service"
        target = service_root / "components/private-dns/service.yaml"
        target.parent.mkdir(parents=True)
        target.write_text(
            (FIXTURES / "private-dns-service-nodeport.yaml").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        joined = "\n".join(self.validator.check_service_policy(service_root))
        self.assertIn("allocateLoadBalancerNodePorts: false", joined)
        proxy_root = self.tmp / "proxy"
        target = proxy_root / "components/private-dns/proxyclass.yaml"
        target.parent.mkdir(parents=True)
        target.write_text(
            (FIXTURES / "proxyclass-no-spread.yaml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        joined = "\n".join(self.validator.check_tailscale_policy(proxy_root))
        self.assertIn("must require parent Pods spread across Nodes", joined)

    def test_rendered_local_components_pass_all_policy_checks(self) -> None:
        documents: list[dict] = []
        for component in sorted((ROOT / "components").iterdir()):
            if not (component / "kustomization.yaml").is_file():
                continue
            documents.extend(self.render_component(str(component.relative_to(ROOT))))
        self.assertEqual(
            self.validator.check_rendered_set(
                documents,
                "components",
                require_prune=True,
                require_gateway=True,
            ),
            [],
        )

    def test_local_path_storage_package_declares_privileged_namespace_class_and_pinned_images(
        self,
    ) -> None:
        documents = self.render_component("components/local-path-storage")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        namespace = by_kind_name[("Namespace", "local-path-storage")]
        self.assertEqual(
            namespace["metadata"]["labels"],
            {"pod-security.kubernetes.io/enforce": "privileged"},
        )
        self.assertEqual(
            namespace["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
            "Prune=confirm",
        )

        storage_class = by_kind_name[("StorageClass", "local-path")]
        self.assertEqual(
            storage_class["metadata"]["annotations"],
            {"storageclass.kubernetes.io/is-default-class": "true"},
        )
        self.assertEqual(storage_class["provisioner"], "rancher.io/local-path")
        self.assertEqual(storage_class["volumeBindingMode"], "WaitForFirstConsumer")
        self.assertEqual(storage_class["reclaimPolicy"], "Delete")

        config = by_kind_name[("ConfigMap", "local-path-config")]
        self.assertEqual(config["metadata"]["namespace"], "local-path-storage")
        self.assertEqual(
            json.loads(config["data"]["config.json"])["nodePathMap"],
            [
                {
                    "node": "DEFAULT_PATH_FOR_NON_LISTED_NODES",
                    "paths": ["/var/mnt/local-path-provisioner"],
                }
            ],
        )
        helper_pod = yaml.safe_load(config["data"]["helperPod.yaml"])
        self.assertEqual(
            helper_pod["spec"]["containers"][0]["image"],
            "docker.io/library/busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028",
        )

        deployment = by_kind_name[("Deployment", "local-path-provisioner")]
        pod_spec = deployment["spec"]["template"]["spec"]
        container = pod_spec["containers"][0]
        self.assertEqual(
            container["image"],
            "docker.io/rancher/local-path-provisioner:v0.0.39@sha256:1032cd465cdc5be1a30ac0516d19faa853effcb8affba6b5a3d9c71779dc54a7",
        )
        volume_mounts = {
            mount["mountPath"]: mount["name"]
            for mount in container["volumeMounts"]
        }
        self.assertIn("/var/mnt/local-path-provisioner", volume_mounts)
        volumes = {volume["name"]: volume for volume in pod_spec["volumes"]}
        host_path = volumes[
            volume_mounts["/var/mnt/local-path-provisioner"]
        ]["hostPath"]
        self.assertEqual(host_path["path"], "/var/mnt/local-path-provisioner")

    def test_local_path_storage_application_is_catalogued(self) -> None:
        application = yaml.safe_load(
            (
                ROOT / "clusters/homelab/applications/local-path-storage.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(application["spec"]["project"], "platform")
        self.assertEqual(
            application["spec"]["source"]["path"], "components/local-path-storage"
        )
        self.assertEqual(
            application["spec"]["destination"]["namespace"], "local-path-storage"
        )
        self.assertIn(
            "applications/local-path-storage.yaml",
            yaml.safe_load(
                (ROOT / "clusters/homelab/kustomization.yaml").read_text(
                    encoding="utf-8"
                )
            )["resources"],
        )
        self.assertIn("local-path-storage", self.validator.LOCAL_ONLY_APPLICATIONS)
        projects = {
            document["metadata"]["name"]: document["spec"]
            for document in yaml.safe_load_all(
                (ROOT / "clusters/homelab/bootstrap/projects.yaml").read_text(
                    encoding="utf-8"
                )
            )
        }
        destination = {
            "namespace": "local-path-storage",
            "server": "https://kubernetes.default.svc",
        }
        storage_class = {"group": "storage.k8s.io", "kind": "StorageClass"}
        self.assertIn(destination, projects["platform"]["destinations"])
        self.assertIn(storage_class, projects["platform"]["clusterResourceWhitelist"])
        self.assertNotIn(destination, projects["mouseion"]["destinations"])
        self.assertEqual(projects["mouseion"]["clusterResourceWhitelist"], [])
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        self.assertIn("local-path-storage", catalog["lifecycle_units"])
        self.assertIn(
            {
                "name": "local-path-storage",
                "path": "components/local-path-storage",
                "project": "platform",
                "namespace": "local-path-storage",
                "wave": 12,
            },
            catalog["applications"],
        )
        ownership = json.loads(
            (ROOT / "validation/ownership.json").read_text(encoding="utf-8")
        )
        self.assertIn("local-path-storage", ownership["reconciled"])
        for claim in (
            "argoproj.io/v1alpha1/Application/argocd/local-path-storage",
            "storage.k8s.io/v1/StorageClass//local-path",
            "v1/Namespace//local-path-storage",
        ):
            self.assertIn(claim, ownership["resource_claims"]["reconciled"])

    def storage_class_failures(self, documents: list[dict]) -> tuple[str, str]:
        """Return the local-file and rendered-output failures for the documents."""
        target = self.tmp / "components/storage/fixture.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(yaml.safe_dump_all(documents), encoding="utf-8")
        return (
            "\n".join(self.validator.check_default_storage_class(self.tmp)),
            "\n".join(self.validator.check_rendered_set(documents, "fixture")),
        )

    def test_second_default_storage_class_is_rejected_in_local_files_and_rendered_output(
        self,
    ) -> None:
        self.assertEqual(self.validator.check_default_storage_class(ROOT), [])
        document = self.load_fixture("storage-class-second-default.yaml")
        for output in self.storage_class_failures([document]):
            with self.subTest(output=output):
                self.assertIn(
                    "only one default StorageClass is permitted, found "
                    "local-path, second-default",
                    output,
                )
        # The same two classes in separate files are still one configuration.
        first, second = document["items"]
        self.storage_class_failures([first])
        other = self.tmp / "components/other/storageclass.yaml"
        other.parent.mkdir(parents=True)
        other.write_text(yaml.safe_dump(second), encoding="utf-8")
        self.assertIn(
            "only one default StorageClass is permitted",
            "\n".join(self.validator.check_default_storage_class(self.tmp)),
        )

    def test_default_storage_class_must_be_local_path(self) -> None:
        def storage_class(name: str, provisioner: str, annotations: dict) -> dict:
            return {
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": {"name": name, "annotations": annotations},
                "provisioner": provisioner,
            }

        default = {"storageclass.kubernetes.io/is-default-class": "true"}
        beta = {"storageclass.beta.kubernetes.io/is-default-class": "true"}
        local_path = storage_class("local-path", "rancher.io/local-path", default)
        not_default = storage_class(
            "other",
            "example.com/other",
            {"storageclass.kubernetes.io/is-default-class": "false"},
        )
        self.assertEqual(
            self.storage_class_failures([local_path, not_default]), ("", "")
        )
        for rejected in (
            storage_class("other", "rancher.io/local-path", default),
            storage_class("local-path", "example.com/other", default),
            storage_class("other", "example.com/other", beta),
        ):
            for output in self.storage_class_failures([rejected]):
                with self.subTest(rejected=rejected, output=output):
                    self.assertIn(
                        "must be local-path with provisioner rancher.io/local-path",
                        output,
                    )

    def test_kubelet_serving_cert_approver_package_declares_restricted_namespace_and_pinned_image(
        self,
    ) -> None:
        documents = self.render_component("components/kubelet-serving-cert-approver")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertEqual(
            set(by_kind_name),
            {
                ("Namespace", "kubelet-serving-cert-approver"),
                ("ServiceAccount", "kubelet-serving-cert-approver"),
                ("ClusterRole", "certificates:kubelet-serving-cert-approver"),
                ("ClusterRoleBinding", "kubelet-serving-cert-approver"),
                ("Deployment", "kubelet-serving-cert-approver"),
            },
        )
        namespace = by_kind_name[("Namespace", "kubelet-serving-cert-approver")]
        self.assertEqual(
            namespace["metadata"]["labels"],
            {
                "app.kubernetes.io/instance": "kubelet-serving-cert-approver",
                "app.kubernetes.io/name": "kubelet-serving-cert-approver",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/warn": "restricted",
            },
        )
        self.assertEqual(
            namespace["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": "-1",
            },
        )
        service_account = by_kind_name[
            ("ServiceAccount", "kubelet-serving-cert-approver")
        ]
        self.assertIs(service_account["automountServiceAccountToken"], True)

        cluster_role = by_kind_name[
            ("ClusterRole", "certificates:kubelet-serving-cert-approver")
        ]
        self.assertIn(
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["signers"],
                "resourceNames": ["kubernetes.io/kubelet-serving"],
                "verbs": ["approve"],
            },
            cluster_role["rules"],
        )
        self.assertEqual(
            self.validator.signer_approval_document_failures(cluster_role), []
        )
        binding = by_kind_name[("ClusterRoleBinding", "kubelet-serving-cert-approver")]
        self.assertEqual(
            binding["roleRef"]["name"], "certificates:kubelet-serving-cert-approver"
        )
        self.assertEqual(
            binding["subjects"],
            [
                {
                    "kind": "ServiceAccount",
                    "name": "kubelet-serving-cert-approver",
                    "namespace": "kubelet-serving-cert-approver",
                }
            ],
        )

        deployment = by_kind_name[("Deployment", "kubelet-serving-cert-approver")]
        self.assertEqual(deployment["spec"]["replicas"], 1)
        container = deployment["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(
            container["image"],
            "ghcr.io/alex1989hu/kubelet-serving-cert-approver:0.12.1"
            "@sha256:445a8e5584f659701092d2ec8b625da8929dc75fe4d45274333bd9fe6db8fb75",
        )
        self.assertEqual(container["imagePullPolicy"], "IfNotPresent")
        self.assertEqual(container["args"], ["serve"])

    def test_kubelet_serving_cert_approver_application_is_catalogued(self) -> None:
        application = yaml.safe_load(
            (
                ROOT
                / "clusters/homelab/applications/kubelet-serving-cert-approver.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(application["spec"]["project"], "platform")
        self.assertEqual(
            application["spec"]["source"]["path"],
            "components/kubelet-serving-cert-approver",
        )
        self.assertEqual(
            application["spec"]["destination"]["namespace"],
            "kubelet-serving-cert-approver",
        )
        self.assertEqual(
            application["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"],
            "11",
        )
        self.assertIn(
            "kubelet-serving-cert-approver",
            self.validator.LOCAL_ONLY_APPLICATIONS,
        )
        project = next(
            document
            for document in yaml.safe_load_all(
                (
                    ROOT / "clusters/homelab/bootstrap/projects.yaml"
                ).read_text(encoding="utf-8")
            )
            if isinstance(document, dict) and document["metadata"]["name"] == "platform"
        )
        self.assertIn(
            {
                "namespace": "kubelet-serving-cert-approver",
                "server": "https://kubernetes.default.svc",
            },
            project["spec"]["destinations"],
        )
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        self.assertIn("kubelet-serving-cert-approver", catalog["lifecycle_units"])
        self.assertIn(
            {
                "name": "kubelet-serving-cert-approver",
                "path": "components/kubelet-serving-cert-approver",
                "project": "platform",
                "namespace": "kubelet-serving-cert-approver",
                "wave": 11,
            },
            catalog["applications"],
        )
        ownership = json.loads(
            (ROOT / "validation/ownership.json").read_text(encoding="utf-8")
        )
        self.assertIn("kubelet-serving-cert-approver", ownership["reconciled"])
        self.assertIn(
            "argoproj.io/v1alpha1/Application/argocd/kubelet-serving-cert-approver",
            ownership["resource_claims"]["reconciled"],
        )
        self.assertIn(
            "v1/Namespace//kubelet-serving-cert-approver",
            ownership["resource_claims"]["reconciled"],
        )

    def kubelet_tls_policy_failures(self, fixture_name: str) -> list[str]:
        target = self.tmp / "components/metrics-server" / fixture_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            (FIXTURES / fixture_name).read_text(encoding="utf-8"), encoding="utf-8"
        )
        return self.validator.check_kubelet_tls_policy(self.tmp)

    def test_kubelet_insecure_tls_argument_is_rejected_in_local_files_and_rendered_output(
        self,
    ) -> None:
        self.assertEqual(self.validator.check_kubelet_tls_policy(ROOT), [])
        for fixture, flag in (
            ("kubelet-insecure-tls.yaml", "--kubelet-insecure-tls"),
            ("kubelet-insecure-tls-value.yaml", "--kubelet-insecure-tls"),
            (
                "kubelet-deprecated-insecure.yaml",
                "--deprecated-kubelet-completely-insecure",
            ),
            (
                "kubelet-deprecated-insecure-value.yaml",
                "--deprecated-kubelet-completely-insecure",
            ),
        ):
            with self.subTest(fixture=fixture):
                joined = "\n".join(self.kubelet_tls_policy_failures(fixture))
                self.assertIn("metrics-server", joined)
                self.assertIn(flag, joined)
                document = self.load_fixture(fixture)
                rendered = "\n".join(
                    self.validator.check_rendered_documents([document], fixture)
                )
                self.assertIn(flag, rendered)

    def test_kubelet_insecure_tls_check_applies_to_list_documents(self) -> None:
        fixture = "kubelet-insecure-tls-list.yaml"
        document = self.load_fixture(fixture)
        rendered = "\n".join(
            self.validator.check_rendered_documents([document], fixture)
        )
        joined = "\n".join(self.kubelet_tls_policy_failures(fixture))
        for output in (rendered, joined):
            with self.subTest(output=output):
                self.assertIn("Deployment list-metrics-server", output)
                self.assertIn("container metrics-server must not pass --kubelet-insecure-tls", output)

    def test_kubelet_insecure_tls_check_covers_commands_and_all_container_lists_and_ignores_other_flags(
        self,
    ) -> None:
        document = self.load_fixture("kubelet-insecure-tls.yaml")
        pod_spec = document["spec"]["template"]["spec"]
        template = pod_spec["containers"][0].copy()
        template.pop("args")
        pod_spec["containers"] = [
            {
                "name": "regular",
                "image": template["image"],
                "args": ["--kubelet-insecure-tls-extra"],
            },
            {
                "name": "separate",
                "image": template["image"],
                "args": ["--deprecated-kubelet-completely-insecure", "true"],
            },
        ]
        pod_spec["initContainers"] = [
            {
                "name": "init",
                "image": template["image"],
                "command": ["metrics-server", "--kubelet-insecure-tls"],
            }
        ]
        pod_spec["ephemeralContainers"] = [
            {
                "name": "debug",
                "image": template["image"],
                "args": ["--kubelet-insecure-tls=false"],
            }
        ]
        joined = "\n".join(
            self.validator.check_rendered_documents([document], "fixture")
        )
        self.assertNotIn("regular", joined)
        self.assertIn("init", joined)
        self.assertIn("debug", joined)
        self.assertIn("separate", joined)
        self.assertIn("--deprecated-kubelet-completely-insecure", joined)
        self.assertEqual(
            self.validator.kubelet_tls_document_failures(
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "safe", "namespace": "metrics-server"},
                    "spec": {
                        "containers": [
                            {
                                "name": "safe",
                                "image": template["image"],
                                "args": [
                                    "--kubelet-insecure-tls-extra",
                                    "--deprecated-kubelet-completely-insecure-extra",
                                ],
                            }
                        ]
                    },
                }
            ),
            [],
        )

    def test_metrics_server_package_declares_restricted_namespace_pinned_image_and_arguments(
        self,
    ) -> None:
        documents = self.render_component("components/metrics-server")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        namespace = by_kind_name[("Namespace", "metrics-server")]
        self.assertEqual(
            namespace["metadata"]["labels"],
            {"pod-security.kubernetes.io/enforce": "restricted"},
        )
        self.assertEqual(
            namespace["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": "-1",
            },
        )

        service_account = by_kind_name[("ServiceAccount", "metrics-server")]
        self.assertEqual(service_account["metadata"]["namespace"], "metrics-server")
        self.assertIs(service_account["automountServiceAccountToken"], True)

        self.assertIn(
            ("ClusterRole", "system:aggregated-metrics-reader"), by_kind_name
        )
        self.assertIn(("ClusterRole", "system:metrics-server"), by_kind_name)
        self.assertIn(
            ("ClusterRoleBinding", "metrics-server:system:auth-delegator"),
            by_kind_name,
        )
        self.assertIn(("ClusterRoleBinding", "system:metrics-server"), by_kind_name)

        auth_reader = by_kind_name[
            ("RoleBinding", "metrics-server-auth-reader")
        ]
        self.assertEqual(auth_reader["metadata"]["namespace"], "kube-system")
        self.assertEqual(
            auth_reader["roleRef"],
            {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "extension-apiserver-authentication-reader",
            },
        )
        self.assertEqual(
            auth_reader["subjects"],
            [
                {
                    "kind": "ServiceAccount",
                    "name": "metrics-server",
                    "namespace": "metrics-server",
                }
            ],
        )

        for (kind, _name), document in by_kind_name.items():
            metadata = document["metadata"]
            if kind == "RoleBinding" and metadata["name"] == "metrics-server-auth-reader":
                continue
            if metadata.get("namespace") is not None:
                self.assertEqual(
                    metadata["namespace"],
                    "metrics-server",
                    f"{kind} {metadata['name']}",
                )
            for subject in document.get("subjects", []):
                if subject.get("kind") == "ServiceAccount":
                    self.assertEqual(
                        subject.get("namespace"),
                        "metrics-server",
                        f"{kind} {metadata['name']} subject",
                    )

        service = by_kind_name[("Service", "metrics-server")]
        self.assertEqual(service["metadata"]["namespace"], "metrics-server")
        self.assertEqual(service["metadata"]["labels"], {"k8s-app": "metrics-server"})
        self.assertEqual(
            service["spec"]["ports"],
            [
                {
                    "appProtocol": "https",
                    "name": "https",
                    "port": 443,
                    "protocol": "TCP",
                    "targetPort": "https",
                }
            ],
        )
        self.assertEqual(service["spec"]["selector"], {"k8s-app": "metrics-server"})

        deployment = by_kind_name[("Deployment", "metrics-server")]
        self.assertEqual(deployment["metadata"]["namespace"], "metrics-server")
        self.assertEqual(deployment["metadata"]["labels"], {"k8s-app": "metrics-server"})
        self.assertEqual(deployment["spec"]["replicas"], 1)
        self.assertEqual(
            deployment["spec"]["selector"],
            {"matchLabels": {"k8s-app": "metrics-server"}},
        )
        self.assertEqual(
            deployment["spec"]["template"]["metadata"]["labels"],
            {"k8s-app": "metrics-server"},
        )
        pod_spec = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["serviceAccountName"], "metrics-server")
        containers = pod_spec["containers"]
        self.assertEqual(len(containers), 1)
        container = containers[0]
        self.assertEqual(
            container["image"],
            "registry.k8s.io/metrics-server/metrics-server:v0.9.2@sha256:4d9d1c00911c693b5c17f5306c76955822a9c4b822ae6e8d37ff6829b5eadbd1",
        )
        self.assertEqual(container["imagePullPolicy"], "IfNotPresent")
        self.assertEqual(
            container["args"],
            [
                "--cert-dir=/tmp",
                "--secure-port=10250",
                "--kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname",
                "--kubelet-use-node-status-port",
                "--metric-resolution=15s",
            ],
        )
        self.assertNotIn("command", container)

        apiservice = by_kind_name[("APIService", "v1beta1.metrics.k8s.io")]
        self.assertEqual(apiservice["metadata"]["labels"], {"k8s-app": "metrics-server"})
        self.assertEqual(apiservice["spec"]["group"], "metrics.k8s.io")
        self.assertEqual(apiservice["spec"]["version"], "v1beta1")
        self.assertEqual(
            apiservice["spec"]["service"],
            {"name": "metrics-server", "namespace": "metrics-server"},
        )
        self.assertIs(apiservice["spec"]["insecureSkipTLSVerify"], True)

    def test_metrics_server_application_is_catalogued(self) -> None:
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/metrics-server.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(application["spec"]["project"], "platform")
        self.assertEqual(
            application["spec"]["source"]["path"], "components/metrics-server"
        )
        self.assertEqual(
            application["spec"]["destination"]["namespace"], "metrics-server"
        )
        self.assertIn(
            "applications/metrics-server.yaml",
            yaml.safe_load(
                (ROOT / "clusters/homelab/kustomization.yaml").read_text(
                    encoding="utf-8"
                )
            )["resources"],
        )
        self.assertIn("metrics-server", self.validator.LOCAL_ONLY_APPLICATIONS)
        projects = {
            document["metadata"]["name"]: document["spec"]
            for document in yaml.safe_load_all(
                (ROOT / "clusters/homelab/bootstrap/projects.yaml").read_text(
                    encoding="utf-8"
                )
            )
        }
        destination = {
            "namespace": "metrics-server",
            "server": "https://kubernetes.default.svc",
        }
        self.assertIn(destination, projects["platform"]["destinations"])
        self.assertNotIn(destination, projects["mouseion"]["destinations"])
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        self.assertIn("metrics-server", catalog["lifecycle_units"])
        self.assertIn(
            {
                "name": "metrics-server",
                "path": "components/metrics-server",
                "project": "platform",
                "namespace": "metrics-server",
                "wave": 13,
            },
            catalog["applications"],
        )
        waves = {entry["name"]: entry["wave"] for entry in catalog["applications"]}
        self.assertGreater(
            waves["metrics-server"], waves["kubelet-serving-cert-approver"]
        )
        ownership = json.loads(
            (ROOT / "validation/ownership.json").read_text(encoding="utf-8")
        )
        self.assertIn("metrics-server", ownership["reconciled"])
        for claim in (
            "apiregistration.k8s.io/v1/APIService//v1beta1.metrics.k8s.io",
            "argoproj.io/v1alpha1/Application/argocd/metrics-server",
            "v1/Namespace//metrics-server",
        ):
            self.assertIn(claim, ownership["resource_claims"]["reconciled"])

    def test_monitoring_namespaces_declare_pod_security_and_wave(self) -> None:
        documents = self.render_component("components/monitoring")
        namespaces = {
            document["metadata"]["name"]: document
            for document in documents
            if document["kind"] == "Namespace"
        }
        self.assertEqual(set(namespaces), {"monitoring", "monitoring-node"})
        for name, labels in (
            (
                "monitoring",
                {
                    "alexandria.io/gateway-access": "true",
                    "pod-security.kubernetes.io/enforce": "restricted",
                },
            ),
            (
                "monitoring-node",
                {"pod-security.kubernetes.io/enforce": "privileged"},
            ),
        ):
            namespace = namespaces[name]
            self.assertEqual(
                namespace["metadata"]["labels"],
                labels,
            )
            self.assertEqual(
                namespace["metadata"]["annotations"],
                {
                    "argocd.argoproj.io/sync-options": "Prune=confirm",
                    "argocd.argoproj.io/sync-wave": "-1",
                },
            )

    def test_monitoring_scrape_configs_declare_exact_targets(self) -> None:
        documents = self.render_component("components/monitoring")
        scrape_configs = {
            document["metadata"]["name"]: document
            for document in documents
            if document["kind"] == "ScrapeConfig"
        }
        expected = {
            "vm-node-exporter": {
                "jobName": "node-exporter",
                "staticConfigs": [
                    {
                        "targets": ["192.168.0.15:9100"],
                        "labels": {"instance": "db01", "service": "db01"},
                    },
                    {
                        "targets": ["192.168.0.16:9100"],
                        "labels": {"instance": "obj01", "service": "obj01"},
                    },
                ],
            },
            "vm-postgresql": {
                "jobName": "postgresql",
                "staticConfigs": [
                    {
                        "targets": ["192.168.0.15:9187"],
                        "labels": {"instance": "db01", "service": "db01"},
                    },
                ],
            },
            "vm-garage": {
                "jobName": "garage",
                "staticConfigs": [
                    {
                        "targets": ["192.168.0.16:3903"],
                        "labels": {"instance": "obj01", "service": "obj01"},
                    },
                ],
            },
        }
        self.assertEqual(set(scrape_configs), set(expected))
        for name, spec in expected.items():
            config = scrape_configs[name]
            with self.subTest(scrape_config=name):
                self.assertEqual(config["metadata"]["namespace"], "monitoring")
                self.assertEqual(
                    config["metadata"]["annotations"],
                    {"argocd.argoproj.io/sync-wave": "1"},
                )
                self.assertEqual(config["spec"], spec)

    def test_postgresql_prometheus_rule_declares_alerts(self) -> None:
        documents = self.render_component("components/monitoring")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        rule = by_kind_name[("PrometheusRule", "postgresql")]
        self.assertEqual(rule["apiVersion"], "monitoring.coreos.com/v1")
        self.assertEqual(rule["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            rule["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        self.assertEqual(
            rule["spec"],
            {
                "groups": [
                    {
                        "name": "postgresql",
                        "rules": [
                            {
                                "alert": "PostgreSQLDown",
                                "expr": "pg_up == 0",
                                "for": "5m",
                                "labels": {"severity": "critical"},
                                "annotations": {
                                    "summary": (
                                        "PostgreSQL on {{ $labels.service }} "
                                        "is down"
                                    ),
                                    "description": (
                                        "PostgreSQL on {{ $labels.service }} "
                                        "has not answered for 5 minutes."
                                    ),
                                },
                            },
                            {
                                "alert": "PostgreSQLConnectionsHigh",
                                "expr": (
                                    "sum by (service) (pg_stat_activity_count"
                                    '{backend_type="client backend"}) '
                                    "/ on (service) max by (service) "
                                    "(pg_settings_max_connections) > 0.8"
                                ),
                                "for": "10m",
                                "labels": {"severity": "warning"},
                                "annotations": {
                                    "summary": (
                                        "PostgreSQL connections on "
                                        "{{ $labels.service }} are high"
                                    ),
                                    "description": (
                                        "PostgreSQL on {{ $labels.service }} is "
                                        "using {{ $value | humanizePercentage }} "
                                        "of its connections."
                                    ),
                                },
                            },
                        ],
                    }
                ]
            },
        )

    def test_standalone_vms_prometheus_rule_declares_namespace_and_wave(
        self,
    ) -> None:
        documents = self.render_component("components/monitoring")
        rule = next(
            document
            for document in documents
            if document["kind"] == "PrometheusRule"
            and document["metadata"]["name"] == "standalone-vms"
        )
        self.assertEqual(rule["apiVersion"], "monitoring.coreos.com/v1")
        self.assertEqual(rule["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            rule["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )

    def test_data_services_dashboard_queries_are_valid(self) -> None:
        self.assertIsNotNone(
            shutil.which("promtool"),
            "promtool 3.17.0 must be installed and on PATH",
        )
        documents = self.render_component("components/monitoring")
        configmaps = [
            document
            for document in documents
            if document["kind"] == "ConfigMap"
        ]
        dashboard_configmaps = [
            document
            for document in configmaps
            if document["metadata"].get("labels", {}).get("grafana_dashboard")
            == "1"
        ]
        self.assertEqual(len(dashboard_configmaps), 1)
        self.assertEqual(
            dashboard_configmaps[0]["metadata"]["name"], "data-services"
        )
        configmap = next(
            document
            for document in configmaps
            if document["metadata"]["name"] == "data-services"
        )
        self.assertEqual(configmap["apiVersion"], "v1")
        self.assertEqual(configmap["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            configmap["metadata"]["labels"], {"grafana_dashboard": "1"}
        )
        self.assertEqual(
            configmap["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "1"},
        )
        self.assertEqual(set(configmap["data"]), {"data-services.json"})
        dashboard = json.loads(configmap["data"]["data-services.json"])
        self.assertEqual(dashboard["title"], "Data services")
        self.assertEqual(dashboard["uid"], "data-services")
        self.assertEqual(dashboard["templating"], {"list": []})

        expected_panels = [
            (
                1,
                "Health checks",
                "state-timeline",
                ["alexandria_health_check_ok"],
            ),
            (
                2,
                "Time since the last check",
                "timeseries",
                ["time() - alexandria_health_check_timestamp_seconds"],
            ),
            (
                3,
                "Connections by database",
                "timeseries",
                [
                    "sum by (datname) (pg_stat_activity_count"
                    '{backend_type="client backend"})',
                    "max(pg_settings_max_connections)",
                ],
            ),
            (
                4,
                "Transactions per second",
                "timeseries",
                [
                    "sum by (datname) "
                    "(rate(pg_stat_database_xact_commit[5m]) + "
                    "rate(pg_stat_database_xact_rollback[5m]))"
                ],
            ),
            (
                5,
                "Database size",
                "timeseries",
                ['pg_database_size_bytes{datname!~"template.*"}'],
            ),
            (
                6,
                "Time since the last archived WAL",
                "timeseries",
                ["pg_stat_archiver_last_archive_age"],
            ),
            (
                7,
                "Failed WAL archiving in the last hour",
                "timeseries",
                ["increase(pg_stat_archiver_failed_count[1h])"],
            ),
            (
                8,
                "Bucket size",
                "timeseries",
                ["alexandria_bucket_bytes", "alexandria_bucket_quota_bytes"],
            ),
            (
                9,
                "S3 requests per second",
                "timeseries",
                [
                    "sum by (api_endpoint) "
                    "(rate(api_s3_request_counter[5m]))"
                ],
            ),
            (
                10,
                "S3 errors per second",
                "timeseries",
                [
                    "sum by (api_endpoint, status_code) "
                    "(rate(api_s3_error_counter[5m]))"
                ],
            ),
            (
                11,
                "Blocks with errors, and waiting",
                "timeseries",
                [
                    "block_resync_errored_blocks",
                    "block_resync_queue_length",
                ],
            ),
        ]
        panels = dashboard["panels"]
        self.assertEqual(len(panels), 11)
        self.assertEqual([panel["id"] for panel in panels], list(range(1, 12)))
        expected_datasource = {"type": "prometheus", "uid": "prometheus"}
        all_expressions = []
        for panel, (panel_id, title, panel_type, expressions) in zip(
            panels, expected_panels
        ):
            with self.subTest(panel=title):
                self.assertEqual(panel["id"], panel_id)
                self.assertEqual(panel["title"], title)
                self.assertEqual(panel["type"], panel_type)
                self.assertEqual(panel["datasource"], expected_datasource)
                row = (panel_id - 1) // 2
                column = (panel_id - 1) % 2
                self.assertEqual(
                    panel["gridPos"],
                    {"h": 8, "w": 12, "x": column * 12, "y": row * 8},
                )
                self.assertEqual(
                    [target["refId"] for target in panel["targets"]],
                    [
                        chr(ord("A") + index)
                        for index in range(len(expressions))
                    ],
                )
                self.assertEqual(
                    [target["expr"] for target in panel["targets"]],
                    expressions,
                )
                for target in panel["targets"]:
                    self.assertEqual(target["datasource"], expected_datasource)
                    all_expressions.append(target["expr"])
        self.assertEqual(len(all_expressions), 14)

        rules = {
            "groups": [
                {
                    "name": "data-services-dashboard-queries",
                    "rules": [
                        {
                            "record": f"data_services_query_{index}",
                            "expr": query,
                        }
                        for index, query in enumerate(
                            all_expressions, start=1
                        )
                    ],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as temp:
            rules_file = Path(temp) / "data-services-queries.yaml"
            rules_file.write_text(
                yaml.safe_dump(rules, sort_keys=False), encoding="utf-8"
            )
            result = subprocess.run(
                ["promtool", "check", "rules", str(rules_file)],
                cwd=temp,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(
            result.returncode, 0, f"{result.stdout}\n{result.stderr}"
        )

    def test_monitoring_network_policies_declare_exact_rules(self) -> None:
        documents = self.render_component("components/monitoring")
        policies = [
            document
            for document in documents
            if document["kind"] == "CiliumNetworkPolicy"
        ]
        self.assertEqual(
            sorted(
                (document["metadata"].get("namespace"), document["metadata"]["name"])
                for document in policies
            ),
            sorted(MONITORING_POLICIES),
        )
        for document in policies:
            key = (
                document["metadata"].get("namespace"),
                document["metadata"]["name"],
            )
            with self.subTest(policy=key):
                self.assertEqual(document["spec"], MONITORING_POLICIES[key])
                self.assertEqual(
                    document["metadata"].get("annotations"),
                    {"argocd.argoproj.io/sync-wave": "-1"},
                )
                self.assertNotIn("egress", document["spec"])

    def monitoring_alertmanager_external_secret(self) -> dict:
        return yaml.safe_load(
            (ROOT / "components/monitoring/alertmanager-config.yaml").read_text(
                encoding="utf-8"
            )
        )

    def monitoring_alertmanager_rendered_config(self) -> tuple[str, dict]:
        secret = self.monitoring_alertmanager_external_secret()
        template = secret["spec"]["target"]["template"]["data"]["alertmanager.yaml"]
        rendered = render_eso_template(
            template,
            {
                "telegram_bot_token": "dummy-bot-token",
                "telegram_chat_id": "99999",
                "healthchecks_ping_url": "https://hc-ping.com/00000000-0000-0000-0000-000000000000",
            },
        )
        return rendered, yaml.safe_load(rendered)

    def test_monitoring_alertmanager_external_secret_renders_valid_config(
        self,
    ) -> None:
        secret = self.monitoring_alertmanager_external_secret()
        self.assertEqual(secret["kind"], "ExternalSecret")
        self.assertEqual(secret["metadata"]["name"], "alertmanager-config")
        self.assertEqual(secret["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            secret["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        spec = secret["spec"]
        self.assertEqual(spec["refreshInterval"], "1h0m0s")
        self.assertEqual(spec["refreshPolicy"], "Periodic")
        self.assertEqual(
            spec["secretStoreRef"],
            {"name": "bitwarden-platform", "kind": "ClusterSecretStore"},
        )
        self.assertEqual(spec["target"]["name"], "alertmanager-config")
        self.assertEqual(spec["target"]["creationPolicy"], "Owner")
        self.assertEqual(spec["target"]["deletionPolicy"], "Retain")
        self.assertEqual(spec["target"]["template"]["engineVersion"], "v2")
        self.assertEqual(
            set(spec["target"]["template"]["data"]),
            {"alertmanager.yaml"},
        )
        self.assertNotIn("dataFrom", spec)
        self.assertEqual(
            {
                item["secretKey"]: item["remoteRef"]["key"]
                for item in spec["data"]
            },
            {
                "telegram_bot_token": "monitoring.alertmanager-config.telegram_bot_token",
                "telegram_chat_id": "monitoring.alertmanager-config.telegram_chat_id",
                "healthchecks_ping_url": "monitoring.alertmanager-config.healthchecks_ping_url",
            },
        )
        self.assertEqual(self.validator._check_external_secret(secret), [])
        self.assertEqual(
            self.validator.secret_policy_document_failures(secret), []
        )
        self.assertEqual(
            [
                document["metadata"]["name"]
                for document in self.render_component("components/monitoring")
                if document["kind"] == "ExternalSecret"
            ],
            ["alertmanager-config", "grafana-github"],
        )
        rendered, config = self.monitoring_alertmanager_rendered_config()
        self.assertEqual(config["global"], {"resolve_timeout": "5m"})
        self.assertEqual(
            config["inhibit_rules"],
            [
                {
                    "source_matchers": ["severity = critical"],
                    "target_matchers": ["severity =~ warning|info"],
                    "equal": ["namespace", "alertname"],
                },
                {
                    "source_matchers": ["severity = warning"],
                    "target_matchers": ["severity = info"],
                    "equal": ["namespace", "alertname"],
                },
                {
                    "source_matchers": ["alertname = InfoInhibitor"],
                    "target_matchers": ["severity = info"],
                    "equal": ["namespace"],
                },
                {
                    "target_matchers": ["alertname = InfoInhibitor"],
                },
            ],
        )
        self.assertEqual(
            config["receivers"],
            [
                {"name": "null"},
                {
                    "name": "telegram",
                    "telegram_configs": [
                        {
                            "bot_token": "dummy-bot-token",
                            "chat_id": 99999,
                            "send_resolved": True,
                        }
                    ],
                },
                {
                    "name": "healthchecks",
                    "webhook_configs": [
                        {
                            "url": "https://hc-ping.com/00000000-0000-0000-0000-000000000000",
                            "send_resolved": False,
                        }
                    ],
                },
            ],
        )
        self.assertNotIn("templates", config)
        result = subprocess.run(
            ["amtool", "check-config", "/dev/stdin"],
            input=rendered,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"{result.stdout}\n{result.stderr}",
        )

    def test_monitoring_alertmanager_routes_warnings_and_criticals_to_telegram(
        self,
    ) -> None:
        _, config = self.monitoring_alertmanager_rendered_config()
        route = config["route"]
        self.assertEqual(route["receiver"], "null")
        self.assertEqual(route["group_by"], ["namespace"])
        self.assertEqual(route["group_wait"], "30s")
        self.assertEqual(route["group_interval"], "5m")
        self.assertEqual(route["repeat_interval"], "12h")
        self.assertEqual(
            route["routes"],
            [
                {
                    "receiver": "healthchecks",
                    "group_interval": "5m",
                    "repeat_interval": "4m",
                    "matchers": ['alertname = "Watchdog"'],
                },
                {
                    "receiver": "telegram",
                    "group_by": [
                        "alertname",
                        "service",
                        "check",
                        "bucket",
                    ],
                    "matchers": [
                        'alertname =~ "BucketAlmostFull|'
                        'PostgreSQLConnectionsHigh|PostgreSQLDown|'
                        'VMHealthCheckFailing|VMHealthCheckNotRunning"'
                    ],
                },
                {
                    "receiver": "telegram",
                    "matchers": ['severity =~ "warning|critical"'],
                },
            ],
        )
        self.assertEqual(route["routes"][0]["group_interval"], "5m")
        self.assertEqual(route["routes"][0]["repeat_interval"], "4m")
        self.assertIs(config["receivers"][2]["webhook_configs"][0]["send_resolved"], False)
        cases = (
            ("critical", {"severity": "critical"}, "telegram"),
            ("warning", {"severity": "warning"}, "telegram"),
            ("info", {"severity": "info"}, "null"),
            (
                "InfoInhibitor",
                {"alertname": "InfoInhibitor", "severity": "info"},
                "null",
            ),
            ("InfoInhibitor without severity", {"alertname": "InfoInhibitor"}, "null"),
            ("Watchdog", {"alertname": "Watchdog"}, "healthchecks"),
            (
                "Watchdog with critical severity",
                {"alertname": "Watchdog", "severity": "critical"},
                "healthchecks",
            ),
            (
                "VMHealthCheckFailing",
                {
                    "alertname": "VMHealthCheckFailing",
                    "service": "db01",
                    "check": "backup",
                    "severity": "warning",
                },
                "telegram",
            ),
            (
                "VMHealthCheckNotRunning",
                {
                    "alertname": "VMHealthCheckNotRunning",
                    "service": "obj01",
                    "severity": "warning",
                },
                "telegram",
            ),
            (
                "PostgreSQLDown",
                {
                    "alertname": "PostgreSQLDown",
                    "service": "db01",
                    "severity": "critical",
                },
                "telegram",
            ),
            (
                "PostgreSQLConnectionsHigh",
                {
                    "alertname": "PostgreSQLConnectionsHigh",
                    "service": "db01",
                    "severity": "warning",
                },
                "telegram",
            ),
            (
                "BucketAlmostFull",
                {
                    "alertname": "BucketAlmostFull",
                    "service": "obj01",
                    "bucket": "mouseion",
                    "severity": "warning",
                },
                "telegram",
            ),
            ("no labels", {}, "null"),
        )
        for name, labels, expected in cases:
            with self.subTest(alert=name):
                receiver = alertmanager_route_receiver(route, labels)
                self.assertEqual(receiver, expected)
        dedicated = route["routes"][1]
        general = route["routes"][2]
        backup_labels = {
            "alertname": "VMHealthCheckFailing",
            "service": "db01",
            "check": "backup",
            "severity": "warning",
        }
        capacity_labels = {**backup_labels, "check": "capacity"}
        for name, labels in (
            ("VMHealthCheckFailing backup", backup_labels),
            ("VMHealthCheckFailing capacity", capacity_labels),
        ):
            with self.subTest(grouping=name):
                self.assertIs(alertmanager_matching_route(route, labels), dedicated)
                self.assertIsNot(alertmanager_matching_route(route, labels), general)
                self.assertEqual(
                    alertmanager_route_receiver(route, labels), "telegram"
                )
        self.assertEqual(
            alertmanager_group_key(dedicated, backup_labels),
            ("VMHealthCheckFailing", "db01", "backup", ""),
        )
        self.assertEqual(
            alertmanager_group_key(dedicated, capacity_labels),
            ("VMHealthCheckFailing", "db01", "capacity", ""),
        )
        self.assertIs(
            alertmanager_matching_route(
                route,
                {"alertname": "KubePodCrashLooping", "severity": "warning"},
            ),
            general,
        )

    def test_monitoring_grafana_oauth_secret_and_route(self) -> None:
        secret = yaml.safe_load(
            (ROOT / "components/monitoring/grafana-github.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(secret["kind"], "ExternalSecret")
        self.assertEqual(secret["metadata"]["name"], "grafana-github")
        self.assertEqual(secret["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            secret["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        spec = secret["spec"]
        self.assertEqual(spec["refreshInterval"], "1h0m0s")
        self.assertEqual(spec["refreshPolicy"], "Periodic")
        self.assertEqual(
            spec["secretStoreRef"],
            {"name": "bitwarden-platform", "kind": "ClusterSecretStore"},
        )
        self.assertEqual(
            spec["target"],
            {
                "name": "grafana-github",
                "creationPolicy": "Owner",
                "deletionPolicy": "Retain",
            },
        )
        self.assertNotIn("dataFrom", spec)
        self.assertEqual(
            {
                item["secretKey"]: item["remoteRef"]["key"]
                for item in spec["data"]
            },
            {
                "GF_AUTH_GITHUB_CLIENT_ID": "monitoring.grafana-github.client_id",
                "GF_AUTH_GITHUB_CLIENT_SECRET": "monitoring.grafana-github.client_secret",
            },
        )
        self.assertEqual(self.validator._check_external_secret(secret), [])
        self.assertEqual(
            self.validator.secret_policy_document_failures(secret), []
        )
        documents = self.render_component("components/monitoring")
        routes = [
            document
            for document in documents
            if document["kind"] == "HTTPRoute"
        ]
        self.assertEqual(len(routes), 1)
        route = routes[0]
        self.assertEqual(route["metadata"]["name"], "grafana")
        self.assertEqual(route["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            route["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "1"},
        )
        self.assertEqual(
            route["spec"],
            {
                "parentRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "Gateway",
                        "name": "shared",
                        "namespace": "platform-gateway",
                    }
                ],
                "hostnames": ["grafana.apps.justinhayes.me"],
                "rules": [
                    {
                        "backendRefs": [
                            {
                                "group": "",
                                "kind": "Service",
                                "name": "monitoring-grafana",
                                "port": 80,
                            }
                        ]
                    }
                ],
            },
        )

    def test_monitoring_application_is_catalogued(self) -> None:
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/monitoring.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(application["metadata"]["name"], "monitoring")
        self.assertEqual(application["metadata"]["namespace"], "argocd")
        self.assertEqual(
            application["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": "16",
            },
        )
        self.assertIn(
            "resources-finalizer.argocd.argoproj.io",
            application["metadata"]["finalizers"],
        )
        self.assertEqual(application["spec"]["project"], "platform")
        sources = application["spec"]["sources"]
        self.assertEqual(len(sources), 2)
        chart = next(source for source in sources if "chart" in source)
        local = next(source for source in sources if "chart" not in source)
        self.assertEqual(
            chart["repoURL"], "https://prometheus-community.github.io/helm-charts"
        )
        self.assertEqual(chart["chart"], "kube-prometheus-stack")
        self.assertEqual(chart["targetRevision"], "96.11.2")
        self.assertEqual(chart["helm"]["releaseName"], "monitoring")
        self.assertEqual(
            local,
            {
                "repoURL": PLATFORM_REPO_URL,
                "targetRevision": "main",
                "path": "components/monitoring",
            },
        )
        values = yaml.safe_load(chart["helm"]["values"])
        self.assertEqual(values["fullnameOverride"], "monitoring")
        self.assertEqual(
            values["grafana"],
            {
                "enabled": True,
                "persistence": {"enabled": False},
                "envFromSecret": "grafana-github",
                "env": {"GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION": "true"},
                "image": {
                    "sha": "ce7112ab369315cb1d90ba3ac550e8587363a4fa2e80723f911100fb3d9d88b6",
                },
                "grafana.ini": {
                    "server": {
                        "domain": "grafana.apps.justinhayes.me",
                        "root_url": "https://grafana.apps.justinhayes.me",
                    },
                    "auth": {"disable_login_form": True},
                    "auth.anonymous": {"enabled": False},
                    "auth.github": {
                        "enabled": True,
                        "allow_sign_up": True,
                        "allow_assign_grafana_admin": True,
                        "role_attribute_path": (
                            "[id==`1644362`][0] && 'GrafanaAdmin'"
                        ),
                        "role_attribute_strict": True,
                    },
                },
                "podAnnotations": {
                    "alexandria.io/datasources": "prometheus-alertmanager-loki",
                },
                "additionalDataSources": [
                    {
                        "name": "Loki",
                        "type": "loki",
                        "uid": "loki",
                        "access": "proxy",
                        "url": "http://loki.monitoring.svc.cluster.local:3100",
                    }
                ],
                "rbac": {"namespaced": True},
                "sidecar": {
                    "image": {
                        "sha": "a6f9a9bde1336eeeda080b1fd09c9c4e4b44b6186f698e5210cd9aead4e9b5aa",
                    },
                    "dashboards": {
                        "resource": "configmap",
                        "searchNamespace": "monitoring",
                        "skipReload": True,
                    },
                    "datasources": {
                        "resource": "configmap",
                        "searchNamespace": "monitoring",
                        "skipReload": True,
                        "initDatasources": True,
                        "restartPolicy": "Always",
                        "startupProbe": {
                            "httpGet": {
                                "path": "/healthz",
                                "port": 8082,
                            },
                            "initialDelaySeconds": 5,
                            "periodSeconds": 5,
                            "failureThreshold": 60,
                        },
                    },
                },
                "testFramework": {"enabled": False},
                "resources": {
                    "requests": {"cpu": "100m", "memory": "256Mi"},
                    "limits": {"memory": "1Gi"},
                },
            },
        )
        self.assertNotIn("admin", values["grafana"])
        self.assertEqual(
            values["alertmanager"],
            {
                "enabled": True,
                "alertmanagerSpec": {
                    "image": {
                        "sha": "119b3e19cce07506f67348681215e44d0e5ffe3e3061e80b9c429ba7ebd56eed",
                    },
                    "useExistingSecret": True,
                    "configSecret": "alertmanager-config",
                    "nodeSelector": {
                        "kubernetes.io/hostname": "node03",
                    },
                    "storage": {
                        "volumeClaimTemplate": {
                            "spec": {
                                "accessModes": ["ReadWriteOnce"],
                                "resources": {
                                    "requests": {
                                        "storage": "1Gi",
                                    }
                                },
                                "storageClassName": "local-path",
                            }
                        }
                    },
                    "resources": {
                        "requests": {
                            "cpu": "25m",
                            "memory": "64Mi",
                        },
                        "limits": {
                            "memory": "128Mi",
                        },
                    },
                },
            },
        )
        for component in (
            "kubeControllerManager",
            "kubeEtcd",
            "kubeProxy",
            "kubeScheduler",
        ):
            self.assertIs(values[component]["enabled"], False)
        self.assertNotIn("defaultRules", values)
        self.assertEqual(
            application["spec"]["destination"],
            {
                "server": "https://kubernetes.default.svc",
                "namespace": "monitoring",
            },
        )
        self.assertEqual(
            application["spec"]["syncPolicy"]["automated"],
            {"allowEmpty": False, "prune": True, "selfHeal": True},
        )
        self.assertEqual(
            set(application["spec"]["syncPolicy"]["syncOptions"]),
            {"Prune=confirm", "ServerSideApply=true"},
        )
        self.assertIn(
            "applications/monitoring.yaml",
            yaml.safe_load(
                (ROOT / "clusters/homelab/kustomization.yaml").read_text(
                    encoding="utf-8"
                )
            )["resources"],
        )
        projects = {
            document["metadata"]["name"]: document["spec"]
            for document in yaml.safe_load_all(
                (ROOT / "clusters/homelab/bootstrap/projects.yaml").read_text(
                    encoding="utf-8"
                )
            )
        }
        self.assertIn(
            "https://prometheus-community.github.io/helm-charts",
            projects["platform"]["sourceRepos"],
        )
        for namespace in ("monitoring", "monitoring-node"):
            destination = {
                "namespace": namespace,
                "server": "https://kubernetes.default.svc",
            }
            self.assertIn(destination, projects["platform"]["destinations"])
            self.assertNotIn(destination, projects["mouseion"]["destinations"])
        for kind in (
            {"group": "apps", "kind": "DaemonSet"},
            {"group": "monitoring.coreos.com", "kind": "Alertmanager"},
            {"group": "monitoring.coreos.com", "kind": "Prometheus"},
            {"group": "monitoring.coreos.com", "kind": "PrometheusRule"},
            {"group": "monitoring.coreos.com", "kind": "ServiceMonitor"},
        ):
            self.assertIn(kind, projects["platform"]["namespaceResourceWhitelist"])
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        self.assertIn("monitoring", catalog["lifecycle_units"])
        self.assertIn(
            {
                "name": "monitoring",
                "path": "components/monitoring",
                "project": "platform",
                "namespace": "monitoring",
                "wave": 16,
                "chart": {
                    "repoURL": "https://prometheus-community.github.io/helm-charts",
                    "chart": "kube-prometheus-stack",
                    "version": "96.11.2",
                },
            },
            catalog["applications"],
        )
        waves = {entry["name"]: entry["wave"] for entry in catalog["applications"]}
        self.assertGreater(waves["monitoring"], waves["mouseion"])
        ownership = json.loads(
            (ROOT / "validation/ownership.json").read_text(encoding="utf-8")
        )
        self.assertIn("monitoring", ownership["reconciled"])
        for claim in (
            "argoproj.io/v1alpha1/Application/argocd/monitoring",
            "v1/Namespace//monitoring",
            "v1/Namespace//monitoring-node",
        ):
            self.assertIn(claim, ownership["resource_claims"]["reconciled"])

    def test_monitoring_chart_render_meets_monitoring_requirements(self) -> None:
        documents = self.render_application_chart("monitoring")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertNotIn(("Secret", "monitoring-prometheus-token"), by_kind_name)
        self.assertEqual(
            [
                document["metadata"]["name"]
                for document in documents
                if document["kind"] == "Secret"
                and document.get("type") == "kubernetes.io/service-account-token"
            ],
            [],
        )
        for document in documents:
            self.assertNotIn(document["kind"], {"Job", "CronJob"})
            annotations = document["metadata"].get("annotations") or {}
            self.assertFalse(
                any(
                    str(key).startswith("helm.sh/hook")
                    for key in annotations
                ),
                f"{document['kind']} {document['metadata']['name']} has a Helm hook",
            )
        for kind in ("Role", "ClusterRole"):
            self.assertNotIn(
                (kind, "monitoring-admission"),
                by_kind_name,
            )
        self.assertIn(("Certificate", "monitoring-admission"), by_kind_name)
        self.assertIn(("Issuer", "monitoring-self-signed-issuer"), by_kind_name)
        self.assertIn(("Issuer", "monitoring-root-issuer"), by_kind_name)
        for kind in (
            "MutatingWebhookConfiguration",
            "ValidatingWebhookConfiguration",
        ):
            webhook = by_kind_name[(kind, "monitoring-admission")]
            self.assertEqual(
                webhook["metadata"]["annotations"][
                    "cert-manager.io/inject-ca-from"
                ],
                "monitoring/monitoring-admission",
            )
            self.assertEqual(
                webhook["metadata"]["annotations"][
                    "argocd.argoproj.io/sync-wave"
                ],
                "1",
            )
            self.assertFalse(
                any(
                    str(key).startswith("helm.sh/hook")
                    for key in webhook["metadata"]["annotations"]
                )
            )
        grafana_config = by_kind_name[("ConfigMap", "monitoring-grafana")]
        self.assertEqual(
            set(grafana_config["data"]),
            {"grafana.ini"},
        )
        ini = configparser.ConfigParser(interpolation=None)
        ini.read_string(grafana_config["data"]["grafana.ini"])
        self.assertEqual(
            ini["server"]["domain"],
            "grafana.apps.justinhayes.me",
        )
        self.assertEqual(
            ini["server"]["root_url"],
            "https://grafana.apps.justinhayes.me",
        )
        self.assertEqual(ini["auth"]["disable_login_form"], "true")
        self.assertEqual(ini["auth.anonymous"]["enabled"], "false")
        self.assertEqual(ini["auth.github"]["enabled"], "true")
        self.assertEqual(ini["auth.github"]["allow_sign_up"], "true")
        self.assertEqual(
            ini["auth.github"]["allow_assign_grafana_admin"], "true"
        )
        self.assertEqual(ini["auth.github"]["role_attribute_strict"], "true")
        self.assertEqual(
            ini["auth.github"]["role_attribute_path"],
            "[id==`1644362`][0] && 'GrafanaAdmin'",
        )
        self.assertNotIn("login", ini["auth.github"]["role_attribute_path"])
        datasource_config = by_kind_name[
            ("ConfigMap", "monitoring-grafana-datasource")
        ]
        self.assertEqual(datasource_config["metadata"]["namespace"], "monitoring")
        datasource_documents = yaml.safe_load(
            datasource_config["data"]["datasource.yaml"]
        )
        loki_datasources = [
            datasource
            for datasource in datasource_documents["datasources"]
            if datasource.get("uid") == "loki"
        ]
        self.assertEqual(
            loki_datasources,
            [
                {
                    "name": "Loki",
                    "type": "loki",
                    "uid": "loki",
                    "access": "proxy",
                    "url": "http://loki.monitoring.svc.cluster.local:3100",
                }
            ],
        )
        grafana_deployment = by_kind_name[("Deployment", "monitoring-grafana")]
        self.assertEqual(grafana_deployment["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            (
                grafana_deployment["spec"]["template"]["metadata"].get(
                    "annotations"
                )
                or {}
            ).get("alexandria.io/datasources"),
            "prometheus-alertmanager-loki",
        )
        grafana_pod_labels = grafana_deployment["spec"]["template"]["metadata"][
            "labels"
        ]
        for key, value in MONITORING_POLICIES[
            ("monitoring", "allow-gateway-to-grafana")
        ]["endpointSelector"]["matchLabels"].items():
            self.assertEqual(grafana_pod_labels.get(key), value)
        grafana_pod = grafana_deployment["spec"]["template"]["spec"]
        grafana_containers = {
            container["name"]: container
            for container in grafana_pod["containers"]
        }
        grafana_container = grafana_containers["grafana"]
        self.assertEqual(
            grafana_container["envFrom"],
            [{"secretRef": {"name": "grafana-github"}}],
        )
        grafana_environment = {
            variable["name"]: variable.get("value")
            for variable in grafana_container.get("env") or []
        }
        self.assertEqual(
            grafana_environment.get(
                "GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION"
            ),
            "true",
        )
        self.assertNotIn("GF_SECURITY_ADMIN_USER", grafana_environment)
        self.assertNotIn("GF_SECURITY_ADMIN_PASSWORD", grafana_environment)
        self.assertEqual(
            grafana_container["resources"],
            {
                "requests": {"cpu": "100m", "memory": "256Mi"},
                "limits": {"memory": "1Gi"},
            },
        )
        self.assertNotIn("cpu", grafana_container["resources"]["limits"])
        for container in grafana_pod["containers"]:
            for variable in container.get("env") or []:
                self.assertNotIn(
                    "secretKeyRef",
                    variable.get("valueFrom") or {},
                    f"{container['name']} reads an admin Secret",
                )
        self.assertEqual(
            set(grafana_containers),
            {"grafana-sc-dashboard", "grafana"},
        )
        dashboard_environment = {
            variable["name"]: variable.get("value")
            for variable in grafana_containers["grafana-sc-dashboard"].get(
                "env"
            )
            or []
        }
        self.assertEqual(dashboard_environment["RESOURCE"], "configmap")
        self.assertEqual(dashboard_environment["NAMESPACE"], "monitoring")
        self.assertNotIn("SCRIPT", dashboard_environment)
        self.assertNotIn("RELOAD_URL", dashboard_environment)
        grafana_init_containers = {
            container["name"]: container
            for container in grafana_pod.get("initContainers") or []
        }
        self.assertEqual(
            set(grafana_init_containers),
            {"grafana-init-sc-datasources"},
        )
        datasources_init = grafana_init_containers[
            "grafana-init-sc-datasources"
        ]
        self.assertEqual(datasources_init["restartPolicy"], "Always")
        self.assertEqual(
            datasources_init["startupProbe"],
            {
                "httpGet": {
                    "path": "/healthz",
                    "port": 8082,
                },
                "initialDelaySeconds": 5,
                "periodSeconds": 5,
                "failureThreshold": 60,
            },
        )
        datasources_environment = {
            variable["name"]: variable.get("value")
            for variable in datasources_init.get("env") or []
        }
        self.assertEqual(datasources_environment["RESOURCE"], "configmap")
        self.assertEqual(datasources_environment["NAMESPACE"], "monitoring")
        self.assertEqual(datasources_environment["METHOD"], "WATCH")
        self.assertNotIn("SCRIPT", datasources_environment)
        self.assertNotIn("RELOAD_URL", datasources_environment)
        for container in list(grafana_pod["containers"]) + list(
            grafana_pod.get("initContainers") or []
        ):
            environment_names = {
                variable["name"] for variable in container.get("env") or []
            }
            self.assertNotIn("SCRIPT", environment_names)
            self.assertNotIn("RELOAD_URL", environment_names)
        self.assertFalse(
            any(
                "secret" in volume
                for volume in grafana_pod.get("volumes") or []
            ),
        )
        self.assertFalse(
            any(
                "persistentVolumeClaim" in volume
                for volume in grafana_pod.get("volumes") or []
            ),
        )
        grafana_service = by_kind_name[("Service", "monitoring-grafana")]
        self.assertEqual(grafana_service["metadata"]["namespace"], "monitoring")
        self.assertIn(80, [port["port"] for port in grafana_service["spec"]["ports"]])
        grafana_role = by_kind_name[("Role", "monitoring-grafana")]
        self.assertEqual(grafana_role["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            grafana_role["rules"],
            [
                {
                    "apiGroups": [""],
                    "resources": ["configmaps"],
                    "verbs": ["get", "watch", "list"],
                }
            ],
        )
        for document in documents:
            if document["kind"] == "PersistentVolumeClaim":
                self.assertNotIn("grafana", document["metadata"]["name"])
            if document["kind"] == "Secret":
                self.assertNotIn("grafana", document["metadata"]["name"])
            if "grafana" in document["metadata"]["name"] and document[
                "kind"
            ] in {"Role", "RoleBinding"}:
                self.assertEqual(document["metadata"]["namespace"], "monitoring")
            if "grafana" in document["metadata"]["name"]:
                self.assertNotIn(
                    document["kind"],
                    {"ClusterRole", "ClusterRoleBinding"},
                )
        self.assertNotIn(
            ("Secret", "alertmanager-monitoring-alertmanager"),
            by_kind_name,
        )
        alertmanager = by_kind_name[("Alertmanager", "monitoring-alertmanager")]
        self.assertEqual(alertmanager["metadata"]["namespace"], "monitoring")
        alertmanager_spec = alertmanager["spec"]
        self.assertEqual(
            alertmanager_spec["nodeSelector"]["kubernetes.io/hostname"],
            "node03",
        )
        self.assertEqual(
            alertmanager_spec["configSecret"],
            "alertmanager-config",
        )
        self.assertEqual(
            alertmanager_spec["storage"],
            {
                "volumeClaimTemplate": {
                    "spec": {
                        "accessModes": ["ReadWriteOnce"],
                        "resources": {
                            "requests": {
                                "storage": "1Gi",
                            }
                        },
                        "storageClassName": "local-path",
                    }
                }
            },
        )
        self.assertEqual(
            alertmanager_spec["resources"],
            {
                "requests": {
                    "cpu": "25m",
                    "memory": "64Mi",
                },
                "limits": {
                    "memory": "128Mi",
                },
            },
        )
        self.assertNotIn("cpu", alertmanager_spec["resources"]["limits"])
        kubelet = by_kind_name[("ServiceMonitor", "monitoring-kubelet")]
        endpoints = kubelet["spec"]["endpoints"]
        self.assertTrue(endpoints)
        for endpoint in endpoints:
            self.assertIs(
                endpoint["tlsConfig"]["insecureSkipVerify"],
                False,
            )
        for document in documents:
            if document["kind"] != "ServiceMonitor":
                continue
            for endpoint in document["spec"].get("endpoints", []):
                tls_config = endpoint.get("tlsConfig") or {}
                self.assertIsNot(
                    tls_config.get("insecureSkipVerify"),
                    True,
                    f"{document['metadata']['name']} skips kubelet TLS verification",
                )
        secret_namers: set[tuple[str, object, str]] = set()
        for document in documents:
            if document["kind"] not in {"Role", "ClusterRole"}:
                continue
            metadata = document["metadata"]
            for rule in document.get("rules") or []:
                if "secrets" in (rule.get("resources") or []):
                    secret_namers.add(
                        (
                            document["kind"],
                            metadata.get("namespace"),
                            metadata["name"],
                        )
                    )
        self.assertEqual(
            secret_namers,
            {("ClusterRole", None, "monitoring-operator")},
        )
        kube_state_metrics_role = by_kind_name[
            ("ClusterRole", "monitoring-kube-state-metrics")
        ]
        self.assertNotIn(
            "secrets",
            {
                resource
                for rule in kube_state_metrics_role.get("rules") or []
                for resource in rule.get("resources") or []
            },
        )
        prometheus = by_kind_name[("Prometheus", "monitoring-prometheus")]
        spec = prometheus["spec"]
        self.assertEqual(spec["nodeSelector"]["kubernetes.io/hostname"], "node03")
        self.assertEqual(spec["retention"], "30d")
        self.assertEqual(spec["retentionSize"], "16GB")
        volume = spec["storage"]["volumeClaimTemplate"]["spec"]
        self.assertEqual(volume["accessModes"], ["ReadWriteOnce"])
        self.assertEqual(volume["storageClassName"], "local-path")
        self.assertEqual(volume["resources"]["requests"]["storage"], "20Gi")
        for selector in (
            "ruleSelector",
            "serviceMonitorSelector",
            "podMonitorSelector",
            "scrapeConfigSelector",
        ):
            self.assertEqual(spec[selector], {})
        self.assertEqual(
            spec["scrapeClasses"],
            [
                {
                    "name": "kube-prometheus-stack-control-plane",
                    "authorization": {
                        "type": "Bearer",
                        "credentialsFile": (
                            "/var/run/secrets/kubernetes.io/"
                            "serviceaccount/token"
                        ),
                    },
                }
            ],
        )
        for name in (
            "monitoring-kubelet",
            "monitoring-apiserver",
            "monitoring-coredns",
        ):
            monitor = by_kind_name[("ServiceMonitor", name)]
            self.assertEqual(
                monitor["spec"]["scrapeClass"],
                "kube-prometheus-stack-control-plane",
            )
            for endpoint in monitor["spec"]["endpoints"]:
                self.assertNotIn("authorization", endpoint)
        prometheus_resources = {
            "requests": {"cpu": "250m", "memory": "1Gi"},
            "limits": {"memory": "2Gi"},
        }
        self.assertEqual(spec["resources"], prometheus_resources)
        self.assertNotIn("cpu", spec["resources"]["limits"])
        for kind, name in (
            ("Deployment", "monitoring-operator"),
            ("Deployment", "monitoring-kube-state-metrics"),
        ):
            container = by_kind_name[(kind, name)]["spec"]["template"]["spec"][
                "containers"
            ][0]
            self.assertEqual(
                container["resources"],
                {
                    "requests": {"cpu": "50m", "memory": "128Mi"},
                    "limits": {"memory": "256Mi"},
                },
            )
            self.assertNotIn("cpu", container["resources"]["limits"])
        node_exporter = by_kind_name[
            ("DaemonSet", "monitoring-prometheus-node-exporter")
        ]
        self.assertEqual(node_exporter["metadata"]["namespace"], "monitoring-node")
        node_exporter_container = node_exporter["spec"]["template"]["spec"][
            "containers"
        ][0]
        self.assertEqual(
            node_exporter_container["resources"],
            {
                "requests": {"cpu": "25m", "memory": "32Mi"},
                "limits": {"memory": "64Mi"},
            },
        )
        self.assertNotIn(
            "cpu", node_exporter_container["resources"]["limits"]
        )
        self.assertIn(
            "@sha256:6a6f3d5827f79bf08ac881f2914cec36a1e3b77b9eeb4891bfb847bdfda86123",
            node_exporter_container["image"],
        )
        kube_state_metrics = by_kind_name[
            ("Deployment", "monitoring-kube-state-metrics")
        ]
        arguments = kube_state_metrics["spec"]["template"]["spec"]["containers"][0][
            "args"
        ]
        resource_arguments = [
            argument
            for argument in arguments
            if argument.startswith("--resources=")
        ]
        self.assertEqual(len(resource_arguments), 1)
        collectors = resource_arguments[0].removeprefix("--resources=").split(",")
        self.assertNotIn("secrets", collectors)
        self.assertEqual(
            collectors,
            [
                "certificatesigningrequests",
                "configmaps",
                "cronjobs",
                "daemonsets",
                "deployments",
                "endpointslices",
                "horizontalpodautoscalers",
                "ingresses",
                "jobs",
                "leases",
                "limitranges",
                "mutatingwebhookconfigurations",
                "namespaces",
                "networkpolicies",
                "nodes",
                "persistentvolumeclaims",
                "persistentvolumes",
                "poddisruptionbudgets",
                "pods",
                "replicasets",
                "replicationcontrollers",
                "resourcequotas",
                "services",
                "statefulsets",
                "storageclasses",
                "validatingwebhookconfigurations",
                "volumeattachments",
            ],
        )
        for document in documents:
            if document["kind"] not in {"ServiceMonitor", "PrometheusRule"}:
                continue
            name = document["metadata"]["name"]
            for disabled in (
                "etcd",
                "scheduler",
                "controller-manager",
                "kube-proxy",
            ):
                self.assertNotIn(disabled, name)
        self.assertIn(
            ("PrometheusRule", "monitoring-kube-prometheus-general.rules"),
            by_kind_name,
        )
        self.assertIn(
            ("PrometheusRule", "monitoring-kubernetes-system-kubelet"),
            by_kind_name,
        )
        image_references: list[tuple[str, str, str, str]] = []
        for document in documents:
            pod_spec = None
            if document["kind"] in {
                "Deployment",
                "StatefulSet",
                "DaemonSet",
                "ReplicaSet",
                "Job",
            }:
                pod_spec = document["spec"]["template"]["spec"]
            elif document["kind"] == "CronJob":
                pod_spec = document["spec"]["jobTemplate"]["spec"]["template"][
                    "spec"
                ]
            elif document["kind"] == "Pod":
                pod_spec = document["spec"]
            if pod_spec is None:
                continue
            for field in (
                "initContainers",
                "containers",
                "ephemeralContainers",
            ):
                for container in pod_spec.get(field) or []:
                    image_references.append(
                        (
                            document["kind"],
                            document["metadata"]["name"],
                            container["name"],
                            container["image"],
                        )
                    )
        for kind, name in (
            ("Prometheus", "monitoring-prometheus"),
            ("Alertmanager", "monitoring-alertmanager"),
        ):
            image_references.append(
                (
                    kind,
                    name,
                    "spec.image",
                    by_kind_name[(kind, name)]["spec"]["image"],
                )
            )
        self.assertTrue(image_references)
        for kind, name, container, image in image_references:
            with self.subTest(kind=kind, name=name, container=container):
                self.assertIn("@sha256:", image)
        operator_arguments = by_kind_name[
            ("Deployment", "monitoring-operator")
        ]["spec"]["template"]["spec"]["containers"][0]["args"]
        config_reloader_arguments = [
            argument
            for argument in operator_arguments
            if argument.startswith("--prometheus-config-reloader=")
        ]
        self.assertEqual(len(config_reloader_arguments), 1)
        self.assertIn("@sha256:", config_reloader_arguments[0])

    def assert_catalogued_platform_application(
        self,
        *,
        name: str,
        wave: int,
        chart_repo_url: str,
        chart_name: str,
        chart_version: str,
        local_path: str,
        namespace: str,
        project_source_repo: str,
        project_resource: dict[str, str],
        earlier_application: str,
    ) -> dict:
        application = yaml.safe_load(
            (ROOT / f"clusters/homelab/applications/{name}.yaml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(application["metadata"]["name"], name)
        self.assertEqual(application["metadata"]["namespace"], "argocd")
        self.assertEqual(
            application["metadata"]["annotations"],
            {
                "argocd.argoproj.io/sync-options": "Prune=confirm",
                "argocd.argoproj.io/sync-wave": str(wave),
            },
        )
        self.assertIn(
            "resources-finalizer.argocd.argoproj.io",
            application["metadata"]["finalizers"],
        )
        self.assertEqual(application["spec"]["project"], "platform")
        sources = application["spec"]["sources"]
        self.assertEqual(len(sources), 2)
        chart = next(source for source in sources if "chart" in source)
        local = next(source for source in sources if "chart" not in source)
        self.assertEqual(chart["repoURL"], chart_repo_url)
        self.assertEqual(chart["chart"], chart_name)
        self.assertEqual(chart["targetRevision"], chart_version)
        self.assertEqual(chart["helm"]["releaseName"], name)
        self.assertEqual(
            local,
            {
                "repoURL": PLATFORM_REPO_URL,
                "targetRevision": "main",
                "path": local_path,
            },
        )
        values = yaml.safe_load(chart["helm"]["values"])
        self.assertEqual(
            application["spec"]["destination"],
            {
                "server": "https://kubernetes.default.svc",
                "namespace": namespace,
            },
        )
        self.assertEqual(
            application["spec"]["syncPolicy"]["automated"],
            {"allowEmpty": False, "prune": True, "selfHeal": True},
        )
        self.assertEqual(
            application["spec"]["syncPolicy"]["syncOptions"],
            ["Prune=confirm"],
        )
        resources = yaml.safe_load(
            (ROOT / "clusters/homelab/kustomization.yaml").read_text(
                encoding="utf-8"
            )
        )["resources"]
        self.assertIn(f"applications/{name}.yaml", resources)
        self.assertLess(
            resources.index(f"applications/{earlier_application}.yaml"),
            resources.index(f"applications/{name}.yaml"),
        )
        projects = {
            document["metadata"]["name"]: document["spec"]
            for document in yaml.safe_load_all(
                (ROOT / "clusters/homelab/bootstrap/projects.yaml").read_text(
                    encoding="utf-8"
                )
            )
        }
        self.assertIn(project_source_repo, projects["platform"]["sourceRepos"])
        self.assertIn(
            project_resource,
            projects["platform"]["namespaceResourceWhitelist"],
        )
        destination = {
            "namespace": namespace,
            "server": "https://kubernetes.default.svc",
        }
        self.assertIn(destination, projects["platform"]["destinations"])
        self.assertNotIn(destination, projects["mouseion"]["destinations"])
        catalog = json.loads(
            (ROOT / "validation/catalog.json").read_text(encoding="utf-8")
        )
        self.assertIn(name, catalog["lifecycle_units"])
        self.assertIn(
            {
                "name": name,
                "path": local_path,
                "project": "platform",
                "namespace": namespace,
                "wave": wave,
                "chart": {
                    "repoURL": chart_repo_url,
                    "chart": chart_name,
                    "version": chart_version,
                },
            },
            catalog["applications"],
        )
        waves = {entry["name"]: entry["wave"] for entry in catalog["applications"]}
        self.assertGreater(waves[name], waves[earlier_application])
        ownership = json.loads(
            (ROOT / "validation/ownership.json").read_text(encoding="utf-8")
        )
        self.assertIn(name, ownership["reconciled"])
        self.assertIn(
            f"argoproj.io/v1alpha1/Application/argocd/{name}",
            ownership["resource_claims"]["reconciled"],
        )
        return values

    def test_loki_application_is_catalogued(self) -> None:
        values = self.assert_catalogued_platform_application(
            name="loki",
            wave=17,
            chart_repo_url="https://grafana-community.github.io/helm-charts",
            chart_name="loki",
            chart_version="22.8.1",
            local_path="components/loki",
            namespace="monitoring",
            project_source_repo=(
                "https://grafana-community.github.io/helm-charts"
            ),
            project_resource={"group": "apps", "kind": "StatefulSet"},
            earlier_application="monitoring",
        )
        self.assertEqual(
            values,
            {
                "fullnameOverride": "loki",
                "deploymentMode": "Monolithic",
                "loki": {
                    "auth_enabled": False,
                    "commonConfig": {"replication_factor": 1},
                    "storage": {"type": "filesystem"},
                    "schemaConfig": {
                        "configs": [
                            {
                                "from": "2020-01-01",
                                "store": "tsdb",
                                "object_store": "filesystem",
                                "schema": "v13",
                                "index": {
                                    "prefix": "index_",
                                    "period": "24h",
                                },
                            }
                        ]
                    },
                    "ingester": {"max_chunk_age": "48h"},
                    "limits_config": {
                        "retention_period": "720h",
                        "allow_structured_metadata": True,
                        "volume_enabled": True,
                        "reject_old_samples": False,
                    },
                    "compactor": {
                        "retention_enabled": True,
                        "delete_request_store": "filesystem",
                    },
                    "analytics": {"reporting_enabled": False},
                    "image": {
                        "digest": (
                            "sha256:"
                            "4c86f2ad5003304c8da84d29da2279b04eb999d716f8089c88e4fa4a44b0781e"
                        ),
                    },
                },
                "singleBinary": {
                    "replicas": 1,
                    "sidecar": False,
                    "nodeSelector": {
                        "kubernetes.io/hostname": "node03",
                    },
                    "persistence": {
                        "enabled": True,
                        "size": "10Gi",
                        "storageClass": "local-path",
                    },
                    "podDisruptionBudget": {"enabled": False},
                    "resources": {
                        "requests": {
                            "cpu": "50m",
                            "memory": "256Mi",
                        },
                        "limits": {
                            "memory": "1Gi",
                        },
                    },
                },
                "gateway": {"enabled": False},
                "lokiCanary": {"enabled": False},
                "test": {"enabled": False},
                "chunksCache": {"enabled": False},
                "resultsCache": {"enabled": False},
                "sidecar": {
                    "rules": {"enabled": False},
                    "enableUniqueFilenames": False,
                },
                "rbac": {"namespaced": True},
                "monitoring": {"serviceMonitor": {"enabled": True}},
                "read": {"replicas": 0},
                "write": {"replicas": 0},
                "backend": {"replicas": 0},
            },
        )

    def test_loki_chart_render_meets_loki_requirements(self) -> None:
        documents = self.render_application_chart("loki")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertEqual(
            set(by_kind_name),
            {
                ("ServiceAccount", "loki"),
                ("ServiceAccount", "loki-memcached"),
                ("ConfigMap", "loki"),
                ("ConfigMap", "loki-runtime"),
                ("Service", "loki"),
                ("Service", "loki-headless"),
                ("Service", "loki-memberlist"),
                ("StatefulSet", "loki"),
                ("ServiceMonitor", "loki"),
            },
        )
        for document in documents:
            self.assertEqual(document["metadata"].get("namespace"), "monitoring")
            self.assertNotIn(
                document["kind"],
                {
                    "Role",
                    "ClusterRole",
                    "RoleBinding",
                    "ClusterRoleBinding",
                    "HTTPRoute",
                    "Ingress",
                },
            )
        statefulset = by_kind_name[("StatefulSet", "loki")]
        self.assertEqual(statefulset["spec"]["replicas"], 1)
        pod_spec = statefulset["spec"]["template"]["spec"]
        self.assertEqual(
            pod_spec["nodeSelector"],
            {"kubernetes.io/hostname": "node03"},
        )
        containers = {
            container["name"]: container
            for container in pod_spec["containers"]
        }
        self.assertEqual(set(containers), {"loki"})
        loki_container = containers["loki"]
        self.assertTrue(
            loki_container["image"].endswith(
                "@sha256:"
                "4c86f2ad5003304c8da84d29da2279b04eb999d716f8089c88e4fa4a44b0781e"
            )
        )
        self.assertEqual(
            loki_container["resources"],
            {
                "requests": {"cpu": "50m", "memory": "256Mi"},
                "limits": {"memory": "1Gi"},
            },
        )
        self.assertNotIn("cpu", loki_container["resources"]["limits"])
        self.assertIn("-target=all", loki_container["args"])
        claims = statefulset["spec"]["volumeClaimTemplates"]
        self.assertEqual(len(claims), 1)
        claim_spec = claims[0]["spec"]
        self.assertEqual(claim_spec["storageClassName"], "local-path")
        self.assertEqual(claim_spec["accessModes"], ["ReadWriteOnce"])
        self.assertEqual(
            claim_spec["resources"]["requests"]["storage"],
            "10Gi",
        )
        config = yaml.safe_load(
            by_kind_name[("ConfigMap", "loki")]["data"]["config.yaml"]
        )
        self.assertIs(config["auth_enabled"], False)
        self.assertIs(config["analytics"]["reporting_enabled"], False)
        self.assertEqual(
            config["common"]["storage"]["filesystem"]["chunks_directory"],
            "/var/loki/chunks",
        )
        self.assertEqual(
            config["limits_config"]["retention_period"],
            "720h",
        )
        self.assertIs(config["limits_config"]["allow_structured_metadata"], True)
        self.assertIs(config["limits_config"]["volume_enabled"], True)
        self.assertIs(config["limits_config"]["reject_old_samples"], False)
        self.assertEqual(config["ingester"]["max_chunk_age"], "48h")
        self.assertIs(config["compactor"]["retention_enabled"], True)
        self.assertEqual(
            config["compactor"]["delete_request_store"],
            "filesystem",
        )
        schema_config = config["schema_config"]["configs"][0]
        self.assertEqual(str(schema_config["from"]), "2020-01-01")
        self.assertEqual(schema_config["store"], "tsdb")
        self.assertEqual(schema_config["object_store"], "filesystem")
        self.assertEqual(schema_config["schema"], "v13")
        service_monitor = by_kind_name[("ServiceMonitor", "loki")]
        self.assertEqual(
            service_monitor["spec"]["selector"]["matchLabels"],
            {
                "app.kubernetes.io/name": "loki",
                "app.kubernetes.io/instance": "loki",
            },
        )
        loki_service = by_kind_name[("Service", "loki")]
        self.assertIn(
            3100,
            [port["port"] for port in loki_service["spec"]["ports"]],
        )

    def test_loki_network_policy_declares_exact_rules(self) -> None:
        documents = self.render_component("components/loki")
        self.assertEqual(len(documents), 1)
        policy = documents[0]
        self.assertEqual(policy["kind"], "CiliumNetworkPolicy")
        self.assertEqual(policy["metadata"]["name"], "allow-log-collector-to-loki")
        self.assertEqual(policy["metadata"]["namespace"], "monitoring")
        self.assertEqual(
            policy["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        self.assertEqual(
            policy["spec"],
            {
                "endpointSelector": {
                    "matchLabels": {
                        "app.kubernetes.io/name": "loki",
                        "app.kubernetes.io/instance": "loki",
                    }
                },
                "ingress": [
                    {
                        "fromEndpoints": [
                            {
                                "matchLabels": {
                                    "k8s:io.kubernetes.pod.namespace": "monitoring-node",
                                    "app.kubernetes.io/name": "opentelemetry-collector",
                                    "app.kubernetes.io/instance": "log-collector",
                                }
                            }
                        ],
                        "toPorts": [
                            {
                                "ports": [
                                    {"port": "3100", "protocol": "TCP"}
                                ]
                            }
                        ],
                    }
                ],
            },
        )
        self.assertNotIn("egress", policy["spec"])

    def test_log_collector_application_is_catalogued(self) -> None:
        values = self.assert_catalogued_platform_application(
            name="log-collector",
            wave=18,
            chart_repo_url=(
                "https://open-telemetry.github.io/opentelemetry-helm-charts"
            ),
            chart_name="opentelemetry-collector",
            chart_version="0.185.0",
            local_path="components/log-collector",
            namespace="monitoring-node",
            project_source_repo=(
                "https://open-telemetry.github.io/opentelemetry-helm-charts"
            ),
            project_resource={
                "group": "monitoring.coreos.com",
                "kind": "PodMonitor",
            },
            earlier_application="loki",
        )
        self.assertEqual(
            values,
            {
                "fullnameOverride": "log-collector",
                "mode": "daemonset",
                "image": {
                    "repository": (
                        "ghcr.io/open-telemetry/opentelemetry-collector-releases/"
                        "opentelemetry-collector-k8s"
                    ),
                    "digest": (
                        "sha256:"
                        "53f16a8cca602d54c74f5f54da68911ee3a18c04a7ad3be7ef8ec5877c50fa51"
                    ),
                },
                "command": {"name": "otelcol-k8s"},
                "presets": {
                    "logsCollection": {"enabled": True, "storeCheckpoints": True},
                    "kubernetesAttributes": {"enabled": True},
                    "kubernetesEvents": {"enabled": False},
                },
                "config": {
                    "processors": {
                        "transform/redact": {
                            "error_mode": "propagate",
                            "log_statements": [
                                {
                                    "context": "log",
                                    "statements": [
                                        r'''replace_pattern(log.body, "(?i)(^|[^A-Za-z0-9.-])hc-ping\\.com(?::[0-9]+)?(?:/|\\\\/)(?:[^\\s\"'\\\\]|\\\\/)+", "$${1}hc-ping.com/[redacted]")'''
                                    ],
                                }
                            ],
                        },
                        "transform/events": {
                            "error_mode": "ignore",
                            "log_statements": [
                                {
                                    "context": "log",
                                    "statements": [
                                        'set(resource.attributes["service.name"], "kubernetes-events") where attributes["k8s.resource.name"] == "events"'
                                    ],
                                }
                            ],
                        },
                    },
                    "exporters": {
                        "otlp_http/loki": {
                            "endpoint": (
                                "http://loki.monitoring.svc.cluster.local:3100/otlp"
                            ),
                            "sending_queue": {
                                "storage": "file_storage",
                                "block_on_overflow": True,
                            },
                            "retry_on_failure": {"max_elapsed_time": "0s"},
                        }
                    },
                    "service": {
                        "pipelines": {
                            "logs": {
                                "exporters": ["otlp_http/loki"],
                                "processors": [
                                    "memory_limiter",
                                    "transform/redact",
                                    "transform/events",
                                ],
                                "receivers": ["k8sobjects"],
                            },
                            "metrics": None,
                            "traces": None,
                        },
                        "extensions": [
                            "health_check",
                            "file_storage",
                            "k8s_leader_elector/events",
                        ],
                    },
                    "receivers": {
                        "otlp": None,
                        "jaeger": None,
                        "zipkin": None,
                        "prometheus": None,
                        "k8sobjects": {
                            "auth_type": "serviceAccount",
                            "k8s_leader_elector": "k8s_leader_elector/events",
                            "objects": [
                                {
                                    "name": "events",
                                    "group": "events.k8s.io",
                                    "mode": "watch",
                                    "exclude_watch_type": ["DELETED"],
                                }
                            ],
                        },
                        "file_log": {
                            "include": [
                                "/var/log/pods/*/*/*.log",
                                "/var/log/pods/*/*/*.log.*",
                            ],
                            "exclude": [
                                "/var/log/pods/monitoring-node_log-collector*_*/"
                                "opentelemetry-collector/*.log",
                                "/var/log/pods/monitoring-node_log-collector*_*/"
                                "opentelemetry-collector/*.log.*",
                            ],
                            "start_at": "beginning",
                            "retry_on_failure": {"max_elapsed_time": "0s"},
                        },
                    },
                    "extensions": {
                        "k8s_leader_elector/events": {
                            "auth_type": "serviceAccount",
                            "lease_name": "log-collector-events",
                            "lease_namespace": "monitoring-node",
                        }
                    },
                },
                "ports": {
                    "otlp": {"enabled": False},
                    "otlp-http": {"enabled": False},
                    "jaeger-compact": {"enabled": False},
                    "jaeger-thrift": {"enabled": False},
                    "jaeger-grpc": {"enabled": False},
                    "zipkin": {"enabled": False},
                    "metrics": {"enabled": True},
                },
                "resources": {
                    "requests": {"cpu": "25m", "memory": "128Mi"},
                    "limits": {"memory": "256Mi"},
                },
                "podMonitor": {"enabled": True},
                "clusterRole": {
                    "rules": [
                        {
                            "apiGroups": ["events.k8s.io"],
                            "resources": ["events"],
                            "verbs": ["get", "list", "watch"],
                        }
                    ]
                },
            },
        )

    def test_log_collector_chart_render_meets_log_collector_requirements(self) -> None:
        documents = self.render_application_chart("log-collector")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertEqual(
            set(by_kind_name),
            {
                ("ServiceAccount", "log-collector"),
                ("ConfigMap", "log-collector-agent"),
                ("ClusterRole", "log-collector"),
                ("ClusterRoleBinding", "log-collector"),
                ("DaemonSet", "log-collector-agent"),
                ("PodMonitor", "log-collector-agent"),
            },
        )
        for document in documents:
            if document["kind"] in {
                "ClusterRole",
                "ClusterRoleBinding",
            }:
                self.assertNotIn("namespace", document["metadata"])
            else:
                self.assertEqual(
                    document["metadata"].get("namespace"), "monitoring-node"
                )
            self.assertNotIn(document["kind"], {"Role", "RoleBinding"})
        relay = yaml.safe_load(
            by_kind_name[("ConfigMap", "log-collector-agent")]["data"]["relay"]
        )
        self.assertEqual(set(relay["receivers"]), {"file_log", "k8sobjects"})
        file_log = relay["receivers"]["file_log"]
        self.assertEqual(file_log["start_at"], "beginning")
        self.assertEqual(
            file_log["include"],
            [
                "/var/log/pods/*/*/*.log",
                "/var/log/pods/*/*/*.log.*",
            ],
        )
        self.assertEqual(
            file_log["exclude"],
            [
                "/var/log/pods/monitoring-node_log-collector*_*/"
                "opentelemetry-collector/*.log",
                "/var/log/pods/monitoring-node_log-collector*_*/"
                "opentelemetry-collector/*.log.*",
            ],
        )
        self.assertEqual(
            file_log["retry_on_failure"],
            {"enabled": True, "max_elapsed_time": "0s"},
        )
        self.assertEqual(
            relay["receivers"]["k8sobjects"],
            {
                "auth_type": "serviceAccount",
                "k8s_leader_elector": "k8s_leader_elector/events",
                "objects": [
                    {
                        "name": "events",
                        "group": "events.k8s.io",
                        "mode": "watch",
                        "exclude_watch_type": ["DELETED"],
                    }
                ],
            },
        )
        pipeline = relay["service"]["pipelines"]["logs"]
        self.assertEqual(pipeline["receivers"], ["k8sobjects", "file_log"])
        self.assertEqual(pipeline["exporters"], ["otlp_http/loki"])
        processors = pipeline["processors"]
        self.assertEqual(
            [name for name in processors if name != "k8s_attributes"],
            ["memory_limiter", "transform/redact", "transform/events"],
        )
        self.assertNotIn("batch", processors)
        self.assertIn("memory_limiter", processors)
        self.assertLess(
            processors.index("memory_limiter"),
            processors.index("transform/redact"),
        )
        redact = relay["processors"]["transform/redact"]
        self.assertEqual(redact["error_mode"], "propagate")
        self.assertEqual(
            redact["log_statements"],
            [
                {
                    "context": "log",
                    "statements": [
                        r'''replace_pattern(log.body, "(?i)(^|[^A-Za-z0-9.-])hc-ping\\.com(?::[0-9]+)?(?:/|\\\\/)(?:[^\\s\"'\\\\]|\\\\/)+", "$${1}hc-ping.com/[redacted]")'''
                    ],
                }
            ],
        )
        self.assertEqual(
            relay["processors"]["transform/events"],
            {
                "error_mode": "ignore",
                "log_statements": [
                    {
                        "context": "log",
                        "statements": [
                            'set(resource.attributes["service.name"], "kubernetes-events") where attributes["k8s.resource.name"] == "events"'
                        ],
                    }
                ],
            },
        )
        self.assertEqual(
            relay["extensions"]["k8s_leader_elector/events"],
            {
                "auth_type": "serviceAccount",
                "lease_name": "log-collector-events",
                "lease_namespace": "monitoring-node",
            },
        )
        self.assertEqual(
            relay["service"]["extensions"],
            ["health_check", "file_storage", "k8s_leader_elector/events"],
        )
        exporter = relay["exporters"]["otlp_http/loki"]
        self.assertEqual(
            exporter["endpoint"],
            "http://loki.monitoring.svc.cluster.local:3100/otlp",
        )
        self.assertEqual(
            exporter["sending_queue"],
            {"storage": "file_storage", "block_on_overflow": True},
        )
        self.assertEqual(
            exporter["retry_on_failure"], {"max_elapsed_time": "0s"}
        )
        daemonset = by_kind_name[("DaemonSet", "log-collector-agent")]
        pod_spec = daemonset["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["serviceAccountName"], "log-collector")
        containers = {
            container["name"]: container for container in pod_spec["containers"]
        }
        self.assertEqual(set(containers), {"opentelemetry-collector"})
        collector = containers["opentelemetry-collector"]
        self.assertEqual(collector["command"], ["/otelcol-k8s"])
        self.assertTrue(
            collector["image"].endswith(
                "@sha256:"
                "53f16a8cca602d54c74f5f54da68911ee3a18c04a7ad3be7ef8ec5877c50fa51"
            )
        )
        self.assertEqual(
            collector["ports"],
            [{"name": "metrics", "containerPort": 8888, "protocol": "TCP"}],
        )
        self.assertEqual(
            collector["resources"],
            {
                "requests": {"cpu": "25m", "memory": "128Mi"},
                "limits": {"memory": "256Mi"},
            },
        )
        self.assertEqual(collector["securityContext"], {"runAsUser": 0, "runAsGroup": 0})
        mounts = {
            mount["name"]: mount for mount in collector["volumeMounts"]
        }
        self.assertEqual(mounts["varlogpods"]["mountPath"], "/var/log/pods")
        self.assertIs(mounts["varlogpods"]["readOnly"], True)
        self.assertEqual(mounts["varlibotelcol"]["mountPath"], "/var/lib/otelcol")
        volumes = {volume["name"]: volume for volume in pod_spec["volumes"]}
        self.assertEqual(
            volumes["varlogpods"]["hostPath"], {"path": "/var/log/pods"}
        )
        self.assertEqual(
            volumes["varlibotelcol"]["hostPath"],
            {"path": "/var/lib/otelcol", "type": "DirectoryOrCreate"},
        )
        pod_monitor = by_kind_name[("PodMonitor", "log-collector-agent")]
        self.assertEqual(
            pod_monitor["spec"]["selector"]["matchLabels"],
            {
                "app.kubernetes.io/name": "opentelemetry-collector",
                "app.kubernetes.io/instance": "log-collector",
                "component": "agent-collector",
            },
        )
        self.assertEqual(
            pod_monitor["spec"]["podMetricsEndpoints"], [{"port": "metrics"}]
        )
        cluster_role = by_kind_name[("ClusterRole", "log-collector")]
        self.assertEqual(
            cluster_role["rules"],
            [
                {
                    "apiGroups": ["events.k8s.io"],
                    "resources": ["events"],
                    "verbs": ["get", "list", "watch"],
                },
                {
                    "apiGroups": [""],
                    "resources": ["pods", "namespaces"],
                    "verbs": ["get", "watch", "list"],
                },
                {
                    "apiGroups": ["apps"],
                    "resources": ["replicasets"],
                    "verbs": ["get", "list", "watch"],
                },
                {
                    "apiGroups": ["extensions"],
                    "resources": ["replicasets"],
                    "verbs": ["get", "list", "watch"],
                },
            ],
        )
        for rule in cluster_role["rules"]:
            self.assertTrue(set(rule["verbs"]) <= {"get", "list", "watch"})
        resources = {
            resource
            for rule in cluster_role["rules"]
            for resource in rule["resources"]
        }
        self.assertEqual(
            resources, {"pods", "namespaces", "replicasets", "events"}
        )
        self.assertNotIn("secrets", resources)
        self.assertNotIn("leases", resources)
        binding = by_kind_name[("ClusterRoleBinding", "log-collector")]
        self.assertEqual(
            binding["roleRef"],
            {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "log-collector",
            },
        )
        self.assertEqual(
            binding["subjects"],
            [
                {
                    "kind": "ServiceAccount",
                    "name": "log-collector",
                    "namespace": "monitoring-node",
                }
            ],
        )

    def test_log_collector_health_probes_use_local_health_check_not_policy_ports(
        self,
    ) -> None:
        documents = self.render_application_chart("log-collector")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        relay = yaml.safe_load(
            by_kind_name[("ConfigMap", "log-collector-agent")]["data"]["relay"]
        )
        self.assertEqual(
            relay["extensions"]["health_check"],
            {"endpoint": "${env:MY_POD_IP}:13133"},
        )
        daemonset = by_kind_name[("DaemonSet", "log-collector-agent")]
        collector = next(
            container
            for container in daemonset["spec"]["template"]["spec"]["containers"]
            if container["name"] == "opentelemetry-collector"
        )
        expected_probe = {"httpGet": {"path": "/", "port": 13133}}
        self.assertEqual(collector["livenessProbe"], expected_probe)
        self.assertEqual(collector["readinessProbe"], expected_probe)
        self.assertEqual(
            collector["ports"],
            [{"name": "metrics", "containerPort": 8888, "protocol": "TCP"}],
        )
        component_documents = self.render_component("components/log-collector")
        policy = next(
            document
            for document in component_documents
            if document["kind"] == "CiliumNetworkPolicy"
            and document["metadata"]["name"]
            == "allow-prometheus-to-log-collector"
        )
        policy_ports = [
            port
            for rule in policy["spec"]["ingress"]
            for to_ports in rule.get("toPorts", [])
            for port in to_ports["ports"]
        ]
        self.assertEqual(policy_ports, [{"port": "8888", "protocol": "TCP"}])
        self.assertEqual(
            [
                rule["fromEndpoints"][0]["matchLabels"]
                for rule in policy["spec"]["ingress"]
            ],
            [
                {
                    "k8s:io.kubernetes.pod.namespace": "monitoring",
                    "app.kubernetes.io/name": "prometheus",
                    "operator.prometheus.io/name": "monitoring-prometheus",
                }
            ],
        )

    def test_log_collector_redaction_pattern_rewrites_hc_ping_addresses(self) -> None:
        application = yaml.safe_load(
            (ROOT / "clusters/homelab/applications/log-collector.yaml").read_text(
                encoding="utf-8"
            )
        )
        chart = next(
            source for source in application["spec"]["sources"] if "chart" in source
        )
        values = yaml.safe_load(chart["helm"]["values"])
        statement = values["config"]["processors"]["transform/redact"][
            "log_statements"
        ][0]["statements"][0]
        match = re.fullmatch(
            r'replace_pattern\(log\.body, "((?:[^"\\]|\\.)*)", '
            r'"((?:[^"\\]|\\.)*)"\)',
            statement,
        )
        self.assertIsNotNone(match, statement)
        assert match is not None
        pattern = json.loads(f'"{match.group(1)}"')
        replacement = json.loads(f'"{match.group(2)}"').replace("$$", "$")
        python_replacement = replacement.replace("${1}", r"\g<1>")
        cases = {
            "prefix https://hc-ping.com/dummy-path-1 suffix": (
                "prefix https://hc-ping.com/[redacted] suffix"
            ),
            "https://HC-PING.COM/Dummy-Path-2": (
                "https://hc-ping.com/[redacted]"
            ),
            "http://hc-ping.com:8080/dummy-3": "http://hc-ping.com/[redacted]",
            "HC-PING.COM:8443/UP-Path-4": "hc-ping.com/[redacted]",
            '{"url":"https:\\/\\/hc-ping.com\\/dummy-5"}': (
                '{"url":"https:\\/\\/hc-ping.com/[redacted]"}'
            ),
            '{"url":"https:\\/\\/hc-ping.com:443\\/dummy-6\\/more"}': (
                '{"url":"https:\\/\\/hc-ping.com/[redacted]"}'
            ),
            "not-hc-ping.com/dummy-7": "not-hc-ping.com/dummy-7",
            "hc-ping.com.evil/dummy-8": "hc-ping.com.evil/dummy-8",
            "xhc-ping.com/dummy-9": "xhc-ping.com/dummy-9",
            (
                "two https://hc-ping.com/dummy-a and "
                "https://hc-ping.com/dummy-b done"
            ): (
                "two https://hc-ping.com/[redacted] and "
                "https://hc-ping.com/[redacted] done"
            ),
        }
        for original, expected in cases.items():
            self.assertEqual(
                re.sub(pattern, python_replacement, original),
                expected,
                original,
            )

    def test_log_collector_events_role_declares_exact_rights(self) -> None:
        documents = self.render_component("components/log-collector")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        self.assertEqual(
            set(by_kind_name),
            {
                ("CiliumNetworkPolicy", "allow-prometheus-to-log-collector"),
                ("PrometheusRule", "log-collector"),
                ("Role", "log-collector-events"),
                ("RoleBinding", "log-collector-events"),
            },
        )
        self.assertFalse(
            any(document["kind"] == "ClusterRole" for document in documents)
        )
        role = by_kind_name[("Role", "log-collector-events")]
        self.assertEqual(role["metadata"]["namespace"], "monitoring-node")
        self.assertEqual(
            role["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        self.assertEqual(
            role["rules"],
            [
                {
                    "apiGroups": ["coordination.k8s.io"],
                    "resources": ["leases"],
                    "verbs": ["create"],
                },
                {
                    "apiGroups": ["coordination.k8s.io"],
                    "resources": ["leases"],
                    "resourceNames": ["log-collector-events"],
                    "verbs": ["get", "update", "patch"],
                },
            ],
        )
        binding = by_kind_name[("RoleBinding", "log-collector-events")]
        self.assertEqual(binding["metadata"]["namespace"], "monitoring-node")
        self.assertEqual(
            binding["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        self.assertEqual(
            binding["roleRef"],
            {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "log-collector-events",
            },
        )
        self.assertEqual(
            binding["subjects"],
            [
                {
                    "kind": "ServiceAccount",
                    "name": "log-collector",
                    "namespace": "monitoring-node",
                }
            ],
        )

    def test_log_collector_network_policy_declares_exact_rules(self) -> None:
        documents = self.render_component("components/log-collector")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        policy = by_kind_name[
            ("CiliumNetworkPolicy", "allow-prometheus-to-log-collector")
        ]
        self.assertEqual(policy["kind"], "CiliumNetworkPolicy")
        self.assertEqual(policy["metadata"]["name"], "allow-prometheus-to-log-collector")
        self.assertEqual(policy["metadata"]["namespace"], "monitoring-node")
        self.assertEqual(
            policy["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        self.assertEqual(
            policy["spec"],
            {
                "endpointSelector": {
                    "matchLabels": {
                        "app.kubernetes.io/name": "opentelemetry-collector",
                        "app.kubernetes.io/instance": "log-collector",
                    }
                },
                "ingress": [
                    {
                        "fromEndpoints": [
                            {
                                "matchLabels": {
                                    "k8s:io.kubernetes.pod.namespace": "monitoring",
                                    "app.kubernetes.io/name": "prometheus",
                                    "operator.prometheus.io/name": (
                                        "monitoring-prometheus"
                                    ),
                                }
                            }
                        ],
                        "toPorts": [
                            {
                                "ports": [
                                    {"port": "8888", "protocol": "TCP"}
                                ]
                            }
                        ],
                    }
                ],
            },
        )
        self.assertNotIn("egress", policy["spec"])

    def test_log_collector_prometheus_rule_declares_logs_not_arriving(self) -> None:
        documents = self.render_component("components/log-collector")
        by_kind_name = {
            (document["kind"], document["metadata"]["name"]): document
            for document in documents
        }
        rule = by_kind_name[("PrometheusRule", "log-collector")]
        self.assertEqual(rule["apiVersion"], "monitoring.coreos.com/v1")
        self.assertEqual(rule["metadata"]["namespace"], "monitoring-node")
        self.assertEqual(
            rule["metadata"]["annotations"],
            {"argocd.argoproj.io/sync-wave": "-1"},
        )
        self.assertEqual(
            rule["spec"],
            {
                "groups": [
                    {
                        "name": "log-collector",
                        "rules": [
                            {
                                "alert": "LogsNotArriving",
                                "expr": (
                                    "(\n"
                                    "  max by (node) "
                                    "(kube_node_info offset 2h)\n"
                                    "  unless on (node)\n"
                                    "  (\n"
                                    "    max by (node) (\n"
                                    "      (\n"
                                    "        (\n"
                                    "          increase("
                                    "otelcol_exporter_sent_log_records[2h]) > 0\n"
                                    "        )\n"
                                    "        * on (pod, namespace) group_left (node)\n"
                                    "          max by (pod, namespace, node) (\n"
                                    "            last_over_time(kube_pod_info[2h])\n"
                                    "          )\n"
                                    "      )\n"
                                    "      or\n"
                                    "      (\n"
                                    "        (\n"
                                    "          otelcol_exporter_sent_log_records\n"
                                    "          unless on (pod, namespace) (\n"
                                    "            otelcol_exporter_sent_log_records "
                                    "offset 2h\n"
                                    "          )\n"
                                    "        )\n"
                                    "        * on (pod, namespace) group_left (node)\n"
                                    "          max by (pod, namespace, node) (\n"
                                    "            last_over_time(kube_pod_info[2h])\n"
                                    "          )\n"
                                    "      )\n"
                                    "    )\n"
                                    "  )\n"
                                    ")\n"
                                ),
                                "for": "10m",
                                "labels": {"severity": "warning"},
                                "annotations": {
                                    "summary": "No logs arrive from {{ $labels.node }}",
                                    "description": (
                                        "No collector on {{ $labels.node }} "
                                        "has sent logs for 2 hours."
                                    ),
                                },
                            }
                        ],
                    }
                ]
            },
        )

    def run_promtool_rule_test(
        self, component: str, rule_name: str, tests: list[dict]
    ) -> None:
        self.assertIsNotNone(
            shutil.which("promtool"),
            "promtool 3.17.0 must be installed and on PATH",
        )
        documents = self.render_component(component)
        rule = next(
            document
            for document in documents
            if document["kind"] == "PrometheusRule"
            and document["metadata"]["name"] == rule_name
        )
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            (temp_path / "rules.yaml").write_text(
                yaml.safe_dump({"groups": rule["spec"]["groups"]}, sort_keys=False),
                encoding="utf-8",
            )
            test_file = temp_path / f"{rule_name}-tests.yaml"
            test_file.write_text(
                yaml.safe_dump(
                    {
                        "rule_files": ["rules.yaml"],
                        "evaluation_interval": "1m",
                        "tests": tests,
                    },
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            result = subprocess.run(
                ["promtool", "test", "rules", str(test_file)],
                cwd=temp,
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, f"{result.stdout}\n{result.stderr}")

    def test_log_collector_logs_not_arriving_promtool_silent_node(self) -> None:
        self.run_promtool_rule_test(
            "components/log-collector",
            "log-collector",
            [
                {
                    "interval": "1m",
                    "input_series": logs_not_arriving_series(
                        sent_values={"log-collector-agent-c": "0x200"}
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "130m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [logs_not_arriving_alert("node03")],
                        },
                    ],
                }
            ]
        )

    def test_log_collector_logs_not_arriving_promtool_missing_metrics(self) -> None:
        self.run_promtool_rule_test(
            "components/log-collector",
            "log-collector",
            [
                {
                    "interval": "1m",
                    "input_series": logs_not_arriving_series(
                        sent_values={"log-collector-agent-c": None}
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "130m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [logs_not_arriving_alert("node03")],
                        },
                    ],
                }
            ]
        )

    def test_log_collector_logs_not_arriving_promtool_all_working(self) -> None:
        self.run_promtool_rule_test(
            "components/log-collector",
            "log-collector",
            [
                {
                    "interval": "1m",
                    "input_series": logs_not_arriving_series(),
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "130m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                    ],
                }
            ]
        )

    def test_log_collector_logs_not_arriving_promtool_removal_wait(self) -> None:
        self.run_promtool_rule_test(
            "components/log-collector",
            "log-collector",
            [
                {
                    "interval": "1m",
                    "input_series": logs_not_arriving_series(
                        pod_values={"log-collector-agent-c": "1x20 stale"},
                        sent_values={"log-collector-agent-c": "0+1x20 stale"},
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "60m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "140m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "150m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [logs_not_arriving_alert("node03")],
                        },
                    ],
                }
            ]
        )

    def test_log_collector_logs_not_arriving_promtool_first_scrape_positive(
        self,
    ) -> None:
        self.run_promtool_rule_test(
            "components/log-collector",
            "log-collector",
            [
                {
                    "interval": "1m",
                    "input_series": logs_not_arriving_series(
                        sent_values={"log-collector-agent-c": "5x200"}
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "60m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "130m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [logs_not_arriving_alert("node03")],
                        },
                    ],
                }
            ]
        )

    def test_log_collector_logs_not_arriving_promtool_new_node_wait(self) -> None:
        self.run_promtool_rule_test(
            "components/log-collector",
            "log-collector",
            [
                {
                    "interval": "1m",
                    "input_series": logs_not_arriving_series(
                        node_values={"node03": "_x30 1x170"},
                        pod_values={"log-collector-agent-c": "_x30 1x170"},
                        sent_values={"log-collector-agent-c": "_x30 0x170"},
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "130m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "160m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [logs_not_arriving_alert("node03")],
                        },
                    ],
                }
            ]
        )

    def test_log_collector_logs_not_arriving_promtool_young_series_wait(
        self,
    ) -> None:
        self.run_promtool_rule_test(
            "components/log-collector",
            "log-collector",
            [
                {
                    "interval": "1m",
                    "input_series": logs_not_arriving_series(
                        sent_values={
                            "log-collector-agent-c": "_x30 5x170"
                        }
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "60m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "130m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "160m",
                            "alertname": "LogsNotArriving",
                            "exp_alerts": [logs_not_arriving_alert("node03")],
                        },
                    ],
                }
            ]
        )

    def test_postgresql_down_promtool(self) -> None:
        pg_up_series = (
            'pg_up{job="postgresql", instance="db01", service="db01"}'
        )
        self.run_promtool_rule_test(
            "components/monitoring",
            "postgresql",
            [
                {
                    "interval": "1m",
                    "input_series": [
                        {"series": pg_up_series, "values": "0x20"},
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "4m",
                            "alertname": "PostgreSQLDown",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "5m",
                            "alertname": "PostgreSQLDown",
                            "exp_alerts": [
                                {
                                    "exp_labels": {
                                        "severity": "critical",
                                        "job": "postgresql",
                                        "instance": "db01",
                                        "service": "db01",
                                    },
                                    "exp_annotations": {
                                        "summary": "PostgreSQL on db01 is down",
                                        "description": (
                                            "PostgreSQL on db01 has not answered "
                                            "for 5 minutes."
                                        ),
                                    },
                                }
                            ],
                        },
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": [
                        {"series": pg_up_series, "values": "1x20"},
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "PostgreSQLDown",
                            "exp_alerts": [],
                        },
                    ],
                },
            ],
        )

    def test_postgresql_connections_high_promtool(self) -> None:
        limit_series = (
            'pg_settings_max_connections{job="postgresql", '
            'instance="db01", service="db01"}'
        )

        client = "client backend"
        worker = "autovacuum worker"

        def activity_series(samples: list[dict]) -> list[dict]:
            return [
                {
                    "series": (
                        'pg_stat_activity_count{job="postgresql", '
                        'instance="db01", service="db01", '
                        f'datname="{sample["datname"]}", '
                        f'state="{sample["state"]}", '
                        f'backend_type="{sample["backend_type"]}"}}'
                    ),
                    "values": f'{sample["count"]}x30',
                }
                for sample in samples
            ]

        self.run_promtool_rule_test(
            "components/monitoring",
            "postgresql",
            [
                {
                    "interval": "1m",
                    "input_series": [
                        {"series": limit_series, "values": "50x30"},
                        *activity_series(
                            [
                                {
                                    "datname": "app",
                                    "state": "active",
                                    "backend_type": client,
                                    "count": 20,
                                },
                                {
                                    "datname": "app",
                                    "state": "idle",
                                    "backend_type": client,
                                    "count": 10,
                                },
                                {
                                    "datname": "postgres",
                                    "state": "active",
                                    "backend_type": client,
                                    "count": 6,
                                },
                                {
                                    "datname": "mouseion",
                                    "state": "idle",
                                    "backend_type": client,
                                    "count": 5,
                                },
                                {
                                    "datname": "postgres",
                                    "state": "active",
                                    "backend_type": worker,
                                    "count": 1,
                                },
                            ]
                        ),
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "9m",
                            "alertname": "PostgreSQLConnectionsHigh",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "10m",
                            "alertname": "PostgreSQLConnectionsHigh",
                            "exp_alerts": [
                                {
                                    "exp_labels": {
                                        "severity": "warning",
                                        "service": "db01",
                                    },
                                    "exp_annotations": {
                                        "summary": (
                                            "PostgreSQL connections on db01 "
                                            "are high"
                                        ),
                                        "description": (
                                            "PostgreSQL on db01 is using 82% "
                                            "of its connections."
                                        ),
                                    },
                                }
                            ],
                        },
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": [
                        {"series": limit_series, "values": "50x30"},
                        *activity_series(
                            [
                                {
                                    "datname": "app",
                                    "state": "active",
                                    "backend_type": client,
                                    "count": 20,
                                },
                                {
                                    "datname": "app",
                                    "state": "idle",
                                    "backend_type": client,
                                    "count": 10,
                                },
                                {
                                    "datname": "postgres",
                                    "state": "active",
                                    "backend_type": client,
                                    "count": 5,
                                },
                                {
                                    "datname": "mouseion",
                                    "state": "idle",
                                    "backend_type": client,
                                    "count": 5,
                                },
                                {
                                    "datname": "postgres",
                                    "state": "active",
                                    "backend_type": worker,
                                    "count": 5,
                                },
                            ]
                        ),
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "12m",
                            "alertname": "PostgreSQLConnectionsHigh",
                            "exp_alerts": [],
                        },
                    ],
                },
            ],
        )

    def test_vm_health_check_failing_promtool(self) -> None:
        self.run_promtool_rule_test(
            "components/monitoring",
            "standalone-vms",
            [
                {
                    "interval": "1m",
                    "input_series": vm_health_check_ok_series(
                        "db01", failing="backup"
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "9m",
                            "alertname": "VMHealthCheckFailing",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "10m",
                            "alertname": "VMHealthCheckFailing",
                            "exp_alerts": [
                                vm_health_check_failing_alert("db01", "backup")
                            ],
                        },
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": (
                        vm_health_check_ok_series("db01")
                        + vm_health_check_ok_series("obj01")
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "VMHealthCheckFailing",
                            "exp_alerts": [],
                        }
                    ],
                },
            ],
        )

    def test_vm_health_check_not_running_promtool(self) -> None:
        timestamp_labels = (
            'instance="db01", service="db01", job="node-exporter"'
        )
        db01_up = 'up{instance="db01", service="db01", job="node-exporter"}'
        obj01_up = 'up{instance="obj01", service="obj01", job="node-exporter"}'
        self.run_promtool_rule_test(
            "components/monitoring",
            "standalone-vms",
            [
                {
                    "interval": "1m",
                    "input_series": [
                        {
                            "series": (
                                "alexandria_health_check_timestamp_seconds{"
                                f"{timestamp_labels}}}"
                            ),
                            "values": "0x40",
                        },
                        {
                            "series": db01_up,
                            "values": "1x40",
                        },
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "VMHealthCheckNotRunning",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "21m",
                            "alertname": "VMHealthCheckNotRunning",
                            "exp_alerts": [
                                vm_health_check_not_running_alert("db01")
                            ],
                        },
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": [
                        {
                            "series": (
                                "alexandria_health_check_timestamp_seconds{"
                                f"{timestamp_labels}}}"
                            ),
                            "values": "0+60x40",
                        },
                        {
                            "series": db01_up,
                            "values": "1x40",
                        },
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "30m",
                            "alertname": "VMHealthCheckNotRunning",
                            "exp_alerts": [],
                        }
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": [
                        {
                            "series": obj01_up,
                            "values": "1x20",
                        }
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "4m",
                            "alertname": "VMHealthCheckNotRunning",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "5m",
                            "alertname": "VMHealthCheckNotRunning",
                            "exp_alerts": [
                                vm_health_check_not_running_alert("obj01")
                            ],
                        },
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": [
                        {
                            "series": db01_up,
                            "values": "0x30",
                        }
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "30m",
                            "alertname": "VMHealthCheckNotRunning",
                            "exp_alerts": [],
                        }
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": [
                        {
                            "series": (
                                'up{instance="node01:9100", '
                                'job="node-exporter"}'
                            ),
                            "values": "1x30",
                        }
                    ],
                    "alert_rule_test": [
                        {
                            "eval_time": "30m",
                            "alertname": "VMHealthCheckNotRunning",
                            "exp_alerts": [],
                        }
                    ],
                },
            ],
        )

    def test_bucket_almost_full_promtool(self) -> None:
        labels = (
            'bucket="mouseion", instance="obj01", service="obj01", '
            'job="node-exporter"'
        )
        self.run_promtool_rule_test(
            "components/monitoring",
            "standalone-vms",
            [
                {
                    "interval": "1m",
                    "input_series": bucket_almost_full_series(
                        labels, usage=81
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "14m",
                            "alertname": "BucketAlmostFull",
                            "exp_alerts": [],
                        },
                        {
                            "eval_time": "15m",
                            "alertname": "BucketAlmostFull",
                            "exp_alerts": [
                                bucket_almost_full_alert(
                                    "mouseion", "obj01", "81%"
                                )
                            ],
                        },
                    ],
                },
                {
                    "interval": "1m",
                    "input_series": bucket_almost_full_series(
                        labels, usage=80
                    ),
                    "alert_rule_test": [
                        {
                            "eval_time": "20m",
                            "alertname": "BucketAlmostFull",
                            "exp_alerts": [],
                        }
                    ],
                },
            ],
        )

    def test_secret_scan_skips_only_explicit_known_bad_fixtures(self) -> None:
        leak_content = "token: " + "abcdefghijklmnopqrstuvwxyz123456\n"
        for fixture in (
            "tests/fixtures/policies/committed-token.yaml",
            "tests/fixtures/policies/tailscale-oauth-secret.yaml",
        ):
            self.identifier_file(fixture, leak_content)
        self.assertEqual(self.validator.check_secrets(self.tmp), [])
        self.identifier_file("tests/fixtures/policies/leak.txt", leak_content)
        failures = self.validator.check_secrets(self.tmp)
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(
            failures[0].startswith("tests/fixtures/policies/leak.txt:"), failures
        )
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123456", failures[0])
        self.identifier_file("clusters/leak.txt", leak_content)
        failures = self.validator.check_secrets(self.tmp)
        self.assertEqual(len(failures), 2, failures)
        self.assertTrue(
            any(item.startswith("clusters/leak.txt:") for item in failures),
            failures,
        )

    def identifier_file(self, relative: str, content: str) -> Path:
        target = self.tmp / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def refused_identifiers(self) -> dict[str, str]:
        # Built at runtime so the repository's own scan does not see them.
        return {
            "tailnet name": "tail" + "9f3a" + ".ts.net",
            "tailnet IPv4 address": ".".join(("100", "64", "7", "8")),
            "tailnet IPv6 address": ":".join(
                ("fd7a", "115c", "a1e0", "", "1", "2")
            ),
            "email address": "neighbor@" + "person.test",
        }

    def test_refused_identifiers_are_rejected_without_the_value(self) -> None:
        for kind, value in self.refused_identifiers().items():
            with self.subTest(kind=kind):
                target = self.identifier_file(
                    f"leak-{kind.replace(' ', '-')}.txt",
                    f"value: {value}\n",
                )
                failures = self.validator.check_identifiers(self.tmp)
                self.assertTrue(
                    any(
                        str(target.relative_to(self.tmp)) in item
                        and "line 1" in item
                        and kind in item
                        and value not in item
                        for item in failures
                    ),
                    failures,
                )
                target.unlink()

    def test_other_refused_identifier_forms_are_rejected(self) -> None:
        dotted = ".".join(("192", "168", "1", "1"))
        prefix = ":".join(("fd7a", "115c", "a1e0"))
        cases = (
            "host." + "tail" + "9f3a" + ".ts.net",
            "TAIL" + "9F3A" + ".TS.NET",
            "address " + ".".join(("100", "65", "1", "2")) + ".",
            "(" + ".".join(("100", "65", "1", "2")) + "),",
            ":".join(
                (
                    "fd7a",
                    "115c",
                    "a1e0",
                    "0000",
                    "0000",
                    "0000",
                    "0000",
                    "0001",
                )
            ),
            prefix + ":",
            prefix + "::",
            prefix + "::" + dotted,
            prefix + ":0:0:0:0:" + dotted,
            "someone@" + "github.com",
            "someone@" + "users.noreply.github.com",
            "other@" + "unit.service",
            "POSTGRESQL@" + "19-MAIN.SERVICE",
            "user@" + "host.xn--p1ai",
            "user@" + "host.hyphen-tld",
        )
        for index, value in enumerate(cases):
            with self.subTest(case=index, value=value):
                target = self.identifier_file("leak.txt", value + "\n")
                failures = self.validator.check_identifiers(self.tmp)
                self.assertTrue(failures, index)
                self.assertFalse(any(value in item for item in failures))
                target.unlink()

    def test_embedded_dotted_ipv4_strings_pass(self) -> None:
        dotted = ".".join(("100", "65", "1", "2"))
        values = (
            "version " + "1." + dotted,
            "build " + dotted + ".3",
            "numeric " + "1" + dotted,
        )
        self.identifier_file("embedded.txt", "\n".join(values) + "\n")
        self.assertEqual(self.validator.check_identifiers(self.tmp), [])

    def test_allowed_identifiers_pass(self) -> None:
        allowed = (
            "example.ts.net",
            "app.example.ts.net",
            "<tailnet>.ts.net",
            "100.64.0.0",
            "100.64.0.128",
            "100.64.0.255",
            "100.100.100.100",
            "192.168.0.240",
            "fd7a:115c:a1e0::1",
            "fd7a:115c:a1e0::ffff",
            "FD7A:115C:A1E0::a",
            "user@justinhayes.me",
            "user@apps.justinhayes.me",
            "git@github.com",
            "user@example.com",
            "user@sub.example.com",
            "user@xn--bcher-kva.example.com",
            "user@host.invalid",
            "user@sub.host.invalid",
            "postgresql@19-main.service",
        )
        self.identifier_file("allowed.txt", "\n".join(allowed) + "\n")
        self.assertEqual(self.validator.check_identifiers(self.tmp), [])

    def test_identifier_scan_still_scans_fixtures_and_validator_copy(self) -> None:
        value = self.refused_identifiers()["email address"]
        self.identifier_file(
            "tests/fixtures/policies/leak.txt", f"contact {value}\n"
        )
        failures = self.validator.check_identifiers(self.tmp)
        self.assertTrue(
            any(
                item.startswith("tests/fixtures/policies/leak.txt:")
                and "email address" in item
                for item in failures
            ),
            failures,
        )
        self.assertFalse(any(value in item for item in failures))
        self.identifier_file("scripts/validate_repository.py", f"{value}\n")
        self.identifier_file("components/cache.pyc", f"{value}\n")
        self.assertEqual(
            self.validator.check_identifiers(self.tmp),
            failures,
        )
        self.identifier_file("components/validate_repository.py", f"{value}\n")
        failures = self.validator.check_identifiers(self.tmp)
        self.assertEqual(len(failures), 2, failures)
        self.assertTrue(
            any(
                item.startswith("components/validate_repository.py:")
                for item in failures
            ),
            failures,
        )

    def test_invalid_utf8_file_with_identifier_is_refused(self) -> None:
        value = self.refused_identifiers()["email address"]
        target = self.tmp / "clusters/invalid-utf8.txt"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"\xff\xfe binary\ncontact " + value.encode() + b"\n")
        failures = self.validator.check_identifiers(self.tmp)
        self.assertTrue(any("email address" in item for item in failures), failures)
        self.assertFalse(any(value in item for item in failures))

    def test_repository_scans_skip_git_metadata(self) -> None:
        email = self.refused_identifiers()["email address"]
        content = (
            f"commit by {email}\n"
            + "token: "
            + "abcdefghijklmnopqrstuvwxyz123456\n"
        )
        self.identifier_file(".git/logs/HEAD", content)
        self.identifier_file(".git/logs/refs/heads/main", content)
        self.assertEqual(self.validator.check_identifiers(self.tmp), [])
        self.assertEqual(self.validator.check_secrets(self.tmp), [])
        self.identifier_file(".github/leak.txt", content)
        for check in (self.validator.check_identifiers, self.validator.check_secrets):
            failures = check(self.tmp)
            self.assertEqual(len(failures), 1, failures)
            self.assertTrue(failures[0].startswith(".github/leak.txt:"), failures)

    def readme_relative_link_failures(self, root: Path) -> list[str]:
        text = (root / "README.md").read_text(encoding="utf-8")
        targets: list[str] = []
        inline = re.compile(
            r"!?\[[^\]]*\]\(\s*(?:<([^>]+)>|([^\s)]+))"
            r"(?:\s+[\"'][^)]*[\"'])?\s*\)"
        )
        for match in inline.finditer(text):
            targets.append(match.group(1) or match.group(2))
        reference = re.compile(
            r"^\s*\[[^\]]+\]:\s*(?:<([^>]+)>|(\S+))(?:\s+.*)?$",
            re.MULTILINE,
        )
        for match in reference.finditer(text):
            targets.append(match.group(1) or match.group(2))
        failures: list[str] = []
        git_root = (root / ".git").exists()
        for target in targets:
            target = target.strip()
            if not target or target.startswith(
                ("#", "/", "http://", "https://", "mailto:")
            ):
                continue
            path_part = target.split("#", 1)[0].split("?", 1)[0]
            if not path_part:
                continue
            if not (root / path_part).resolve().exists():
                failures.append(path_part)
                continue
            if git_root:
                tracked = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(root),
                        "ls-files",
                        "--error-unmatch",
                        "--",
                        path_part,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if tracked.returncode != 0:
                    failures.append(path_part)
        return failures

    def readme_package_table_failures(self, root: Path) -> list[str]:
        catalog = json.loads(
            (root / "validation/catalog.json").read_text(encoding="utf-8")
        )
        expected = {
            application["name"]: (
                (
                    "pinned in release.yaml"
                    if application["name"] == "mouseion"
                    else (
                        application["chart"]["version"]
                        if "chart" in application
                        else "local source"
                    )
                ),
                str(application["wave"]),
            )
            for application in catalog["applications"]
        }
        lines = (root / "README.md").read_text(encoding="utf-8").splitlines()
        start = next(
            (
                index
                for index, line in enumerate(lines)
                if line.strip() == "## Packages"
            ),
            None,
        )
        if start is None:
            return ["README.md: missing Packages section"]
        table_lines: list[str] = []
        seen_table = False
        for line in lines[start + 1 :]:
            if line.startswith("## "):
                break
            stripped = line.strip()
            if stripped.startswith("|") and stripped.endswith("|"):
                table_lines.append(stripped)
                seen_table = True
            elif seen_table:
                break
        if len(table_lines) < 2:
            return ["README.md: missing package table"]

        def cells(line: str) -> list[str]:
            return [cell.strip() for cell in line.strip("|").split("|")]

        header = [cell.strip("`") for cell in cells(table_lines[0])]
        expected_header = ["Package", "Purpose", "Version", "Sync wave"]
        if header != expected_header:
            return [
                f"README.md: package table columns are {header}, "
                f"expected {expected_header}"
            ]
        separator = cells(table_lines[1])
        if len(separator) != len(header) or any(
            not re.fullmatch(r":?-{3,}:?", cell) for cell in separator
        ):
            return ["README.md: malformed package table separator"]
        failures: list[str] = []
        actual: dict[str, tuple[str, str]] = {}
        for row_line in table_lines[2:]:
            row = cells(row_line)
            if len(row) != len(header):
                failures.append(f"README.md: malformed package row: {row_line}")
                continue
            name = row[0].strip("`")
            if name in actual:
                failures.append(f"README.md: duplicate package row: {name}")
            actual[name] = (row[2].strip("`"), row[3].strip("`"))
        expected_names = set(expected)
        actual_names = set(actual)
        for name in sorted(expected_names - actual_names):
            failures.append(f"README.md: package table is missing {name}")
        for name in sorted(actual_names - expected_names):
            failures.append(f"README.md: package table has unknown package {name}")
        for name in sorted(expected_names & actual_names):
            expected_version, expected_wave = expected[name]
            version, wave = actual[name]
            if version != expected_version:
                failures.append(
                    f"README.md: {name} version is {version}, "
                    f"catalog requires {expected_version}"
                )
            if wave != expected_wave:
                failures.append(
                    f"README.md: {name} sync wave is {wave}, "
                    f"catalog requires {expected_wave}"
                )
        return failures

    def test_readme_has_seven_sections_in_order_and_mermaid_diagram(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        headings = re.findall(r"^## (.+)$", text, flags=re.MULTILINE)
        self.assertEqual(
            headings,
            [
                "Introduction",
                "How it fits",
                "Packages",
                "Design rules",
                "Repositories",
                "Local validation",
                "Licence",
            ],
        )
        sections = re.split(r"^## .+$", text, flags=re.MULTILINE)
        intro = sections[1].lower()
        self.assertNotIn("private", intro)
        how_it_fits = sections[2]
        self.assertIn("```mermaid", how_it_fits)
        self.assertIn("Argo CD", how_it_fits)
        self.assertIn("alexandria-infra", how_it_fits)

    def test_readme_relative_links_resolve(self) -> None:
        self.assertEqual(self.readme_relative_link_failures(ROOT), [])
        (self.tmp / "present.md").write_text("present\n", encoding="utf-8")
        readme = self.tmp / "README.md"
        readme.write_text(
            "# Test\n\n[Present](present.md) [External](https://example.com) "
            "[Anchor](#section)\n",
            encoding="utf-8",
        )
        self.assertEqual(self.readme_relative_link_failures(self.tmp), [])
        readme.write_text(
            "# Test\n\n[Present](present.md) [Missing](missing.md)\n",
            encoding="utf-8",
        )
        self.assertEqual(
            self.readme_relative_link_failures(self.tmp), ["missing.md"]
        )

    def test_readme_reference_style_links_resolve(self) -> None:
        (self.tmp / "present.md").write_text("present\n", encoding="utf-8")
        readme = self.tmp / "README.md"
        readme.write_text(
            "# Test\n\n[Reference][docs]\n\n[docs]: present.md\n",
            encoding="utf-8",
        )
        self.assertEqual(self.readme_relative_link_failures(self.tmp), [])
        readme.write_text(
            "# Test\n\n[Reference][docs]\n\n[docs]: missing.md\n",
            encoding="utf-8",
        )
        self.assertEqual(
            self.readme_relative_link_failures(self.tmp), ["missing.md"]
        )

    def test_readme_relative_links_must_be_tracked(self) -> None:
        repo = self.tmp / "repo"
        repo.mkdir()
        (repo / "README.md").write_text(
            "# Test\n\n[Tracked](tracked.md) [Untracked](untracked.md)\n",
            encoding="utf-8",
        )
        (repo / "tracked.md").write_text("tracked\n", encoding="utf-8")
        (repo / "untracked.md").write_text("untracked\n", encoding="utf-8")
        subprocess.run(
            ["git", "init", "-q"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(
            ["git", "add", "README.md", "tracked.md"],
            cwd=repo,
            check=True,
            capture_output=True,
        )
        self.assertEqual(
            self.readme_relative_link_failures(repo), ["untracked.md"]
        )

    def test_readme_package_table_matches_catalog(self) -> None:
        self.assertEqual(self.readme_package_table_failures(ROOT), [])
        catalog = self.tmp / "validation/catalog.json"
        catalog.parent.mkdir(parents=True)
        catalog.write_text(
            json.dumps(
                {
                    "applications": [
                        {
                            "name": "cert-manager",
                            "wave": 0,
                            "chart": {"version": "v1.22.0"},
                        },
                        {"name": "gateway", "wave": 5},
                    ]
                }
            ),
            encoding="utf-8",
        )
        readme = self.tmp / "README.md"
        readme.write_text(
            "# Test\n\n## Packages\n\n"
            "| Package | Purpose | Version | Sync wave |\n"
            "| --- | --- | --- | --- |\n"
            "| `cert-manager` | Certificates | `v1.22.0` | 0 |\n"
            "| `gateway` | Shared gateway | local source | 5 |\n",
            encoding="utf-8",
        )
        self.assertEqual(self.readme_package_table_failures(self.tmp), [])
        readme.write_text(
            "# Test\n\n## Packages\n\n"
            "| Package | Purpose | Version | Sync wave |\n"
            "| --- | --- | --- | --- |\n"
            "| `cert-manager` | Certificates | `v9.9.9` | 0 |\n"
            "| `gateway` | Shared gateway | local source | 5 |\n",
            encoding="utf-8",
        )
        failures = self.readme_package_table_failures(self.tmp)
        self.assertTrue(
            any(
                "cert-manager" in item and "v9.9.9" in item for item in failures
            ),
            failures,
        )
        readme.write_text(
            "# Test\n\n## Packages\n\n"
            "| Package | Purpose | Version | Sync wave |\n"
            "| --- | --- | --- | --- |\n"
            "| `cert-manager` | Certificates | `v1.22.0` | 0 |\n"
            "| `gateway` | Shared gateway | local source | 5 |\n"
            "| `extra` | Extra | local source | 6 |\n",
            encoding="utf-8",
        )
        failures = self.readme_package_table_failures(self.tmp)
        self.assertTrue(any("unknown package extra" in item for item in failures), failures)
        readme.write_text(
            "# Test\n\n## Packages\n\n"
            "| Package | Purpose | Version | Sync wave |\n"
            "| --- | --- | --- | --- |\n"
            "| `cert-manager` | Certificates | `v1.22.0` | 0 |\n",
            encoding="utf-8",
        )
        failures = self.readme_package_table_failures(self.tmp)
        self.assertTrue(
            any("missing gateway" in item for item in failures), failures
        )
        readme.write_text(
            "# Test\n\n## Packages\n\n"
            "| Package | Purpose | Version | Sync wave |\n"
            "| --- | broken | --- | --- |\n"
            "| `cert-manager` | Certificates | `v1.22.0` | 0 |\n"
            "| `gateway` | Shared gateway | local source | 5 |\n",
            encoding="utf-8",
        )
        failures = self.readme_package_table_failures(self.tmp)
        self.assertTrue(
            any("malformed package table separator" in item for item in failures),
            failures,
        )
        readme.write_text(
            "# Test\n\n## Packages\n\n"
            "| Package | Purpose | Version | Sync wave |\n"
            "| --- | --- | --- | --- |\n"
            "| `cert-manager` | Certificates | `v1.22.0` | 0 |\n"
            "| `gateway` | Shared gateway | `v1.0.0` | 5 |\n",
            encoding="utf-8",
        )
        failures = self.readme_package_table_failures(self.tmp)
        self.assertTrue(
            any(
                "gateway" in item and "local source" in item for item in failures
            ),
            failures,
        )

    def refused_event_values(self) -> dict[str, str]:
        # Built at runtime so the repository's own scans do not see them.
        return {
            "tailnet name": self.refused_identifiers()["tailnet name"],
            "secret-like material": "gh" + "p_" + "A1b2C3d4E5f6G7h8J9k0",
        }

    def fill_event(self, template: object, value: str) -> object:
        if template == "__VALUE__":
            return value
        if isinstance(template, dict):
            return {
                key: self.fill_event(item, value)
                for key, item in template.items()
            }
        if isinstance(template, list):
            return [self.fill_event(item, value) for item in template]
        return template

    def write_event(self, payload: object, name: str = "event.json") -> Path:
        target = self.tmp / name
        target.write_text(json.dumps(payload), encoding="utf-8")
        return target

    def run_event_text(self, payload: object) -> subprocess.CompletedProcess:
        target = self.write_event(payload)
        return subprocess.run(
            [sys.executable, str(SCRIPT), "event-text", str(target)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_event_text_refuses_owner_values_in_causing_fields(self) -> None:
        owner = "justin-hayes"
        repository = {"owner": {"login": owner}}
        user = {"login": owner}
        cases = (
            (
                "issue title",
                {
                    "action": "opened",
                    "repository": repository,
                    "issue": {
                        "title": "__VALUE__",
                        "body": "Safe body",
                        "user": user,
                    },
                },
                "issue.title",
            ),
            (
                "issue body",
                {
                    "action": "opened",
                    "repository": repository,
                    "issue": {
                        "title": "Safe title",
                        "body": "__VALUE__",
                        "user": user,
                    },
                },
                "issue.body",
            ),
            (
                "pull request title",
                {
                    "action": "opened",
                    "repository": repository,
                    "pull_request": {
                        "title": "__VALUE__",
                        "body": "Safe body",
                        "user": user,
                    },
                },
                "pull_request.title",
            ),
            (
                "pull request body",
                {
                    "action": "opened",
                    "repository": repository,
                    "pull_request": {
                        "title": "Safe title",
                        "body": "__VALUE__",
                        "user": user,
                    },
                },
                "pull_request.body",
            ),
            (
                "issue comment body",
                {
                    "action": "created",
                    "repository": repository,
                    "issue": {
                        "title": "Parent",
                        "body": "Parent",
                        "user": user,
                    },
                    "comment": {"body": "__VALUE__", "user": user},
                },
                "comment.body",
            ),
            (
                "pull request review body",
                {
                    "action": "submitted",
                    "repository": repository,
                    "pull_request": {
                        "title": "Parent",
                        "body": "Parent",
                        "user": user,
                    },
                    "review": {"body": "__VALUE__", "user": user},
                },
                "review.body",
            ),
            (
                "pull request review comment body",
                {
                    "action": "created",
                    "repository": repository,
                    "pull_request": {
                        "title": "Parent",
                        "body": "Parent",
                        "user": user,
                    },
                    "comment": {"body": "__VALUE__", "user": user},
                },
                "comment.body",
            ),
        )
        for case_name, template, field in cases:
            for kind, value in self.refused_event_values().items():
                with self.subTest(case=case_name, kind=kind):
                    target = self.write_event(self.fill_event(template, value))
                    failures = self.validator.check_event_text(target)
                    joined = "\n".join(failures)
                    self.assertIn(field, joined)
                    self.assertIn(kind, joined)
                    self.assertNotIn(value, joined)

    def test_event_text_scans_when_author_or_owner_metadata_is_absent(self) -> None:
        for kind, value in self.refused_event_values().items():
            with self.subTest(kind=kind):
                target = self.write_event({"issue": {"title": value}})
                joined = "\n".join(self.validator.check_event_text(target))
                self.assertIn("issue.title", joined)
                self.assertIn(kind, joined)
                self.assertNotIn(value, joined)

    def test_event_text_skips_other_authors_and_untouched_parents(self) -> None:
        owner = "justin-hayes"
        repository = {"owner": {"login": owner}}
        owner_user = {"login": owner}
        other_user = {"login": "someone-else"}
        safe_issue = {"title": "Parent", "body": "Parent", "user": owner_user}
        safe_request = {"title": "Parent", "body": "Parent", "user": owner_user}
        templates = (
            (
                "issues other author",
                {
                    "repository": repository,
                    "issue": {
                        "title": "__VALUE__",
                        "body": "__VALUE__",
                        "user": other_user,
                    },
                },
            ),
            (
                "pull request other author",
                {
                    "repository": repository,
                    "pull_request": {
                        "title": "__VALUE__",
                        "body": "__VALUE__",
                        "user": other_user,
                    },
                },
            ),
            (
                "issue comment other author",
                {
                    "repository": repository,
                    "issue": safe_issue,
                    "comment": {"body": "__VALUE__", "user": other_user},
                },
            ),
            (
                "review other author",
                {
                    "repository": repository,
                    "pull_request": safe_request,
                    "review": {"body": "__VALUE__", "user": other_user},
                },
            ),
            (
                "review comment other author",
                {
                    "repository": repository,
                    "pull_request": safe_request,
                    "comment": {"body": "__VALUE__", "user": other_user},
                },
            ),
            (
                "issue comment untouched owner parent",
                {
                    "repository": repository,
                    "issue": {
                        "title": "__VALUE__",
                        "body": "__VALUE__",
                        "user": owner_user,
                    },
                    "comment": {"body": "Safe comment", "user": owner_user},
                },
            ),
            (
                "review untouched owner parent",
                {
                    "repository": repository,
                    "pull_request": {
                        "title": "__VALUE__",
                        "body": "__VALUE__",
                        "user": owner_user,
                    },
                    "review": {"body": "Safe review", "user": owner_user},
                },
            ),
            (
                "review comment untouched owner parent",
                {
                    "repository": repository,
                    "pull_request": {
                        "title": "__VALUE__",
                        "body": "__VALUE__",
                        "user": owner_user,
                    },
                    "comment": {"body": "Safe comment", "user": owner_user},
                },
            ),
        )
        for case_name, template in templates:
            for kind, value in self.refused_event_values().items():
                with self.subTest(case=case_name, kind=kind):
                    target = self.write_event(self.fill_event(template, value))
                    failures = self.validator.check_event_text(target)
                    self.assertEqual(failures, [], (case_name, kind))

    def test_event_text_owner_login_falls_back_to_environment(self) -> None:
        value = self.refused_event_values()["tailnet name"]
        owner_payload = {
            "issue": {"title": value, "user": {"login": "justin-hayes"}}
        }
        other_payload = {
            "issue": {"title": value, "user": {"login": "someone-else"}}
        }
        target = self.write_event(owner_payload)
        other_target = self.write_event(other_payload, "event-other.json")
        with mock.patch.dict(
            os.environ, {"GITHUB_REPOSITORY_OWNER": "justin-hayes"}
        ):
            owner_failures = self.validator.check_event_text(target)
            other_failures = self.validator.check_event_text(other_target)
        joined = "\n".join(owner_failures)
        self.assertIn("issue.title", joined)
        self.assertIn("tailnet name", joined)
        self.assertNotIn(value, joined)
        self.assertEqual(other_failures, [])

    def test_event_text_passes_ordinary_text_and_empty_body(self) -> None:
        owner = "justin-hayes"
        repository = {"owner": {"login": owner}}
        user = {"login": owner}
        cases = (
            {
                "repository": repository,
                "issue": {
                    "title": "Explain the gateway",
                    "body": "The gate passed.",
                    "user": user,
                },
            },
            {
                "repository": repository,
                "issue": {"title": "Empty body", "body": "", "user": user},
            },
            {
                "repository": repository,
                "issue": {"title": "Absent body", "body": None, "user": user},
            },
            {
                "repository": repository,
                "pull_request": {
                    "title": "Update docs",
                    "body": "Ordinary text.",
                    "user": user,
                },
            },
            {
                "repository": repository,
                "pull_request": {
                    "title": "Empty body",
                    "body": "",
                    "user": user,
                },
            },
            {
                "repository": repository,
                "issue": {
                    "title": "Parent issue",
                    "body": "Parent",
                    "user": user,
                },
                "comment": {"body": "A comment.", "user": user},
            },
            {
                "repository": repository,
                "issue": {
                    "title": "Parent issue",
                    "body": "Parent",
                    "user": user,
                },
                "comment": {"body": "", "user": user},
            },
            {
                "repository": repository,
                "pull_request": {
                    "title": "Review parent",
                    "body": "Parent",
                    "user": user,
                },
                "review": {"body": "", "user": user},
            },
            {
                "repository": repository,
                "pull_request": {
                    "title": "Review comment parent",
                    "body": "Parent",
                    "user": user,
                },
                "comment": {"body": "Looks good.", "user": user},
            },
            {},
        )
        for index, payload in enumerate(cases):
            with self.subTest(case=index):
                result = self.run_event_text(payload)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")

    def test_event_text_output_excludes_refused_value(self) -> None:
        for kind, value in self.refused_event_values().items():
            with self.subTest(kind=kind):
                result = self.run_event_text(
                    {
                        "repository": {"owner": {"login": "justin-hayes"}},
                        "issue": {
                            "title": value,
                            "body": f"value: {value}",
                            "user": {"login": "justin-hayes"},
                        },
                    }
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("issue.title", result.stderr)
                self.assertIn(kind, result.stderr)
                self.assertNotIn(value, result.stderr)


if __name__ == "__main__":
    unittest.main()
